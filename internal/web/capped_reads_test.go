package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/monitor"
)

// sparseFile makes p a file of size bytes that takes no disk space (a hole).
func sparseFile(t *testing.T, p string, size int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// mkfifo makes p a FIFO (skipping the test where that is not possible).
func mkfifo(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
}

// The config-files page compares each legacy config file on disk with what Mooring rendered. The file is
// in the run dir: a link there is not followed, a FIFO is not opened (it used to hang the page), and a
// file over the cap is not read (a 16 GiB hole used to be read whole). None of them is the rendered file.
func TestAbuseConfigDriftReadIsCapped(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	wd := t.TempDir()
	app := &monitor.App{Project: "shop", WorkingDir: wd}
	rendered := "host = shop\n"
	f := cfgstore.ConfigFile{Name: "c", RelPath: "config/c.conf", RenderedSHA256: sha256Hex([]byte(rendered))}
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "c.conf"), rendered, 0o644)
	cases := map[string]struct {
		plant func(p string)
		want  string
	}{
		"the rendered file":                  {func(p string) { writeFile(t, p, rendered, 0o644) }, "ok"},
		"edited":                             {func(p string) { writeFile(t, p, "host = other\n", 0o644) }, "host-edited"},
		"missing":                            {func(p string) {}, "missing"},
		"a link to an identical file":        {func(p string) { symlink(t, filepath.Join(outside, "c.conf"), p) }, "host-edited"},
		"a FIFO":                             {func(p string) { mkfifo(t, p) }, "host-edited"},
		"one byte over the cap":              {func(p string) { sparseFile(t, p, maxManagedFile+1) }, "host-edited"},
		"a 16 GiB hole":                      {func(p string) { sparseFile(t, p, 16<<30) }, "host-edited"},
		"a link to the directory on the way": {func(p string) { _ = os.RemoveAll(filepath.Dir(p)); symlink(t, outside, filepath.Dir(p)) }, "host-edited"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(wd, filepath.FromSlash(f.RelPath))
			_ = os.RemoveAll(filepath.Dir(p))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			c.plant(p)
			var got string
			n := allocatedBy(func() { within(t, func() { got = e.srv.configDrift(app, f) }) })
			if got != c.want {
				t.Errorf("drift = %q, want %q", got, c.want)
			}
			if n > 1<<20 {
				t.Errorf("allocated %d KiB", n>>10)
			}
		})
	}
}

// The managed-file digests (did a config, secret or certificate file change since the last deploy?)
// read files under .mooring with a cap, never through a link and never a FIFO; so does the digest record.
func TestAbuseManagedDigestReadsAreCapped(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	def, err := definition.Parse([]byte("apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n" +
		"  compose:\n    source: generated\n    services:\n" +
		"      a:\n        image: nginx:1.27\n        config_files: [{template: \"x\", mount: /etc/a.conf}]\n" +
		"      b:\n        image: nginx:1.27\n        config_files: [{template: \"x\", mount: /etc/b.conf}]\n" +
		"      c:\n        image: nginx:1.27\n        config_files: [{template: \"x\", mount: /etc/c.conf}]\n" +
		"      d:\n        image: nginx:1.27\n        config_files: [{template: \"x\", mount: /etc/d.conf}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	rd := t.TempDir()
	at := func(svc string) string {
		return filepath.Join(rd, filepath.FromSlash(definition.ManagedConfigPath(svc, 0)))
	}
	writeFile(t, at("a"), "x", 0o644)
	mkfifo(t, at("b"))
	sparseFile(t, at("c"), maxManagedFile+1)
	writeFile(t, at("d"), strings.Repeat("d", 1<<20), 0o644)
	var got map[string]string
	n := allocatedBy(func() { within(t, func() { got = e.srv.managedDigests(rd, def) }) })
	if got["a"] == "" || got["d"] == "" {
		t.Errorf("the regular files were not digested: %v", got)
	}
	if _, ok := got["b"]; ok {
		t.Error("a FIFO was digested")
	}
	if _, ok := got["c"]; ok {
		t.Error("a file over the cap was digested")
	}
	if n > 2*maxManagedFile {
		t.Errorf("allocated %d MiB", n>>20)
	}

	mkfifo(t, filepath.Join(rd, ".mooring", "state", "digests"))
	within(t, func() {
		if m := readDigestState(rd); len(m) != 0 {
			t.Errorf("a FIFO record was read: %v", m)
		}
	})
	rd2 := t.TempDir()
	over := strings.Repeat("k v\n", runDirReadCap/4+1)
	writeFile(t, filepath.Join(rd2, ".mooring", "state", "digests"), over, 0o600)
	if m := readDigestState(rd2); len(m) != 0 {
		t.Errorf("a record over the cap was read: %v", m)
	}
	writeFile(t, filepath.Join(rd2, ".mooring", "state", "digests"), "a abc\n", 0o600)
	if m := readDigestState(rd2); m["a"] != "abc" {
		t.Errorf("the record was not read: %v", m)
	}
}

// {{hm.KEY}} tokens each insert their binding's whole value: a 1 MiB repository file of tokens naming a
// 400 KiB literal binding would be a 50 GiB file built in Mooring's memory. What one file's bindings fill
// in is bounded, for the definition's config files (materializeManaged), the dashboard's legacy ones
// (materializeConfigFiles) and the preview.
func TestAbuseConfigFileBindingsAreBounded(t *testing.T) {
	big := strings.Repeat("v", 400<<10)
	tokens := strings.Repeat("{{hm.A}}\n", (1<<20)/9)
	const want = "the values filled into the file come to more than 4 MiB together; Mooring refuses a file that large"

	t.Run("definition config file from the repository", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("shop"), map[string]string{"big.conf": tokens})
		repo, err := git.Open(e.srv.gitObjectDir("shop"))
		if err != nil {
			t.Fatal(err)
		}
		def := &definition.Definition{Spec: definition.Spec{Compose: definition.Compose{Services: map[string]definition.Service{
			"web": {Image: "nginx:1.27", ConfigFiles: []definition.ConfigFile{{Repo: "big.conf", Mount: "/etc/big.conf", Bindings: map[string]definition.Binding{"A": {Value: big}}}}},
		}}}}
		rd := t.TempDir()
		var merr error
		n := allocatedBy(func() {
			within(t, func() { merr = e.srv.materializeManaged(context.Background(), repo, sha, rd, "shop", def) })
		})
		if merr == nil || !strings.Contains(merr.Error(), want) || strings.Contains(merr.Error(), "vvvv") {
			t.Fatalf("want the bound, got %v", merr)
		}
		if n > 64<<20 {
			t.Errorf("allocated %d MiB", n>>20)
		}
		// Within the bound: rendered as before.
		def.Spec.Compose.Services["web"].ConfigFiles[0].Bindings["A"] = definition.Binding{Value: "v"}
		if err := e.srv.materializeManaged(context.Background(), repo, sha, rd, "shop", def); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("dashboard config file", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		if err := e.srv.cfgStore.SaveConfigFile(context.Background(), "shop", cfgstore.SaveInput{
			Name: "big.conf", RelPath: "config/big.conf", Template: tokens,
			Bindings: []cfgfile.Binding{{Key: "A", Source: "env:BIG"}},
		}); err != nil {
			t.Fatal(err)
		}
		var merr error
		n := allocatedBy(func() {
			within(t, func() {
				merr = e.srv.materializeConfigFiles(&monitor.App{Project: "shop", WorkingDir: t.TempDir()}, compose.Env{"BIG": big})
			})
		})
		if merr == nil || !strings.Contains(merr.Error(), want) {
			t.Fatalf("want the bound, got %v", merr)
		}
		if n > 64<<20 {
			t.Errorf("allocated %d MiB", n>>20)
		}
		// An env that couldn't be built fails an env binding with its reason, not "not set".
		bad := mergeEnv(compose.ParseEnvFile([]byte(doublingDotEnv(24))), nil)
		merr = e.srv.materializeConfigFiles(&monitor.App{Project: "shop", WorkingDir: t.TempDir()}, bad)
		if merr == nil || !strings.Contains(merr.Error(), doublingRefusal) {
			t.Fatalf("want the env's refusal, got %v", merr)
		}
	})
}
