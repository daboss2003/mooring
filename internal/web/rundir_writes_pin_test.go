package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/secret"
)

// treeManifest lists every entry under root without following links: path, type and mode, and for a
// regular file its size and a short content hash. Sorted, one entry per line.
func treeManifest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %v", filepath.ToSlash(rel), fi.Mode())
		switch {
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h := sha256.Sum256(b)
			line += fmt.Sprintf(" %d %s", len(b), hex.EncodeToString(h[:4]))
		case fi.Mode()&fs.ModeSymlink != 0:
			dst, _ := os.Readlink(p)
			line += " -> " + dst
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// withUmask022 runs the test under the service's umask (systemd's default for mooring.service), so
// the modes below don't depend on the shell that started `go test`.
func withUmask022(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
}

// Every writer Mooring uses in an app directory produces exactly these files and modes for ordinary
// input. Pinned from the implementation before writes went through internal/safefs; a change here is
// a change in what containers see.
func TestRunDirWritesPinned(t *testing.T) {
	withUmask022(t)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	rd := t.TempDir()

	// atomicWrite: new parents, a new file, a 0600 file, an existing file of another mode replaced.
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(atomicWrite(filepath.Join(rd, "a", "b", "c.conf"), []byte("c\n"), 0o644, rd))
	must(atomicWrite(filepath.Join(rd, ".mooring", "state", "x"), []byte("s\n"), 0o600, rd))
	must(os.WriteFile(filepath.Join(rd, "old.conf"), []byte("old old\n"), 0o600))
	must(atomicWrite(filepath.Join(rd, "old.conf"), []byte("new\n"), 0o644, rd))

	// materializeBindDirs: new, nested, ./-prefixed, an existing file (untouched), an existing 0700 dir.
	must(os.WriteFile(filepath.Join(rd, "seed.json"), []byte("{}\n"), 0o600))
	must(os.Mkdir(filepath.Join(rd, "olddata"), 0o700))
	must(materializeBindDirs(rd, []string{"data", "nested/deep/dir", "./dot", "seed.json", "olddata", ""}))

	// The root .dockerignore: the repository's own patterns (read from git at the commit), then Mooring's.
	must(writeRootDockerignore(rd, withMooringIgnoreLines([]byte("node_modules")), nil))

	// writeDigestState.
	must(e.srv.writeDigestState(rd, map[string]string{"web": "abc", "api": "def"}))

	// syncCertBindings from a fake edge store; a stale 0700 cert dir is opened up.
	caddyRoot := t.TempDir()
	leaf := filepath.Join(caddyRoot, "acme", "mqtt.example.com")
	must(os.MkdirAll(leaf, 0o755))
	must(os.WriteFile(filepath.Join(leaf, "mqtt.example.com.crt"), []byte("CERTPEM"), 0o600))
	must(os.WriteFile(filepath.Join(leaf, "mqtt.example.com.key"), []byte("KEYPEM"), 0o600))
	e.srv.caddyCertRoot = caddyRoot
	must(os.MkdirAll(filepath.Join(rd, ".mooring", "certs", "emqx", "mqtt.example.com"), 0o700))
	def, err := definition.Parse([]byte("apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n" +
		"  secrets: [{name: DB_PASS}]\n" +
		"  compose:\n    source: generated\n    services:\n" +
		"      emqx:\n        image: emqx/emqx:5.8.3\n" +
		"        cert_bindings: [{hostname: mqtt.example.com, mount: /etc/certs}]\n" +
		"        config_files: [{template: \"listen = {{hm.port}}\\n\", mount: /etc/emqx.conf, bindings: {port: \"1883\"}}]\n" +
		"        secret_files: [DB_PASS]\n"))
	must(err)
	must(e.srv.syncCertBindings(rd, def))

	// materializeManaged: an inline config file and a secret file.
	_, err = e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "DB_PASS", Value: secret.New("pw"), Secret: true}}, "op")
	must(err)
	must(e.srv.materializeManaged(ctx, nil, "", rd, "shop", def))

	// materializeConfigFiles: a plain file (0644) and one whose output trips the literal-secret lint (0600).
	must(e.srv.cfgStore.SaveConfigFile(ctx, "shop", cfgstore.SaveInput{
		Name: "rabbit.conf", RelPath: "config/rabbit.conf", Template: "host = {{hm.host}}\n",
		Bindings: []cfgfile.Binding{{Key: "host", Source: "app:slug"}},
	}))
	must(e.srv.cfgStore.SaveConfigFile(ctx, "shop", cfgstore.SaveInput{
		Name: "leak.conf", RelPath: "config/leak.conf", Template: "url = {{hm.url}}\n",
		Bindings: []cfgfile.Binding{{Key: "url", Source: "env:URL"}},
	}))
	must(e.srv.materializeConfigFiles(&monitor.App{Project: "shop", WorkingDir: rd}, compose.Env{"URL": "amqp://guest:guest@rabbit/"}))

	got := treeManifest(t, rd)

	// Setup capture: a declared file lands in the run dir, 0600, new parents 0700.
	scratch := t.TempDir()
	must(os.MkdirAll(filepath.Join(scratch, "out"), 0o755))
	must(os.WriteFile(filepath.Join(scratch, "out", "seed.sql"), []byte("create table t();\n"), 0o644))
	ss := sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{"file:out/seed.sql"}}
	if _, err := e.srv.captureSetupOutputs(scratch, "shop", ss, "op"); err != nil {
		t.Fatal(err)
	}
	gotSetup := treeManifest(t, e.srv.appRunDir("shop"))

	const want = `.dockerignore -rw-r--r-- 91 3e5fa261
.mooring drwxr-xr-x
.mooring/certs drwx------
.mooring/certs/emqx drwx------
.mooring/certs/emqx/mqtt.example.com drwxr-xr-x
.mooring/certs/emqx/mqtt.example.com/tls.crt -rw-r--r-- 7 f64efdca
.mooring/certs/emqx/mqtt.example.com/tls.key -rw-r--r-- 6 191c6698
.mooring/cfg drwxr-xr-x
.mooring/cfg/emqx drwxr-xr-x
.mooring/cfg/emqx/0 -rw-r--r-- 14 db7873a3
.mooring/secrets drwxr-xr-x
.mooring/secrets/emqx drwxr-xr-x
.mooring/secrets/emqx/DB_PASS -rw-r--r-- 2 30c952fa
.mooring/state drwxr-xr-x
.mooring/state/digests -rw------- 16 ae9a79f5
.mooring/state/x -rw------- 2 cbc80bb5
a drwxr-xr-x
a/b drwxr-xr-x
a/b/c.conf -rw-r--r-- 2 a3a5e715
config drwxr-xr-x
config/leak.conf -rw------- 33 9606be1b
config/rabbit.conf -rw-r--r-- 12 c7ab60db
data drwxr-xr-x
dot drwxr-xr-x
nested drwxr-xr-x
nested/deep drwxr-xr-x
nested/deep/dir drwxr-xr-x
old.conf -rw-r--r-- 4 7aa7a535
olddata drwxr-xr-x
seed.json -rw------- 3 ca3d163b`
	const wantSetup = `out drwx------
out/seed.sql -rw------- 18 ed6b87ca`
	if got != want {
		t.Errorf("run dir after the writers:\n%s\n\nwant:\n%s", got, want)
	}
	if gotSetup != wantSetup {
		t.Errorf("run dir after a setup capture:\n%s\n\nwant:\n%s", gotSetup, wantSetup)
	}
}
