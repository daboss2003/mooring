package web

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/safefs"
	"github.com/daboss2003/mooring/internal/sandbox"
)

// A container usually runs as root and can make links inside any directory it has mounted read-write.
// Mooring must never write through such a link: not outside the app directory, and not onto another of
// its own files inside it.

const linkRefusal = " in the app directory is a symbolic link; Mooring does not write through links. Remove it, or stop the container that created it."

// unchanged snapshots dir and returns a check that it is exactly as it was.
func unchanged(t *testing.T, dir string) func() {
	t.Helper()
	before := treeManifest(t, dir)
	return func() {
		t.Helper()
		if got := treeManifest(t, dir); got != before {
			t.Errorf("%s changed:\n%s\nwas:\n%s", dir, got, before)
		}
	}
}

func symlink(t *testing.T, target, at string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func wantLink(t *testing.T, err error, rel string) {
	t.Helper()
	if !errors.Is(err, safefs.ErrSymlink) || !strings.Contains(err.Error(), rel+linkRefusal) {
		t.Fatalf("want the refusal naming %s, got %v", rel, err)
	}
}

// outsideState is a directory outside every app directory standing for Mooring's own state.
func outsideState(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	writeFile(t, filepath.Join(d, "mooring.db"), "database\n", 0o600)
	writeFile(t, filepath.Join(d, "bin", "caddy"), "the real caddy\n", 0o755)
	return d
}

// The reproduced case, end to end: data/sub planted as a link out of the run dir and a commit that
// tracks data/sub/caddy. The deploy fails with the plain message, nothing is written outside, and
// another app deploys as usual.
func TestAbuseDeployRefusesACheckoutThroughALink(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	files := map[string]string{
		"mooring.yaml": "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n" +
			"      web:\n        image: nginx:1.27\n        volumes:\n          - {source: data, target: /data}\n",
		"data/sub/caddy": "#!/bin/sh\necho owned\n",
	}
	outside := outsideState(t)
	same := unchanged(t, outside)

	sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("shop"), files)
	cfg := configureRepo(t, e, "shop", sha)
	symlink(t, filepath.Join(outside, "bin"), filepath.Join(e.srv.appRunDir("shop"), "data", "sub"))
	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
	if err == nil || err.Error() != "checkout: data/sub"+linkRefusal {
		t.Fatalf("want the checkout refusal, got %v", err)
	}
	same()

	sha2 := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("other"), files)
	cfg2 := configureRepo(t, e, "other", sha2)
	_, err = e.srv.deployRepoApp(context.Background(), cfg2, sha2, "manual", "operator", false, false, func(string) {})
	if err == nil || strings.Contains(err.Error(), "checkout") || strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("another app must check out as usual (and fail only at the disabled up), got %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(e.srv.appRunDir("other"), "data", "sub", "caddy")); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the other app's checkout is missing data/sub/caddy: %v", err)
	}
}

// atomicWrite (every config, secret, cert, Dockerfile and compose write) refuses a link anywhere on the
// path, inside or outside the run dir, and leaves the link and its target alone.
func TestAbuseAtomicWriteRefusesLinks(t *testing.T) {
	rd := t.TempDir()
	outside := outsideState(t)
	secret := filepath.Join(rd, ".mooring", "secrets", "api", "DB_PASS")
	writeFile(t, secret, "s3cret\n", 0o644)
	symlink(t, filepath.Join(outside, "bin"), filepath.Join(rd, "data"))
	symlink(t, ".mooring/secrets/api", filepath.Join(rd, "cfg"))
	symlink(t, filepath.Join(outside, "mooring.db"), filepath.Join(rd, "out.conf"))
	symlink(t, secret, filepath.Join(rd, "in.conf"))
	sameOutside, sameMooring := unchanged(t, outside), unchanged(t, filepath.Join(rd, ".mooring"))
	for dest, rel := range map[string]string{
		"data/new/x.conf": "data", // a new directory would be created outside
		"data/caddy":      "data",
		"cfg/DB_PASS":     "cfg",
		"out.conf":        "out.conf",
		"in.conf":         "in.conf",
	} {
		t.Run(dest, func(t *testing.T) {
			wantLink(t, atomicWrite(filepath.Join(rd, dest), []byte("planted\n"), 0o644, rd), rel)
		})
	}
	for _, l := range []string{"data", "cfg", "out.conf", "in.conf"} {
		if fi, err := os.Lstat(filepath.Join(rd, l)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s is no longer the planted link: %v", l, err)
		}
	}
	sameOutside()
	sameMooring()
	if err := atomicWrite(filepath.Join(rd, "..", "escape"), []byte("x"), 0o644, rd); err == nil || !strings.Contains(err.Error(), "escapes the app directory") {
		t.Errorf("a path outside the run dir: %v", err)
	}
}

func TestAbuseBindDirsRefuseLinkedParents(t *testing.T) {
	rd := t.TempDir()
	outside := outsideState(t)
	writeFile(t, filepath.Join(rd, ".mooring", "state", "digests"), "d\n", 0o600)
	symlink(t, outside, filepath.Join(rd, "data"))
	symlink(t, ".mooring", filepath.Join(rd, "inner"))
	sameOutside, sameMooring := unchanged(t, outside), unchanged(t, filepath.Join(rd, ".mooring"))
	wantLink(t, materializeBindDirs(rd, []string{"data/sub"}), "data")
	wantLink(t, materializeBindDirs(rd, []string{"inner/state"}), "inner")
	wantLink(t, materializeBindDirs(rd, []string{"data"}), "data")
	sameOutside()
	sameMooring()
}

// The cert sync opens the cert directory up to 0755; through a link it would have changed the mode of
// whatever the link pointed at.
func TestAbuseCertSyncRefusesALinkedCertDir(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	caddyRoot := t.TempDir()
	leaf := filepath.Join(caddyRoot, "acme", "mqtt.example.com")
	writeFile(t, filepath.Join(leaf, "mqtt.example.com.crt"), "CERTPEM", 0o600)
	writeFile(t, filepath.Join(leaf, "mqtt.example.com.key"), "KEYPEM", 0o600)
	e.srv.caddyCertRoot = caddyRoot
	def, err := definition.Parse([]byte("apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      emqx:\n        image: emqx/emqx:5.8.3\n        cert_bindings: [{hostname: mqtt.example.com, mount: /etc/certs}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	rd := t.TempDir()
	private := filepath.Join(rd, ".mooring", "secrets")
	if err := os.MkdirAll(private, 0o700); err != nil {
		t.Fatal(err)
	}
	symlink(t, "../../secrets", filepath.Join(rd, ".mooring", "certs", "emqx", "mqtt.example.com"))
	same := unchanged(t, private)
	err = e.srv.syncCertBindings(rd, def)
	if fi, _ := os.Stat(private); fi.Mode().Perm() != 0o700 {
		t.Errorf("the link's target was chmodded to %v", fi.Mode().Perm())
	}
	same()
	wantLink(t, err, ".mooring/certs/emqx/mqtt.example.com")
}

// .dockerignore planted as a link: its target used to be read and copied into the build context. Mooring
// no longer reads the run dir's file at all (the repository's patterns come from git), and the write of
// its own file refuses a link there and leaves it.
func TestAbuseDockerignoreRefusesALink(t *testing.T) {
	rd := t.TempDir()
	outside := outsideState(t)
	symlink(t, filepath.Join(outside, "mooring.db"), filepath.Join(rd, ".dockerignore"))
	same := unchanged(t, rd)
	err := writeRootDockerignore(rd, withMooringIgnoreLines(nil), nil)
	if !errors.Is(err, safefs.ErrSymlink) || !strings.Contains(err.Error(), ".dockerignore in the app directory is a symbolic link") {
		t.Fatalf("want the link refusal, got %v", err)
	}
	same()

	// A FIFO there used to block the deploy forever (os.ReadFile waits for a writer): it is refused
	// without being opened.
	rd2 := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(rd2, ".dockerignore"), 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- writeRootDockerignore(rd2, withMooringIgnoreLines(nil), nil) }()
	select {
	case err := <-done:
		if !errors.Is(err, safefs.ErrNotRegular) {
			t.Fatalf("want the not-a-regular-file refusal, got %v", err)
		}
	case <-time.After(10 * time.Second):
		if f, err := os.OpenFile(filepath.Join(rd2, ".dockerignore"), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		t.Fatal("writing .dockerignore blocked on a FIFO")
	}
}

// The cert-wait gate of dashboard cert bindings: a required cert reached through a link does not count
// as present.
func TestAbuseCertGateIgnoresCertsBehindALink(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if err := e.srv.cfgStore.SaveCertBinding(context.Background(), "shop", cfgstore.CertBinding{
		BindingName: "mqtt", Hostname: "mqtt.example.com", SyncDirRel: "certs/mqtt", Required: true,
	}); err != nil {
		t.Fatal(err)
	}
	rd := t.TempDir()
	elsewhere := t.TempDir()
	writeFile(t, filepath.Join(elsewhere, "mqtt", "tls.crt"), "CERT", 0o644) // what certs/mqtt/… resolves to
	writeFile(t, filepath.Join(elsewhere, "mqtt", "tls.key"), "KEY", 0o644)
	symlink(t, elsewhere, filepath.Join(rd, "certs"))
	err := e.srv.materializeConfigFiles(&monitor.App{Project: "shop", WorkingDir: rd}, compose.Env{})
	if err == nil || !strings.Contains(err.Error(), "not present yet") {
		t.Fatalf("a cert behind a link must not satisfy the gate, got %v", err)
	}
	// The same files in a real directory do.
	rd2 := t.TempDir()
	writeFile(t, filepath.Join(rd2, "certs", "mqtt", "tls.crt"), "CERT", 0o644)
	writeFile(t, filepath.Join(rd2, "certs", "mqtt", "tls.key"), "KEY", 0o644)
	if err := e.srv.materializeConfigFiles(&monitor.App{Project: "shop", WorkingDir: rd2}, compose.Env{}); err != nil {
		t.Fatalf("certs in place must pass the gate: %v", err)
	}
}

func TestAbuseManagedFilesRefuseLinks(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	def, err := definition.Parse([]byte("apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      api:\n        image: nginx:1.27\n        config_files: [{template: \"x = 1\\n\", mount: /etc/x.conf}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	rd := t.TempDir()
	outside := outsideState(t)
	symlink(t, outside, filepath.Join(rd, ".mooring", "cfg"))
	same := unchanged(t, outside)
	wantLink(t, e.srv.materializeManaged(context.Background(), nil, "", rd, "shop", def), ".mooring/cfg")
	same()
}

// A dashboard-managed config file whose path holds a link to one of Mooring's own files is refused
// (it used to replace the link silently, which hid the tampering).
func TestAbuseConfigFilesRefuseALinkAtTheFile(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if err := e.srv.cfgStore.SaveConfigFile(context.Background(), "shop", cfgstore.SaveInput{
		Name: "plain.conf", RelPath: "config/plain.conf", Template: "hello = world\n",
	}); err != nil {
		t.Fatal(err)
	}
	rd := t.TempDir()
	secret := filepath.Join(rd, ".mooring", "secrets", "api", "DB_PASS")
	writeFile(t, secret, "s3cret\n", 0o644)
	symlink(t, "../.mooring/secrets/api/DB_PASS", filepath.Join(rd, "config", "plain.conf"))
	same := unchanged(t, rd)
	wantLink(t, e.srv.materializeConfigFiles(&monitor.App{Project: "shop", WorkingDir: rd}, compose.Env{}), "config/plain.conf")
	same()
}

// Setup captures land in the run dir, where a container may have planted links.
func TestAbuseSetupCaptureRefusesLinksInTheRunDir(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	rd := e.srv.appRunDir("shop")
	secret := filepath.Join(rd, ".mooring", "secrets", "api", "DB_PASS")
	writeFile(t, secret, "s3cret\n", 0o644)
	outside := outsideState(t)
	symlink(t, "../.mooring/secrets/api/DB_PASS", filepath.Join(rd, "data", "seed.sql")) // the file itself
	symlink(t, outside, filepath.Join(rd, "out"))                                        // a parent
	scratch := t.TempDir()
	writeFile(t, filepath.Join(scratch, "data", "seed.sql"), "create table t();\n", 0o644)
	writeFile(t, filepath.Join(scratch, "out", "new", "x.sql"), "x\n", 0o644)
	sameRunDir, sameOutside := unchanged(t, rd), unchanged(t, outside)
	for rel, at := range map[string]string{"data/seed.sql": "data/seed.sql", "out/new/x.sql": "out"} {
		ss := sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{"file:" + rel}}
		_, err := e.srv.captureSetupOutputs(scratch, "shop", ss, "op")
		wantLink(t, err, at)
	}
	sameRunDir()
	sameOutside()
}

// A FIFO in the setup scratch used to block the capture forever while it held the docker slot.
func TestAbuseSetupCaptureRefusesAFifoWithoutBlocking(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	for _, produces := range []string{"env:TOKEN", "file:out.sql"} {
		t.Run(produces, func(t *testing.T) {
			scratch := t.TempDir()
			name := ".mooring.env"
			if strings.HasPrefix(produces, "file:") {
				name = strings.TrimPrefix(produces, "file:")
			}
			if err := syscall.Mkfifo(filepath.Join(scratch, name), 0o666); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := e.srv.captureSetupOutputs(scratch, "shop", sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{produces}}, "op")
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("a FIFO must not be captured")
				}
			case <-time.After(10 * time.Second):
				if f, err := os.OpenFile(filepath.Join(scratch, name), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					f.Close()
				}
				t.Fatal("the capture blocked on a FIFO")
			}
		})
	}
}
