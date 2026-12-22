//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
)

// caddyTestKey is a 32-byte master key made of one repeated byte, as config.yaml carries it.
func caddyTestKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

// keyedCaddyHost is caddyHost with an encryption_key, so the Mooring-owned build is checked against
// its record.
func keyedCaddyHost(t *testing.T) (pathDir string, cfg *config.Config) {
	t.Helper()
	pathDir, cfg = caddyHost(t)
	cfg.EncryptionKey = caddyTestKey(7)
	return pathDir, cfg
}

// caddyBody is a fake caddy (fakeCaddy) as bytes; tag makes two builds of one version differ.
func caddyBody(t *testing.T, tag, ver string, mods ...string) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "caddy")
	fakeCaddy(t, p, ver, mods...)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, []byte("# "+tag+"\n")...)
}

// caddyDownload serves body as Caddy's build server and returns the options that point an install at it.
func caddyDownload(t *testing.T, body []byte) edge.InstallOptions {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	t.Cleanup(srv.Close)
	return edge.InstallOptions{BuildServer: srv.URL, Client: srv.Client()}
}

// installRecorded installs body as cfg's Mooring-owned build with its record, as the service does.
func installRecorded(t *testing.T, cfg *config.Config, body []byte) {
	t.Helper()
	opt := caddyDownload(t, body)
	opt.DataDir, opt.Pin = cfg.DataDir, doctorCaddyPin(cfg)
	if opt.Pin == nil {
		t.Fatal("no pin for the test config")
	}
	if _, err := edge.InstallPluginBuild(context.Background(), opt); err != nil {
		t.Fatalf("install: %v", err)
	}
}

// replaceFile puts body at path as a new file (another inode), executable.
func replaceFile(t *testing.T, path string, body []byte) {
	t.Helper()
	tmp := path + ".x"
	if err := os.WriteFile(tmp, body, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// noKeyMaterial fails when text carries cfg's encryption key in a form an operator could copy.
func noKeyMaterial(t *testing.T, where, text string, cfg *config.Config) {
	t.Helper()
	raw, _ := config.DecodeKey(cfg.EncryptionKey)
	for _, secret := range []string{cfg.EncryptionKey, hex.EncodeToString(raw), "hmac-sha256", "mooring edge caddy sums"} {
		if secret != "" && strings.Contains(text, secret) {
			t.Errorf("%s carries key material or the record's contents (%q):\n%s", where, secret, text)
		}
	}
}

// doctor's `caddy build` line: nothing without an owned build or a loaded config, ok for a recorded
// build, and a fail (exit 1) for a file Mooring refuses to run.
func TestCheckCaddyBuild(t *testing.T) {
	good, evil := caddyBody(t, "good", "v2.11.2 h1:x"), caddyBody(t, "evil", "v2.11.2 h1:x")
	t.Run("no owned build: no line", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		if x, ok := checkCaddyBuild(cfg); ok {
			t.Fatalf("got %+v", x)
		}
		if rep := preflight(false, cfg, nil, false); rep.state("caddy build") != "" {
			t.Errorf("preflight has a caddy build line: %q", rep.state("caddy build"))
		}
	})
	t.Run("config not loaded: no line", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		replaceFile(t, edge.OwnedCaddyPath(cfg.DataDir), evil)
		if x, ok := checkCaddyBuild(nil); ok {
			t.Fatalf("no config: got %+v", x)
		}
		keyless := *cfg
		keyless.EncryptionKey = ""
		if x, ok := checkCaddyBuild(&keyless); ok {
			t.Fatalf("no key: got %+v", x)
		}
	})
	t.Run("recorded build: ok", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		x, ok := checkCaddyBuild(cfg)
		want := result{"caddy build", "ok", "the Caddy build Mooring installed is a recorded build", ""}
		if !ok || x != want {
			t.Fatalf("got %+v, %v; want %+v", x, ok, want)
		}
		rep := preflight(false, cfg, nil, false)
		if rep.state("caddy build") != "ok" {
			t.Errorf("preflight: caddy build = %q", rep.state("caddy build"))
		}
		// Read-only: doctor never writes a record or changes one.
		if _, err := os.Stat(edge.CaddySumsPath(cfg.DataDir)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("replaced file: fail, exit 1", func(t *testing.T) {
		dir, cfg := keyedCaddyHost(t)
		sys := filepath.Join(dir, "caddy")
		fakeCaddy(t, sys, "v2.11.2 h1:sys")
		installRecorded(t, cfg, good)
		owned := edge.OwnedCaddyPath(cfg.DataDir)
		replaceFile(t, owned, evil)
		x, ok := checkCaddyBuild(cfg)
		wantDetail := "refused: " + owned + ": " + edge.RefusedNotRecorded + " (sha256 " + sha256Hex(evil) + ") — the edge runs " + sys + " instead"
		wantFix := "sudo mooring setup --yes (installs a fresh build). If you did not replace this file, treat the server as compromised."
		if !ok || x.name != "caddy build" || x.state != "fail" || x.detail != wantDetail || x.fix != wantFix {
			t.Fatalf("got %+v, %v\nwant detail %q\nwant fix    %q", x, ok, wantDetail, wantFix)
		}
		noKeyMaterial(t, "the doctor line", x.detail+x.fix, cfg)
		rep := preflight(false, cfg, nil, false)
		if rep.state("caddy build") != "fail" || doctorExit(rep) == nil {
			t.Errorf("preflight: caddy build = %q, exit = %v; want fail and exit 1", rep.state("caddy build"), doctorExit(rep))
		}
		// The other Caddy lines describe what the edge runs: the system caddy, not the refused file.
		if got := doctorCaddyBin(cfg); got != sys {
			t.Errorf("doctor resolves %q; want the system caddy", got)
		}
	})
	t.Run("record deleted: fail, and the upgrade case is named", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		sums := edge.CaddySumsPath(cfg.DataDir)
		if err := os.Remove(sums); err != nil {
			t.Fatal(err)
		}
		x, ok := checkCaddyBuild(cfg)
		if !ok || x.state != "fail" || !strings.Contains(x.detail, edge.RefusedNoRecord) || !strings.Contains(x.detail, "there is no other Caddy for the edge to run") {
			t.Fatalf("got %+v, %v", x, ok)
		}
		for _, want := range []string{"sudo systemctl restart mooring", "sudo mooring setup --yes", caddyBuildCompromised} {
			if !strings.Contains(x.fix, want) {
				t.Errorf("the fix lacks %q: %s", want, x.fix)
			}
		}
		// Doctor is read-only: it never records what it finds (only the service's start does).
		if _, err := os.Lstat(sums); !os.IsNotExist(err) {
			t.Errorf("doctor wrote a record (err=%v)", err)
		}
	})
	t.Run("record made with another key: fail", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		other := *cfg
		other.EncryptionKey = caddyTestKey(9)
		if x, ok := checkCaddyBuild(&other); !ok || x.state != "fail" || !strings.Contains(x.detail, edge.RefusedRecordForged) {
			t.Fatalf("got %+v, %v", x, ok)
		}
		// ...and it verifies again as encryption_key_previous.
		other.EncryptionKeyPrevious = cfg.EncryptionKey
		if x, ok := checkCaddyBuild(&other); !ok || x.state != "ok" {
			t.Fatalf("with the old key as encryption_key_previous: %+v, %v", x, ok)
		}
	})
	t.Run("data_dir this user can't enter: skip", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads every directory")
		}
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		if err := os.Chmod(cfg.DataDir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfg.DataDir, 0o700) })
		x, ok := checkCaddyBuild(cfg)
		if !ok || x.state != "skip" || x.fix != "sudo mooring doctor" {
			t.Fatalf("got %+v, %v; want a skip", x, ok)
		}
	})
}

// Without a config (or its key) the owned build is taken on its presence, as before the record
// existed; with one, only a recorded build is.
func TestDoctorCaddyBin(t *testing.T) {
	dir, cfg := keyedCaddyHost(t)
	sys := filepath.Join(dir, "caddy")
	fakeCaddy(t, sys, "v2.11.2 h1:sys")
	owned := edge.OwnedCaddyPath(cfg.DataDir)
	fakeCaddy(t, owned, "v2.11.2 h1:x") // no record
	if got := doctorCaddyBin(cfg); got != sys {
		t.Errorf("an unrecorded build, with the key: %q; want the system caddy", got)
	}
	keyless := *cfg
	keyless.EncryptionKey = ""
	if got := doctorCaddyBin(&keyless); got != owned {
		t.Errorf("without a key: %q; want the owned build (unverified)", got)
	}
	if doctorCaddyPin(nil) != nil || doctorCaddyPin(&keyless) != nil {
		t.Error("no pin without a config or a key")
	}
	bad := *cfg
	bad.EncryptionKey = base64.StdEncoding.EncodeToString([]byte("short"))
	if doctorCaddyPin(&bad) != nil {
		t.Error("no pin for a key that isn't 32 bytes")
	}
	if got := serviceRunningEdge(true, cfg); got != edgeOnSystem {
		t.Errorf("the service's edge with an unrecorded owned build = %v; want the system caddy", got)
	}
	// Two recorded builds, then the file at the path is replaced: the edge runs the previous build, which
	// is still a Mooring-owned one.
	installRecorded(t, cfg, caddyBody(t, "one", "v2.11.2 h1:x"))
	installRecorded(t, cfg, caddyBody(t, "two", "v2.11.2 h1:x"))
	if got := doctorCaddyBin(cfg); got != owned {
		t.Fatalf("recorded build: %q", got)
	}
	replaceFile(t, owned, caddyBody(t, "evil", "v2.11.2 h1:x"))
	if got := doctorCaddyBin(cfg); got != owned+".bak" {
		t.Errorf("refused file with a recorded previous build: %q; want caddy.bak", got)
	}
	if got := serviceRunningEdge(true, cfg); got != edgeOnOwned {
		t.Errorf("the service's edge on caddy.bak = %v; want edgeOnOwned", got)
	}
}

// setupInstall runs `setup --yes`'s edge steps with the download standing in for caddyserver.com and
// the service user being this user (group gid). It returns the InstallOptions setup passed.
func setupInstall(t *testing.T, cfg *config.Config, body []byte, gid int) (applied, string, []edge.InstallOptions) {
	t.Helper()
	stubUnits(t)
	stubRunCmd(t, nil)
	origInstall, origOwner, origValidate := installPluginBuild, serviceUserOwner, validateEdgeConfig
	t.Cleanup(func() {
		installPluginBuild, serviceUserOwner, validateEdgeConfig = origInstall, origOwner, origValidate
	})
	serviceUserOwner = func() (*edge.Owner, error) { return &edge.Owner{Uid: os.Getuid(), Gid: gid}, nil }
	validateEdgeConfig = func(context.Context, string, []byte, []string) error { return nil } // the fake caddy has no `validate`
	dl := caddyDownload(t, body)
	var got []edge.InstallOptions
	installPluginBuild = func(ctx context.Context, opt edge.InstallOptions) (string, error) {
		got = append(got, opt)
		opt.BuildServer, opt.Client = dl.BuildServer, dl.Client
		return edge.InstallPluginBuild(ctx, opt)
	}
	done, out, err := applyEdgeSteps(t, false, cfg)
	if err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	return done, out, got
}

// `setup --yes` with a config: the build it installs is recorded, and the record belongs to the service
// user exactly like the binary (setup runs as root; the service must read it), 0600.
func TestSetupRecordsTheOwnedBuild(t *testing.T) {
	dir, cfg := keyedCaddyHost(t)
	fakeCaddy(t, filepath.Join(dir, "caddy"), "v2.11.2 h1:sys") // no cloudflare module: a build is planned
	withDNS01(cfg, "cloudflare")
	if err := os.MkdirAll(filepath.Join(cfg.DataDir, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	gid, chgrp := otherGroup(t, filepath.Join(cfg.DataDir, "bin"))
	if !chgrp {
		gid = os.Getgid()
		t.Log("this user has one group: the record's group can't show the chown")
	}
	body := caddyBody(t, "plugin", "v2.11.2 h1:x", "dns.providers.cloudflare")
	done, out, opts := setupInstall(t, cfg, body, gid)
	if !done.ownedCaddy || len(opts) != 1 || opts[0].Pin == nil {
		t.Fatalf("done=%+v installs=%d; want one install with the pin\n%s", done, len(opts), out)
	}
	sums := edge.CaddySumsPath(cfg.DataDir)
	if !strings.Contains(out, "record its SHA-256 in "+sums) {
		t.Errorf("setup must say it records the build:\n%s", out)
	}
	noKeyMaterial(t, "setup's output", out, cfg)
	owned := edge.OwnedCaddyPath(cfg.DataDir)
	for _, p := range []string{sums, owned} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Uid) != os.Getuid() || int(st.Gid) != gid {
			t.Errorf("%s is owned by %d:%d; want the service user %d:%d", p, st.Uid, st.Gid, os.Getuid(), gid)
		}
	}
	if fi, _ := os.Lstat(sums); fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Errorf("the record is %v; want a 0600 regular file", fi.Mode())
	}
	// The service (another process, the same key) runs it, and doctor agrees.
	if st := doctorCaddyPin(cfg).Status(); st.State != edge.BinVerified || st.Using != owned || st.Digest != sha256Hex(body) {
		t.Fatalf("status after setup = %+v; want the owned build verified", st)
	}
	if x, ok := checkCaddyBuild(cfg); !ok || x.state != "ok" {
		t.Errorf("doctor after setup: %+v, %v", x, ok)
	}
}

// Without a usable key nothing can be recorded: setup installs the build without a record (the service
// records it on its first start, once). A config that isn't loaded plans no owned build at all.
func TestSetupWithoutAKeyInstallsNoRecord(t *testing.T) {
	dir, cfg := caddyHost(t) // no encryption_key
	fakeCaddy(t, filepath.Join(dir, "caddy"), "v2.11.2 h1:sys")
	withDNS01(cfg, "cloudflare")
	body := caddyBody(t, "plugin", "v2.11.2 h1:x", "dns.providers.cloudflare")
	done, out, opts := setupInstall(t, cfg, body, os.Getgid())
	if !done.ownedCaddy || len(opts) != 1 || opts[0].Pin != nil {
		t.Fatalf("done=%+v installs=%d pin=%v; want one install without a pin\n%s", done, len(opts), opts, out)
	}
	if _, err := os.Lstat(edge.CaddySumsPath(cfg.DataDir)); !os.IsNotExist(err) {
		t.Errorf("a record was written without a key (err=%v)", err)
	}
	if strings.Contains(out, "record its SHA-256") {
		t.Errorf("setup must not claim a record:\n%s", out)
	}
	if _, ok := ownedCaddyStep(true, nil, "", caddyPkgKept); ok {
		t.Error("with no config loaded setup plans no Mooring-owned build")
	}
}

// A file at the owned build's path that Mooring refuses to run is replaced by `setup --yes`, whatever
// else the config needs; a recorded build, or none, plans nothing.
func TestSetupReinstallsARefusedBuild(t *testing.T) {
	good, evil, fresh := caddyBody(t, "good", "v2.11.2 h1:x"), caddyBody(t, "evil", "v2.11.2 h1:x"), caddyBody(t, "fresh", "v2.11.3 h1:x")
	host := func(t *testing.T) (*config.Config, string) {
		dir, cfg := keyedCaddyHost(t)
		sys := filepath.Join(dir, "caddy")
		fakeCaddy(t, sys, "v2.11.2 h1:sys") // current, and nothing configured needs a plugin
		stubUnits(t)
		return cfg, sys
	}
	planned := func(cfg *config.Config) (step, bool) {
		return ownedCaddyStep(false, cfg, doctorCaddyBin(cfg), caddyPkgKept)
	}
	t.Run("no owned build: nothing planned", func(t *testing.T) {
		cfg, _ := host(t)
		if s, ok := planned(cfg); ok {
			t.Fatalf("planned %q", s.desc)
		}
	})
	t.Run("recorded build: nothing planned", func(t *testing.T) {
		cfg, _ := host(t)
		installRecorded(t, cfg, good)
		if s, ok := planned(cfg); ok {
			t.Fatalf("planned %q", s.desc)
		}
	})
	t.Run("external edge: nothing planned", func(t *testing.T) {
		cfg, _ := host(t)
		installRecorded(t, cfg, good)
		replaceFile(t, edge.OwnedCaddyPath(cfg.DataDir), evil)
		cfg.Edge.Mode = config.EdgeExternal
		if s, ok := planned(cfg); ok {
			t.Fatalf("planned %q", s.desc)
		}
	})
	t.Run("refused file: reinstalled and recorded", func(t *testing.T) {
		cfg, _ := host(t)
		installRecorded(t, cfg, good)
		owned := edge.OwnedCaddyPath(cfg.DataDir)
		replaceFile(t, owned, evil)
		s, ok := planned(cfg)
		if !ok || !strings.HasPrefix(s.desc, ownedCaddyStepPrefix) || !strings.Contains(s.desc, "which Mooring refuses to run") {
			t.Fatalf("plan = %q, %v; want the owned build step, saying why", s.desc, ok)
		}
		done, out, opts := setupInstall(t, cfg, fresh, os.Getgid())
		if !done.ownedCaddy || len(opts) != 1 || opts[0].Pin == nil {
			t.Fatalf("done=%+v installs=%d\n%s", done, len(opts), out)
		}
		st := doctorCaddyPin(cfg).Status()
		if st.State != edge.BinVerified || st.Digest != sha256Hex(fresh) {
			t.Fatalf("status after setup = %+v; want the fresh build verified", st)
		}
		// The refused file is not kept as the previous build.
		if b, err := os.ReadFile(owned + ".bak"); err == nil && bytes.Equal(b, evil) {
			t.Error("the refused file was kept as caddy.bak")
		}
		if s, ok := planned(cfg); ok {
			t.Errorf("after the reinstall nothing more is planned, got %q", s.desc)
		}
	})
}
