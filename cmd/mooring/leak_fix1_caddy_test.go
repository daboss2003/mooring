//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
)

// caddyNextConfig is a config.yaml (cliHost's) whose encryption_key is key and encryption_key_previous
// prev (nil: not set): what serve would read at its next start.
func caddyNextConfig(t *testing.T, key, prev []byte) string {
	t.Helper()
	cfgPath, _ := cliHost(t)
	setKeys(t, cfgPath, key, prev)
	return cfgPath
}

// caddySetupUnder is `sudo mooring setup --yes` with config.yaml's encryption_key set to key: a fresh
// build installed and recorded under key.
func caddySetupUnder(t *testing.T, cfg *config.Config, key string, body []byte) {
	t.Helper()
	next := *cfg
	next.EncryptionKey, next.EncryptionKeyPrevious, next.EncryptionKeyPreviousLeaked = key, "", false
	installRecorded(t, &next, body)
}

// Between `sudo mooring setup --yes` (a fresh build recorded under the encryption_key config.yaml holds
// now) and the restart, the service still runs with its old key: the build is refused until the
// restart, with one info line and no caddy_build_refused alert, and the stale-child check holds the edge
// back without asking for anything but the restart. After the restart the build runs.
func TestServeCaddyPinRecordUnderTheNextKey(t *testing.T) {
	r := newCaddyPinRig(t)
	good, fresh := caddyBody(t, "good", "v2.11.2 h1:x"), caddyBody(t, "fresh", "v2.11.3 h1:x")
	installRecorded(t, r.cfg, good) // under K1, the key the service runs with
	cfgPath := caddyNextConfig(t, caddyNewRaw, caddyLeakedRaw)
	restoreLeakFlag(t, cfgPath)
	pin := serveCaddyPinWith(context.Background(), r.cfg, nil, caddyNextKey(cfgPath, r.db), edge.NewSettingsAdoptionMarker(r.db), r.alerts, r.log)
	if got := pin.Resolve(); got != r.owned {
		t.Fatalf("before setup: resolve = %q; want the recorded build", got)
	}

	caddySetupUnder(t, r.cfg, caddyTestKey(8), fresh)
	for i := 0; i < 3; i++ {
		if got := pin.Resolve(); got != r.sys {
			t.Fatalf("resolve = %q; the build recorded for the next restart is not run before it, want the system caddy", got)
		}
	}
	if st := pin.Status(); st.State != edge.BinRefused || st.Reason != edge.RefusedRecordNextKey {
		t.Fatalf("status = %+v; want refused with %q", st, edge.RefusedRecordNextKey)
	}
	r.waitRows(0)
	logs := r.logs.String()
	if n := strings.Count(logs, "recorded under the encryption_key the next restart uses"); n != 1 {
		t.Errorf("want one info line naming the next key, got %d:\n%s", n, logs)
	}
	if strings.Contains(logs, "level=WARN") || strings.Contains(logs, "compromised") {
		t.Errorf("no warning for a build recorded for the next restart:\n%s", logs)
	}
	noCaddyKeys(t, "the log", logs)

	err := pinnedRelaunchCheck(context.Background(), pin, "", r.cfg, func(context.Context, string) error { return nil })
	var held *caddyBuildRefusedError
	if !errors.As(err, &held) || !held.StaleExpected() {
		t.Fatalf("relaunch check = %v; want held back, as expected", err)
	}

	// The restart: config.yaml's key is the key.
	after := *r.cfg
	after.EncryptionKey = caddyTestKey(8)
	if st := doctorCaddyPin(&after).Status(); st.State != edge.BinVerified || st.Digest != sha256Hex(fresh) {
		t.Errorf("after the restart: %+v; want the fresh build", st)
	}
}

// The service still raises caddy_build_refused for a record the next key doesn't verify either: when
// config.yaml holds the key the service runs with, can't be read, holds a key declared leaked, or holds
// encryption_key_previous again with the flag set.
func TestServeCaddyPinNextKeyStillAlerts(t *testing.T) {
	fpNew := keyFingerprint(caddyNewRaw)
	for _, tc := range []struct {
		name   string
		config func(t *testing.T) string
		listed bool // K2 is on the database's list of keys declared leaked
	}{
		{"config.yaml holds the running key", func(t *testing.T) string { return caddyNextConfig(t, caddyLeakedRaw, nil) }, false},
		{"config.yaml can't be read", func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing.yaml") }, false},
		{"config.yaml holds a key declared leaked", func(t *testing.T) string { return caddyNextConfig(t, caddyNewRaw, nil) }, true},
		{"the flag with encryption_key as encryption_key_previous", func(t *testing.T) string {
			p := caddyNextConfig(t, caddyNewRaw, caddyNewRaw)
			restoreLeakFlag(t, p)
			return p
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCaddyPinRig(t)
			installRecorded(t, r.cfg, caddyBody(t, "good", "v2.11.2 h1:x"))
			if tc.listed {
				restorePutLeaked(t, r.db, leakedKeys{fpNew: true}, "")
			}
			pin := serveCaddyPinWith(context.Background(), r.cfg, nil, caddyNextKey(tc.config(t), r.db), edge.NewSettingsAdoptionMarker(r.db), r.alerts, r.log)
			fresh := caddyBody(t, "fresh", "v2.11.3 h1:x")
			caddySetupUnder(t, r.cfg, caddyTestKey(8), fresh)
			if got := pin.Resolve(); got != r.sys {
				t.Fatalf("resolve = %q; want the system caddy", got)
			}
			rows := r.waitRows(1)
			if !strings.Contains(rows[0].summary, edge.RefusedRecordForged) || !strings.Contains(rows[0].summary, caddyBuildCompromised) {
				t.Errorf("alert = %+v; want the forged-record alert", rows[0])
			}
		})
	}
}

// serve builds its guard with the next key read from the config.yaml it was started with.
func TestServeCaddyPinWiringHasTheNextKey(t *testing.T) {
	src, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	checkCaddyPinWiring(t, string(src))
}

// checkCaddyPinWiring fails unless src (cmd_serve.go) builds the guard with the next key, and only there.
func checkCaddyPinWiring(t *testing.T, src string) {
	t.Helper()
	const want = "caddyPin := serveCaddyPinWith(ctx, cfg, sigPrev, caddyNextKey(*configPath, db), edge.NewSettingsAdoptionMarker(db), infraAlertsOf(alertStore), log)"
	if !strings.Contains(src, want) {
		t.Errorf("cmd_serve.go lacks %q", want)
	}
	if n := strings.Count(src, "serveCaddyPin("); n != 1 { // the definition of the wrapper only
		t.Errorf("serveCaddyPin (no next key) is used %d times in cmd_serve.go", n-1)
	}
}

// The edge_child_stale advice and StaleExpected per reason: only the next-key refusal is expected.
func TestCaddyBuildStaleExpected(t *testing.T) {
	for _, reason := range []string{edge.RefusedRecordForged, edge.RefusedRecordLeakedKey, edge.RefusedNotRecorded, edge.RefusedNoRecord, edge.RefusedRecordMalformed} {
		if (&caddyBuildRefusedError{edge.BinStatus{Reason: reason}}).StaleExpected() {
			t.Errorf("%s: expected", reason)
		}
	}
	if !(&caddyBuildRefusedError{edge.BinStatus{Reason: edge.RefusedRecordNextKey}}).StaleExpected() {
		t.Error("next key: not expected")
	}
}

// caddyRestartNote: before a restart, whether the record of installed builds would be refused with the
// keys config.yaml gives the restart (and the database's keys declared leaked), and that setup fixes it.
func TestCaddyRestartNote(t *testing.T) {
	good, fresh := caddyBody(t, "good", "v2.11.2 h1:x"), caddyBody(t, "fresh", "v2.11.3 h1:x")
	const fix = ". Install a fresh build recorded under encryption_key before the restart: sudo mooring setup --yes"
	leakedWhy := func(cfg *config.Config) string {
		return "after the restart Mooring refuses to run its Caddy build (" + edge.OwnedCaddyPath(cfg.DataDir) + "): the record of builds Mooring installed (" +
			edge.CaddySumsPath(cfg.DataDir) + ") was made with a key declared leaked" + fix
	}
	forgedWhy := func(cfg *config.Config) string {
		return "after the restart Mooring refuses to run its Caddy build (" + edge.OwnedCaddyPath(cfg.DataDir) + "): the record of builds Mooring installed (" +
			edge.CaddySumsPath(cfg.DataDir) + ") was made with neither encryption_key nor encryption_key_previous " +
			"(for example with a key declared leaked, once encryption_key_previous is removed)" + fix
	}
	note := func(t *testing.T, cfg, file *config.Config) string {
		t.Helper()
		before, _ := os.ReadFile(edge.CaddySumsPath(cfg.DataDir))
		n := caddyRestartNote(context.Background(), file, filepath.Join(cfg.DataDir, "mooring.db"))
		if after, _ := os.ReadFile(edge.CaddySumsPath(cfg.DataDir)); !bytes.Equal(after, before) {
			t.Error("the check changed the record")
		}
		noCaddyKeys(t, "the note", n)
		return n
	}
	t.Run("leak declared by the flag", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		file := *cfg
		leakedCaddyCfg(&file, true)
		if got := note(t, cfg, &file); got != leakedWhy(cfg) {
			t.Errorf("note = %q\nwant   %q", got, leakedWhy(cfg))
		}
		// setup ran: the record is under encryption_key.
		caddySetupUnder(t, cfg, caddyTestKey(8), fresh)
		if got := note(t, cfg, &file); got != "" {
			t.Errorf("after setup: %q", got)
		}
	})
	t.Run("leak declared by the database's list only", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		db := openTestDB(t, cfg.DataDir)
		restorePutLeaked(t, db, leakedKeys{keyFingerprint(caddyLeakedRaw): true}, "")
		db.Close()
		file := *cfg
		leakedCaddyCfg(&file, false)
		if got := note(t, cfg, &file); got != leakedWhy(cfg) {
			t.Errorf("note = %q", got)
		}
	})
	t.Run("encryption_key_previous removed before setup ran", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		file := *cfg
		file.EncryptionKey = caddyTestKey(8)
		if got := note(t, cfg, &file); got != forgedWhy(cfg) {
			t.Errorf("note = %q\nwant   %q", got, forgedWhy(cfg))
		}
	})
	t.Run("routine change: the restart signs the record again", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		file := *cfg
		leakedCaddyCfg(&file, false)
		if got := note(t, cfg, &file); got != "" {
			t.Errorf("note = %q", got)
		}
	})
	t.Run("same keys", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		if got := note(t, cfg, cfg); got != "" {
			t.Errorf("note = %q", got)
		}
	})
	t.Run("owned build removed, record left", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		if err := os.Remove(edge.OwnedCaddyPath(cfg.DataDir)); err != nil {
			t.Fatal(err)
		}
		file := *cfg
		leakedCaddyCfg(&file, true)
		if got := note(t, cfg, &file); got != "" {
			t.Errorf("note = %q; nothing in bin/ would be refused", got)
		}
	})
	t.Run("no owned build, no database", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		file := *cfg
		leakedCaddyCfg(&file, true)
		if got := note(t, cfg, &file); got != "" {
			t.Errorf("note = %q", got)
		}
		if _, err := os.Stat(filepath.Join(cfg.DataDir, "mooring.db")); !os.IsNotExist(err) {
			t.Errorf("the check created the database (err=%v)", err)
		}
	})
	t.Run("edge not managed", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		file := *cfg
		leakedCaddyCfg(&file, true)
		file.Edge.Mode = config.EdgeExternal
		if got := note(t, cfg, &file); got != "" {
			t.Errorf("note = %q", got)
		}
	})
	t.Run("key state can't be read", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		writeCaddyKeyChangeRaw(t, cfg, "{}")
		file := *cfg
		leakedCaddyCfg(&file, true)
		if got := note(t, cfg, &file); got != "" {
			t.Errorf("note = %q; the start reports the record", got)
		}
	})
	t.Run("no config", func(t *testing.T) {
		if got := caddyRestartNote(context.Background(), nil, filepath.Join(t.TempDir(), "mooring.db")); got != "" {
			t.Errorf("note = %q", got)
		}
	})
}

// setup's plan does not say the previous build is kept as caddy.bak when the record does not verify
// (an install then keeps none); it still does when the record verifies.
func TestSetupPlanBakWording(t *testing.T) {
	one, two, fresh := caddyBody(t, "one", "v2.11.2 h1:x"), caddyBody(t, "two", "v2.11.2 h1:x"), caddyBody(t, "fresh", "v2.11.3 h1:x")
	t.Run("record made with a key declared leaked", func(t *testing.T) {
		dir, cfg := keyedCaddyHost(t)
		fakeCaddy(t, filepath.Join(dir, "caddy"), "v2.11.2 h1:sys")
		stubUnits(t)
		installRecorded(t, cfg, one)
		installRecorded(t, cfg, two)
		leakedCaddyCfg(cfg, true)
		s, ok := ownedCaddyStep(false, cfg, doctorCaddyBin(cfg), caddyPkgKept)
		if !ok || strings.Contains(s.desc, ".bak") || !strings.Contains(s.desc, "no earlier build is kept, as the record of builds Mooring installed does not verify") {
			t.Errorf("plan = %q, %v", s.desc, ok)
		}
		_, out, _ := setupInstall(t, cfg, fresh, os.Getgid())
		if !strings.Contains(out, "keep no earlier build (the record of builds Mooring installed does not verify)") || strings.Contains(out, "keep the current build as") {
			t.Errorf("setup output:\n%s", out)
		}
		if _, err := os.Lstat(edge.OwnedCaddyPath(cfg.DataDir) + ".bak"); !os.IsNotExist(err) {
			t.Errorf("caddy.bak kept (err=%v)", err)
		}
	})
	t.Run("record verifies", func(t *testing.T) {
		dir, cfg := keyedCaddyHost(t)
		fakeCaddy(t, filepath.Join(dir, "caddy"), "v2.11.2 h1:sys")
		withDNS01(cfg, "cloudflare") // the recorded build lacks the module: an install is planned
		installRecorded(t, cfg, one)
		s, ok := ownedCaddyStep(false, cfg, doctorCaddyBin(cfg), caddyPkgKept)
		if !ok || !strings.Contains(s.desc, "the previous build kept as .bak") {
			t.Errorf("plan = %q, %v", s.desc, ok)
		}
		_, out, _ := setupInstall(t, cfg, caddyBody(t, "plugin", "v2.11.3 h1:x", "dns.providers.cloudflare"), os.Getgid())
		if !strings.Contains(out, "keep the current build as "+edge.OwnedCaddyPath(cfg.DataDir)+".bak") {
			t.Errorf("setup output:\n%s", out)
		}
	})
}
