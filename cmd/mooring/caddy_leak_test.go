//go:build unix

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/store"
)

// The keys of a key change after a leak in these tests: keyedCaddyHost's key is the leaked one.
var (
	caddyLeakedRaw = bytes.Repeat([]byte{7}, 32) // K1: caddyTestKey(7), declared leaked
	caddyNewRaw    = bytes.Repeat([]byte{8}, 32) // K2: caddyTestKey(8), encryption_key after the change
)

// leakedCaddyCfg turns cfg, whose builds are recorded under its encryption_key (K1), into the config of a
// change from K1 to K2, with encryption_key_previous_leaked set when flag.
func leakedCaddyCfg(cfg *config.Config, flag bool) {
	cfg.EncryptionKeyPrevious = cfg.EncryptionKey
	cfg.EncryptionKey = caddyTestKey(8)
	cfg.EncryptionKeyPreviousLeaked = flag
}

// writeCaddyKeyChangeRaw stores v as the key-change record of cfg's database (created when missing).
func writeCaddyKeyChangeRaw(t *testing.T, cfg *config.Config, v string) {
	t.Helper()
	db, err := store.Open(filepath.Join(cfg.DataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(upsertSetting, keyChangeSetting, v); err != nil {
		t.Fatal(err)
	}
}

// leakedRecordInDB records, in cfg's database, a completed change from K1 to K2 made after a leak of K1.
func leakedRecordInDB(t *testing.T, cfg *config.Config) {
	t.Helper()
	db, err := store.Open(filepath.Join(cfg.DataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := writeKeyChange(db, newKeyChange(caddyLeakedRaw, caddyNewRaw, true, true)); err != nil {
		t.Fatal(err)
	}
}

// noCaddyKeys is noKeyMaterial for both keys of the change.
func noCaddyKeys(t *testing.T, where, text string) {
	t.Helper()
	for _, k := range []string{caddyTestKey(7), caddyTestKey(8)} {
		noKeyMaterial(t, where, text, &config.Config{EncryptionKey: k})
	}
}

// caddyPinOptions names encryption_key_previous as leaked exactly when the caller trusts no previous key
// (signaturePrevious gave nil) while one is configured.
func TestCaddyPinOptionsLeakedKey(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{EncryptionKey: caddyTestKey(8), EncryptionKeyPrevious: caddyTestKey(7)}
	opt, ok := caddyPinOptions(cfg, dir, nil)
	if !ok || opt.PreviousKey != nil || !bytes.Equal(opt.LeakedKey, caddyLeakedRaw) {
		t.Errorf("previous key not trusted: ok=%v previous=%v leaked=%v; want only LeakedKey", ok, opt.PreviousKey != nil, opt.LeakedKey != nil)
	}
	opt, ok = caddyPinOptions(cfg, dir, caddyLeakedRaw)
	if !ok || !bytes.Equal(opt.PreviousKey, caddyLeakedRaw) || opt.LeakedKey != nil {
		t.Errorf("previous key trusted: ok=%v previous=%v leaked=%v; want only PreviousKey", ok, opt.PreviousKey != nil, opt.LeakedKey != nil)
	}
	cfg.EncryptionKeyPrevious = ""
	if opt, ok = caddyPinOptions(cfg, dir, nil); !ok || opt.PreviousKey != nil || opt.LeakedKey != nil {
		t.Errorf("no previous key: %+v", opt)
	}
}

// doctor's `caddy build` line after a key change from a leaked key: the record made with it is refused,
// the line says why and that setup installs a fresh build, and does not call the server compromised.
func TestCheckCaddyBuildAfterALeak(t *testing.T) {
	good := caddyBody(t, "good", "v2.11.2 h1:x")
	const wantFix = "sudo mooring setup --yes (installs a fresh build recorded under encryption_key)"
	for _, tc := range []struct {
		name   string
		flag   bool
		record bool
	}{
		{"declared by config.yaml", true, false},
		{"declared by the key-change record", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cfg := keyedCaddyHost(t)
			installRecorded(t, cfg, good)
			leakedCaddyCfg(cfg, tc.flag)
			if tc.record {
				leakedRecordInDB(t, cfg)
			}
			before, _ := os.ReadFile(edge.CaddySumsPath(cfg.DataDir))
			x, ok := checkCaddyBuild(cfg)
			owned := edge.OwnedCaddyPath(cfg.DataDir)
			wantDetail := "refused: " + owned + ": " + edge.RefusedRecordLeakedKey + " (sha256 " + sha256Hex(good) + ")"
			if !ok || x.state != "fail" || !strings.HasPrefix(x.detail, wantDetail) || x.fix != wantFix {
				t.Fatalf("got %+v, %v\nwant detail %q...\nwant fix    %q", x, ok, wantDetail, wantFix)
			}
			if strings.Contains(x.detail+x.fix, "compromised") {
				t.Errorf("a record made with a key declared leaked is not a sign of a replaced file: %+v", x)
			}
			noCaddyKeys(t, "the doctor line", x.detail+x.fix)
			if got := doctorCaddyBin(cfg); got == owned || got == owned+".bak" {
				t.Errorf("doctor resolves %q; nothing in bin/ may run", got)
			}
			if after, _ := os.ReadFile(edge.CaddySumsPath(cfg.DataDir)); !bytes.Equal(after, before) {
				t.Error("doctor changed the record")
			}
		})
	}
	t.Run("previous key not declared leaked: ok", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		leakedCaddyCfg(cfg, false)
		if x, ok := checkCaddyBuild(cfg); !ok || x.state != "ok" {
			t.Fatalf("got %+v, %v; the record verifies under encryption_key_previous", x, ok)
		}
	})
	t.Run("key-change record can't be read: refused, not said to be leaked", func(t *testing.T) {
		_, cfg := keyedCaddyHost(t)
		installRecorded(t, cfg, good)
		leakedCaddyCfg(cfg, false)
		writeCaddyKeyChangeRaw(t, cfg, "{}")
		x, ok := checkCaddyBuild(cfg)
		if !ok || x.state != "fail" || !strings.Contains(x.detail, edge.RefusedRecordForged) || !strings.Contains(x.fix, caddyBuildCompromised) {
			t.Fatalf("got %+v, %v; want the forged-record refusal (the current key alone)", x, ok)
		}
	})
}

// The alert for a record made with a key declared leaked: no "treat the server as compromised", and how to
// install a fresh build. The other reasons keep their text.
func TestCaddyBuildRefusedAlertLeakedKey(t *testing.T) {
	const p = "/var/lib/mooring/bin/caddy"
	d := strings.Repeat("c", 64)
	o := caddyBuildRefusedAlert(edge.BinRefusal{Path: p, Digest: d, Reason: edge.RefusedRecordLeakedKey, Using: "/usr/bin/caddy"})
	want := "Mooring refuses to run the file at " + p + ": " + edge.RefusedRecordLeakedKey + " (sha256 " + d + "). The edge uses /usr/bin/caddy instead; " +
		"a running Caddy is not stopped. To install a fresh build recorded under encryption_key: sudo mooring setup --yes"
	if o.Summary != want || o.DedupeKey != "caddybin:"+d || o.Kind != kindCaddyBuildRefused {
		t.Errorf("leaked key:\n got %+v\nwant summary %q", o, want)
	}
	for _, reason := range []string{edge.RefusedRecordForged, edge.RefusedNotRecorded, edge.RefusedRecordMalformed, edge.RefusedNoRecord} {
		o := caddyBuildRefusedAlert(edge.BinRefusal{Path: p, Digest: d, Reason: reason, Using: "/usr/bin/caddy"})
		want := "Mooring refuses to run the file at " + p + ": " + reason + " (sha256 " + d + "). The edge uses /usr/bin/caddy instead; " +
			"a running Caddy is not stopped. If you did not replace this file, treat the server as compromised. To install a fresh build: sudo mooring setup --yes"
		if o.Summary != want {
			t.Errorf("%s:\n got %q\nwant %q", reason, o.Summary, want)
		}
	}
}

// The service after a key change from a leaked key: the record made with it is not trusted, nothing in bin/
// runs, the alert names the leak, and the record is left as it is (not signed again).
func TestServeCaddyPinAfterALeak(t *testing.T) {
	r := newCaddyPinRig(t)
	good := caddyBody(t, "good", "v2.11.2 h1:x")
	installRecorded(t, r.cfg, good)
	leakedCaddyCfg(r.cfg, true)
	before, _ := os.ReadFile(edge.CaddySumsPath(r.cfg.DataDir))
	sigPrev, err := serveSignaturePrevious(r.cfg, r.db)
	if err != nil || sigPrev != nil {
		t.Fatalf("serveSignaturePrevious = %v, %v; want nil after a leak", sigPrev != nil, err)
	}
	pin := serveCaddyPin(context.Background(), r.cfg, sigPrev, edge.NewSettingsAdoptionMarker(r.db), r.alerts, r.log)
	if got := pin.Resolve(); got != r.sys {
		t.Fatalf("resolve = %q; want the system caddy", got)
	}
	rows := r.waitRows(1)
	want := "Mooring refuses to run the file at " + r.owned + ": " + edge.RefusedRecordLeakedKey + " (sha256 " + sha256Hex(good) + "). The edge uses " + r.sys +
		" instead; a running Caddy is not stopped. To install a fresh build recorded under encryption_key: sudo mooring setup --yes"
	if rows[0].transition != "firing" || rows[0].summary != want {
		t.Fatalf("alert = %+v\nwant summary %q", rows[0], want)
	}
	if after, _ := os.ReadFile(edge.CaddySumsPath(r.cfg.DataDir)); !bytes.Equal(after, before) {
		t.Error("the record made with the leaked key was written again")
	}
	noCaddyKeys(t, "the alert", rows[0].summary)
	noCaddyKeys(t, "the log", r.logs.String())
}

// `setup --yes` after a key change from a leaked key replaces the refused build and records ONLY the
// download, under encryption_key: neither build the leaked record lists is kept as caddy.bak or recorded.
func TestSetupAfterALeakRecordsOnlyTheFreshBuild(t *testing.T) {
	for _, tc := range []struct {
		name   string
		flag   bool
		record bool
	}{
		{"declared by config.yaml", true, false},
		{"declared by the key-change record", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			one, two, fresh := caddyBody(t, "one", "v2.11.2 h1:x"), caddyBody(t, "two", "v2.11.2 h1:x"), caddyBody(t, "fresh", "v2.11.3 h1:x")
			dir, cfg := keyedCaddyHost(t)
			fakeCaddy(t, filepath.Join(dir, "caddy"), "v2.11.2 h1:sys") // current: only the refused build plans an install
			stubUnits(t)
			installRecorded(t, cfg, one)
			installRecorded(t, cfg, two)
			owned := edge.OwnedCaddyPath(cfg.DataDir)
			if b, err := os.ReadFile(owned + ".bak"); err != nil || !bytes.Equal(b, one) {
				t.Fatalf("fixture: caddy.bak is not the first build (err=%v)", err)
			}
			leakedCaddyCfg(cfg, tc.flag)
			if tc.record {
				leakedRecordInDB(t, cfg)
			}
			if s, ok := ownedCaddyStep(false, cfg, doctorCaddyBin(cfg), caddyPkgKept); !ok || !strings.Contains(s.desc, "which Mooring refuses to run") {
				t.Fatalf("plan = %q, %v; want the refused build reinstalled", s.desc, ok)
			}
			done, out, opts := setupInstall(t, cfg, fresh, os.Getgid())
			if !done.ownedCaddy || len(opts) != 1 || opts[0].Pin == nil {
				t.Fatalf("done=%+v installs=%d\n%s", done, len(opts), out)
			}
			rec, err := os.ReadFile(edge.CaddySumsPath(cfg.DataDir))
			if err != nil {
				t.Fatal(err)
			}
			var entries []string
			for _, l := range strings.Split(string(rec), "\n") {
				if strings.HasPrefix(l, "sha256 ") {
					entries = append(entries, strings.TrimPrefix(l, "sha256 "))
				}
			}
			if len(entries) != 1 || entries[0] != sha256Hex(fresh) {
				t.Errorf("record lists %v; want only the download %s", entries, sha256Hex(fresh))
			}
			if _, err := os.Lstat(owned + ".bak"); !os.IsNotExist(err) {
				t.Errorf("a build the leaked record lists was kept as caddy.bak (err=%v)", err)
			}
			// The record verifies under encryption_key alone.
			pin, err := edge.NewBinPin(edge.BinPinOptions{DataDir: cfg.DataDir, Key: caddyNewRaw})
			if err != nil {
				t.Fatal(err)
			}
			if st := pin.Status(); st.State != edge.BinVerified || st.Digest != sha256Hex(fresh) {
				t.Errorf("status under encryption_key = %+v; want the download verified", st)
			}
			if x, ok := checkCaddyBuild(cfg); !ok || x.state != "ok" {
				t.Errorf("doctor after setup: %+v, %v", x, ok)
			}
			noCaddyKeys(t, "setup's output", out)
		})
	}
}

// The edge_child_stale advice for a record made with a key declared leaked says how to install a fresh
// build, without "treat the server as compromised"; every other refusal keeps that sentence.
func TestCaddyBuildStaleAdviceLeakedKey(t *testing.T) {
	leaked := (&caddyBuildRefusedError{edge.BinStatus{Path: "/var/lib/mooring/bin/caddy", Reason: edge.RefusedRecordLeakedKey}}).StaleAdvice()
	if strings.Contains(leaked, caddyBuildCompromised) || !strings.Contains(leaked, "sudo mooring setup --yes") || !strings.Contains(leaked, "encryption_key") {
		t.Errorf("leaked-key advice: %s", leaked)
	}
	for _, reason := range []string{edge.RefusedRecordForged, edge.RefusedNotRecorded, edge.RefusedNoRecord} {
		a := (&caddyBuildRefusedError{edge.BinStatus{Path: "/var/lib/mooring/bin/caddy", Reason: reason}}).StaleAdvice()
		if !strings.Contains(a, caddyBuildCompromised) || !strings.Contains(a, "sudo mooring setup --yes") {
			t.Errorf("%s: advice %s", reason, a)
		}
	}
}
