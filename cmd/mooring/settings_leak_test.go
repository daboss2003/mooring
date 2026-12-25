package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// The stored dashboard settings during a key change after a leak (owner decision 2026-12-25, Q2): a
// version signed only with encryption_key_previous, declared leaked, is not used until the operator
// reviews it (`settings show`) and accepts it (`settings restore --unverified --yes`).

// leakFlag declares encryption_key_previous leaked in config.yaml at cfgPath.
func leakFlag(t *testing.T, cfgPath string) {
	t.Helper()
	srvEdit(t, cfgPath, func(s string) string { return s + "encryption_key_previous_leaked: true\n" })
	if _, err := config.Load(cfgPath); err != nil {
		t.Fatalf("fixture: %v", err)
	}
}

// leakRecord stores the key-change record of the change K1 → K2 (rotOldKey → rotNewKey).
func leakRecord(t *testing.T, dataDir string, leaked, done bool) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if err := writeKeyChange(db, newKeyChange(rotOldKey, rotNewKey, leaked, done)); err != nil {
		t.Fatal(err)
	}
}

// leakHost is cliHost with its database, the key check under K1 and docs stored as versions signed
// with K1; config.yaml then has K2 as encryption_key and K1 as encryption_key_previous.
func leakHost(t *testing.T, docs ...string) (cfgPath, dataDir string) {
	t.Helper()
	cfgPath, dataDir = cliSettingsHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	for _, d := range docs {
		cliSettingsAppend(t, dataDir, rotOldKey, d)
	}
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	return cfgPath, dataDir
}

// leakStartSettings runs serve's settings step alone on cfgPath (the key start has already run: the
// record is what the test stored).
func leakStartSettings(t *testing.T, cfgPath, dataDir string) (*serveSettings, *bytes.Buffer, error) {
	t.Helper()
	file, raw, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	log, buf := textLog()
	s, err := startServeSettings(context.Background(), cfgPath, raw, file, db, infraAlertsOf(alertstore.New(db, cipherOf(t, rotNewKey, rotOldKey))), log)
	return s, buf, err
}

// leakAlertSummaries are the summaries of the settings_tampered alert rows, oldest first.
func leakAlertSummaries(t *testing.T, dataDir string) []string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	rows, err := db.Query(`SELECT summary FROM alert_outbox WHERE kind = ? AND transition = 'firing' ORDER BY id`, settingsstore.AlertTampered)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// --- serve's start ---

// The newest version is signed only with the leaked key (declared by the flag, or by the record after
// the flag is removed): the service runs on config.yaml and the defaults alone, says why in one ERROR
// line and raises the critical alert with how to accept it. Without a declaration it is used.
func TestServeSettingsLeakedVersionNotUsed(t *testing.T) {
	for _, tc := range []struct {
		name         string
		flag, record bool
	}{{"flag", true, false}, {"record", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
			if tc.flag {
				leakFlag(t, cfgPath)
			}
			if tc.record {
				leakRecord(t, dataDir, true, true)
			}
			s, log, err := leakStartSettings(t, cfgPath, dataDir)
			if err != nil {
				t.Fatalf("the start must go on: %v\n%s", err, log.String())
			}
			if !s.tampered || s.cfg.Monitor.PollInterval.D() == 45*time.Second || s.sources["monitor.poll_interval"].Kind != config.SourceDefault {
				t.Errorf("tampered %v, poll %s from %+v: a version signed with the leaked key must not apply", s.tampered, s.cfg.Monitor.PollInterval.D(), s.sources["monitor.poll_interval"])
			}
			errs := logLines(log.String(), "ERROR")
			if len(errs) != 1 || !strings.Contains(errs[0], `msg="`+settingsLeakedStartMsg+`"`) || !strings.Contains(errs[0], "version=1") ||
				!strings.Contains(errs[0], "sudo mooring settings show 1") || !strings.Contains(errs[0], "sudo mooring settings restore 1 --unverified --yes") {
				t.Errorf("want one leak ERROR line:\n%s", log.String())
			}
			if !strings.HasPrefix(settingsLeakedStartMsg, "key change after a leak: ") {
				t.Errorf("the line must start like every leak-mode line: %q", settingsLeakedStartMsg)
			}
			sums := leakAlertSummaries(t, dataDir)
			if len(sums) != 1 || !strings.Contains(sums[0], "declared leaked") || !strings.Contains(sums[0], "restore 1 --unverified --yes") {
				t.Errorf("alert summaries %q", sums)
			}
		})
	}
	t.Run("not declared leaked", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakRecord(t, dataDir, false, false)
		s, log, err := leakStartSettings(t, cfgPath, dataDir)
		if err != nil || s.tampered || s.cfg.Monitor.PollInterval.D() != 45*time.Second {
			t.Fatalf("a version under encryption_key_previous applies while it is not declared leaked: %v %+v\n%s", err, s, log.String())
		}
	})
}

// Signed with the leaked key, and config.yaml alone is refused: the start is refused (exit 78) with
// the leak's line, which names the key and how to accept the version, never a value of it.
func TestServeSettingsLeakedAndFileRefused(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	srvNoACME(t, cfgPath)
	cliSettingsAppend(t, dataDir, rotOldKey, srvACMEDoc)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	leakFlag(t, cfgPath)
	_, log, err := leakStartSettings(t, cfgPath, dataDir)
	line := srvExit(t, err, log, config.ExitInvalid, settingsLeakedRefusedMsg)
	for _, want := range []string{"edge.acme_email", "sudo mooring settings show 1", "sudo mooring settings restore 1 --unverified --yes"} {
		if !strings.Contains(line, want) {
			t.Errorf("the line lacks %q:\n%s", want, line)
		}
	}
	if strings.Contains(log.String(), "dash@example.com") {
		t.Error("the line shows a value of the version")
	}
}

// --- the Restart Mooring button ---

func TestServeRestartLeakedSettings(t *testing.T) {
	t.Run("config.yaml alone refused", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		srvNoACME(t, cfgPath)
		cliSettingsAppend(t, dataDir, rotOldKey, srvACMEDoc)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		leakFlag(t, cfgPath)
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		_, err := r.Restart(context.Background(), "owner")
		if err == nil || !strings.Contains(err.Error(), "declared leaked") || !strings.Contains(err.Error(), "would not start") ||
			!strings.Contains(err.Error(), "edge.acme_email") || strings.Contains(err.Error(), "integrity check") {
			t.Fatalf("err %v", err)
		}
		srvWaitCancels(t, n, 0)
	})
	t.Run("config.yaml alone starts", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakFlag(t, cfgPath)
		r, n, log, _ := srvRestarter(t, cfgPath, dataDir)
		if _, err := r.Restart(context.Background(), "owner"); err != nil {
			t.Fatalf("the service starts on config.yaml and the defaults alone: %v", err)
		}
		srvWaitCancels(t, n, 1)
		if info := logLines(log.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], "declared leaked") || strings.Contains(info[0], "integrity check") {
			t.Errorf("the line says why the settings won't apply:\n%s", log.String())
		}
	})
}

// --- settings show ---

func TestSettingsShow(t *testing.T) {
	cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")                            // version 1, under K1
	cliSettingsAppend(t, dataDir, rotNewKey, "monitor:\n  poll_interval: 50s\n# \x1b[2Jcleared\n") // version 2, under K2
	cliSettingsAppend(t, dataDir, rotNewKey, "monitor:\n  poll_interval: 55s\n")                   // version 3, changed below
	cliSettingsTamper(t, dataDir, 3)

	show := func(id string) (string, string, int) {
		t.Helper()
		return cliSettingsRun(t, "show", id, "--config", cfgPath)
	}
	out, errOut, code := show("1")
	if code != 0 || !strings.Contains(out, "version 1\n") || !strings.Contains(out, "verifies under: encryption_key_previous\n") ||
		!strings.Contains(out, "poll_interval: 45s") || strings.Contains(out, "declared leaked") {
		t.Errorf("show 1 (encryption_key_previous not declared leaked): exit %d\n%s%s", code, out, errOut)
	}
	out, _, code = show("2")
	if code != 0 || !strings.Contains(out, "verifies under: encryption_key\n") || strings.Contains(out, "\x1b") || !strings.Contains(out, "?[2Jcleared") {
		t.Errorf("show 2: exit %d\n%q", code, out)
	}
	out, _, code = show("3")
	if code != 0 || !strings.Contains(out, "verifies under: neither key (not accepted)") || !strings.Contains(out, "poll_interval: 55s") {
		t.Errorf("show 3: exit %d\n%s", code, out)
	}

	leakFlag(t, cfgPath)
	out, _, code = show("1")
	if code != 0 || !strings.Contains(out, "verifies under: encryption_key_previous (declared leaked)") ||
		!strings.Contains(out, "sudo mooring settings restore 1 --unverified --yes") || !strings.Contains(out, "poll_interval: 45s") {
		t.Errorf("show 1 with encryption_key_previous declared leaked: exit %d\n%s", code, out)
	}

	if _, errOut, code := show("9"); code != 1 || !strings.Contains(errOut, "no settings version 9") {
		t.Errorf("show 9: exit %d\n%s", code, errOut)
	}
	for _, args := range [][]string{{"show"}, {"show", "abc"}, {"show", "0"}, {"show", "1", "2"}} {
		if _, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...); code != 2 {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
}

// --- settings restore --unverified ---

// leakRow is version id's stored columns, as bytes.
func leakRow(t *testing.T, dataDir string, id int64) string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	var doc, actor, source, note, mac []byte
	var created any
	if err := db.QueryRow(`SELECT doc, actor, source, note, created_at, mac FROM settings_versions WHERE id = ?`, id).
		Scan(&doc, &actor, &source, &note, &created, &mac); err != nil {
		t.Fatal(err)
	}
	return string(doc) + "|" + string(actor) + "|" + string(source) + "|" + string(note) + "|" + string(mac)
}

func TestSettingsRestoreUnverified(t *testing.T) {
	cfgPath, dataDir := leakHost(t,
		"monitor:\n  poll_interval: 45s\n", // version 1
		"monitor:\n  poll_interval: -5s\n", // version 2: refused by the checks a restore applies
	)
	leakFlag(t, cfgPath)
	leakRecord(t, dataDir, true, true)
	versions := func() int { return len(cliSettingsVersions(t, dataDir, rotNewKey)) }
	row1 := leakRow(t, dataDir, 1)
	run := func(args ...string) (string, string, int) {
		t.Helper()
		return cliSettingsRun(t, append(append([]string{"restore"}, args...), "--config", cfgPath)...)
	}

	if _, errOut, code := run("1", "--unverified"); code != 1 || !strings.Contains(errOut, "sudo mooring settings show 1") || !strings.Contains(errOut, "--yes") {
		t.Errorf("--unverified without --yes: exit %d\n%s", code, errOut)
	}
	if _, errOut, code := run("1", "--yes"); code != 2 {
		t.Errorf("--yes without --unverified: exit %d\n%s", code, errOut)
	}
	if _, errOut, code := run("9", "--unverified", "--yes"); code != 1 || !strings.Contains(errOut, "no settings version 9") {
		t.Errorf("unknown id: exit %d\n%s", code, errOut)
	}
	if _, errOut, code := run("2", "--unverified", "--yes"); code != 1 || !strings.Contains(errOut, "monitor.poll_interval") || !strings.Contains(errOut, "nothing was saved") {
		t.Errorf("a version the checks refuse: exit %d\n%s", code, errOut)
	}
	if _, errOut, code := run("1"); code != 1 || !strings.Contains(errOut, "declared leaked") || !strings.Contains(errOut, "sudo mooring settings restore 1 --unverified --yes") {
		t.Errorf("a plain restore of a version signed with the leaked key: exit %d\n%s", code, errOut)
	}
	if n := versions(); n != 2 {
		t.Fatalf("a refused restore stored a version: %d", n)
	}

	out, errOut, code := run("--unverified", "1", "--yes")
	if code != 0 || !strings.Contains(out, "saved as dashboard settings version 3") || !strings.Contains(out, "without verification") {
		t.Fatalf("restore --unverified --yes: exit %d\n%s%s", code, out, errOut)
	}
	// The new version verifies under encryption_key alone; the old row is as it was.
	db := openTestDB(t, dataDir)
	st, err := settingsstore.New(db, rotNewKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Latest(context.Background())
	db.Close()
	if err != nil || v.ID != 3 || !v.Valid || v.Source != settingsstore.SourceRestore || v.Note != "restored from version 1 without verification" ||
		string(v.Doc) != "monitor:\n  poll_interval: 45s\n" {
		t.Errorf("the new version: %+v %v", v, err)
	}
	if got := leakRow(t, dataDir, 1); got != row1 {
		t.Error("version 1 was changed (signed again?)")
	}
	if vs := cliSettingsVersions(t, dataDir, rotNewKey); vs[len(vs)-1].Valid {
		t.Error("version 1 verifies under encryption_key: it was signed again")
	}
	if rows := cliRows(t, dataDir, settingsstore.AuditRestore); len(rows) != 1 || !strings.Contains(rows[0].Detail, "version 3 (restored from version 1 without verification)") {
		t.Errorf("audit: %+v", rows)
	}
	if out, _, _ := cliSettingsRun(t, "get", "monitor.poll_interval", "--config", cfgPath); !strings.Contains(out, "monitor.poll_interval: 45s") {
		t.Errorf("get after the restore:\n%s", out)
	}
}

// --unverified is refused while a key change is unfinished, as every writer is.
func TestSettingsRestoreUnverifiedDuringAKeyChange(t *testing.T) {
	for _, leaked := range []bool{false, true} {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		if leaked {
			leakFlag(t, cfgPath)
		}
		leakRecord(t, dataDir, leaked, false)
		_, errOut, code := cliSettingsRun(t, "restore", "1", "--unverified", "--yes", "--config", cfgPath)
		if code != 1 || !strings.Contains(errOut, "encryption_key") {
			t.Errorf("leaked %v: exit %d\n%s", leaked, code, errOut)
		}
		if n := len(cliSettingsVersions(t, dataDir, rotOldKey)); n != 1 {
			t.Errorf("leaked %v: a refused restore stored a version: %d", leaked, n)
		}
	}
}

// --unverified on a version that verifies is a plain restore; on a version that verifies under
// neither key it stores it too (after review), which a plain restore refuses.
func TestSettingsRestoreUnverifiedOtherVersions(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	key := effTestKey(t)
	cliSettingsAppend(t, dataDir, key, "monitor:\n  poll_interval: 45s\n")
	cliSettingsAppend(t, dataDir, key, "monitor:\n  poll_interval: 50s\n")
	cliSettingsAppend(t, dataDir, key, "monitor:\n  poll_interval: 55s\n")
	cliSettingsTamper(t, dataDir, 2)

	if out, errOut, code := cliSettingsRun(t, "restore", "1", "--unverified", "--yes", "--config", cfgPath); code != 0 || strings.Contains(out, "without verification") {
		t.Fatalf("a version that verifies: exit %d\n%s%s", code, out, errOut)
	}
	if vs := cliSettingsVersions(t, dataDir, key); vs[0].Note != "restored from version 1" {
		t.Errorf("note %q", vs[0].Note)
	}
	if _, errOut, code := cliSettingsRun(t, "restore", "2", "--config", cfgPath); code != 1 || !strings.Contains(errOut, "fails its integrity check") {
		t.Errorf("a plain restore of a changed version: exit %d\n%s", code, errOut)
	}
	if out, errOut, code := cliSettingsRun(t, "restore", "2", "--unverified", "--yes", "--config", cfgPath); code != 0 {
		t.Fatalf("--unverified of a changed version: exit %d\n%s%s", code, out, errOut)
	}
	if vs := cliSettingsVersions(t, dataDir, key); !vs[0].Valid || vs[0].Note != "restored from version 2 without verification" || string(vs[0].Doc) != "monitor:\n  poll_interval: 50s\n" {
		t.Errorf("newest %+v", vs[0])
	}
}

// --- settingsLeakCheck ---

func TestSettingsLeakCheck(t *testing.T) {
	check := func(t *testing.T, cfgPath, dataDir string) (string, error) {
		t.Helper()
		db := openTestDB(t, dataDir)
		defer db.Close()
		before := settingsSnapshot(t, dataDir)
		note, err := settingsLeakCheck(context.Background(), cfgPath, db)
		if after := settingsSnapshot(t, dataDir); after != before {
			t.Error("the check wrote to the settings table")
		}
		return note, err
	}
	wantNote := func(t *testing.T, note string) {
		t.Helper()
		for _, w := range []string{"version 1", "sudo mooring settings show 1", "sudo mooring settings restore 1 --unverified --yes"} {
			if !strings.Contains(note, w) {
				t.Errorf("the note lacks %q: %q", w, note)
			}
		}
	}

	t.Run("not declared leaked", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		if note, err := check(t, cfgPath, dataDir); note != "" || err != nil {
			t.Errorf("%q %v", note, err)
		}
	})
	t.Run("declared leaked", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakFlag(t, cfgPath)
		note, err := check(t, cfgPath, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		wantNote(t, note)
	})
	t.Run("declared by the record", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakRecord(t, dataDir, true, true)
		note, err := check(t, cfgPath, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		wantNote(t, note)
	})
	t.Run("config.yaml alone refused", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		srvNoACME(t, cfgPath)
		cliSettingsAppend(t, dataDir, rotOldKey, srvACMEDoc)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		leakFlag(t, cfgPath)
		note, err := check(t, cfgPath, dataDir)
		wantNote(t, note)
		if err == nil || !strings.Contains(err.Error(), "would not start") || !strings.Contains(err.Error(), "edge.acme_email") {
			t.Errorf("err %v", err)
		}
		if err != nil && strings.Contains(err.Error(), "dash@example.com") {
			t.Error("the error shows a value of the version")
		}
	})
	t.Run("the newest version verifies", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		cliSettingsAppend(t, dataDir, rotNewKey, "monitor:\n  poll_interval: 50s\n")
		leakFlag(t, cfgPath)
		if note, err := check(t, cfgPath, dataDir); note != "" || err != nil {
			t.Errorf("%q %v", note, err)
		}
	})
	t.Run("no previous key", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		setKeys(t, cfgPath, rotNewKey, nil)
		if note, err := check(t, cfgPath, dataDir); note != "" || err != nil {
			t.Errorf("%q %v", note, err)
		}
	})
	t.Run("no stored settings", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t)
		leakFlag(t, cfgPath)
		if note, err := check(t, cfgPath, dataDir); note != "" || err != nil {
			t.Errorf("%q %v", note, err)
		}
	})
}

// The read-only readers (config check, settings list) judge a version signed with the leaked key as
// the service would: not applied, with how to accept it.
func TestSettingsReadersLeakedVersion(t *testing.T) {
	cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
	leakFlag(t, cfgPath)
	leakRecord(t, dataDir, true, true) // the change is complete: the writers' key check passes
	_, _, st, _, err := loadEffectiveReadOnly(context.Background(), cfgPath)
	if err != nil || !st.Tampered || !st.Leaked || st.doc() != nil {
		t.Fatalf("read-only read: %+v %v", st, err)
	}
	out, _, code := cliSettingsRun(t, "list", "--config", cfgPath)
	if code != 0 || !strings.Contains(out, "declared leaked") || !strings.Contains(out, "restore 1 --unverified --yes") || strings.Contains(cliSettingsLine(out, "monitor.poll_interval"), "45s") {
		t.Errorf("list: exit %d\n%s", code, out)
	}
	out, _, code = cliSettingsRun(t, "verify", "--config", cfgPath)
	if code != 1 || !strings.Contains(out, "declared leaked") || !strings.Contains(out, "restore 1 --unverified --yes") {
		t.Errorf("verify: exit %d\n%s", code, out)
	}
	if _, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "1m", "--config", cfgPath); code != 1 || !strings.Contains(errOut, "declared leaked") {
		t.Errorf("set: exit %d\n%s", code, errOut)
	}
}
