package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
)

// gapStart is serve's start as cmdServe runs it up to the effective config: the key start, then the gap
// scan with the alert store.
func gapStart(t *testing.T, cfgPath, dataDir string) (*bytes.Buffer, error) {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	log, buf := textLog()
	cipher, err := serveKeyStart(context.Background(), cfg, db, log)
	if err != nil {
		return buf, err
	}
	serveKeyGap(context.Background(), cfg, db, infraAlertsOf(alertstore.New(db, cipher)), log)
	return buf, nil
}

// keyGapDump is every row of every table but alert_outbox, as stored.
func keyGapDump(t *testing.T, dataDir string) string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	var tables []string
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'alert_outbox' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	var b strings.Builder
	for _, tb := range tables {
		rows, err := db.Query(`SELECT * FROM ` + tb + ` ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s %x\n", tb, fmt.Sprint(vals...))
		}
		rows.Close()
	}
	return b.String()
}

// gapAlerts is the key_values_unreadable rows of the alert outbox, oldest first, as
// "transition level target dedupe: summary".
func gapAlerts(t *testing.T, dataDir string) []string {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	rows, err := db.Query(`SELECT transition, level, target, dedupe_key, summary FROM alert_outbox WHERE kind = ? ORDER BY id`, kindKeyValuesUnreadable)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tr, lv, tg, dk, s string
		if err := rows.Scan(&tr, &lv, &tg, &dk, &s); err != nil {
			t.Fatal(err)
		}
		out = append(out, tr+" "+lv+" "+tg+" "+dk+": "+s)
	}
	return out
}

// gapAdvice is what the alert says to do after its counts.
const gapAdvice = "If you changed encryption_key, set encryption_key_previous to the old key and restart. " +
	"Setting encryption_key_previous can't help for values that neither key opens: enter those again (%s); " +
	"the start log names the apps and alert channels they belong to."

var (
	gapOneEnvSummary = "1 stored value doesn't open with encryption_key (env_blobs=1). " + fmt.Sprintf(gapAdvice, "app environment values")
	gapOneEnv        = "firing warning encryption-key keys:unreadable:env_blobs=1: " + gapOneEnvSummary
)

// A key change made outside the key-change record leaves a value the start's key check doesn't see. The
// recon's three cases: the start passes, one WARN line for env_blobs, the alert fires once, and nothing
// but the alert is written.
func TestKeyGapReproCases(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, cfgPath, dataDir string)
	}{
		{"an older version stored the key check under K2, a value is under K1", func(t *testing.T, cfgPath, dataDir string) {
			envUnder(t, dataDir, "shop", "under-k1", cipherOf(t, rotOldKey, nil))
			sealKeyCheck(t, dataDir, rotNewKey)
			setKeys(t, cfgPath, rotNewKey, nil)
		}},
		{"a value under K2, the key check under K1", func(t *testing.T, cfgPath, dataDir string) {
			envUnder(t, dataDir, "shop", "under-k2", cipherOf(t, rotNewKey, nil))
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, nil)
		}},
		{"done K1 to K2, then an older version moved the key check to K3", func(t *testing.T, cfgPath, dataDir string) {
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
			envUnder(t, dataDir, "shop", "under-k2", cipherOf(t, rotNewKey, nil))
			envUnder(t, dataDir, "blog", "under-k3", cipherOf(t, rotOtherKey, nil))
			sealKeyCheck(t, dataDir, rotOtherKey)
			setKeys(t, cfgPath, rotOtherKey, nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			tc.setup(t, cfgPath, dataDir)
			before := keyGapDump(t, dataDir)
			log, err := gapStart(t, cfgPath, dataDir)
			if err != nil {
				t.Fatalf("the start must pass: %v", err)
			}
			warns := logLines(log.String(), "WARN")
			if len(warns) != 1 || !strings.HasSuffix(warns[0], `msg="`+keyGapMsg+`" table=env_blobs count=1 older_versions=0 apps=shop`) {
				t.Errorf("want one WARN line for env_blobs:\n%s", log.String())
			}
			if got := gapAlerts(t, dataDir); len(got) != 1 || got[0] != gapOneEnv {
				t.Errorf("alerts %q\nwant   %q", got, gapOneEnv)
			}
			if keyGapDump(t, dataDir) != before {
				t.Error("the start wrote to the database")
			}
			// The next start finds it again: the alert is not raised a second time.
			if _, err := gapStart(t, cfgPath, dataDir); err != nil {
				t.Fatal(err)
			}
			if got := gapAlerts(t, dataDir); len(got) != 1 {
				t.Errorf("a second start: alerts %q", got)
			}
		})
	}
}

// A clean database: no line, no alert; an alert left open resolves. Older environment versions that
// don't open are logged and never alerted.
func TestKeyGapCleanAndOlderVersions(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey) // cliHost's key
	envUnder(t, dataDir, "shop", "v1", cipherOf(t, rotOldKey, nil))
	log, err := gapStart(t, cfgPath, dataDir)
	if err != nil || len(logLines(log.String(), "WARN")) != 0 || len(gapAlerts(t, dataDir)) != 0 {
		t.Fatalf("clean: %v %q\n%s", err, gapAlerts(t, dataDir), log.String())
	}

	// A value under K2: the alert fires.
	envUnder(t, dataDir, "blog", "v1", cipherOf(t, rotNewKey, nil))
	if _, err := gapStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	// blog saved again under the database's key: its old version is under K2, logged only; the alert ends.
	envUnder(t, dataDir, "blog", "v2", cipherOf(t, rotOldKey, nil))
	log, err = gapStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if w := logLines(log.String(), "WARN"); len(w) != 1 || !strings.HasSuffix(w[0], `msg="`+keyGapMsg+`" table=env_blobs count=0 older_versions=1 apps=blog`) {
		t.Errorf("want the older version in the log:\n%s", log.String())
	}
	got := gapAlerts(t, dataDir)
	if len(got) != 2 || got[0] != gapOneEnv || got[1] != "resolved warning encryption-key keys:unreadable:env_blobs=1: "+keyGapResolved {
		t.Errorf("alerts %q; want the firing and its resolve", got)
	}

	db := openTestDB(t, dataDir)
	if _, err := db.Exec(`DELETE FROM env_blobs WHERE project = 'blog'`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	log, err = gapStart(t, cfgPath, dataDir)
	if err != nil || len(logLines(log.String(), "WARN")) != 0 || len(gapAlerts(t, dataDir)) != 2 {
		t.Errorf("clean again: %v %q\n%s", err, gapAlerts(t, dataDir), log.String())
	}
}

// Every table is counted on its own line, with app or channel names; the alert lists the tables.
func TestKeyGapEveryTable(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	k2 := cipherOf(t, rotNewKey, nil)
	envUnder(t, dataDir, "shop", "a", k2)
	envUnder(t, dataDir, "blog", "b", k2)
	db := openTestDB(t, dataDir)
	if err := alertstore.New(db, k2).SaveChannel(context.Background(), "on call", "ntfy_managed", []byte(`{"topic":"oncall"}`)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	log, err := gapStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	warns := logLines(log.String(), "WARN")
	if len(warns) != 2 || !strings.HasSuffix(warns[0], `table=env_blobs count=2 older_versions=0 apps="blog, shop"`) ||
		!strings.HasSuffix(warns[1], `msg="`+keyGapMsg+`" table=alert_channels count=1 channels="on call"`) {
		t.Errorf("want a line per table:\n%s", log.String())
	}
	want := "firing warning encryption-key keys:unreadable:env_blobs=2,alert_channels=1: 3 stored values don't open with encryption_key (env_blobs=2, alert_channels=1). " +
		fmt.Sprintf(gapAdvice, "app environment values, alert channel settings")
	if got := gapAlerts(t, dataDir); len(got) != 1 || got[0] != want {
		t.Errorf("alerts %q\nwant   %q", got, want)
	}
	if strings.Contains(log.String(), b64(rotNewKey)) || strings.Contains(log.String(), "oncall") {
		t.Errorf("the line carries a key or a value:\n%s", log.String())
	}
}

// With encryption_key_previous set there is no scan: the key-change pass counts what neither key opens.
func TestKeyGapNotWithPrevious(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "shop", "a", cipherOf(t, rotOtherKey, nil))
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	log, err := gapStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), keyGapMsg) || len(gapAlerts(t, dataDir)) != 0 {
		t.Errorf("the scan ran with encryption_key_previous set:\n%s", log.String())
	}
}

// A scan that fails is one WARN line; the start goes on.
func TestKeyGapScanFails(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	db.Close()
	log, buf := textLog()
	serveKeyGap(context.Background(), cfg, db, nil, log)
	if w := logLines(buf.String(), "WARN"); len(w) != 1 || !strings.Contains(w[0], `msg="`+keyGapFailedMsg+`"`) || len(strings.Split(strings.TrimSpace(buf.String()), "\n")) != 1 {
		t.Errorf("want one WARN line:\n%s", buf.String())
	}
}

// serve runs the scan at start: a value under another key gives the WARN line and the alert before the
// start goes on (here to the sandbox refusal, which comes after it).
func TestServeRunsTheKeyGapScan(t *testing.T) {
	cfgPath, dataDir := serveHost(t, "setup:\n  enabled: true\n  image: \"example.invalid/jail@sha256:"+strings.Repeat("a", 64)+"\"\n")
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "shop", "under-k2", cipherOf(t, rotNewKey, nil))
	prev := sandboxAvailable
	sandboxAvailable = func() (bool, string) { return false, "no docker CLI here" }
	t.Cleanup(func() { sandboxAvailable = prev })
	log := captureServeLog(t)
	wantRefusedStart(t, "sandbox", cmdServe([]string{"--config", cfgPath}), log, "setup.enabled is set but this host has no working sandbox; not starting")
	if !strings.Contains(log.String(), `msg="`+keyGapMsg+`" table=env_blobs count=1 older_versions=0 apps=shop`) {
		t.Errorf("serve did not run the scan:\n%s", log.String())
	}
	if got := gapAlerts(t, dataDir); len(got) != 1 || got[0] != gapOneEnv {
		t.Errorf("alerts %q", got)
	}
}

// The alert says what the start found: when that changes, the open alert is resolved and the current one
// raised; a start that finds the same raises nothing; a clean start resolves the open one.
func TestKeyGapAlertFollowsTheCount(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	k2 := cipherOf(t, rotNewKey, nil)
	envUnder(t, dataDir, "shop", "a", k2)
	for range 2 {
		if _, err := gapStart(t, cfgPath, dataDir); err != nil {
			t.Fatal(err)
		}
		if got := gapAlerts(t, dataDir); len(got) != 1 || got[0] != gapOneEnv {
			t.Fatalf("alerts %q", got)
		}
	}

	envUnder(t, dataDir, "blog", "b", k2)
	db := openTestDB(t, dataDir)
	if err := alertstore.New(db, k2).SaveChannel(context.Background(), "pager", "ntfy_managed", []byte(`{"topic":"pager"}`)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	replaced := []string{
		gapOneEnv,
		"resolved warning encryption-key keys:unreadable:env_blobs=1: " + keyGapReplaced,
		"firing warning encryption-key keys:unreadable:env_blobs=2,alert_channels=1: 3 stored values don't open with encryption_key (env_blobs=2, alert_channels=1). " +
			fmt.Sprintf(gapAdvice, "app environment values, alert channel settings"),
	}
	for range 2 {
		if _, err := gapStart(t, cfgPath, dataDir); err != nil {
			t.Fatal(err)
		}
		if got := gapAlerts(t, dataDir); strings.Join(got, "\n") != strings.Join(replaced, "\n") {
			t.Fatalf("alerts\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(replaced, "\n"))
		}
	}

	db = openTestDB(t, dataDir)
	if _, err := db.Exec(`DELETE FROM env_blobs`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM alert_channels`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := gapStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	want := append(replaced, "resolved warning encryption-key keys:unreadable:env_blobs=2,alert_channels=1: "+keyGapResolved)
	if got := gapAlerts(t, dataDir); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("alerts\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
