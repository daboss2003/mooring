package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/rekey"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// setLeakFlag writes encryption_key_previous_leaked: true into cliHost's config.yaml (on), or removes it.
func setLeakFlag(t *testing.T, cfgPath string, on bool) {
	t.Helper()
	var keep []string
	for _, l := range strings.SplitAfter(mustReadFile(t, cfgPath), "\n") {
		if !strings.HasPrefix(l, "encryption_key_previous_leaked:") {
			keep = append(keep, l)
		}
	}
	y := strings.Join(keep, "")
	if on {
		y += "encryption_key_previous_leaked: true\n"
	}
	if err := os.WriteFile(cfgPath, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := config.Load(cfgPath); err != nil || cfg.EncryptionKeyPreviousLeaked != on {
		t.Fatalf("fixture: %v", err)
	}
}

// putLeakedRecord stores rec as dataDir's key-change record.
func putLeakedRecord(t *testing.T, dataDir string, rec keyChange) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if err := writeKeyChange(db, rec); err != nil {
		t.Fatal(err)
	}
}

// wantRecordIs fails unless dataDir's key-change record is want.
func wantRecordIs(t *testing.T, dataDir string, want keyChange) {
	t.Helper()
	if got := recordOf(t, dataDir); got == nil || *got != want {
		t.Errorf("key-change record %+v; want %+v", got, want)
	}
}

// leakFixture is a database written under K1 (rotOldKey): the key check, an environment value of shop,
// a stored mooring.yaml version of shop, a dashboard settings version and, when the test is not root, a
// Caddy build record.
type leakFixture struct {
	cfgPath, dataDir string
	settingsID       int64
	caddySums        string // the record's bytes; "" when root (no record)
}

func newLeakFixture(t *testing.T) leakFixture {
	t.Helper()
	cfgPath, dataDir := cliHost(t)
	f := leakFixture{cfgPath: cfgPath, dataDir: dataDir}
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "shop", "postgres://db.example.com/shop", cipherOf(t, rotOldKey, nil))
	d, err := definition.Parse([]byte(shopDef))
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	if _, err := definition.NewStore(db, rotOldKey).SaveCanonical(context.Background(), d, "git deploy: first", ""); err != nil {
		t.Fatal(err)
	}
	st, err := settingsstore.New(db, rotOldKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Append(context.Background(), []byte("monitor:\n  poll_interval: 45s\n"), "admin", settingsstore.SourceDashboard, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	f.settingsID = v.ID
	db.Close()
	if os.Geteuid() != 0 {
		fakeCaddy(t, edge.OwnedCaddyPath(dataDir), "v2.11.2 h1:x")
		pin, err := edge.NewBinPin(edge.BinPinOptions{DataDir: dataDir, Key: rotOldKey})
		if err != nil {
			t.Fatal(err)
		}
		if err := pin.Init(context.Background(), unsetMarker{}); err != nil {
			t.Fatal(err)
		}
		f.caddySums = mustReadFile(t, edge.CaddySumsPath(dataDir))
	}
	return f
}

// signedOnlyByK1 fails unless what the leak pass must never sign again still fails under K2 alone: the
// stored mooring.yaml version, the dashboard settings version and the Caddy build record (byte for byte).
func (f leakFixture) signedOnlyByK1(t *testing.T) {
	t.Helper()
	db := openTestDB(t, f.dataDir)
	defer db.Close()
	if got, err := definition.NewStore(db, rotNewKey).Current("shop"); !errors.Is(err, definition.ErrTampered) {
		t.Errorf("the stored mooring.yaml version under encryption_key alone: %v, %v; want it refused", got, err)
	}
	st, err := settingsstore.New(db, rotNewKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := st.Get(context.Background(), f.settingsID); err != nil || v.Valid {
		t.Errorf("the settings version under encryption_key alone: %+v, %v; want it not valid", v, err)
	}
	if f.caddySums != "" && mustReadFile(t, edge.CaddySumsPath(f.dataDir)) != f.caddySums {
		t.Error("the Caddy build record was written again")
	}
}

// After a leak the pass runs the values, the count and the finish, in that order: nothing is signed
// again. The routine pass keeps its order.
func TestRunRekeyLeakOrderAndLog(t *testing.T) {
	f := &fakePass{
		leaked: true,
		values: rekey.Result{{Column: rekey.Column{Table: "env_blobs", Key: "id", Value: "blob_enc"}, Rekeyed: 3, Current: 1}},
		counted: leakCount{
			versions: definition.FromCounts{Previous: map[string]int{"shop": 2, "blog": 1}, Invalid: 1, Current: 4},
			settings: settingsstore.FromCounts{Previous: 2, NewestID: 7, Invalid: 1},
			holders: []rekey.Holder{
				{Table: "env_blobs", What: "environment values", Owners: []string{"blog", "shop"}},
				{Table: "alert_channels", What: "alert channel settings", Owners: []string{"on call"}},
				{Table: "github_connection", What: "the GitHub connection's token", Owners: []string{rekey.GitHubConnection}},
			},
		},
	}
	log, buf := textLog()
	if !runRekey(context.Background(), f.steps(), log) {
		t.Fatal("the pass did not complete")
	}
	if got := strings.Join(f.order, ","); got != "values,count,finish" {
		t.Errorf("order %s; want values,count,finish", got)
	}
	warns := logLines(buf.String(), "WARN")
	want := []string{
		`msg="` + leakHoldersMsg + `" table=env_blobs what="environment values" apps="blog, shop"`,
		`msg="` + leakHoldersMsg + `" table=alert_channels what="alert channel settings" channels="on call"`,
		`msg="` + leakHoldersMsg + `" table=github_connection what="the GitHub connection's token"`,
		`msg="` + leakVersionsMsg + `" apps="blog, shop" versions=3`,
		`msg="` + leakSettingsNewMsg + `" versions=2 newest=7`,
	}
	if len(warns) != len(want) {
		t.Fatalf("want %d WARN lines:\n%s", len(want), buf.String())
	}
	for i, w := range want {
		if !strings.HasSuffix(warns[i], w) {
			t.Errorf("WARN %d:\n%s\nwant it to end with\n%s", i, warns[i], w)
		}
	}
	info := logLines(buf.String(), "INFO")
	if len(info) != 2 || !strings.HasSuffix(info[0], `msg="`+leakDoneMsg+`" values_rekeyed=3 values_unreadable=0 versions_leaked_key=3 versions_invalid=1 settings_leaked_key=2 settings_invalid=1`) ||
		!strings.HasSuffix(info[1], `msg="`+leakNextMsg+`"`) {
		t.Errorf("want the counts line and the next steps:\n%s", buf.String())
	}
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if !strings.Contains(l, `msg="key change after a leak: `) {
			t.Errorf("a line without the after-a-leak prefix: %s", l)
		}
	}
	if strings.Contains(buf.String(), "no longer needed") {
		t.Errorf("after a leak the pass does not say the previous key can go before the steps are done:\n%s", buf.String())
	}

	// Older settings versions only: the newest is not one of them.
	f = &fakePass{leaked: true, counted: leakCount{settings: settingsstore.FromCounts{Previous: 3, Current: 1}}}
	log, buf = textLog()
	runRekey(context.Background(), f.steps(), log)
	if warns := logLines(buf.String(), "WARN"); len(warns) != 1 || !strings.HasSuffix(warns[0], `msg="`+leakSettingsOldMsg+`" versions=3`) {
		t.Errorf("want the older-settings line:\n%s", buf.String())
	}

	routine := &fakePass{counted: f.counted}
	log, _ = textLog()
	runRekey(context.Background(), routine.steps(), log)
	if got := strings.Join(routine.order, ","); got != "values,definitions,settings,caddy,finish" {
		t.Errorf("routine order %s", got)
	}
}

// A step that fails leaves the change after a leak unfinished: the other step still runs, no finish, one
// ERROR line naming it.
func TestRunRekeyLeakFailedStep(t *testing.T) {
	boom := errors.New("disk I/O error")
	for _, tc := range []struct {
		name, want, order string
		set               func(f *fakePass)
	}{
		{"values", "encrypted values: disk I/O error", "values,count", func(f *fakePass) { f.valuesErr = boom }},
		{"count", "what the leaked key signed: disk I/O error", "values,count", func(f *fakePass) { f.countErr = boom }},
		{"finish", "key check: disk I/O error", "values,count,finish", func(f *fakePass) { f.finishErr = boom }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakePass{leaked: true, counted: leakCount{holders: []rekey.Holder{{Table: "env_blobs", What: "environment values", Owners: []string{"shop"}}}}}
			tc.set(f)
			log, buf := textLog()
			if runRekey(context.Background(), f.steps(), log) {
				t.Error("a failed step must not complete the pass")
			}
			if got := strings.Join(f.order, ","); got != tc.order {
				t.Errorf("steps run: %s; want %s", got, tc.order)
			}
			errs := logLines(buf.String(), "ERROR")
			if len(errs) != 1 || !strings.Contains(errs[0], `msg="`+leakFailedMsg+`"`) || !strings.Contains(errs[0], tc.want) {
				t.Errorf("want one ERROR line naming %q:\n%s", tc.want, buf.String())
			}
			if len(logLines(buf.String(), "INFO")) != 0 {
				t.Errorf("an unfinished pass logs no completion:\n%s", buf.String())
			}
			if len(logLines(buf.String(), "WARN")) != 1 {
				t.Errorf("what was found is still logged:\n%s", buf.String())
			}
		})
	}
}

// The real pass after a leak, on a database written under K1 and started with K2, K1 as previous and the
// flag: every encrypted value opens with K2 alone afterwards; the stored mooring.yaml version, the
// settings version and the Caddy build record are left as they are and still fail under K2; the record
// is "done-leaked", leaked set; the log names what to change and check.
func TestServeKeyStartLeakRealPass(t *testing.T) {
	f := newLeakFixture(t)
	setKeys(t, f.cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, f.cfgPath, true)
	log, err := serveStart(t, f.cfgPath, f.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	envReads(t, f.dataDir, "shop", "postgres://db.example.com/shop", rotNewKey)
	if !keyCheckUnder(t, f.dataDir, rotNewKey) {
		t.Error("the key check is not under encryption_key")
	}
	f.signedOnlyByK1(t)
	wantRecordIs(t, f.dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))
	for _, want := range []string{
		`msg="` + leakHoldersMsg + `" table=env_blobs what="environment values" apps=shop`,
		`msg="` + leakVersionsMsg + `" apps=shop versions=1`,
		`msg="` + leakSettingsNewMsg + `" versions=1 newest=` + jsonInt(f.settingsID),
		`msg="` + leakDoneMsg + `" values_rekeyed=1 values_unreadable=0 versions_leaked_key=1 versions_invalid=0 settings_leaked_key=1 settings_invalid=0`,
		`msg="` + leakNextMsg + `"`,
	} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log has no %s:\n%s", want, log.String())
		}
	}
	if strings.Contains(log.String(), rekeyDoneMsg) || strings.Contains(log.String(), "wrote it again with encryption_key") || len(logLines(log.String(), "ERROR")) != 0 {
		t.Errorf("the routine pass ran:\n%s", log.String())
	}
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// withLeakValuesFailing makes serve's pass the real one, with a values step that fails.
func withLeakValuesFailing(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { serveRekeySteps = realRekeySteps })
	serveRekeySteps = func(cfg *config.Config, db *store.DB, c *secret.Cipher, log *slog.Logger) (rekeySteps, error) {
		s, err := realRekeySteps(cfg, db, c, log)
		s.values = func(context.Context) (rekey.Result, error) { return nil, errors.New("database is locked") }
		return s, err
	}
}

// The declaration sticks to the change: a pass that did not finish leaves "moving-leaked", and the next
// start without the flag still runs the pass of a change after a leak (nothing signed again). Once done,
// a later start with the leaked key as previous runs it again.
func TestLeakModeIsSticky(t *testing.T) {
	f := newLeakFixture(t)
	setKeys(t, f.cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, f.cfgPath, true)
	withLeakValuesFailing(t)
	log, err := serveStart(t, f.cfgPath, f.dataDir)
	if err != nil || len(logLines(log.String(), "ERROR")) != 1 {
		t.Fatalf("start 1: %v\n%s", err, log.String())
	}
	wantRecordIs(t, f.dataDir, newKeyChange(rotOldKey, rotNewKey, true, false))

	serveRekeySteps = realRekeySteps
	setLeakFlag(t, f.cfgPath, false)
	log, err = serveStart(t, f.cfgPath, f.dataDir)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) || strings.Contains(log.String(), rekeyDoneMsg) {
		t.Fatalf("start 2 without the flag: %v\n%s", err, log.String())
	}
	f.signedOnlyByK1(t)
	wantRecordIs(t, f.dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))

	// encryption_key_previous removed: plain "done", leaked kept.
	if _, err := startWith(t, f.cfgPath, f.dataDir, rotNewKey, nil); err != nil {
		t.Fatal(err)
	}
	wantRecordIs(t, f.dataDir, keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeDone, Leaked: true})
	// The leaked key set as previous again, without the flag: still a change after a leak.
	log, err = startWith(t, f.cfgPath, f.dataDir, rotNewKey, rotOldKey)
	if err != nil || !strings.Contains(log.String(), leakDoneMsg) {
		t.Fatalf("the leaked key as previous again: %v\n%s", err, log.String())
	}
	f.signedOnlyByK1(t)
	wantRecordIs(t, f.dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))
}

// A key declared leaked after a routine change from it to encryption_key started or finished: one WARN
// (what that change signed again can't be told apart). Not for a change that was already after a leak, a
// change of other keys, or no record.
func TestLateLeakDeclarationWarns(t *testing.T) {
	late := `msg="` + leakLateMsg + `"`
	for _, tc := range []struct {
		name     string
		rec      *keyChange
		checkKey []byte // the key check's key
		warn     bool
	}{
		{"routine change done", &keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeDone}, rotNewKey, true},
		{"routine change moving", &keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeMoving}, rotOldKey, true},
		{"change after a leak", ptr(newKeyChange(rotOldKey, rotNewKey, true, false)), rotOldKey, false},
		{"done, leaked kept", &keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeDone, Leaked: true}, rotNewKey, false},
		// The key check under encryption_key_previous: under encryption_key, a record of other keys is keys
		// swapped (keysSwappedRefusal), refused before this line could be logged.
		{"a change of other keys", &keyChange{From: keyFingerprint(rotOtherKey), To: keyFingerprint(rotNewKey), State: keyChangeDone}, rotOldKey, false},
		{"no record", nil, rotOldKey, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, tc.checkKey)
			if tc.rec != nil {
				putLeakedRecord(t, dataDir, *tc.rec)
			}
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
			log, err := serveStart(t, cfgPath, dataDir)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(log.String(), late); n != map[bool]int{true: 1}[tc.warn] {
				t.Errorf("the late-declaration line %d times, want it %v:\n%s", n, tc.warn, log.String())
			}
			wantRecordIs(t, dataDir, newKeyChange(rotOldKey, rotNewKey, true, true))
		})
	}
}

func ptr[T any](v T) *T { return &v }

// A start without encryption_key_previous after a change after a leak records it as plain "done", leaked
// kept (older versions may start again), and lists the leaked key when the database doesn't yet. Not
// when encryption_key is not the change's new key, and never at a refused start (the leaked key as
// encryption_key is refused). A failed write is one WARN, and the start goes on.
func TestDoneLeakedRecordedDoneWithoutPrevious(t *testing.T) {
	doneLeaked := newKeyChange(rotOldKey, rotNewKey, true, true)
	plainDone := keyChange{From: doneLeaked.From, To: doneLeaked.To, State: keyChangeDone, Leaked: true}

	t.Run("rewritten", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotNewKey)
		putLeakedRecord(t, dataDir, doneLeaked) // a record without the list
		log, err := startWith(t, cfgPath, dataDir, rotNewKey, nil)
		if err != nil || len(logLines(log.String(), "WARN"))+len(logLines(log.String(), "ERROR")) != 0 {
			t.Fatalf("%v\n%s", err, log.String())
		}
		wantRecordIs(t, dataDir, plainDone)
		raw, _ := settingsRow(t, dataDir, keyChangeSetting)
		if _, ok := olderVersionRecord(raw); !ok {
			t.Errorf("older versions still refuse %s", raw)
		}
		if got, _ := settingsRow(t, dataDir, leakedKeysSetting); got != leakedListOf(rotOldKey) {
			t.Errorf("list %q; want the leaked key", got)
		}
	})
	t.Run("refused start writes nothing", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotNewKey)
		putLeakedRecord(t, dataDir, doneLeaked)
		before := settingsSnapshot(t, dataDir)
		if _, err := startWith(t, cfgPath, dataDir, rotOtherKey, nil); !errors.Is(err, errKeyMismatch) {
			t.Fatalf("K3 alone: %v; want refused", err)
		}
		if settingsSnapshot(t, dataDir) != before {
			t.Error("a refused start wrote settings")
		}
	})
	t.Run("encryption_key is the leaked key", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey) // a database put back from before the change
		putLeakedRecord(t, dataDir, doneLeaked)
		before := settingsSnapshot(t, dataDir)
		log, err := startWith(t, cfgPath, dataDir, rotOldKey, nil)
		wantLeakRefusal(t, err, log, "encryption_key is a key declared leaked on this database", leakedKeyHint)
		if settingsSnapshot(t, dataDir) != before {
			t.Error("a refused start wrote settings")
		}
	})
	t.Run("the write fails", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotNewKey)
		putLeakedRecord(t, dataDir, doneLeaked)
		db := openTestDB(t, dataDir)
		if _, err := db.Exec(`CREATE TRIGGER no_record BEFORE UPDATE ON settings WHEN NEW.key = 'key_change' BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		log, err := startWith(t, cfgPath, dataDir, rotNewKey, nil)
		if err != nil {
			t.Fatalf("the start must go on: %v", err)
		}
		if w := logLines(log.String(), "WARN"); len(w) != 1 || !strings.Contains(w[0], `msg="`+leakRecordDoneMsg+`"`) || !strings.Contains(w[0], "disk I/O error") {
			t.Errorf("want one WARN line:\n%s", log.String())
		}
		wantRecordIs(t, dataDir, doneLeaked)
	})
}

// The log lines of a change after a leak carry no key, fingerprint or value.
func TestLeakPassLogHoldsNoSecret(t *testing.T) {
	f := newLeakFixture(t)
	setKeys(t, f.cfgPath, rotNewKey, rotOldKey)
	setLeakFlag(t, f.cfgPath, true)
	log, err := serveStart(t, f.cfgPath, f.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{b64(rotOldKey), b64(rotNewKey), keyFingerprint(rotOldKey), keyFingerprint(rotNewKey), "postgres://db.example.com/shop", "poll_interval"} {
		if strings.Contains(log.String(), s) {
			t.Errorf("the log carries %q:\n%s", s, log.String())
		}
	}
	if !bytes.Contains(log.Bytes(), []byte(leakDoneMsg)) {
		t.Errorf("no completion line:\n%s", log.String())
	}
}
