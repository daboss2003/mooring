package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/rekey"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// realRekeySteps is serve's pass as built, before any test stands in for it.
var realRekeySteps = serveRekeySteps

// fakePass is a key-change pass whose steps record their order and answer from the test.
type fakePass struct {
	order                                     []string
	valuesErr, defsErr, settingsErr, caddyErr error
	countErr, finishErr                       error
	values                                    rekey.Result
	versions                                  definition.ResignCounts
	settings                                  settingsstore.ResignCounts
	counted                                   leakCount    // what the count step of a change after a leak finds
	leaked                                    bool         // the pass of a change after a leak
	finish                                    func() error // the real finish, when set
	atValues                                  func()       // runs when the values step starts
	// settingsStep, when set, is the settings step (the real one, kept by withPassSettingsFailing).
	settingsStep func(context.Context) (settingsstore.ResignCounts, error)
}

func (f *fakePass) steps() rekeySteps {
	return rekeySteps{
		leaked: f.leaked,
		count: func(context.Context) (leakCount, error) {
			f.order = append(f.order, "count")
			return f.counted, f.countErr
		},
		values: func(context.Context) (rekey.Result, error) {
			f.order = append(f.order, "values")
			if f.atValues != nil {
				f.atValues()
			}
			return f.values, f.valuesErr
		},
		definitions: func(context.Context) (definition.ResignCounts, error) {
			f.order = append(f.order, "definitions")
			return f.versions, f.defsErr
		},
		settings: func(ctx context.Context) (settingsstore.ResignCounts, error) {
			f.order = append(f.order, "settings")
			if f.settingsStep != nil {
				return f.settingsStep(ctx)
			}
			return f.settings, f.settingsErr
		},
		caddyRecord: func(context.Context) error {
			f.order = append(f.order, "caddy")
			return f.caddyErr
		},
		finish: func() error {
			f.order = append(f.order, "finish")
			if f.finish != nil {
				return f.finish()
			}
			return f.finishErr
		},
	}
}

func textLog() (*slog.Logger, *bytes.Buffer) {
	var b bytes.Buffer
	return slog.New(slog.NewTextHandler(&b, nil)), &b
}

func logLines(log, level string) []string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "level="+level+" ") {
			out = append(out, l)
		}
	}
	return out
}

const (
	rekeyDoneMsg     = `msg="key change: the move to encryption_key is complete"`
	rekeyNotNeeded   = `msg="key change: encryption_key_previous is no longer needed by the database; remove it from config.yaml, and keep a copy offline while backups or security-log archives made with it are kept"`
	rekeyFailedMsg   = `msg="key change: moving the data to encryption_key did not finish; encryption_key_previous is still needed, and the next start tries again"`
	rekeyUnreadable  = `msg="key change: stored values that open with neither encryption_key nor encryption_key_previous are left as they are"`
	rekeyInvalid     = `msg="key change: stored mooring.yaml versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused"`
	rekeySettingsBad = `msg="key change: stored dashboard settings versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused"`
	unfinishedMsg    = "a change of encryption_key has not finished; not starting"
	wrongPairMsg     = "encryption_key and encryption_key_previous are not the two keys of the unfinished key change; not starting"
)

// The pass runs the values, the stored versions and the Caddy record, then finishes (key check and
// record) last, and logs one line with the counts and one that the previous key is no longer needed.
func TestRunRekeyOrderAndLog(t *testing.T) {
	f := &fakePass{
		values:   rekey.Result{{Column: rekey.Column{Table: "env_blobs", Key: "id", Value: "blob_enc"}, Rekeyed: 3, Current: 1}, {Rekeyed: 2}},
		versions: definition.ResignCounts{Resigned: 4, Current: 1},
		settings: settingsstore.ResignCounts{Resigned: 2, Current: 1},
	}
	log, buf := textLog()
	if !runRekey(context.Background(), f.steps(), log) {
		t.Fatal("the pass did not complete")
	}
	if got := strings.Join(f.order, ","); got != "values,definitions,settings,caddy,finish" {
		t.Errorf("order %s; want the finish last", got)
	}
	info := logLines(buf.String(), "INFO")
	if len(info) != 2 || !strings.Contains(info[0], rekeyDoneMsg+" values_rekeyed=5 values_unreadable=0 versions_resigned=4 versions_invalid=0 settings_resigned=2 settings_invalid=0") ||
		!strings.Contains(info[1], rekeyNotNeeded) {
		t.Errorf("want the counts line and the no-longer-needed line:\n%s", buf.String())
	}
	if n := len(logLines(buf.String(), "WARN")) + len(logLines(buf.String(), "ERROR")); n != 0 {
		t.Errorf("a clean pass logs no WARN or ERROR:\n%s", buf.String())
	}
}

// A step that fails leaves the change unfinished: no finish. The other steps still run; one ERROR line
// names what failed.
func TestRunRekeyFailedStepDoesNotFinish(t *testing.T) {
	boom := errors.New("disk I/O error")
	cases := []struct {
		name string
		set  func(f *fakePass)
		want string
	}{
		{"values", func(f *fakePass) { f.valuesErr = boom }, "encrypted values: disk I/O error"},
		{"definitions", func(f *fakePass) { f.defsErr = boom }, "stored mooring.yaml versions: disk I/O error"},
		{"settings", func(f *fakePass) { f.settingsErr = boom }, "stored dashboard settings: disk I/O error"},
		{"caddy", func(f *fakePass) { f.caddyErr = boom }, "Caddy build record: disk I/O error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakePass{}
			tc.set(f)
			log, buf := textLog()
			if runRekey(context.Background(), f.steps(), log) {
				t.Error("a failed step must not complete the pass")
			}
			if got := strings.Join(f.order, ","); got != "values,definitions,settings,caddy" {
				t.Errorf("steps run: %s; want every step and no finish", got)
			}
			errs := logLines(buf.String(), "ERROR")
			if len(errs) != 1 || !strings.Contains(errs[0], rekeyFailedMsg) || !strings.Contains(errs[0], tc.want) {
				t.Errorf("want one ERROR line naming %q:\n%s", tc.want, buf.String())
			}
			if strings.Contains(buf.String(), "no longer needed") {
				t.Errorf("an unfinished pass must not say the previous key can go:\n%s", buf.String())
			}
		})
	}

	t.Run("the finish fails", func(t *testing.T) {
		f := &fakePass{finishErr: boom}
		log, buf := textLog()
		if runRekey(context.Background(), f.steps(), log) {
			t.Error("the pass is not complete while the finish failed")
		}
		if errs := logLines(buf.String(), "ERROR"); len(errs) != 1 || !strings.Contains(errs[0], "key check: disk I/O error") {
			t.Errorf("want one ERROR line:\n%s", buf.String())
		}
	})
}

// Values under neither key are counted per table, table names only, in one WARN line that does not
// say what they were before; versions under neither key get one more. Neither stops the pass.
func TestRunRekeyCountsWhatNeitherKeyOpens(t *testing.T) {
	f := &fakePass{
		values: rekey.Result{
			{Column: rekey.Column{Table: "env_blobs", Key: "id", Value: "blob_enc"}, Rekeyed: 1, Unreadable: 2},
			{Column: rekey.Column{Table: "app_git", Key: "project", Value: "cred_enc"}, Unreadable: 1},
			{Column: rekey.Column{Table: "alert_channels", Key: "id", Value: "config_enc"}, Rekeyed: 3},
			{Column: rekey.Column{Table: "app_git", Key: "project", Value: "webhook_secret_enc"}, Unreadable: 2},
		},
		versions: definition.ResignCounts{Resigned: 1, Invalid: 3},
		settings: settingsstore.ResignCounts{Resigned: 1, Invalid: 2},
	}
	log, buf := textLog()
	if !runRekey(context.Background(), f.steps(), log) {
		t.Fatal("the pass did not complete")
	}
	warns := logLines(buf.String(), "WARN")
	if len(warns) != 3 || !strings.HasSuffix(warns[0], rekeyUnreadable+" env_blobs=2 app_git=3") || !strings.Contains(warns[1], rekeyInvalid+" count=3") ||
		!strings.HasSuffix(warns[2], rekeySettingsBad+" count=2") {
		t.Errorf("want the per-table WARN line, the versions line and the settings line:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "before the change") || strings.Contains(buf.String(), "cred_enc") {
		t.Errorf("the line says only the tables and counts:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "values_unreadable=5") || !strings.Contains(buf.String(), "versions_invalid=3") || !strings.Contains(buf.String(), "settings_invalid=2") {
		t.Errorf("the counts line carries the totals:\n%s", buf.String())
	}
}

// withPass makes serve's pass use f's steps for values, versions and the Caddy record, and the real
// finish.
func withPass(t *testing.T, f *fakePass) {
	t.Helper()
	t.Cleanup(func() { serveRekeySteps = realRekeySteps })
	serveRekeySteps = func(cfg *config.Config, db *store.DB, c *secret.Cipher, log *slog.Logger) (rekeySteps, error) {
		real, err := realRekeySteps(cfg, db, c, log)
		if err != nil {
			return rekeySteps{}, err
		}
		f.finish = real.finish
		return f.steps(), nil
	}
}

// withCaddyFailing makes serve's pass the real one, with a Caddy step that fails.
func withCaddyFailing(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { serveRekeySteps = realRekeySteps })
	serveRekeySteps = func(cfg *config.Config, db *store.DB, c *secret.Cipher, log *slog.Logger) (rekeySteps, error) {
		s, err := realRekeySteps(cfg, db, c, log)
		s.caddyRecord = func(context.Context) error {
			return errors.New("another Caddy build install holds the bin directory's lock")
		}
		return s, err
	}
}

// serveStart runs serve's key check and pass on the config file and dataDir's database.
func serveStart(t *testing.T, cfgPath, dataDir string) (*bytes.Buffer, error) {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	log, buf := textLog()
	_, err = serveKeyStart(context.Background(), cfg, db, log)
	return buf, err
}

// startWith runs serve's start on dataDir with cur (and prev, when not nil) as the keys.
func startWith(t *testing.T, cfgPath, dataDir string, cur, prev []byte) (*bytes.Buffer, error) {
	t.Helper()
	setKeys(t, cfgPath, cur, prev)
	return serveStart(t, cfgPath, dataDir)
}

// wantRefusal fails unless err is serve's refusal (exit 78) for why, with one ERROR line msg and the
// key-change hint, and the start wrote nothing.
func wantRefusal(t *testing.T, err error, log *bytes.Buffer, why error, msg string) {
	t.Helper()
	var ee *exitError
	if !errors.Is(err, why) || !errors.As(err, &ee) || ee.code != config.ExitInvalid {
		t.Fatalf("err %v; want the refusal %v (exit 78)", err, why)
	}
	errs := logLines(log.String(), "ERROR")
	if len(errs) != 1 || !strings.Contains(errs[0], `msg="`+msg+`"`) ||
		!strings.Contains(errs[0], `hint="set encryption_key to the new key and encryption_key_previous to the old key, or the other way round to go back to the old key, then: sudo systemctl restart mooring"`) {
		t.Errorf("want one ERROR line %q with the hint:\n%s", msg, log.String())
	}
}

// envUnder saves one secret value for project, sealed by c (as a service with c's keys does).
func envUnder(t *testing.T, dataDir, project, value string, c *secret.Cipher) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := envstore.New(db, c).Save(context.Background(), project, []envstore.Entry{{Key: "TOKEN", Value: secret.New(value), Secret: true}}, "op"); err != nil {
		t.Fatal(err)
	}
}

// envReads fails unless project's value opens with key alone.
func envReads(t *testing.T, dataDir, project, value string, key []byte) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	entries, _, err := envstore.New(db, cipherOf(t, key, nil)).Current(project)
	if err != nil || len(entries) != 1 || entries[0].Value.Reveal() != value {
		t.Errorf("%s's value with one key: %v, %v", project, entries, err)
	}
}

// serve at start: the key check under the old key, both keys set. A pass that fails leaves the key
// check byte for byte and the record "moving", and serve goes on; a start without the previous key is
// refused; the next start does the pass again and finishes; from then on a start without
// encryption_key_previous passes.
func TestServeKeyStartRedoesAFailedPass(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	before := keyCheckRow(t, dataDir)

	withPass(t, &fakePass{valuesErr: errors.New("database is locked")})
	log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey)
	if err != nil {
		t.Fatalf("serve stops after a failed pass: %v", err)
	}
	if keyCheckRow(t, dataDir) != before {
		t.Error("a failed pass stored the key check")
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
	if len(logLines(log.String(), "ERROR")) != 1 {
		t.Errorf("a failed pass must be logged:\n%s", log.String())
	}
	// Neither key alone starts it: the key check is under the old key, the record "moving".
	if _, err = serveStart(t, withoutPrevious(t, cfgPath), dataDir); !errors.Is(err, errKeyMismatch) {
		t.Errorf("the new key alone: %v; want refused", err)
	}
	log, err = startWith(t, withoutPrevious(t, cfgPath), dataDir, rotOldKey, nil)
	wantRefusal(t, err, log, errKeyChangeUnfinished, unfinishedMsg)

	ok := &fakePass{}
	withPass(t, ok)
	log, err = serveStart(t, cfgPath, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ok.order, ","); got != "values,definitions,settings,caddy,finish" {
		t.Errorf("second start ran %s", got)
	}
	if !keyCheckUnder(t, dataDir, rotNewKey) {
		t.Error("the completed pass did not store the key check under encryption_key")
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
	if !strings.Contains(log.String(), rekeyNotNeeded) {
		t.Errorf("the start log must say the previous key is no longer needed:\n%s", log.String())
	}

	none := &fakePass{}
	withPass(t, none)
	if _, err := serveStart(t, withoutPrevious(t, cfgPath), dataDir); err != nil {
		t.Fatalf("a start without the previous key after the pass: %v", err)
	}
	if len(none.order) != 0 {
		t.Errorf("without encryption_key_previous there is no pass; ran %v", none.order)
	}
}

// withoutPrevious is a copy of the config file at path without its encryption_key_previous line.
func withoutPrevious(t *testing.T, path string) string {
	t.Helper()
	var keep []string
	for _, l := range strings.SplitAfter(mustReadFile(t, path), "\n") {
		if !strings.HasPrefix(l, "encryption_key_previous:") {
			keep = append(keep, l)
		}
	}
	cp := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cp, []byte(strings.Join(keep, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := config.Load(cp); err != nil || cfg.EncryptionKeyPrevious != "" {
		t.Fatalf("fixture: %v", err)
	}
	return cp
}

// The record is "moving" before the first step touches anything.
func TestKeyChangeRecordedBeforeAnyStep(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	var seen *keyChange
	f := &fakePass{}
	f.atValues = func() { seen = recordOf(t, dataDir) }
	withPass(t, f)
	if _, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey); err != nil {
		t.Fatal(err)
	}
	want := keyChange{From: keyFingerprint(rotOldKey), To: keyFingerprint(rotNewKey), State: keyChangeMoving}
	if seen == nil || *seen != want {
		t.Errorf("record at the first step %+v; want %+v", seen, want)
	}
}

// Without encryption_key_previous, serve's key check stores nothing: neither the key check nor a record.
func TestServeKeyStartWithoutPreviousWritesNothing(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey) // cliHost's encryption_key
	before := settingsSnapshot(t, dataDir)
	f := &fakePass{}
	withPass(t, f)
	if _, err := serveStart(t, cfgPath, dataDir); err != nil {
		t.Fatal(err)
	}
	if settingsSnapshot(t, dataDir) != before || len(f.order) != 0 {
		t.Errorf("serve without encryption_key_previous wrote settings or ran a pass (%v)", f.order)
	}
}

// The key changed and encryption_key_previous was not set: serve refuses to start (exit 78) and says how
// to move the data to the new key.
func TestServeRefusesTheNewKeyAloneWhileTheKeyCheckIsUnderTheOld(t *testing.T) {
	const msg = "encryption_key does not match the database; not starting"
	t.Run("no previous", func(t *testing.T) {
		cfgPath, dataDir := serveHost(t, "")
		sealKeyCheck(t, dataDir, rotOldKey)
		setKeys(t, cfgPath, rotNewKey, nil)
		before := settingsSnapshot(t, dataDir)
		log := captureServeLog(t)
		wantRefusedStart(t, "key", cmdServe([]string{"--config", cfgPath}), log, msg)
		if !strings.Contains(log.String(), "If you changed encryption_key, set encryption_key_previous to the old key and restart: Mooring then moves the data to the new key") {
			t.Errorf("the hint must say how to change the key:\n%s", log.String())
		}
		if settingsSnapshot(t, dataDir) != before {
			t.Error("a refused start wrote settings")
		}
	})
	t.Run("previous is not the old key either", func(t *testing.T) {
		cfgPath, dataDir := serveHost(t, "")
		sealKeyCheck(t, dataDir, rotOldKey)
		setKeys(t, cfgPath, rotNewKey, rotOtherKey)
		log := captureServeLog(t)
		wantRefusedStart(t, "key", cmdServe([]string{"--config", cfgPath}), log, msg)
		if !strings.Contains(log.String(), "neither encryption_key nor encryption_key_previous is the key this database was created with") {
			t.Errorf("the hint must name both keys:\n%s", log.String())
		}
		for _, k := range [][]byte{rotOldKey, rotNewKey, rotOtherKey} {
			if strings.Contains(log.String(), b64(k)) {
				t.Error("the line must not carry a key")
			}
		}
	})
	t.Run("unfinished change, through cmdServe", func(t *testing.T) {
		cfgPath, dataDir := serveHost(t, "")
		sealKeyCheck(t, dataDir, rotOldKey)
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
		log := captureServeLog(t)
		wantRefusedStart(t, "key change", cmdServe([]string{"--config", cfgPath}), log, unfinishedMsg)
		if !strings.Contains(log.String(), `detail="a change of encryption_key has not finished: encryption_key is the old key of the unfinished change, and encryption_key_previous is not set"`) {
			t.Errorf("the detail names the sides:\n%s", log.String())
		}
		for _, k := range [][]byte{rotOldKey, rotNewKey} {
			if strings.Contains(log.String(), keyFingerprint(k)) || strings.Contains(log.String(), b64(k)) {
				t.Error("the line must carry no key or fingerprint")
			}
		}
	})
}

// The review's case 1: an older version stored the key check under the new key at its first start and
// moved nothing. verify-key does not say the change is complete; the first start of this version with
// both keys moves the values and records the change done; then a start without the previous key reads
// every value.
func TestKeyChangeAfterAnOlderVersionStoredTheKeyCheck(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	envUnder(t, dataDir, "shop", "s3cret", cipherOf(t, rotOldKey, nil))
	sealKeyCheck(t, dataDir, rotNewKey)
	setKeys(t, cfgPath, rotNewKey, rotOldKey)
	var err error
	out := captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) })
	if err != nil || !strings.Contains(out, "the key change is not recorded as finished") || strings.Contains(out, "no longer needed") {
		t.Fatalf("verify-key: %v\n%s", err, out)
	}

	log, err := serveStart(t, cfgPath, dataDir)
	if err != nil || !strings.Contains(log.String(), rekeyNotNeeded) {
		t.Fatalf("start: %v\n%s", err, log.String())
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
	out = captureStdout(t, func() { err = cmdVerifyKey([]string{"--config", cfgPath}) })
	if err != nil || !strings.Contains(out, "the key change is complete") {
		t.Errorf("verify-key after the start: %v\n%s", err, out)
	}
	if _, err := serveStart(t, withoutPrevious(t, cfgPath), dataDir); err != nil {
		t.Fatal(err)
	}
	envReads(t, dataDir, "shop", "s3cret", rotNewKey)
}

// The review's case 3: a pass moved the values, then failed. Neither key alone starts the service; the
// start log says why. Going back (encryption_key the old key, encryption_key_previous the new one)
// completes, and every value then opens with the old key alone.
func TestKeyChangePartialPassThenGoingBack(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "shop", "s3cret", cipherOf(t, rotOldKey, nil))
	d, err := definition.Parse([]byte(shopDef))
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	if _, err := definition.NewStore(db, rotOldKey).SaveCanonical(context.Background(), d, "first", ""); err != nil {
		t.Fatal(err)
	}
	db.Close()

	withCaddyFailing(t)
	if _, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey); err != nil {
		t.Fatal(err)
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
	envReads(t, dataDir, "shop", "s3cret", rotNewKey) // moved
	// While it ran, the service saved a value under the new key.
	envUnder(t, dataDir, "billing", "under-k2", cipherOf(t, rotNewKey, rotOldKey))

	log, err := startWith(t, cfgPath, dataDir, rotOldKey, nil)
	wantRefusal(t, err, log, errKeyChangeUnfinished, unfinishedMsg)
	if _, err := startWith(t, cfgPath, dataDir, rotNewKey, nil); !errors.Is(err, errKeyMismatch) {
		t.Errorf("the new key alone: %v; want refused (the key check is still under the old key)", err)
	}

	serveRekeySteps = realRekeySteps
	log, err = startWith(t, cfgPath, dataDir, rotOldKey, rotNewKey)
	if err != nil || !strings.Contains(log.String(), rekeyDoneMsg) {
		t.Fatalf("going back: %v\n%s", err, log.String())
	}
	wantRecord(t, dataDir, rotNewKey, rotOldKey, keyChangeDone)
	if _, err := startWith(t, cfgPath, dataDir, rotOldKey, nil); err != nil {
		t.Fatalf("the old key alone after going back: %v", err)
	}
	envReads(t, dataDir, "shop", "s3cret", rotOldKey)
	envReads(t, dataDir, "billing", "under-k2", rotOldKey)
	db = openTestDB(t, dataDir)
	defer db.Close()
	if got, err := definition.NewStore(db, rotOldKey).Current("shop"); err != nil || got == nil {
		t.Errorf("the stored version under the old key alone: %v, %v", got, err)
	}
	if !keyCheckUnder(t, dataDir, rotOldKey) {
		t.Error("the key check is not under the old key")
	}
}

// The review's case 2: K1 → K2 did not finish, a value was saved under K2; then K3 with K1 as previous
// is refused (the values under K2 would be stranded), naming which side matches. K3 with K2 as previous
// does not open the key check. Finishing K1 → K2 and then K2 → K3 keeps every value.
func TestKeyChangeSecondChangeBeforeTheFirstFinished(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "a", "under-k1", cipherOf(t, rotOldKey, nil))
	withCaddyFailing(t)
	if _, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey); err != nil {
		t.Fatal(err)
	}
	envUnder(t, dataDir, "b", "under-k2", cipherOf(t, rotNewKey, rotOldKey))
	serveRekeySteps = realRekeySteps

	log, err := startWith(t, cfgPath, dataDir, rotOtherKey, rotOldKey)
	wantRefusal(t, err, log, errKeyChangePair, wrongPairMsg)
	if !strings.Contains(log.String(), `detail="encryption_key and encryption_key_previous are not the two keys of the unfinished key change: encryption_key is neither key of the unfinished change, and encryption_key_previous is the old key of the unfinished change"`) {
		t.Errorf("the detail names the sides:\n%s", log.String())
	}
	if _, err := startWith(t, cfgPath, dataDir, rotOtherKey, rotNewKey); !errors.Is(err, errKeyMismatch) {
		t.Errorf("K3 with K2: %v; want refused", err)
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)

	if _, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey); err != nil {
		t.Fatal(err)
	}
	if _, err := startWith(t, cfgPath, dataDir, rotOtherKey, rotNewKey); err != nil {
		t.Fatal(err)
	}
	wantRecord(t, dataDir, rotNewKey, rotOtherKey, keyChangeDone)
	envReads(t, dataDir, "a", "under-k1", rotOtherKey)
	envReads(t, dataDir, "b", "under-k2", rotOtherKey)
}

// A database without a key check never lets a start without the previous key through while a change
// is unfinished: the refusal comes before the key check is stored, and a pass that stored it and then
// failed leaves the record "moving".
func TestKeyChangeMissingKeyCheck(t *testing.T) {
	t.Run("record moving, no key check", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
		before := settingsSnapshot(t, dataDir)
		log, err := startWith(t, cfgPath, dataDir, rotOtherKey, nil)
		wantRefusal(t, err, log, errKeyChangeUnfinished, unfinishedMsg)
		if settingsSnapshot(t, dataDir) != before {
			t.Error("a refused start stored a key check")
		}
	})
	t.Run("previous set, no key check, the pass fails", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		envUnder(t, dataDir, "shop", "s3cret", cipherOf(t, rotOldKey, nil))
		withCaddyFailing(t)
		if _, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey); err != nil {
			t.Fatal(err)
		}
		if !keyCheckUnder(t, dataDir, rotNewKey) {
			t.Fatal("fixture: the key check was not stored")
		}
		wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
		log, err := startWith(t, cfgPath, dataDir, rotNewKey, nil)
		wantRefusal(t, err, log, errKeyChangeUnfinished, unfinishedMsg)
	})
}

// A new database started with encryption_key_previous set: the key check is stored, the pass has
// nothing to move and completes.
func TestKeyChangeOnANewDatabase(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey)
	if err != nil || !strings.Contains(log.String(), rekeyDoneMsg+" values_rekeyed=0 values_unreadable=0 versions_resigned=0 versions_invalid=0") {
		t.Fatalf("start: %v\n%s", err, log.String())
	}
	if !keyCheckUnder(t, dataDir, rotNewKey) {
		t.Error("the key check is not under encryption_key")
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
}

// A finish that fails between its two writes leaves the change "moving" and the key check as it was.
func TestKeyChangeFailedFinishLeavesMoving(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	before := keyCheckRow(t, dataDir)
	finishKeyChangeHook = func() error { return errors.New("disk I/O error") }
	t.Cleanup(func() { finishKeyChangeHook = nil })
	log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey)
	if err != nil || len(logLines(log.String(), "ERROR")) != 1 {
		t.Fatalf("start: %v\n%s", err, log.String())
	}
	if keyCheckRow(t, dataDir) != before {
		t.Error("the key check was stored")
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
}

// The record holds fingerprints only: neither key, in any encoding.
func TestKeyChangeRecordHoldsNoKey(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	if _, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey); err != nil {
		t.Fatal(err)
	}
	raw, ok := settingsRow(t, dataDir, keyChangeSetting)
	if !ok {
		t.Fatal("no record")
	}
	want := `{"from":"` + keyFingerprint(rotOldKey) + `","to":"` + keyFingerprint(rotNewKey) + `","state":"done"}`
	if raw != want {
		t.Errorf("record %s\nwant   %s", raw, want)
	}
	for _, k := range [][]byte{rotOldKey, rotNewKey} {
		for _, enc := range []string{string(k), b64(k), hex.EncodeToString(k)} {
			if strings.Contains(raw, enc) {
				t.Errorf("the record carries a key: %s", raw)
			}
		}
	}
}

type unsetMarker struct{}

func (unsetMarker) Initialised(context.Context) (bool, error) { return false, nil }
func (unsetMarker) MarkInitialised(context.Context) error     { return nil }

// The pass's Caddy step writes a build record made with the old key again with the new one: after it,
// the record verifies under encryption_key alone and the owned build runs.
func TestRekeyCaddyRecordStep(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the service never uses a Mooring-owned build")
	}
	_, hostCfg := caddyHost(t)
	dataDir := hostCfg.DataDir
	owned := edge.OwnedCaddyPath(dataDir)
	fakeCaddy(t, owned, "v2.11.2 h1:x")
	oldPin, err := edge.NewBinPin(edge.BinPinOptions{DataDir: dataDir, Key: rotOldKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := oldPin.Init(context.Background(), unsetMarker{}); err != nil {
		t.Fatal(err)
	}
	newOnly := func() edge.BinStatus {
		p, err := edge.NewBinPin(edge.BinPinOptions{DataDir: dataDir, Key: rotNewKey})
		if err != nil {
			t.Fatal(err)
		}
		return p.Status()
	}
	if st := newOnly(); st.State != edge.BinRefused {
		t.Fatalf("fixture: the old record verifies under the new key alone: %+v", st)
	}
	cfg := &config.Config{DataDir: dataDir, EncryptionKey: b64(rotNewKey), EncryptionKeyPrevious: b64(rotOldKey)}
	log, buf := textLog()
	db := openTestDB(t, t.TempDir())
	defer db.Close()
	steps, err := serveRekeySteps(cfg, db, cipherOf(t, rotNewKey, rotOldKey), log)
	if err != nil {
		t.Fatal(err)
	}
	if err := steps.caddyRecord(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := newOnly(); st.State != edge.BinVerified || st.Using != owned {
		t.Errorf("after the step: %+v; want the owned build verified under encryption_key", st)
	}
	if !strings.Contains(buf.String(), "wrote it again with encryption_key") {
		t.Errorf("the record's rewrite is logged:\n%s", buf.String())
	}
}

// As root the Caddy step writes nothing: with a record there it fails (the change stays unfinished),
// without one there is nothing to do.
func TestRekeyCaddyRecordStepAsRoot(t *testing.T) {
	orig := processIsRoot
	processIsRoot = func() bool { return true }
	t.Cleanup(func() { processIsRoot = orig })
	dataDir := t.TempDir()
	cfg := &config.Config{DataDir: dataDir, EncryptionKey: b64(rotNewKey), EncryptionKeyPrevious: b64(rotOldKey)}
	log, _ := textLog()
	db := openTestDB(t, t.TempDir())
	defer db.Close()
	steps, err := serveRekeySteps(cfg, db, cipherOf(t, rotNewKey, rotOldKey), log)
	if err != nil {
		t.Fatal(err)
	}
	if err := steps.caddyRecord(context.Background()); err != nil {
		t.Errorf("no record: %v; want nothing to do", err)
	}
	sums := edge.CaddySumsPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(sums), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sums, []byte("a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = steps.caddyRecord(context.Background())
	if !errors.Is(err, errCaddyRecordAsRoot) || err.Error() != "the Caddy build record can't be signed again while the service runs as root; start it as its service user" {
		t.Errorf("with a record: %v", err)
	}
	if b, _ := os.ReadFile(sums); string(b) != "a record" {
		t.Error("the record was written")
	}
}

const shopDef = `apiVersion: mooring/v1
kind: App
metadata:
  slug: shop
spec:
  compose:
    source: generated
    services:
      web:
        image: ghcr.io/acme/web:1.2
        ports:
          - internal: 8080
`

// The pass with the real steps, on a database written under the old key: afterwards encryption_key
// alone reads the values, verifies the stored mooring.yaml version and opens the key check.
func TestServeKeyStartRealPass(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	sealKeyCheck(t, dataDir, rotOldKey)
	envUnder(t, dataDir, "shop", "postgres://db.example.com/shop", cipherOf(t, rotOldKey, nil))
	d, err := definition.Parse([]byte(shopDef))
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	if _, err := definition.NewStore(db, rotOldKey).SaveCanonical(context.Background(), d, "first", ""); err != nil {
		t.Fatal(err)
	}
	db.Close()

	log, err := startWith(t, cfgPath, dataDir, rotNewKey, rotOldKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), rekeyDoneMsg+" values_rekeyed=") || !strings.Contains(log.String(), "versions_resigned=1") {
		t.Errorf("want the counts line:\n%s", log.String())
	}
	if !keyCheckUnder(t, dataDir, rotNewKey) {
		t.Error("the key check is not under encryption_key")
	}
	wantRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
	envReads(t, dataDir, "shop", "postgres://db.example.com/shop", rotNewKey)
	db = openTestDB(t, dataDir)
	defer db.Close()
	if got, err := definition.NewStore(db, rotNewKey).Current("shop"); err != nil || got == nil {
		t.Errorf("the stored version under encryption_key alone: %v, %v", got, err)
	}
}
