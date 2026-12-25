package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// Review round 1 of the key change after a leak, the settings side: the Restart check refuses an
// encryption_key declared leaked as serve does; a key declared leaked only on the database (the record or
// the list, the flag removed) is treated as declared leaked by every settings reader; the alert, the
// reload, history and verify say "declared leaked" where that is the reason.

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// leakList stores keys as the database's keys declared leaked.
func leakList(t *testing.T, dataDir string, keys ...[]byte) {
	t.Helper()
	l := leakedKeys{}
	for _, k := range keys {
		l[keyFingerprint(k)] = true
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(upsertSetting, leakedKeysSetting, l.encode()); err != nil {
		t.Fatal(err)
	}
}

// --- the Restart check refuses an encryption_key declared leaked ---

func TestRestartRefusesLeakedEncryptionKey(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, cfgPath, dataDir string)
		hint  string // the database is under encryption_key_previous after a completed change: leakedKeyBackHint
	}{
		{"back to the leaked key, listed and in the record", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			leakRecord(t, dataDir, true, true)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
		}, leakedKeyBackHint},
		{"back to the leaked key, in the record only", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			leakRecord(t, dataDir, true, true)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
		}, leakedKeyBackHint},
		{"a key listed by an earlier change", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOtherKey)
			putRecord(t, dataDir, rotNewKey, rotOtherKey, keyChangeDone)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotOtherKey)
		}, leakedKeyBackHint},
		{"the same key twice with the flag", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotOldKey)
			leakFlag(t, cfgPath)
		}, leakedKeyHint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliSettingsHost(t)
			tc.setup(t, cfgPath, dataDir)
			before := settingsSnapshot(t, dataDir)
			r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
			_, err := r.Restart(context.Background(), "owner")
			if err == nil || !strings.Contains(err.Error(), "encryption_key is a key declared leaked") || !strings.Contains(err.Error(), "would not start") ||
				!strings.Contains(err.Error(), tc.hint) {
				t.Fatalf("err %v", err)
			}
			srvWaitCancels(t, n, 0)
			if after := settingsSnapshot(t, dataDir); after != before {
				t.Error("the check wrote to the settings table")
			}
		})
	}
	t.Run("the new key", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		sealKeyCheck(t, dataDir, rotNewKey)
		leakRecord(t, dataDir, true, true)
		leakList(t, dataDir, rotOldKey)
		setKeys(t, cfgPath, rotNewKey, nil)
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		if _, err := r.Restart(context.Background(), "owner"); err != nil {
			t.Fatalf("encryption_key is not declared leaked: %v", err)
		}
		srvWaitCancels(t, n, 1)
	})
}

// serveRefusalOf runs serve's key start on cfgPath and dataDir's database and returns its refusal as
// the Restart check and config edit put it: the ERROR line's detail and hint.
func serveRefusalOf(t *testing.T, cfgPath, dataDir string) string {
	t.Helper()
	file, _, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	db := openTestDB(t, dataDir)
	defer db.Close()
	log, buf := textLog()
	if _, err := serveKeyStart(context.Background(), file, db, log); err == nil {
		t.Fatalf("serve started:\n%s", buf.String())
	}
	errs := logLines(buf.String(), "ERROR")
	if len(errs) != 1 {
		t.Fatalf("want one ERROR line:\n%s", buf.String())
	}
	attr := func(name string) string {
		m := regexp.MustCompile(` ` + name + `=("(?:[^"\\]|\\.)*")`).FindStringSubmatch(errs[0])
		if m == nil {
			t.Fatalf("no %s in %s", name, errs[0])
		}
		v, err := strconv.Unquote(m[1])
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	return keyStartRefusal(errors.New(attr("detail")), attr("hint")).Error()
}

// The Restart check and config edit refuse the keys serve refuses, in serve's order and with its reason
// and hint (startKeyRefusal).
func TestKeyChecksGiveServesAnswer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, cfgPath, dataDir string)
		want  string // in the answer
	}{
		{"the leaked key alone during an unfinished change after a leak", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			leakRecord(t, dataDir, true, false)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, nil)
		}, keyChangeLeakHint},
		{"the back-out during an unfinished change after a leak", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			leakRecord(t, dataDir, true, false)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
		}, keyChangeLeakHint},
		{"the back-out after a change after a leak", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			leakRecord(t, dataDir, true, true)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
		}, leakedKeyBackHint},
		{"a listed key without encryption_key_previous", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, nil)
		}, leakedKeyHint},
		{"the same key twice with the flag", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotOldKey)
			leakFlag(t, cfgPath)
		}, leakedKeyHint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliSettingsHost(t)
			tc.setup(t, cfgPath, dataDir)
			r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
			_, restartErr := r.Restart(context.Background(), "owner")
			srvWaitCancels(t, n, 0)
			file, _, err := loadFileAndRaw(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			edit := readSettingsReadOnly(context.Background(), file).KeyRefused
			want := serveRefusalOf(t, cfgPath, dataDir)
			if !strings.Contains(want, tc.want) || strings.Contains(want, "other way round") {
				t.Fatalf("serve's refusal %q; want its hint %q", want, tc.want)
			}
			if restartErr == nil || restartErr.Error() != want {
				t.Errorf("Restart: %v\nserve:   %s", restartErr, want)
			}
			if edit == nil || edit.Error() != want {
				t.Errorf("config edit: %v\nserve:       %s", edit, want)
			}
		})
	}
}

// --- a key declared leaked on the database only (the flag not set) ---

// leakDBOnly declares K1 leaked on dataDir's database without the flag: in the record of a completed
// change K1 → K2 (record), or in the list with a record of a routine change (list).
func leakDBOnly(t *testing.T, dataDir, how string) {
	t.Helper()
	switch how {
	case "record":
		leakRecord(t, dataDir, true, true)
	case "list":
		leakRecord(t, dataDir, false, true)
		leakList(t, dataDir, rotOldKey)
	default:
		t.Fatalf("fixture: %q", how)
	}
}

// The Restart check reads the record and the list: a version signed with K1 is not used after the
// restart, with the flag removed.
func TestServeRestartLeakDeclaredOnTheDatabase(t *testing.T) {
	for _, how := range []string{"record", "list"} {
		t.Run(how+", config.yaml alone starts", func(t *testing.T) {
			cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
			leakDBOnly(t, dataDir, how)
			r, n, log, _ := srvRestarter(t, cfgPath, dataDir)
			if _, err := r.Restart(context.Background(), "owner"); err != nil {
				t.Fatalf("the service starts on config.yaml and the defaults alone: %v", err)
			}
			srvWaitCancels(t, n, 1)
			if info := logLines(log.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], "declared leaked") || !strings.Contains(info[0], "restore 1 --unverified --yes") {
				t.Errorf("the line says the settings won't apply:\n%s", log.String())
			}
		})
		t.Run(how+", config.yaml alone refused", func(t *testing.T) {
			cfgPath, dataDir := cliSettingsHost(t)
			sealKeyCheck(t, dataDir, rotOldKey)
			srvNoACME(t, cfgPath)
			cliSettingsAppend(t, dataDir, rotOldKey, srvACMEDoc)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			leakDBOnly(t, dataDir, how)
			r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
			_, err := r.Restart(context.Background(), "owner")
			if err == nil || !strings.Contains(err.Error(), "declared leaked") || !strings.Contains(err.Error(), "edge.acme_email") {
				t.Fatalf("err %v", err)
			}
			srvWaitCancels(t, n, 0)
		})
	}
}

// history, show, verify and the writers treat a version signed with K1 as signed with a key declared
// leaked when only the database says K1 is.
func TestSettingsCLILeakDeclaredOnTheDatabase(t *testing.T) {
	for _, how := range []string{"record", "list"} {
		t.Run(how, func(t *testing.T) {
			cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
			leakDBOnly(t, dataDir, how)

			out, errOut, code := cliSettingsRun(t, "history", "--config", cfgPath)
			if code != 0 || !regexp.MustCompile(`(?m)^1 .* LEAKED KEY `).MatchString(out) || !strings.Contains(out, "signed with a key declared leaked") ||
				!strings.Contains(out, "restore ID --unverified --yes") {
				t.Errorf("history: exit %d\n%s%s", code, out, errOut)
			}
			out, errOut, code = cliSettingsRun(t, "show", "1", "--config", cfgPath)
			if code != 0 || !strings.Contains(out, "verifies under: encryption_key_previous (declared leaked)") || !strings.Contains(out, "restore 1 --unverified --yes") {
				t.Errorf("show: exit %d\n%s%s", code, out, errOut)
			}
			out, _, code = cliSettingsRun(t, "verify", "--config", cfgPath)
			if code != 1 || !regexp.MustCompile(`(?m)^version 1 .*  signed with a key declared leaked$`).MatchString(out) || strings.Contains(out, "FAILS") {
				t.Errorf("verify: exit %d\n%s", code, out)
			}
			if _, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "1m", "--config", cfgPath); code != 1 || !strings.Contains(errOut, "declared leaked") {
				t.Errorf("set: exit %d\n%s", code, errOut)
			}
			if n := len(cliSettingsVersions(t, dataDir, rotNewKey)); n != 1 {
				t.Errorf("a refused set stored a version: %d", n)
			}
		})
	}
}

// verify and history name each failing older version by why it fails, and say how one is taken
// (restore ID --unverified --yes, refused while the key change is unfinished).
func TestSettingsVerifyOlderVersionsWording(t *testing.T) {
	setup := func(t *testing.T, done bool) string {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")          // version 1, under K1
		cliSettingsAppend(t, dataDir, rotNewKey, "monitor:\n  poll_interval: 50s\n") // version 2, changed below
		cliSettingsTamper(t, dataDir, 2)
		cliSettingsAppend(t, dataDir, rotNewKey, "monitor:\n  poll_interval: 55s\n") // version 3, ok
		leakFlag(t, cfgPath)
		leakRecord(t, dataDir, true, done)
		return cfgPath
	}
	cfgPath := setup(t, true)
	out, _, code := cliSettingsRun(t, "verify", "--config", cfgPath)
	for _, want := range []string{
		"the newest version (3) is ok",
		"1 older version(s) are signed with a key declared leaked (encryption_key_previous): a plain restore refuses them; review one with sudo mooring settings show ID, then accept it with sudo mooring settings restore ID --unverified --yes",
		"1 older version(s) fail their integrity check: a plain restore refuses them; review one with sudo mooring settings show ID, then accept it with sudo mooring settings restore ID --unverified --yes",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("verify lacks %q:\n%s", want, out)
		}
	}
	if code != 0 || strings.Contains(out, "can't be restored") || !regexp.MustCompile(`(?m)^version 1 .*  signed with a key declared leaked$`).MatchString(out) ||
		!regexp.MustCompile(`(?m)^version 2 .*  FAILS its integrity check$`).MatchString(out) {
		t.Errorf("verify: exit %d\n%s", code, out)
	}
	out, _, _ = cliSettingsRun(t, "history", "--config", cfgPath)
	for _, re := range []string{`(?m)^1 .* LEAKED KEY `, `(?m)^2 .* FAILS `, `(?m)^3 .* ok `} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("history lacks %s:\n%s", re, out)
		}
	}

	cfgPath = setup(t, false)
	out, _, _ = cliSettingsRun(t, "verify", "--config", cfgPath)
	if !strings.Contains(out, "older version(s) are signed with a key declared leaked (encryption_key_previous): a plain restore refuses them; sudo mooring settings restore is refused until the key change is complete") {
		t.Errorf("verify during an unfinished key change:\n%s", out)
	}
}

// --- serve's start ---

// After a failed pass (the record is unfinished) every settings restore is refused, so the start's hint
// puts config.yaml first.
func TestServeSettingsLeakedHintUnfinished(t *testing.T) {
	hint := func(t *testing.T, log string) string {
		t.Helper()
		errs := logLines(log, "ERROR")
		if len(errs) != 1 {
			t.Fatalf("want one ERROR line:\n%s", log)
		}
		_, h, _ := strings.Cut(errs[0], " hint=")
		return h
	}
	t.Run("config.yaml alone starts", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakFlag(t, cfgPath)
		leakRecord(t, dataDir, true, false)
		_, log, err := leakStartSettings(t, cfgPath, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		if h := hint(t, log.String()); !strings.HasPrefix(h, `"set the keys in config.yaml, then: `) || !strings.Contains(h, "refused until the key change is complete") {
			t.Errorf("hint %s", h)
		}
	})
	t.Run("config.yaml alone refused", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		srvNoACME(t, cfgPath)
		cliSettingsAppend(t, dataDir, rotOldKey, srvACMEDoc)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		leakFlag(t, cfgPath)
		leakRecord(t, dataDir, true, false)
		_, log, err := leakStartSettings(t, cfgPath, dataDir)
		srvExit(t, err, log, config.ExitInvalid, settingsLeakedRefusedMsg)
		if h := hint(t, log.String()); !strings.HasPrefix(h, `"set the keys in config.yaml, then: `) {
			t.Errorf("hint %s", h)
		}
	})
	t.Run("the change is complete", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakFlag(t, cfgPath)
		leakRecord(t, dataDir, true, true)
		_, log, _ := leakStartSettings(t, cfgPath, dataDir)
		if h := hint(t, log.String()); !strings.HasPrefix(h, `"review them with sudo mooring settings show 1`) {
			t.Errorf("hint %s", h)
		}
	})
}

// openSettingsAlerts is the open settings_tampered alerts of dataDir's database by dedupe key, and the
// summary of each key's newest firing row.
func openSettingsAlerts(t *testing.T, dataDir string) (open map[string]string, summaries map[string]string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	open, err := alertstore.New(db, cipherOf(t, rotNewKey, nil)).OpenInfraAlerts(context.Background(), settingsstore.AlertTampered)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT dedupe_key, summary FROM alert_outbox WHERE kind = ? AND transition = 'firing' ORDER BY id`, settingsstore.AlertTampered)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	summaries = map[string]string{}
	for rows.Next() {
		var k, s string
		if err := rows.Scan(&k, &s); err != nil {
			t.Fatal(err)
		}
		summaries[k] = s
	}
	return open, summaries
}

// The leak alert is sent although an alert about a version that failed its check is open (that one is
// closed: one alert says what is wrong now), and a start on settings that verify resolves either.
func TestServeSettingsLeakAlertWhileTamperedOpen(t *testing.T) {
	cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
	// An earlier start found the newest version failing its check (encryption_key_previous was not set).
	db := openTestDB(t, dataDir)
	raiseSettingsTampered(infraAlertsOf(alertstore.New(db, cipherOf(t, rotNewKey, nil))), &settingsstore.Version{ID: 1}, discardLog())
	db.Close()
	srvMarkSent(t, dataDir)

	leakFlag(t, cfgPath)
	if _, log, err := leakStartSettings(t, cfgPath, dataDir); err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	open, sums := openSettingsAlerts(t, dataDir)
	if _, ok := open[settingsLeakedKey]; !ok || !strings.Contains(sums[settingsLeakedKey], "declared leaked") || !strings.Contains(sums[settingsLeakedKey], "restore 1 --unverified --yes") {
		t.Errorf("the leak alert was not sent: open %v, summaries %q", open, sums)
	}
	if _, ok := open[settingsTamperedKey]; ok {
		t.Errorf("the alert about a failed check is still open: %v", open)
	}

	// The operator accepts the version; the next start resolves the alert.
	cliSettingsAppend(t, dataDir, rotNewKey, "monitor:\n  poll_interval: 45s\n")
	if _, log, err := leakStartSettings(t, cfgPath, dataDir); err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	if open, _ := openSettingsAlerts(t, dataDir); len(open) != 0 {
		t.Errorf("open after a start on settings that verify: %v", open)
	}
}

// The resolve closes both kinds when both are open.
func TestResolveSettingsTamperedClosesEither(t *testing.T) {
	cfgPath, dataDir := leakHost(t)
	_ = cfgPath
	db := openTestDB(t, dataDir)
	alerts := infraAlertsOf(alertstore.New(db, cipherOf(t, rotNewKey, nil)))
	v := &settingsstore.Version{ID: 4}
	for _, o := range []alert.Outbox{settingsTamperedAlert(v), settingsLeakedAlert(v, false)} {
		if _, err := fireInfraOnce(alerts, o); err != nil {
			t.Fatal(err)
		}
	}
	resolveSettingsTampered(alerts, discardLog())
	db.Close()
	if open, _ := openSettingsAlerts(t, dataDir); len(open) != 0 {
		t.Errorf("still open: %v", open)
	}
}

// --- the SIGHUP reload ---

// A reload that finds the newest version signed with a key declared leaked (by the flag, or by the
// database alone) logs that, with how to accept it, and raises the leak alert; without a leak hook it
// raises the integrity alert.
func TestServeReloadLeakedSettings(t *testing.T) {
	for _, how := range []string{"flag", "record"} {
		t.Run(how, func(t *testing.T) {
			cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
			leakRecord(t, dataDir, true, true)
			if how == "flag" {
				leakFlag(t, cfgPath)
			}
			db := openTestDB(t, dataDir)
			defer db.Close()
			st, err := settingsstore.New(db, rotNewKey, nil) // as serve built it: the previous key declared leaked
			if err != nil {
				t.Fatal(err)
			}
			for _, hooked := range []bool{true, false} {
				log, buf := textLog()
				var leaked, tampered []int64
				r := configReload{path: cfgPath, live: &serveLive{log: log}, log: log,
					load: func(c context.Context, path string) (*config.Config, settingsState, error) {
						cfg, _, s, _, err := loadEffectiveWith(c, path, st)
						return cfg, s, err
					},
					rejected: func(context.Context) {},
					tampered: func(v *settingsstore.Version) { tampered = append(tampered, v.ID) },
					apply:    func(*config.Config) { t.Error("a reload on settings signed with a leaked key applied") },
				}
				if hooked {
					r.leaked = func(v *settingsstore.Version, unfinished bool) {
						if unfinished {
							t.Error("a completed key change reloaded as unfinished")
						}
						leaked = append(leaked, v.ID)
					}
				}
				reloadConfig(context.Background(), r)
				errs := logLines(buf.String(), "ERROR")
				if len(errs) != 1 || !strings.Contains(errs[0], `msg="`+settingsReloadLeakedMsg+`"`) || !strings.Contains(errs[0], "version=1") ||
					!strings.Contains(errs[0], "restore 1 --unverified --yes") {
					t.Errorf("hooked %v: want one leak ERROR line:\n%s", hooked, buf.String())
				}
				switch {
				case hooked && (len(leaked) != 1 || leaked[0] != 1 || len(tampered) != 0):
					t.Errorf("hooked: leak alerts %v, integrity alerts %v", leaked, tampered)
				case !hooked && (len(tampered) != 1 || tampered[0] != 1):
					t.Errorf("not hooked: integrity alerts %v", tampered)
				}
			}
		})
	}
	t.Run("the key change is unfinished", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakFlag(t, cfgPath)
		leakRecord(t, dataDir, true, false)
		db := openTestDB(t, dataDir)
		defer db.Close()
		st, err := settingsstore.New(db, rotNewKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, s, _, _ := loadEffectiveWith(context.Background(), cfgPath, st)
		if !s.Leaked || !s.Unfinished || !strings.HasPrefix(settingsLeakedHint(1, s.Unfinished), "set the keys in config.yaml, then: ") {
			t.Errorf("state %+v", s)
		}
		// The reload's leak hook gets the unfinished change, so its alert says restore is refused for now.
		var got []bool
		log, _ := textLog()
		reloadConfig(context.Background(), configReload{path: cfgPath, live: &serveLive{log: log}, log: log,
			load: func(c context.Context, path string) (*config.Config, settingsState, error) {
				cfg, _, s, _, err := loadEffectiveWith(c, path, st)
				return cfg, s, err
			},
			rejected: func(context.Context) {},
			tampered: func(*settingsstore.Version) { t.Error("integrity alert for a version signed with a leaked key") },
			leaked:   func(_ *settingsstore.Version, unfinished bool) { got = append(got, unfinished) },
			apply:    func(*config.Config) { t.Error("applied") },
		})
		if len(got) != 1 || !got[0] {
			t.Errorf("leak hook calls (unfinished): %v", got)
		}
	})
	t.Run("not declared leaked", func(t *testing.T) {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		srvTamper(t, dataDir)
		db := openTestDB(t, dataDir)
		defer db.Close()
		st, err := settingsstore.New(db, rotNewKey, rotOldKey)
		if err != nil {
			t.Fatal(err)
		}
		_, _, s, _, _ := loadEffectiveWith(context.Background(), cfgPath, st)
		if !s.Tampered || s.Leaked {
			t.Errorf("a version changed in the database is not one signed with a leaked key: %+v", s)
		}
	})
}

// The Settings page's SignedByLeaked (serveSettings.signedByLeaked) is true for a version signed with
// the leaked encryption_key_previous and false for one changed in the database.
func TestServeSettingsSignedByLeaked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		leak  bool
		want1 bool
	}{{"declared leaked", true, true}, {"changed in the database", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
			if tc.leak {
				leakFlag(t, cfgPath)
			} else {
				cliSettingsTamper(t, dataDir, 1)
			}
			file, raw, err := loadFileAndRaw(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			db := openTestDB(t, dataDir)
			defer db.Close()
			s, err := startServeSettings(context.Background(), cfgPath, raw, file, db, nil, discardLog())
			if err != nil {
				t.Fatal(err)
			}
			got, unfinished, err := s.signedByLeaked(context.Background(), 1)
			if err != nil || got != tc.want1 || unfinished {
				t.Errorf("signedByLeaked(1) = %v, %v, %v; want %v, false", got, unfinished, err, tc.want1)
			}
		})
	}
}
