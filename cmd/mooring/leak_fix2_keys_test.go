package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// fix2ServeAnswer runs serve's key start on cfgPath and dataDir's database. When it refuses, answer is the
// refusal as the checks give it (keyStartRefusal of its ERROR line's detail and hint); "" when it started.
func fix2ServeAnswer(t *testing.T, cfgPath, dataDir string) (answer, log string, err error) {
	t.Helper()
	buf, err := serveStart(t, cfgPath, dataDir)
	if err == nil {
		return "", buf.String(), nil
	}
	errs := logLines(buf.String(), "ERROR")
	if len(errs) != 1 {
		t.Fatalf("want one ERROR line, err %v:\n%s", err, buf.String())
	}
	attr := func(name string) string {
		m := regexp.MustCompile(` ` + name + `=("(?:[^"\\]|\\.)*")`).FindStringSubmatch(errs[0])
		if m == nil {
			t.Fatalf("no %s in %s", name, errs[0])
		}
		v, uerr := strconv.Unquote(m[1])
		if uerr != nil {
			t.Fatal(uerr)
		}
		return v
	}
	return keyStartRefusal(errors.New(attr("detail")), attr("hint")).Error(), buf.String(), err
}

// fix2CheckJSON runs `config check --json` on cfgPath and returns its exit status and first problem.
func fix2CheckJSON(t *testing.T, cfgPath string) (code int, msg, hint string) {
	t.Helper()
	code, out, _ := docCheck(t, "--json", "--config", cfgPath)
	if code == 0 {
		return code, "", ""
	}
	var d struct {
		Problems []struct {
			Msg  string `json:"msg"`
			Hint string `json:"hint"`
		} `json:"problems"`
	}
	if err := json.Unmarshal([]byte(out), &d); err != nil || len(d.Problems) != 1 {
		t.Fatalf("--json: exit %d, stdout %q", code, out)
	}
	return code, d.Problems[0].Msg, d.Problems[0].Hint
}

// fix2KeyAnswers is what every check that gives serve's answer about the keys says on cfgPath and dataDir's
// database, before serve runs: verify-key, config edit (readSettingsReadOnly), the Restart check
// (restartKeyCheck; skipped without a database, where the service can't be running) and config check.
type fix2KeyAnswers struct {
	verifyKey   error
	edit        error
	restart     error
	restartRan  bool
	check       int // config check's exit status
	checkErr    string
	checkJSON   string // the problem's msg and hint, put back together as keyStartRefusal puts them
	checkQuiet  string // --quiet's output
	checkQuietC int
}

func fix2Answers(t *testing.T, cfgPath, dataDir string) fix2KeyAnswers {
	t.Helper()
	var a fix2KeyAnswers
	file, _, err := loadFileAndRaw(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	a.check, _, a.checkErr = docCheck(t, "--config", cfgPath)
	if code, msg, hint := fix2CheckJSON(t, cfgPath); code != 0 {
		a.checkJSON = msg + ". To fix: " + hint
	}
	var qo, qe string
	a.checkQuietC, qo, qe = docCheck(t, "--quiet", "--config", cfgPath)
	a.checkQuiet = qo + qe
	a.edit = readSettingsReadOnly(context.Background(), file).KeyRefused
	if _, err := os.Stat(filepath.Join(dataDir, "mooring.db")); err == nil {
		cur, prev, err := configKeys(file)
		if err != nil {
			t.Fatal(err)
		}
		db := openTestDB(t, dataDir)
		_, a.restart = restartKeyCheck(context.Background(), file, db, cur, prev)
		db.Close()
		a.restartRan = true
	}
	// verify-key opens the database with store.Open (it creates one that is missing): after the read-only checks.
	_, a.verifyKey = verifyKey(t, cfgPath)
	return a
}

// Keys swapped under encryption_key_previous_leaked (owner decision 1, round 2): serve, verify-key, config
// edit, the Restart check and config check refuse exactly the same states, with serve's reason and hint,
// and serve's refusal writes nothing. Round 3: keys that look swapped are not refused when a stored value
// opens only with encryption_key_previous (it is the database's old key); a flag left set without
// encryption_key_previous refuses nothing. Round 4: going back from an unfinished change with the flag is
// refused whatever values exist (errKeysBackOutLeaked, keysBackOutHint). Round 5: so is going back from the
// last, completed change with it (errKeysDoneBackLeaked, keysDoneBackHint).
func TestKeysSwappedChecksAgree(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, cfgPath, dataDir string)
		why   error // serve's refusal (exit 78); nil: it starts
	}{
		{"the leaked key left in encryption_key, the new key as encryption_key_previous", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysSwapped},
		{"swapped, every value under encryption_key", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			envUnder(t, dataDir, "shop", "under-k1", cipherOf(t, rotOldKey, nil))
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysSwapped},
		{"swapped after an earlier routine change to the leaked key", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			putRecord(t, dataDir, rotOtherKey, rotOldKey, keyChangeDone)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysSwapped},
		{"a key from two changes back declared at a start", func(t *testing.T, cfgPath, dataDir string) {
			// K1 -> K3 -> K2: nothing is left under K1, so the start can't declare it (owner decision).
			sealKeyCheck(t, dataDir, rotNewKey)
			putRecord(t, dataDir, rotOtherKey, rotNewKey, keyChangeDone)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysSwapped},
		{"a key from two changes back, values under encryption_key and under neither key", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			envUnder(t, dataDir, "shop", "under-k2", cipherOf(t, rotNewKey, nil))
			envUnder(t, dataDir, "blog", "under-k3", cipherOf(t, rotOtherKey, nil))
			putRecord(t, dataDir, rotOtherKey, rotNewKey, keyChangeDone)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysSwapped},
		{"going back from an unfinished routine change, nothing under its new key", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			envUnder(t, dataDir, "shop", "under-k1", cipherOf(t, rotOldKey, nil))
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysBackOutLeaked},
		{"a change made outside the record, after a leak of its old key", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			envUnder(t, dataDir, "shop", "under-k1", cipherOf(t, rotOldKey, nil))
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"going back from an unfinished routine change, a value under its new key", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			envUnder(t, dataDir, "shop", "under-k2", cipherOf(t, rotNewKey, nil))
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysBackOutLeaked},
		{"a completed change's keys swapped, its key check still under the old key", func(t *testing.T, cfgPath, dataDir string) {
			// Not an unfinished change: not the back-out's refusal, but the one of the last, completed change
			// (round 5), whatever the key check is under.
			sealKeyCheck(t, dataDir, rotOldKey)
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysDoneBackLeaked},
		{"the flag left set after a change after a leak, without encryption_key_previous", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			leakRecord(t, dataDir, true, true)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotNewKey, nil)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		// The same from K2 to K3: K1 is the all-zero key, whose fingerprint is that of no key (HMAC pads a
		// key with zeros), so the case above can't tell a check of "no previous key" from the record's.
		{"the flag left set after a change after a leak, from K2, without encryption_key_previous", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOtherKey)
			db := openTestDB(t, dataDir)
			if err := writeKeyChange(db, newKeyChange(rotNewKey, rotOtherKey, true, true)); err != nil {
				t.Fatal(err)
			}
			db.Close()
			leakList(t, dataDir, rotNewKey)
			setKeys(t, cfgPath, rotOtherKey, nil)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"the flag set without encryption_key_previous, no record", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"the first start of a change after a leak", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"declared late, after a completed routine change of the same keys", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeDone)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"declared late, during a routine change whose key check is under encryption_key", func(t *testing.T, cfgPath, dataDir string) {
			// A database that had no key check when the change started: serve stored it under encryption_key.
			sealKeyCheck(t, dataDir, rotNewKey)
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"a change after a leak under way", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			leakRecord(t, dataDir, true, false)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"a change after a leak done", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			leakRecord(t, dataDir, true, true)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"encryption_key_previous already listed", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"a database without a key check", func(t *testing.T, cfgPath, dataDir string) {
			docEmptyDB(t, dataDir)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"no database", func(t *testing.T, cfgPath, _ string) {
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
		{"swapped without the flag: a routine change back", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
		}, nil},
		{"going back from an unfinished routine change without the flag", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			envUnder(t, dataDir, "shop", "under-k2", cipherOf(t, rotNewKey, nil))
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
		}, nil},
		{"going back from an unfinished routine change to a key already declared leaked, the flag set", func(t *testing.T, cfgPath, dataDir string) {
			// The flag declares nothing new: going back is the way out (encryption_key may not be a listed key).
			sealKeyCheck(t, dataDir, rotOldKey)
			envUnder(t, dataDir, "shop", "under-k2", cipherOf(t, rotNewKey, nil))
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
			leakList(t, dataDir, rotNewKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			tc.setup(t, cfgPath, dataDir)
			a := fix2Answers(t, cfgPath, dataDir)
			var before string
			if _, err := os.Stat(filepath.Join(dataDir, "mooring.db")); err == nil {
				before = keyGapDump(t, dataDir)
			}
			answer, log, serr := fix2ServeAnswer(t, cfgPath, dataDir)
			if tc.why == nil {
				if serr != nil {
					t.Fatalf("serve refused: %v\n%s", serr, log)
				}
				if a.verifyKey != nil || a.edit != nil || a.restart != nil || a.check != 0 || a.checkQuietC != 0 {
					t.Errorf("serve starts; verify-key %v, config edit %v, Restart %v, config check exit %d %s", a.verifyKey, a.edit, a.restart, a.check, a.checkErr)
				}
				return
			}
			why, msg, hint := tc.why, keysSwappedStartMsg, keysSwappedHint
			switch why {
			case errKeysBackOutLeaked:
				msg, hint = keysBackOutStartMsg, keysBackOutHint
			case errKeysDoneBackLeaked:
				msg, hint = keysDoneBackStartMsg, keysDoneBackHint
			}
			var ee *exitError
			if !errors.Is(serr, why) || !errors.As(serr, &ee) || ee.code != config.ExitInvalid {
				t.Fatalf("serve: %v; want the refusal %v (exit 78)\n%s", serr, why, log)
			}
			if !strings.Contains(log, `msg="`+msg+`"`) || !strings.Contains(log, `hint="`+hint+`"`) {
				t.Errorf("serve's ERROR line:\n%s", log)
			}
			if after := keyGapDump(t, dataDir); after != before {
				t.Errorf("the refused start wrote:\nbefore %s\nafter  %s", before, after)
			}
			if !errors.Is(a.verifyKey, why) || !strings.HasSuffix(a.verifyKey.Error(), ": "+hint) {
				t.Errorf("verify-key: %v", a.verifyKey)
			}
			if a.edit == nil || a.edit.Error() != answer {
				t.Errorf("config edit: %v\nserve:       %s", a.edit, answer)
			}
			if !a.restartRan || a.restart == nil || a.restart.Error() != answer {
				t.Errorf("Restart: %v\nserve:   %s", a.restart, answer)
			}
			if a.check != config.ExitInvalid || !strings.Contains(a.checkErr, answer+"\n") || a.checkJSON != answer {
				t.Errorf("config check: exit %d\n%s\njson %q\nserve: %s", a.check, a.checkErr, a.checkJSON, answer)
			}
			if a.checkQuietC != config.ExitInvalid || a.checkQuiet != "" {
				t.Errorf("config check --quiet: exit %d, %q", a.checkQuietC, a.checkQuiet)
			}
		})
	}
}

// The reviewer's probe P4: keys swapped by mistake with the flag on a database under the leaked key are
// refused before anything is written: no record, no list, the key check as it was.
func TestProbeSwappedKeysWithFlag(t *testing.T) {
	f := newLeakFixture(t) // under K1
	setKeys(t, f.cfgPath, rotOldKey, rotNewKey)
	setLeakFlag(t, f.cfgPath, true)
	check := keyCheckRow(t, f.dataDir)
	if out, err := verifyKey(t, f.cfgPath); !errors.Is(err, errKeysSwapped) || out != "" {
		t.Errorf("verify-key %q, %v; want the refusal", out, err)
	}
	log, err := serveStart(t, f.cfgPath, f.dataDir)
	var ee *exitError
	if !errors.Is(err, errKeysSwapped) || !errors.As(err, &ee) || ee.code != config.ExitInvalid {
		t.Fatalf("start: %v\n%s", err, log.String())
	}
	if _, ok := settingsRow(t, f.dataDir, leakedKeysSetting); ok {
		t.Error("the refused start listed a key")
	}
	if _, ok := settingsRow(t, f.dataDir, keyChangeSetting); ok {
		t.Error("the refused start recorded a change")
	}
	if keyCheckRow(t, f.dataDir) != check {
		t.Error("the refused start changed the key check")
	}
	// The hint, followed: the key in encryption_key to encryption_key_previous, a new key in encryption_key.
	if log, err := startWith(t, f.cfgPath, f.dataDir, rotNewKey, rotOldKey); err != nil || !strings.Contains(log.String(), leakDoneMsg) {
		t.Errorf("after the hint: %v\n%s", err, log.String())
	}
}

// `config check` refuses the keys serve's key start refuses, in serve's order, with exit 78 and serve's
// reason and hint (text, --json, --quiet).
func TestConfigCheckChecksTheKeys(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, cfgPath, dataDir string)
		why   error
	}{
		{"neither key opens the key check, no encryption_key_previous", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOtherKey, nil)
		}, errKeyMismatch},
		{"neither key opens the key check", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOtherKey, rotNewKey)
		}, errKeyMismatch},
		{"an unfinished change with other keys", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
			setKeys(t, cfgPath, rotOtherKey, rotOldKey)
		}, errKeyChangePair},
		{"an unfinished change without encryption_key_previous", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			putRecord(t, dataDir, rotOldKey, rotNewKey, keyChangeMoving)
			setKeys(t, cfgPath, rotOldKey, nil)
		}, errKeyChangeUnfinished},
		{"a listed encryption_key", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			leakList(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, nil)
		}, errLeakedKeyCurrent},
		{"keys swapped", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			setLeakFlag(t, cfgPath, true)
		}, errKeysSwapped},
		{"a corrupt list of keys declared leaked", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			fix2PutRawList(t, dataDir, `null`)
		}, errLeakedKeysCorrupt},
		{"a corrupt list before a key mismatch (serve's order)", func(t *testing.T, cfgPath, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			fix2PutRawList(t, dataDir, `["x"]`)
			setKeys(t, cfgPath, rotOtherKey, nil)
		}, errLeakedKeysCorrupt},
		{"the same key twice with the flag, no database", func(t *testing.T, cfgPath, _ string) {
			setKeys(t, cfgPath, rotOldKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
		}, errLeakedKeyCurrent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			tc.setup(t, cfgPath, dataDir)
			code, out, errOut := docCheck(t, "--config", cfgPath)
			jcode, msg, hint := fix2CheckJSON(t, cfgPath)
			qcode, qout, qerr := docCheck(t, "--quiet", "--config", cfgPath)
			answer, log, serr := fix2ServeAnswer(t, cfgPath, dataDir)
			var ee *exitError
			if !errors.Is(serr, tc.why) || !errors.As(serr, &ee) || ee.code != config.ExitInvalid {
				t.Fatalf("serve: %v; want %v (exit 78)\n%s", serr, tc.why, log)
			}
			if code != config.ExitInvalid || out != "" || !strings.HasPrefix(errOut, answer+"\n") || !strings.Contains(errOut, cfgPath+" is refused") {
				t.Errorf("config check: exit %d, stdout %q\nstderr %s\nserve: %s", code, out, errOut, answer)
			}
			if jcode != config.ExitInvalid || msg+". To fix: "+hint != answer || hint == "" {
				t.Errorf("--json: exit %d, msg %q hint %q\nserve: %s", jcode, msg, hint, answer)
			}
			if qcode != config.ExitInvalid || qout+qerr != "" {
				t.Errorf("--quiet: exit %d, %q", qcode, qout+qerr)
			}
		})
	}
}

// `config check` passes keys serve starts with, and keeps its verdict with a note when this user can't
// read the database.
func TestConfigCheckKeysPass(t *testing.T) {
	t.Run("the key check opens", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		code, out, errOut := docCheck(t, "--config", cfgPath)
		if code != 0 || strings.Contains(out, "not checked") || errOut != "" {
			t.Errorf("exit %d\n%s%s", code, out, errOut)
		}
		if rep := docCheckJSON(t, cfgPath); rep.KeysNote != "" {
			t.Errorf("keys_note %q", rep.KeysNote)
		}
	})
	t.Run("no database", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		setLeakFlag(t, cfgPath, true)
		if code, out, errOut := docCheck(t, "--config", cfgPath); code != 0 || strings.Contains(out, "not checked") {
			t.Errorf("exit %d\n%s%s", code, out, errOut)
		}
		if _, err := os.Stat(filepath.Join(dataDir, "mooring.db")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("config check created the database: %v", err)
		}
	})
	t.Run("a database this user can't read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads every file")
		}
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		leakList(t, dataDir, rotOldKey) // serve would refuse: the keys are not checked here
		if err := os.Chmod(dataDir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dataDir, 0o700) })
		code, out, errOut := docCheck(t, "--config", cfgPath)
		if code != 0 || !strings.Contains(out, "note: "+keysNotCheckedText) || !strings.Contains(out, "the dashboard settings were not checked") {
			t.Errorf("exit %d\n%s%s", code, out, errOut)
		}
		if rep := docCheckJSON(t, cfgPath); !strings.HasPrefix(rep.KeysNote, keysNotCheckedText) {
			t.Errorf("keys_note %q", rep.KeysNote)
		}
		if code, out, errOut := docCheck(t, "--quiet", "--config", cfgPath); code != 0 || out+errOut != "" {
			t.Errorf("--quiet: exit %d %q", code, out+errOut)
		}
	})
	t.Run("a key-change record that can't be read: not judged, as serve fails on it", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		restoreLeakRecord(t, dataDir, nil, `{"from":"x"}`)
		code, out, errOut := docCheck(t, "--config", cfgPath)
		if code != 2 || !strings.Contains(out+errOut, errKeyChangeCorrupt.Error()) {
			t.Errorf("exit %d\n%s%s", code, out, errOut)
		}
		var ee *exitError
		if _, err := serveStart(t, cfgPath, dataDir); !errors.Is(err, errKeyChangeCorrupt) || errors.As(err, &ee) {
			t.Errorf("serve: %v; want the plain error (exit 1, retried), as before", err)
		}
	})
}

// fix2PutRawList stores raw as dataDir's list of keys declared leaked, as it is.
func fix2PutRawList(t *testing.T, dataDir, raw string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	if _, err := db.Exec(upsertSetting, leakedKeysSetting, raw); err != nil {
		t.Fatal(err)
	}
}

// The stored list is a JSON array of fingerprints; anything else (null included) is corrupt.
func TestParseLeakedKeysRejectsWhatIsNotAList(t *testing.T) {
	fp := keyFingerprint(rotOldKey)
	for _, raw := range []string{`null`, ` null `, `{}`, `"x"`, `1`, `true`, `[null]`, `[1]`, `["x"]`, `[` + strconv.Quote(fp) + `,null]`, ``, `[`} {
		if l, err := parseLeakedKeys(raw); !errors.Is(err, errLeakedKeysCorrupt) {
			t.Errorf("%q: %v, %v; want corrupt", raw, l, err)
		}
	}
	for raw, n := range map[string]int{`[]`: 0, ` [] `: 0, `[` + strconv.Quote(fp) + `]`: 1, `[` + strconv.Quote(fp) + `,` + strconv.Quote(fp) + `]`: 1} {
		if l, err := parseLeakedKeys(raw); err != nil || len(l) != n || l == nil {
			t.Errorf("%q: %v, %v; want %d keys", raw, l, err, n)
		}
	}
}

// A corrupt list of keys declared leaked stops the start with one ERROR line, a hint and exit 78 (owner
// decision 4, round 2), never read as empty; it writes nothing. verify-key, config check, the Restart
// check and the CLIs that write encrypted values say the same.
func TestCorruptListStopsTheStart(t *testing.T) {
	for _, raw := range []string{`["x"]`, `null`, `{}`} {
		t.Run(raw, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotOldKey)
			fix2PutRawList(t, dataDir, raw)
			before := keyGapDump(t, dataDir)
			log, err := serveStart(t, cfgPath, dataDir)
			var ee *exitError
			if !errors.Is(err, errLeakedKeysCorrupt) || !errors.As(err, &ee) || ee.code != config.ExitInvalid {
				t.Fatalf("serve: %v; want the corrupt list (exit 78)\n%s", err, log.String())
			}
			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			if len(lines) != 1 || !strings.Contains(lines[0], "level=ERROR") || !strings.Contains(lines[0], `msg="`+leakedListCorruptStartMsg+`"`) ||
				!strings.Contains(lines[0], `detail="`+errLeakedKeysCorrupt.Error()+`"`) || !strings.Contains(lines[0], `hint="`+leakedListCorruptHint+`"`) {
				t.Errorf("want one ERROR line:\n%s", log.String())
			}
			if keyGapDump(t, dataDir) != before {
				t.Error("the refused start wrote to the database")
			}
			if out, verr := verifyKey(t, cfgPath); !errors.Is(verr, errLeakedKeysCorrupt) || !strings.Contains(verr.Error(), leakedListCorruptHint) || out != "" {
				t.Errorf("verify-key %q, %v", out, verr)
			}
			if werr := secretWriteCheck(t, cfgPath, dataDir); !errors.Is(werr, errLeakedKeysCorrupt) {
				t.Errorf("secret write: %v", werr)
			}
			file, _, err := loadFileAndRaw(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			db := openTestDB(t, dataDir)
			_, rerr := restartKeyCheck(context.Background(), file, db, rotOldKey, nil)
			db.Close()
			if !errors.Is(rerr, errLeakedKeysCorrupt) || !strings.Contains(rerr.Error(), "so the service would not start. To fix: "+leakedListCorruptHint) {
				t.Errorf("Restart check: %v", rerr)
			}
		})
	}
}

// leakedKeyBackHint only when the database's last change, completed, went to encryption_key_previous and
// encryption_key is declared leaked on the database; serve gives the same.
func TestLeakedKeyHintChoice(t *testing.T) {
	doneTo := func(to []byte) *keyChange { r := newKeyChange(rotOtherKey, to, false, true); return &r }
	for _, tc := range []struct {
		name     string
		checkKey []byte
		rec      *keyChange
		list     [][]byte
		cur      []byte
		prev     []byte
		flag     bool
		hint     string
	}{
		{"listed, the last change went to encryption_key_previous", rotNewKey, doneTo(rotNewKey), [][]byte{rotOldKey}, rotOldKey, rotNewKey, false, leakedKeyBackHint},
		{"listed, the database under it, the last change went to another key", rotOldKey, doneTo(rotNewKey), [][]byte{rotOldKey}, rotOldKey, rotOtherKey, false, leakedKeyHint},
		{"the same key twice with the flag after a change to it", rotNewKey, doneTo(rotNewKey), nil, rotNewKey, rotNewKey, true, leakedKeyHint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, tc.checkKey)
			if tc.rec != nil {
				putLeakedRecord(t, dataDir, *tc.rec)
			}
			if tc.list != nil {
				putLeakedList(t, dataDir, tc.list...)
			}
			setKeys(t, cfgPath, tc.cur, tc.prev)
			setLeakFlag(t, cfgPath, tc.flag)
			answer, log, err := fix2ServeAnswer(t, cfgPath, dataDir)
			if err == nil || !strings.HasSuffix(answer, "To fix: "+tc.hint) {
				t.Errorf("serve: %v, %q; want the hint %q\n%s", err, answer, tc.hint, log)
			}
		})
	}
}

// The reviewer's probe P5 (finding 3): going back to the leaked key after a change after a leak finished
// (encryption_key the leaked key, encryption_key_previous the key the database uses now) is refused with the
// hint to set encryption_key to the key in encryption_key_previous, and that hint works. A new key in
// encryption_key (the hint of a leaked key the database itself is under) would be a key mismatch here.
func TestBackAfterDoneLeakHint(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after func(t *testing.T, cfgPath, dataDir string) // after the change after a leak completed
	}{
		{"done-leaked, the flag still set", func(t *testing.T, cfgPath, dataDir string) {}},
		{"recorded done after a start without encryption_key_previous", func(t *testing.T, cfgPath, dataDir string) {
			setLeakFlag(t, cfgPath, false)
			if _, err := startWith(t, cfgPath, dataDir, rotNewKey, nil); err != nil {
				t.Fatal(err)
			}
			if rec := recordOf(t, dataDir); rec == nil || rec.State != keyChangeDone || !rec.Leaked {
				t.Fatalf("record %+v", rec)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliHost(t)
			sealKeyCheck(t, dataDir, rotOldKey)
			setKeys(t, cfgPath, rotNewKey, rotOldKey)
			setLeakFlag(t, cfgPath, true)
			if log, err := serveStart(t, cfgPath, dataDir); err != nil || !strings.Contains(log.String(), leakDoneMsg) {
				t.Fatalf("%v\n%s", err, log.String())
			}
			tc.after(t, cfgPath, dataDir)
			setKeys(t, cfgPath, rotOldKey, rotNewKey)
			a := fix2Answers(t, cfgPath, dataDir)
			log, err := serveStart(t, cfgPath, dataDir)
			wantLeakRefusal(t, err, log, "encryption_key is a key declared leaked on this database", leakedKeyBackHint)
			answer := keyStartRefusal(fmt.Errorf("%w on this database", errLeakedKeyCurrent), leakedKeyBackHint).Error()
			if a.edit == nil || a.edit.Error() != answer || a.restart == nil || a.restart.Error() != answer {
				t.Errorf("config edit %v\nRestart %v\nwant %s", a.edit, a.restart, answer)
			}
			if a.check != config.ExitInvalid || !strings.Contains(a.checkErr, answer) {
				t.Errorf("config check: exit %d\n%s", a.check, a.checkErr)
			}
			if !errors.Is(a.verifyKey, errLeakedKeyCurrent) || !strings.Contains(a.verifyKey.Error(), leakedKeyBackHint) {
				t.Errorf("verify-key: %v", a.verifyKey)
			}
			// The leaked-key hint, followed here, is a key mismatch: the database is under encryption_key_previous.
			if _, err := startWith(t, cfgPath, dataDir, rotOtherKey, rotOldKey); !errors.Is(err, errKeyMismatch) {
				t.Errorf("a new key with the leaked key as previous: %v", err)
			}
			// The hint, followed: encryption_key the key in encryption_key_previous, which is removed.
			setLeakFlag(t, cfgPath, false)
			if log, err := startWith(t, cfgPath, dataDir, rotNewKey, nil); err != nil {
				t.Errorf("after the hint: %v\n%s", err, log.String())
			}
		})
	}
}
