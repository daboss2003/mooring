package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/settingsstore"
)

// Review round 2 of the key change after a leak, the settings side: the Restart check's notes reach the
// dashboard (owner decision 2), and while the key change is unfinished (every settings restore refused)
// no place advises `settings restore ID --unverified --yes` as the way out now (finding L1).

// unfinishedFix is settingsLeakedHint's way out of an unfinished change for version 1.
var unfinishedFix = "set the keys in config.yaml, then: " + restartCommand + "; " + settingsRestoreRefusedUnfinished + ", after that " + settingsLeakedAccept(1)

// Restart returns what its check found that the start goes ahead with: the Caddy record a key declared
// leaked made (refused after the restart), and the stored settings signed with it. The INFO line keeps
// both.
func TestFix2RestartReturnsNotes(t *testing.T) {
	t.Run("the Caddy record", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		file, _, err := loadFileAndRaw(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		sealKeyCheck(t, dataDir, rotOldKey)
		installRecorded(t, file, caddyBody(t, "good", "v2.11.2 h1:x")) // under K1, cliHost's key
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		leakFlag(t, cfgPath)
		next, _, err := loadFileAndRaw(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		want := caddyRestartNote(context.Background(), next, filepath.Join(dataDir, "mooring.db"))
		if !strings.Contains(want, "refuses to run its Caddy build") {
			t.Fatalf("fixture: no Caddy note (%q)", want)
		}
		r, n, log, _ := srvRestarter(t, cfgPath, dataDir)
		notes, err := r.Restart(context.Background(), "owner")
		if err != nil {
			t.Fatal(err)
		}
		srvWaitCancels(t, n, 1)
		if len(notes) != 1 || notes[0] != want {
			t.Errorf("notes %q\nwant [%q]", notes, want)
		}
		if info := logLines(log.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], "refuses to run its Caddy build") {
			t.Errorf("the INFO line lacks the note:\n%s", log.String())
		}
	})
	t.Run("settings signed with the leaked key", func(t *testing.T) {
		for _, done := range []bool{true, false} {
			cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
			leakFlag(t, cfgPath)
			leakRecord(t, dataDir, true, done)
			r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
			notes, err := r.Restart(context.Background(), "owner")
			if err != nil {
				t.Fatal(err)
			}
			srvWaitCancels(t, n, 1)
			accept := "until they are reviewed and accepted (" + settingsLeakedAccept(1) + ")"
			if !done {
				accept = "until they are reviewed and accepted (" + settingsRestoreRefusedUnfinished + ", after that " + settingsLeakedAccept(1) + ")"
			}
			if len(notes) != 1 || !strings.HasPrefix(notes[0], settingsLeakedText(1)+"; the service starts on config.yaml and the defaults alone") || !strings.HasSuffix(notes[0], accept) {
				t.Errorf("done %v: notes %q", done, notes)
			}
		}
	})
	t.Run("nothing to say", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		r, n, _, _ := srvRestarter(t, cfgPath, dataDir)
		if notes, err := r.Restart(context.Background(), "owner"); err != nil || notes != nil {
			t.Errorf("notes %q, err %v", notes, err)
		}
		srvWaitCancels(t, n, 1)
	})
}

// The Settings page learns from SignedByLeaked whether the key change is unfinished, as the database
// records it now.
func TestFix2SignedByLeakedUnfinished(t *testing.T) {
	for _, done := range []bool{true, false} {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakFlag(t, cfgPath)
		leakRecord(t, dataDir, true, done)
		file, raw, err := loadFileAndRaw(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		db := openTestDB(t, dataDir)
		s, err := startServeSettings(context.Background(), cfgPath, raw, file, db, nil, discardLog())
		if err != nil {
			t.Fatal(err)
		}
		leaked, unfinished, err := s.signedByLeaked(context.Background(), 1)
		if err != nil || !leaked || unfinished == done {
			t.Errorf("done %v: signedByLeaked = %v, %v, %v", done, leaked, unfinished, err)
		}
		// The record now: the change completes while the service runs on (a later start's pass).
		if !done {
			if err := writeKeyChange(db, newKeyChange(rotOldKey, rotNewKey, true, true)); err != nil {
				t.Fatal(err)
			}
			if _, unfinished, err := s.signedByLeaked(context.Background(), 1); err != nil || unfinished {
				t.Errorf("after the change completed: unfinished %v, %v", unfinished, err)
			}
		}
		db.Close()
	}
}

// The alert a start raises for a newest version signed with the leaked key says, while the change is
// unfinished, to set the keys in config.yaml first: the restore is refused until it is complete.
func TestFix2LeakedAlertUnfinished(t *testing.T) {
	const unfinishedText = "The key change is not complete, so sudo mooring settings restore is refused until it is: set the keys in config.yaml, then restart Mooring. " +
		"After that, review them with: sudo mooring settings show 1; accept them with: sudo mooring settings restore 1 --unverified --yes."
	for _, done := range []bool{true, false} {
		cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
		leakFlag(t, cfgPath)
		leakRecord(t, dataDir, true, done)
		if _, log, err := leakStartSettings(t, cfgPath, dataDir); err != nil {
			t.Fatalf("%v\n%s", err, log)
		}
		sums := leakAlertSummaries(t, dataDir)
		if len(sums) != 1 {
			t.Fatalf("done %v: summaries %q", done, sums)
		}
		switch {
		case done && (strings.Contains(sums[0], "not complete") || !strings.Contains(sums[0], "accept them with: sudo mooring settings restore 1 --unverified --yes (or restore a version that verifies")):
			t.Errorf("complete: %q", sums[0])
		case !done && (!strings.HasSuffix(sums[0], unfinishedText) || strings.Contains(sums[0], "or restore a version that verifies")):
			t.Errorf("unfinished: %q", sums[0])
		}
	}
	// The SIGHUP reload's hook can't tell: a complete change's words.
	if o := settingsLeakedAlert(&settingsstore.Version{ID: 1}, false); strings.Contains(o.Summary, "not complete") || o.DedupeKey != settingsLeakedKey {
		t.Errorf("%+v", o)
	}
}

// doctor, setup and the read-only readers (config edit, config check) know the change is unfinished.
func TestFix2ReadOnlyReadersUnfinished(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag bool
		done bool
	}{{"flag, unfinished", true, false}, {"flag, complete", true, true}, {"record only, unfinished", false, false}, {"record only, complete", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := leakHost(t, "monitor:\n  poll_interval: 45s\n")
			if tc.flag {
				leakFlag(t, cfgPath)
			}
			leakRecord(t, dataDir, true, tc.done)
			ctx := context.Background()
			_, _, st, _, err := loadEffectiveReadOnly(ctx, cfgPath)
			if err != nil || !st.Leaked || st.Unfinished == tc.done {
				t.Errorf("loadEffectiveReadOnly: %+v %v", st, err)
			}
			file, _, err := loadFileAndRaw(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if st := readSettingsReadOnly(ctx, file); !st.Leaked || st.Unfinished == tc.done || st.KeyRefused != nil {
				t.Errorf("readSettingsReadOnly: %+v", st)
			}
			fix := settingsLeakedAccept(1)
			if !tc.done {
				fix = unfinishedFix
			}
			_, _, lines := doctorLoad(ctx, cfgPath)
			var got *result
			for i := range lines {
				if lines[i].name == "settings" {
					got = &lines[i]
				}
			}
			if got == nil || got.state != "fail" || got.fix != fix || !strings.Contains(got.detail, "declared leaked") {
				t.Errorf("doctor's settings line %+v\nwant fix %q", got, fix)
			}
			_, _, setup := loadSetupConfig(ctx, cfgPath)
			if len(setup) != 1 || setup[0].fix != fix || !strings.Contains(setup[0].detail, "declared leaked") {
				t.Errorf("setup: %+v\nwant fix %q", setup, fix)
			}
		})
	}
}

// doctor, for stored settings signed with the leaked key that supply a key config.yaml alone lacks: set
// it in config.yaml first (the service would not start on config.yaml alone), then accept them, which
// waits while the key change is unfinished. Never the integrity failure's restore-a-version advice.
func TestFix2DoctorLeakedFileRefused(t *testing.T) {
	for _, done := range []bool{true, false} {
		cfgPath, dataDir := cliSettingsHost(t)
		sealKeyCheck(t, dataDir, rotOldKey)
		srvNoACME(t, cfgPath)
		cliSettingsAppend(t, dataDir, rotOldKey, srvACMEDoc)
		setKeys(t, cfgPath, rotNewKey, rotOldKey)
		leakFlag(t, cfgPath)
		leakRecord(t, dataDir, true, done)
		_, _, lines := doctorLoad(context.Background(), cfgPath)
		var got *result
		for i := range lines {
			if lines[i].name == "settings" {
				got = &lines[i]
			}
		}
		want := "; then " + settingsLeakedAcceptWhen(1, !done)
		if got == nil || got.state != "fail" || !strings.HasPrefix(got.fix, "set the missing keys in config.yaml (edge.acme_email") || !strings.HasSuffix(got.fix, want) {
			t.Errorf("done %v: doctor's settings line %+v\nwant a fix ending %q", done, got, want)
		}
	}
}
