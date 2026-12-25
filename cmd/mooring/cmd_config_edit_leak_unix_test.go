//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"fmt"
	"strings"
	"testing"
)

// leakKeysText is config.yaml text s with cur as encryption_key, prev as encryption_key_previous and
// encryption_key_previous_leaked: true.
func leakKeysText(s string, cur, prev []byte) string {
	var keep []string
	for _, l := range strings.SplitAfter(s, "\n") {
		if !strings.HasPrefix(l, "encryption_key") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "") + fmt.Sprintf("encryption_key: %q\nencryption_key_previous: %q\nencryption_key_previous_leaked: true\n", b64(cur), b64(prev))
}

// editKeysText is config.yaml text s with cur as encryption_key and prev (nil: none) as
// encryption_key_previous, and encryption_key_previous_leaked: true when flag.
func editKeysText(s string, cur, prev []byte, flag bool) string {
	var keep []string
	for _, l := range strings.SplitAfter(s, "\n") {
		if !strings.HasPrefix(l, "encryption_key") {
			keep = append(keep, l)
		}
	}
	out := strings.Join(keep, "") + fmt.Sprintf("encryption_key: %q\n", b64(cur))
	if prev != nil {
		out += fmt.Sprintf("encryption_key_previous: %q\n", b64(prev))
	}
	if flag {
		out += "encryption_key_previous_leaked: true\n"
	}
	return out
}

// An edit whose encryption_key is declared leaked (on the database, or the same key as a flagged
// encryption_key_previous) is refused as serve refuses it, and the file stays as it was.
func TestConfigEditRefusesLeakedEncryptionKey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(t *testing.T, dataDir string)
		edited func(old string) string
		back   bool // the database is under encryption_key_previous after a completed change: leakedKeyBackHint
	}{
		{"back to the leaked key", func(t *testing.T, dataDir string) {
			sealKeyCheck(t, dataDir, rotNewKey)
			leakRecord(t, dataDir, true, true)
			leakList(t, dataDir, rotOldKey)
		}, func(old string) string { return editKeysText(old, rotOldKey, rotNewKey, false) }, true},
		{"a key listed by an earlier change", func(t *testing.T, dataDir string) {
			sealKeyCheck(t, dataDir, rotOtherKey)
			putRecord(t, dataDir, rotNewKey, rotOtherKey, keyChangeDone)
			leakList(t, dataDir, rotOldKey)
		}, func(old string) string { return editKeysText(old, rotOldKey, rotOtherKey, false) }, true},
		{"a listed key that does not open the database", func(t *testing.T, dataDir string) {
			sealKeyCheck(t, dataDir, rotOtherKey)
			putRecord(t, dataDir, rotNewKey, rotOtherKey, keyChangeDone)
			leakList(t, dataDir, rotOldKey)
		}, func(old string) string { return editKeysText(old, rotOldKey, nil, false) }, false},
		{"the same key twice with the flag", func(t *testing.T, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
		}, func(old string) string { return editKeysText(old, rotOldKey, rotOldKey, true) }, false},
		{"the same key twice with the flag, settings stored", func(t *testing.T, dataDir string) {
			sealKeyCheck(t, dataDir, rotOldKey)
			docAppend(t, dataDir, "monitor:\n  poll_interval: 45s\n")
		}, func(old string) string { return editKeysText(old, rotOldKey, rotOldKey, true) }, false},
		{"the same key twice with the flag, no database", func(t *testing.T, dataDir string) {},
			func(old string) string { return editKeysText(old, rotOldKey, rotOldKey, true) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, dataDir := docHostText(t, nil)
			tc.setup(t, dataDir)
			fx := docEditFixture(t, old, tc.edited(old), "x\n")
			code, out := fx.run()
			if code == 0 || mustRead(t, fx.path) != old {
				t.Fatalf("exit %d: the file must stay as it was, output:\n%s", code, out)
			}
			hint := leakedKeyHint
			if tc.back {
				hint = leakedKeyBackHint
			}
			for _, want := range []string{"encryption_key is a key declared leaked", hint, "The edited file is refused; " + fx.path + " was not changed."} {
				if !strings.Contains(out, want) {
					t.Errorf("the output lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, "together with the dashboard settings") {
				t.Errorf("the keys are refused, not the stored settings:\n%s", out)
			}
		})
	}
	t.Run("a new key", func(t *testing.T) {
		old, dataDir := docHostText(t, nil)
		sealKeyCheck(t, dataDir, rotOldKey)
		leakList(t, dataDir, rotOtherKey)
		edited := editKeysText(old, rotNewKey, rotOldKey, true)
		fx := docEditFixture(t, old, edited, "")
		if code, out := fx.run(); code != 0 || mustRead(t, fx.path) != edited || strings.Contains(out, "declared leaked") {
			t.Errorf("exit %d, output:\n%s", code, out)
		}
	})
}

// An edit that declares encryption_key_previous leaked is judged as the service would start after it:
// the stored settings signed with that key are not used. When config.yaml alone would then be refused
// the edit is not installed, and the operator is told why; otherwise it is installed with the note
// that says how to accept the stored settings.
func TestConfigEditLeakedSettings(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		old, dataDir := docHostText(t, docNoACME)
		sealKeyCheck(t, dataDir, rotOldKey)
		docAppend(t, dataDir, docACMEDoc) // under cliHost's key, K1
		fx := docEditFixture(t, old, leakKeysText(old, rotNewKey, rotOldKey), "x\n")
		code, out := fx.run()
		if code == 0 || mustRead(t, fx.path) != old {
			t.Fatalf("exit %d: the file must stay as it was, output:\n%s", code, out)
		}
		for _, want := range []string{"declared leaked", "edge.acme_email", "The edited file is refused; " + fx.path + " was not changed."} {
			if !strings.Contains(out, want) {
				t.Errorf("the output lacks %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "integrity check") {
			t.Errorf("the leak is not called tampering:\n%s", out)
		}
	})

	t.Run("installed", func(t *testing.T) {
		old, dataDir := docHostText(t, nil)
		sealKeyCheck(t, dataDir, rotOldKey)
		docAppend(t, dataDir, "monitor:\n  poll_interval: 45s\n")
		edited := leakKeysText(old, rotNewKey, rotOldKey)
		fx := docEditFixture(t, old, edited, "")
		code, out := fx.run()
		if code != 0 || mustRead(t, fx.path) != edited || !strings.Contains(out, "installed") {
			t.Fatalf("exit %d, output:\n%s", code, out)
		}
		for _, want := range []string{"declared leaked", "sudo mooring settings show 1", "sudo mooring settings restore 1 --unverified --yes"} {
			if !strings.Contains(out, want) {
				t.Errorf("the output lacks %q:\n%s", want, out)
			}
		}
	})

	t.Run("not declared leaked", func(t *testing.T) {
		old, dataDir := docHostText(t, docNoACME)
		sealKeyCheck(t, dataDir, rotOldKey)
		docAppend(t, dataDir, docACMEDoc)
		edited := strings.Replace(leakKeysText(old, rotNewKey, rotOldKey), "encryption_key_previous_leaked: true\n", "", 1)
		fx := docEditFixture(t, old, edited, "")
		code, out := fx.run()
		if code != 0 || mustRead(t, fx.path) != edited || strings.Contains(out, "declared leaked") {
			t.Errorf("a routine key change keeps the stored settings: exit %d, output:\n%s", code, out)
		}
	})
}
