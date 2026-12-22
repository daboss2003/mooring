//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// docEditFixture is an edit fixture on a real config.yaml: old (docHost's file, its data_dir and key)
// is the file being edited, the editor saves edited, and the edit is judged by the real file phase and
// the stored dashboard settings of that data_dir.
func docEditFixture(t *testing.T, old, edited, answers string) *editFixture {
	t.Helper()
	fx := newEditFixture(t, 0o640, writeEditor(edited), answers)
	if err := os.WriteFile(fx.path, []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	fx.e.parse = config.ParseNamed
	fx.e.settings = readSettingsReadOnly
	return fx
}

// docHostText is docHost's config.yaml, and its data dir.
func docHostText(t *testing.T, edit func(string) string) (text, dataDir string) {
	t.Helper()
	path, dataDir := docHost(t, edit)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), dataDir
}

// An edit that removes a key the dashboard settings supply is installed; without them it is refused
// and the file stays as it was.
func TestConfigEditDashboardSuppliesKey(t *testing.T) {
	t.Run("supplied", func(t *testing.T) {
		old, dataDir := docHostText(t, nil)
		docAppend(t, dataDir, docACMEDoc)
		fx := docEditFixture(t, old, docNoACME(old), "")
		code, out := fx.run()
		if code != 0 || mustRead(t, fx.path) != docNoACME(old) || !strings.Contains(out, "installed") {
			t.Errorf("exit %d, output:\n%s", code, out)
		}
	})

	t.Run("not supplied", func(t *testing.T) {
		old, _ := docHostText(t, nil)
		fx := docEditFixture(t, old, docNoACME(old), "x\n")
		code, out := fx.run()
		if code == 0 || mustRead(t, fx.path) != old {
			t.Fatalf("exit %d: the file must stay as it was, output:\n%s", code, out)
		}
		if !strings.Contains(out, "edge.acme_email") || !strings.Contains(out, "The edited file is refused; "+fx.path+" was not changed.") {
			t.Errorf("output:\n%s", out)
		}
	})
}

// An edit that makes config.yaml and the stored settings together invalid is refused, saying so.
func TestConfigEditRefusedTogether(t *testing.T) {
	old, dataDir := docHostText(t, nil)
	docAppend(t, dataDir, "backups:\n  enabled: true\n")
	fx := docEditFixture(t, old, docNoACME(old), "x\n")
	code, out := fx.run()
	if code == 0 || mustRead(t, fx.path) != old {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	if !strings.Contains(out, "edge.acme_email") || !strings.Contains(out, "The edited file is refused together with the dashboard settings (version 1); "+fx.path+" was not changed.") {
		t.Errorf("output:\n%s", out)
	}
}

// Stored settings that fail their check are not used for the judgment, and the operator is told.
func TestConfigEditTamperedSettings(t *testing.T) {
	note := "note: " + settingsTamperedText + " (version 1), so the edit was checked with config.yaml and the defaults alone"

	t.Run("refused", func(t *testing.T) {
		old, dataDir := docHostText(t, nil)
		docAppend(t, dataDir, docACMEDoc)
		docTamper(t, dataDir)
		fx := docEditFixture(t, old, docNoACME(old), "x\n")
		code, out := fx.run()
		if code == 0 || mustRead(t, fx.path) != old || !strings.Contains(out, note) || !strings.Contains(out, "edge.acme_email") {
			t.Errorf("exit %d, output:\n%s", code, out)
		}
	})

	t.Run("installed", func(t *testing.T) {
		old, dataDir := docHostText(t, nil)
		docAppend(t, dataDir, "session:\n  idle_timeout: 10s\n") // refused, were it applied
		docTamper(t, dataDir)
		fx := docEditFixture(t, old, old+"# a comment\n", "")
		code, out := fx.run()
		if code != 0 || !strings.Contains(out, note) || !strings.Contains(out, "installed") {
			t.Errorf("exit %d, output:\n%s", code, out)
		}
	})
}

// The previous file is judged with the same stored settings as the edit, so a key both leave to the
// dashboard settings is not listed as changed.
func TestConfigEditAdviceSameSettings(t *testing.T) {
	old, dataDir := docHostText(t, docNoACME)
	docAppend(t, dataDir, docACMEDoc)
	fx := docEditFixture(t, old, old+"# a comment\n", "")
	code, out := fx.run()
	if code != 0 || !strings.Contains(out, "To apply (nothing was reloaded or restarted):\n  no setting changed; nothing to apply\n") {
		t.Errorf("exit %d, output:\n%s", code, out)
	}
}
