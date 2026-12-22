package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// docCheck runs `config check` with args as a user other than the service's, on the real loaders.
func docCheck(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	err := runConfigCheck(args, configCheckEnv{stdout: &out, stderr: &errb, load: config.Load,
		serviceUser: func() bool { return false }, serviceView: func(string) error { return nil }})
	return exitStatus("config", err, &errb), out.String(), errb.String()
}

// docCheckJSON is docCheck --json on a file that passes, decoded.
func docCheckJSON(t *testing.T, path string) configCheckReport {
	t.Helper()
	code, out, errOut := docCheck(t, "--json", "--config", path)
	var rep configCheckReport
	if code != 0 || json.Unmarshal([]byte(out), &rep) != nil {
		t.Fatalf("--json: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	return rep
}

// A file that passes on its own and is invalid with the stored settings is refused (78), with the key
// named as the dashboard's, in every output form; the unit's ExecReload form (--errors-only) prints
// what the plain form prints.
func TestConfigCheckDashboardRefusal(t *testing.T) {
	path, dataDir := docHost(t, nil)
	docAppend(t, dataDir, "session:\n  idle_timeout: 10s\n")

	code, out, errOut := docCheck(t, "--config", path)
	if code != config.ExitInvalid || out != "" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	for _, want := range []string{"session.idle_timeout", "is set in the dashboard settings",
		path + " is refused together with the dashboard settings (version 1): mooring will not start or reload with them."} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut)
		}
	}

	code, out, errOnly := docCheck(t, "--errors-only", "--config", path)
	if code != config.ExitInvalid || out != "" || errOnly != errOut {
		t.Errorf("--errors-only: exit %d, stdout %q, stderr %q (want the plain form's)", code, out, errOnly)
	}
	if code, out, errOut := docCheck(t, "--quiet", "--config", path); code != config.ExitInvalid || out != "" || errOut != "" {
		t.Errorf("--quiet: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, _ = docCheck(t, "--json", "--config", path)
	if code != config.ExitInvalid || !json.Valid([]byte(out)) || !strings.Contains(out, "session.idle_timeout") {
		t.Errorf("--json: exit %d, %q", code, out)
	}
}

// A key config.yaml leaves to the dashboard settings is taken from them; without them the file is
// refused, naming both places to set it.
func TestConfigCheckDashboardSuppliesKey(t *testing.T) {
	path, dataDir := docHost(t, docNoACME)

	code, _, errOut := docCheck(t, "--config", path)
	if code != config.ExitInvalid || !strings.Contains(errOut, "edge.acme_email") ||
		!strings.Contains(errOut, "set it in config.yaml or in the dashboard settings") ||
		!strings.Contains(errOut, path+" is refused: mooring will not start or reload with it.") {
		t.Fatalf("without settings: exit %d, stderr:\n%s", code, errOut)
	}

	docAppend(t, dataDir, docACMEDoc)
	code, out, errOut := docCheck(t, "--config", path)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr:\n%s", code, errOut)
	}
	if !strings.Contains(out, "OK: "+path+" is valid\nDashboard settings: 2 keys set (version 1): edge.acme_email, edge.acme_ca\n") {
		t.Errorf("stdout:\n%s", out)
	}
	if code, out, errOut := docCheck(t, "--errors-only", "--config", path); code != 0 || out != "" || errOut != "" {
		t.Errorf("--errors-only: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	rep := docCheckJSON(t, path)
	if rep.Settings.State != settingsApplied || rep.Settings.Version != 1 || strings.Join(rep.Settings.Keys, ",") != "edge.acme_email,edge.acme_ca" {
		t.Errorf("settings %+v", rep.Settings)
	}
}

// A key both set says config.yaml's value wins.
func TestConfigCheckDashboardOverridden(t *testing.T) {
	path, dataDir := docHost(t, nil)
	docAppend(t, dataDir, "edge:\n  acme_email: \"other@example.com\"\nbackups:\n  enabled: true\n")
	code, out, _ := docCheck(t, "--config", path)
	if code != 0 || !strings.Contains(out, "Dashboard settings: 2 keys set (version 1): edge.acme_email, backups.enabled; config.yaml overrides edge.acme_email\n") {
		t.Errorf("exit %d, stdout:\n%s", code, out)
	}
	if rep := docCheckJSON(t, path); strings.Join(rep.Settings.Overridden, ",") != "edge.acme_email" {
		t.Errorf("settings %+v", rep.Settings)
	}
}

// Stored settings that fail their check are not applied: the file is judged with the defaults,
// refused when it needs them, and passes with a warning (also under --errors-only, for the journal)
// when it doesn't.
func TestConfigCheckTamperedSettings(t *testing.T) {
	warning := "warning: " + settingsTamperedText + " (version 1); the service would run on config.yaml and the defaults (to fix: " + settingsRecoverFix + ")\n"

	t.Run("file needs them", func(t *testing.T) {
		path, dataDir := docHost(t, docNoACME)
		docAppend(t, dataDir, docACMEDoc)
		docTamper(t, dataDir)
		code, _, errOut := docCheck(t, "--config", path)
		// config.yaml alone is refused too: no reset (it would be refused), the keys to set instead
		warning := "warning: " + settingsTamperedText + " (version 1); the service would run on config.yaml and the defaults (to fix: " +
			"sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies), or set the missing keys in config.yaml (edge.acme_email, edge.acme_ca))\n"
		if code != config.ExitInvalid || !strings.HasPrefix(errOut, warning) || !strings.Contains(errOut, "edge.acme_email") ||
			!strings.Contains(errOut, path+" is refused: mooring will not start or reload with it.") {
			t.Errorf("exit %d, stderr:\n%s", code, errOut)
		}
	})

	t.Run("file valid alone", func(t *testing.T) {
		path, dataDir := docHost(t, nil)
		docAppend(t, dataDir, "session:\n  idle_timeout: 10s\n") // refused, were it applied
		docTamper(t, dataDir)
		code, out, errOut := docCheck(t, "--config", path)
		if code != 0 || errOut != "" || !strings.Contains(out, warning) {
			t.Errorf("exit %d, stderr %q, stdout:\n%s", code, errOut, out)
		}
		code, out, errOut = docCheck(t, "--errors-only", "--config", path)
		if code != 0 || out != "" || errOut != warning {
			t.Errorf("--errors-only: exit %d, stdout %q, stderr %q (want the one warning line)", code, out, errOut)
		}
		if rep := docCheckJSON(t, path); rep.Settings.State != settingsTampered || rep.Settings.Version != 1 {
			t.Errorf("settings %+v", rep.Settings)
		}
	})
}

// Settings this user can't read leave the file phase's verdict, with a note saying so (and what the
// file alone would get).
func TestConfigCheckUnreadableSettings(t *testing.T) {
	const note = "note: the dashboard settings were not checked ("

	t.Run("file valid alone", func(t *testing.T) {
		path, dataDir := docHost(t, nil)
		docAppend(t, dataDir, "backups:\n  enabled: true\n")
		docLockOut(t, dataDir)
		code, out, errOut := docCheck(t, "--config", path)
		if code != 0 || errOut != "" || !strings.Contains(out, note) || !strings.Contains(out, "permission denied") ||
			!strings.Contains(out, "so this is config.yaml alone; to check it with them: "+checkCommand+"\n") {
			t.Errorf("exit %d, stderr %q, stdout:\n%s", code, errOut, out)
		}
		if strings.Contains(out, "without the dashboard settings it is refused") {
			t.Errorf("stdout:\n%s", out)
		}
		if code, out, errOut := docCheck(t, "--errors-only", "--config", path); code != 0 || out != "" || errOut != "" {
			t.Errorf("--errors-only: exit %d, stdout %q, stderr %q", code, out, errOut)
		}
		if rep := docCheckJSON(t, path); rep.Settings.State != settingsUnread || !strings.Contains(rep.Settings.Note, "permission denied") {
			t.Errorf("settings %+v", rep.Settings)
		}
	})

	t.Run("file needs them", func(t *testing.T) {
		path, dataDir := docHost(t, docNoACME)
		docAppend(t, dataDir, docACMEDoc)
		docLockOut(t, dataDir)
		code, out, errOut := docCheck(t, "--config", path)
		if code != 0 || errOut != "" || !strings.Contains(out, note) ||
			!strings.Contains(out, "note: without the dashboard settings it is refused:\n  edge.acme_email: ") || !strings.Contains(out, "\n  edge.acme_ca: ") {
			t.Errorf("exit %d, stderr %q, stdout:\n%s", code, errOut, out)
		}
	})
}

// A stored version that is not a settings document Mooring takes is a refusal with the way out.
func TestConfigCheckRefusedDocument(t *testing.T) {
	path, dataDir := docHost(t, nil)
	docAppend(t, dataDir, "nope: 1\n")
	code, _, errOut := docCheck(t, "--config", path)
	if code != config.ExitInvalid || !strings.Contains(errOut, "settings document refused") || !strings.Contains(errOut, "To fix it: "+settingsRecoverFix+"\n") {
		t.Errorf("exit %d, stderr:\n%s", code, errOut)
	}
	code, out, _ := docCheck(t, "--json", "--config", path)
	if code != config.ExitInvalid || !strings.Contains(out, "settings document refused") || !strings.Contains(out, "sudo mooring settings verify") {
		t.Errorf("--json: exit %d, %q", code, out)
	}
}

// The file and .last-good are compared with the same stored settings: a key both leave to the
// dashboard is no change.
func TestConfigCheckLastGoodSameSettings(t *testing.T) {
	path, dataDir := docHost(t, docNoACME)
	docAppend(t, dataDir, docACMEDoc)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lastGoodPath(path), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, "# a comment\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := docCheck(t, "--config", path)
	if code != 0 || !strings.Contains(out, "Changed since "+lastGoodPath(path)+":\n  no setting changed; nothing to apply\n") {
		t.Errorf("exit %d, stdout:\n%s", code, out)
	}
}

func TestProblemLines(t *testing.T) {
	got := problemLines(testDiag("f"))
	want := []string{"egde: unknown key egde (hint: did you mean edge?)", "trust_proxy: must be true or false without quotes", "… and 1 more"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := problemLines(errors.New("settings document refused:\n  nope")); len(got) != 1 || got[0] != "settings document refused: nope" {
		t.Errorf("plain error: %q", got)
	}
}
