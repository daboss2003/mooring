package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Frozen texts (v0.37.1).
const (
	cliFix5Over          = "For the values config.yaml overrides: "
	cliFix5Still         = "still refused: a dashboard value config.yaml overrides breaks a rule; mooring starts (it logs an error), but reloads and changes other than removals are refused"
	cliFix5UnreadableFix = "go back to a version this version of Mooring can read (sudo mooring settings history, then sudo mooring settings restore ID), store an empty one (sudo mooring settings reset), or run the version of Mooring that stored it"
	cliFix5ChangeLine    = "change a dashboard value with sudo mooring settings set|unset KEY, or restore a version"
	cliFix5WontStart     = "nothing was saved: mooring would not start or reload with these settings"
)

// cliFix5Unreadable is the refusal of set, unset, import and adopt over version id, which this
// release can't read (frozen text).
func cliFix5Unreadable(id int) string {
	return "version " + strconv.Itoa(id) + " can't be read by this version of Mooring (another version stored it); nothing was saved. To fix it: " + cliFix5UnreadableFix
}

// cliFix5Next reports whether line b comes right after line a in out (both whole lines).
func cliFix5Next(out, a, b string) bool {
	lines := strings.Split(out, "\n")
	for i := 0; i+1 < len(lines); i++ {
		if lines[i] == a && lines[i+1] == b {
			return true
		}
	}
	return false
}

// cliFix5Last is the last non-empty line of out.
func cliFix5Last(out string) string {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	return lines[len(lines)-1]
}

// cliFix5UnreadableHost stores version 1 (readable) and version 2, a version another release stored
// (a key this one doesn't know; it verifies).
func cliFix5UnreadableHost(t *testing.T) (cfgPath, dataDir string) {
	t.Helper()
	cfgPath, dataDir = cliSettingsHost(t)
	cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 40s\n")
	cliSettingsAppend(t, dataDir, effTestKey(t), cliFix3Future)
	return cfgPath, dataDir
}

// A writer refused for a problem in force AND a stored value config.yaml overrides that breaks a rule
// keeps its text and also names `settings unset` of the stored value: not of a value the command
// itself brings (a restored version's), which isn't stored to remove.
func TestCliFix5MixedRefusalWriterNamesUnset(t *testing.T) {
	over := cliFix5Over + cliFix3UnsetProxies
	for _, tc := range []struct {
		name string
		doc  string
		args []string
	}{
		{"the set brings the problem in force", "edge:\n  trusted_proxies: []\n", []string{"set", "alerting.eval_interval", "5h"}},
		{"both stored, set of another key", "edge:\n  trusted_proxies: []\nalerting:\n  eval_interval: 5h\n", []string{"set", "monitor.poll_interval", "50s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, dataDir := cliFix3Overridden(t, tc.doc, false)
			out, errOut, code := cliSettingsRun(t, append(tc.args, "--config", cfgPath)...)
			if code != 1 || !cliFix5Next(errOut, cliFix5WontStart, over) || strings.Contains(errOut, "To fix it") ||
				!strings.Contains(errOut, "(edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)") {
				t.Errorf("%v: exit %d\n%s%s", tc.args, code, out, errOut)
			}
			if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 1 {
				t.Errorf("a refused %v stored a version: %d", tc.args, n)
			}
		})
	}

	// The restored version brings the overridden value: the stored settings don't hold it.
	t.Run("restore brings the value", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), "edge:\n  trusted_proxies: []\nalerting:\n  eval_interval: 5h\n")
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 45s\n")
		cliEditConfig(t, cfgPath, cliFix2Header(true))
		out, errOut, code := cliSettingsRun(t, "restore", "1", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(errOut, cliFix5WontStart) || strings.Contains(errOut, cliFix5Over) {
			t.Errorf("restore 1: exit %d\n%s%s", code, out, errOut)
		}
	})

	// No value config.yaml overrides: the text stays as it was.
	t.Run("in force only", func(t *testing.T) {
		cfgPath, _ := cliSettingsHost(t)
		out, errOut, code := cliSettingsRun(t, "set", "alerting.eval_interval", "5h", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(errOut, cliFix5WontStart) || cliFix5Last(errOut) != cliFix5WontStart || strings.Contains(errOut, cliFix5Over) {
			t.Errorf("set: exit %d\n%s%s", code, out, errOut)
		}
	})
}

// The readers (list, get, verify) do the same for a mixed refusal; the overridden-only case and a
// refusal with no overridden value keep their texts.
func TestCliFix5MixedRefusalReadersNameUnset(t *testing.T) {
	over := cliFix5Over + cliFix3UnsetProxies
	t.Run("mixed", func(t *testing.T) {
		cfgPath, _ := cliFix3Overridden(t, "edge:\n  trusted_proxies: []\nalerting:\n  eval_interval: 5h\n", false)
		for _, args := range [][]string{{"list"}, {"get", "monitor.poll_interval"}} {
			out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if code != 1 || !cliFix3Before(out, "the config these settings make is refused: mooring will not start or reload with it", over) ||
				cliFix5Last(out) != over || strings.Contains(out, "To fix it") {
				t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
			}
		}
		out, errOut, code := cliSettingsRun(t, "verify", "--config", cfgPath)
		if code != 1 || !cliFix2HasLine(out, "the config these settings make with config.yaml is refused: mooring will not start or reload with it") ||
			!cliFix5Next(out, cliFix5ChangeLine, over) || strings.Contains(out, "To fix it") {
			t.Errorf("verify: exit %d\n%s%s", code, out, errOut)
		}
	})

	t.Run("overridden only", func(t *testing.T) {
		cfgPath, _ := cliFix3Overridden(t, "edge:\n  trusted_proxies: []\nmonitor:\n  poll_interval: 45s\n", false)
		for _, args := range [][]string{{"list"}, {"get", "monitor.poll_interval"}, {"verify"}} {
			out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if code != 1 || !cliFix2HasLine(out, "To fix it: "+cliFix3UnsetProxies) || strings.Contains(out+errOut, cliFix5Over) {
				t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
			}
		}
	})

	t.Run("in force only", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), "alerting:\n  eval_interval: 5h\n")
		for _, args := range [][]string{{"list"}, {"verify"}} {
			out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if code != 1 || strings.Contains(out+errOut, cliFix5Over) || strings.Contains(out, "To fix it") {
				t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
			}
			if args[0] == "verify" && cliFix5Last(out) != cliFix5ChangeLine {
				t.Errorf("verify: the last line is not the change advice:\n%s", out)
			}
		}
	})
}

// With two stored values config.yaml overrides that break rules, the unset of the first is stored
// (removals are always allowed) and says the second still refuses reloads and other changes, naming
// its unset; the unset of the second says nothing of the kind, and then doctor and config check pass.
func TestCliFix5StillRefusedAfterARemoval(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		host func(*testing.T) (string, string)
		keys []string
	}{
		{"idle_timeout, then trusted_proxies", cliFix4Idle, []string{"session.idle_timeout", "edge.trusted_proxies"}},
		{"trusted_proxies, then idle_timeout", cliFix4Idle, []string{"edge.trusted_proxies", "session.idle_timeout"}},
		{"backups.enabled, then trusted_proxies", cliFix4Backups, []string{"backups.enabled", "edge.trusted_proxies"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, _ := tc.host(t)
			out, errOut, code := cliSettingsRun(t, "unset", tc.keys[0], "--config", cfgPath)
			fix := "To fix it: remove the dashboard value: sudo mooring settings unset " + tc.keys[1]
			if code != 0 || !cliFix3Before(out, "saved as dashboard settings version 2", cliFix5Still) || !cliFix5Next(out, cliFix5Still, fix) ||
				strings.Count(out, "To fix it") != 1 {
				t.Errorf("unset %s: exit %d\n%s%s", tc.keys[0], code, out, errOut)
			}
			out, errOut, code = cliSettingsRun(t, "unset", tc.keys[1], "--config", cfgPath)
			if code != 0 || !cliFix2HasLine(out, "saved as dashboard settings version 3") || strings.Contains(out, cliFix5Still) || strings.Contains(out, "To fix it") {
				t.Errorf("unset %s: exit %d\n%s%s", tc.keys[1], code, out, errOut)
			}
			if code, o, e := docCheck(t, "--config", cfgPath); code != 0 {
				t.Errorf("config check after both unsets: exit %d\n%s%s", code, o, e)
			}
			if _, _, lines := doctorLoad(ctx, cfgPath); docFails(lines) {
				t.Errorf("doctor after both unsets: %+v", lines)
			}
		})
	}

	// A change stored with nothing overridden left: no such lines.
	t.Run("plain set", func(t *testing.T) {
		cfgPath, _ := cliSettingsHost(t)
		out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "45s", "--config", cfgPath)
		if code != 0 || strings.Contains(out, cliFix5Still) || strings.Contains(out, "To fix it") {
			t.Errorf("set: exit %d\n%s%s", code, out, errOut)
		}
	})
}

// set, unset, import and adopt refuse up front when the newest version is one this release can't
// read (another release stored it), with what to do; nothing is stored. restore and reset, the ways
// out, still work. Over an older unreadable version, or a tampered newest version, nothing changes.
func TestCliFix5WritersRefuseAnUnreadableVersion(t *testing.T) {
	importFile := filepath.Join(t.TempDir(), "settings.yaml")
	if err := os.WriteFile(importFile, []byte("monitor:\n  poll_interval: 50s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"set", "monitor.poll_interval", "50s"},
		{"unset", "monitor.poll_interval"},
		{"import", importFile},
		{"adopt", "--yes"},
	} {
		t.Run(args[0], func(t *testing.T) {
			cfgPath, dataDir := cliFix5UnreadableHost(t)
			out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if code != 1 || out != "" || errOut != "mooring settings: "+cliFix5Unreadable(2)+"\n" {
				t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
			}
			if n := len(cliSettingsVersions(t, dataDir, effTestKey(t))); n != 2 {
				t.Errorf("a refused %v stored a version: %d", args, n)
			}
		})
	}

	for _, args := range [][]string{{"restore", "1"}, {"reset"}} {
		t.Run(args[0]+" still works", func(t *testing.T) {
			cfgPath, dataDir := cliFix5UnreadableHost(t)
			out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if code != 0 || !cliFix2HasLine(out, "saved as dashboard settings version 3") || strings.Contains(out+errOut, "another version stored it") {
				t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
			}
			if vs := cliSettingsVersions(t, dataDir, effTestKey(t)); len(vs) != 3 || !vs[0].Valid {
				t.Errorf("versions: %+v", vs)
			}
		})
	}

	t.Run("an older version is unreadable", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		cliSettingsAppend(t, dataDir, effTestKey(t), cliFix3Future)
		cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 40s\n")
		if out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "50s", "--config", cfgPath); code != 0 {
			t.Errorf("set: exit %d\n%s%s", code, out, errOut)
		}
	})

	t.Run("tampered newest", func(t *testing.T) {
		cfgPath, dataDir := cliFix5UnreadableHost(t)
		v := cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
		cliSettingsTamper(t, dataDir, v.ID)
		out, errOut, code := cliSettingsRun(t, "set", "monitor.poll_interval", "55s", "--config", cfgPath)
		if code != 1 || errOut != "mooring settings: "+cliSettingsTamperedAdvice+"\n" {
			t.Errorf("set: exit %d\n%s%s", code, out, errOut)
		}
	})
}

// verify, list and get over a newest version this release can't read: the refusal is followed by
// what to do, not by advice to set or unset a key (which is refused).
func TestCliFix5ReadersAdviseOnAnUnreadableVersion(t *testing.T) {
	fix := "To fix it: " + cliFix5UnreadableFix
	cfgPath, _ := cliFix5UnreadableHost(t)

	out, errOut, code := cliSettingsRun(t, "verify", "--config", cfgPath)
	if code != 1 || !cliFix2HasLine(out, "the config these settings make with config.yaml is refused: mooring will not start or reload with it") ||
		cliFix5Last(out) != fix || strings.Contains(out, cliFix5ChangeLine) || strings.Count(out, "To fix it") != 1 {
		t.Errorf("verify: exit %d\n%s%s", code, out, errOut)
	}
	for _, args := range [][]string{{"list"}, {"get", "monitor.poll_interval"}} {
		out, errOut, code := cliSettingsRun(t, append(args, "--config", cfgPath)...)
		if code != 1 || !cliFix3Before(out, "the config these settings make is refused: mooring will not start or reload with it", fix) ||
			cliFix5Last(out) != fix || strings.Count(out, "To fix it") != 1 {
			t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
	}

	// A tampered newest version is not this case: no such line.
	t.Run("tampered", func(t *testing.T) {
		cfgPath, dataDir := cliSettingsHost(t)
		v := cliSettingsAppend(t, dataDir, effTestKey(t), "monitor:\n  poll_interval: 50s\n")
		cliSettingsTamper(t, dataDir, v.ID)
		for _, args := range [][]string{{"list"}, {"verify"}} {
			out, errOut, _ := cliSettingsRun(t, append(args, "--config", cfgPath)...)
			if strings.Contains(out+errOut, cliFix5UnreadableFix) {
				t.Errorf("%v:\n%s%s", args, out, errOut)
			}
		}
	})
}
