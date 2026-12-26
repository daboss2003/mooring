package config

import (
	"strings"
	"testing"
)

// The empty forms of security_logs.response.mode in config.yaml: each decodes to "".
var emptyModeForms = map[string]string{
	"no value":     "security_logs:\n  response:\n    mode:\n",
	"empty string": "security_logs:\n  response:\n    mode: \"\"\n",
	"single quote": "security_logs:\n  response:\n    mode: ''\n",
	"tilde":        "security_logs:\n  response:\n    mode: ~\n",
	"null":         "security_logs:\n  response:\n    mode: null\n",
	"flow":         "security_logs: {response: {mode: }}\n",
	"with caps":    "security_logs:\n  response:\n    mode:\n    max_blocks_per_hour: 30\n",
}

// v0.42.0 (owner): security_logs.response.mode written empty in config.yaml counts as unset, for
// every reader of the effective config: the dashboard's value applies (Sources: the dashboard), and
// with none the default block (Sources: the default). A mode config.yaml names still wins.
func TestEmptyResponseModeCountsAsUnset(t *testing.T) {
	const key = "security_logs.response.mode"
	dashOff, err := DocumentSet(nil, key, "off")
	if err != nil {
		t.Fatal(err)
	}
	for name, form := range emptyModeForms {
		raw := []byte(validYAML(t, form))
		if FileSets(raw)(key) {
			t.Errorf("%s: FileSets says config.yaml sets the mode", name)
		}
		if strings.Contains(form, "max_blocks_per_hour: 30") && !FileSets(raw)("security_logs.response.max_blocks_per_hour") {
			t.Errorf("%s: the cap beside the empty mode no longer counts as set by config.yaml", name)
		}
		for _, at := range []string{"Effective", "EffectiveAtStart"} {
			eff := func(doc []byte) (*Config, Sources, error) {
				if at == "Effective" {
					return Effective(raw, doc, "config.yaml")
				}
				c, src, _, err := EffectiveAtStart(raw, doc, "config.yaml")
				return c, src, err
			}
			c, src, err := eff(dashOff)
			if err != nil {
				t.Fatalf("%s, %s, dashboard off: %v", name, at, err)
			}
			if m := c.SecurityResponseMode(); m != "off" || c.SecurityResponseModeDefault() {
				t.Errorf("%s, %s, dashboard off: mode in force %q (default %v), want the dashboard's off", name, at, m, c.SecurityResponseModeDefault())
			}
			if s := src[key]; s.Kind != SourceDashboard || s.Overridden || s.Line != 0 {
				t.Errorf("%s, %s, dashboard off: source %+v, want the dashboard settings", name, at, s)
			}
			c, src, err = eff(nil)
			if err != nil {
				t.Fatalf("%s, %s, no settings: %v", name, at, err)
			}
			if m := c.SecurityResponseMode(); m != "block" || !c.SecurityResponseModeDefault() {
				t.Errorf("%s, %s, no settings: mode in force %q (default %v), want the default block", name, at, m, c.SecurityResponseModeDefault())
			}
			if s := src[key]; s.Kind != SourceDefault {
				t.Errorf("%s, %s, no settings: source %+v, want the default", name, at, s)
			}
		}
		// The settings export doesn't mark the dashboard's value as overridden, and adopt doesn't
		// move the empty line into the dashboard settings.
		exp, err := DocumentExport(dashOff, raw)
		if err != nil || strings.Contains(string(exp), overriddenNote) || !strings.Contains(string(exp), "mode: off") {
			t.Errorf("%s: export %q (err %v), want the dashboard's mode, not overridden", name, exp, err)
		}
		_, paths, skipped, err := DocumentFromFile(raw)
		if err != nil || containsPath(paths, key) || containsPath(skipped, key) {
			t.Errorf("%s: adopt took %v, skipped %v (err %v); the empty mode is not a value of config.yaml", name, paths, skipped, err)
		}
	}

	// A mode config.yaml names wins over the dashboard's, off included.
	for _, m := range []string{"block", "off", "recommend", "enforce", `"block"`} {
		raw := []byte(validYAML(t, "security_logs:\n  response:\n    mode: "+m+"\n"))
		c, src, err := Effective(raw, dashOff, "config.yaml")
		if err != nil {
			t.Fatalf("mode %s: %v", m, err)
		}
		want := strings.Trim(m, `"`)
		if c.SecurityLogs.Response.Mode != want || src[key].Kind != SourceFile || !src[key].Overridden || src[key].Line == 0 {
			t.Errorf("mode %s, dashboard off: mode %q, source %+v; want config.yaml's, overriding the dashboard", m, c.SecurityLogs.Response.Mode, src[key])
		}
		if !FileSets(raw)(key) {
			t.Errorf("mode %s: FileSets says config.yaml doesn't set it", m)
		}
	}

	// Only this key: another movable key written empty is still config.yaml's (backlog).
	raw := []byte(validYAML(t, "security_logs:\n  response:\n    max_blocks_per_hour:\n"))
	if !FileSets(raw)("security_logs.response.max_blocks_per_hour") {
		t.Error("an empty max_blocks_per_hour no longer counts as set by config.yaml")
	}
	dashCap, err := DocumentSet(nil, "security_logs.response.max_blocks_per_hour", "30")
	if err != nil {
		t.Fatal(err)
	}
	if c, src, err := Effective(raw, dashCap, "config.yaml"); err != nil || src["security_logs.response.max_blocks_per_hour"].Kind != SourceFile ||
		c.SecurityLogs.Response.MaxBlocksPerHourOrDefault() != DefaultSecurityMaxBlocksPerHour {
		t.Errorf("empty max_blocks_per_hour: %+v, %v", src["security_logs.response.max_blocks_per_hour"], err)
	}

	// A file the strict decode refuses: the mode's line counts as written (the file is refused anyway).
	bad := []byte(validYAML(t, "security_logs:\n  response:\n    mode:\n    bogus: 1\n"))
	if !FileSets(bad)(key) {
		t.Error("a refused file's empty mode reads as unset")
	}
	if FileSets([]byte(strings.Repeat("#", 2<<20))) != nil {
		t.Error("a file too large to examine must set every key (nil)")
	}
}

func containsPath(ps []string, p string) bool {
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}
