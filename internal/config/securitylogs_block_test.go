package config

import (
	"slices"
	"strings"
	"testing"
)

// v0.42.0: an unset security_logs.response.mode is block while detection is on; an explicit off stays
// off, and detection off turns every mode off.
func TestSecurityResponseModeBlockDefault(t *testing.T) {
	mode := func(m string) string { return "security_logs:\n  response:\n    mode: " + m + "\n" }
	cases := []struct {
		name, yaml string
		want       string
		isDefault  bool
	}{
		{"unset", "", "block", true},
		{"empty string", mode(`""`), "block", true},
		{"explicit off", mode("off"), "off", false},
		{"explicit block", mode("block"), "block", false},
		{"recommend", mode("recommend"), "recommend", false},
		{"enforce", mode("enforce"), "enforce", false},
		{"unset, detection off", "security_logs:\n  detection:\n    enabled: false\n", "off", false},
		{"unset, security logs off", "security_logs:\n  enabled: false\n", "off", false},
		{"block, detection off", "security_logs:\n  detection:\n    enabled: false\n  response:\n    mode: block\n", "off", false},
		{"block, security logs off", "security_logs:\n  enabled: false\n  response:\n    mode: block\n", "off", false},
	}
	for _, c := range cases {
		cfg := parsed(t, c.yaml)
		if got := cfg.SecurityResponseMode(); got != c.want {
			t.Errorf("%s: mode = %q, want %q", c.name, got, c.want)
		}
		if got := cfg.SecurityResponseModeDefault(); got != c.isDefault {
			t.Errorf("%s: default = %v, want %v", c.name, got, c.isDefault)
		}
	}
	var none *Config
	if none.SecurityResponseMode() != "off" || none.SecurityResponseModeDefault() {
		t.Error("a nil config must read as off, not the default")
	}
}

func TestSecurityResponseModeBlockValidated(t *testing.T) {
	mode := func(m string) string { return "security_logs:\n  response:\n    mode: " + m + "\n" }
	if _, err := Parse([]byte(validYAML(t, mode("block")))); err != nil {
		t.Fatalf("block refused: %v", err)
	}
	for _, bad := range []string{"Block", "blocks", "BLOCK", `"block "`, "auto", "on"} {
		mustReject(t, validYAML(t, mode(bad)), "security_logs.response.mode: use off, recommend, block or enforce")
	}
}

// A set block warns as a set enforce does when it can't act; the default (unset) mode doesn't (it
// is off then). The ip_allowlist warning is TestSecurityResponseOpenAllowlistWarning.
func TestSecurityResponseModeBlockWarnings(t *testing.T) {
	has := func(c *Config, w string) bool { return slices.Contains(c.LoadWarnings, w) }
	if c := parsed(t, "security_logs:\n  detection:\n    enabled: false\n  response:\n    mode: block\n"); !has(c,
		"security_logs.response.mode is block but detection is off: nothing is recommended or done") {
		t.Errorf("block, detection off: warnings %q", c.LoadWarnings)
	}
	if c := parsed(t, "security_logs:\n  enabled: false\n  response:\n    mode: block\n"); !has(c,
		"security_logs.response.mode is block but security logs are off: nothing is recommended or done") {
		t.Errorf("block, security logs off: warnings %q", c.LoadWarnings)
	}
	for _, y := range []string{"security_logs:\n  detection:\n    enabled: false\n", "security_logs:\n  enabled: false\n", "security_logs:\n  response:\n    mode: \"off\"\n"} {
		c := parsed(t, y)
		if slices.ContainsFunc(c.LoadWarnings, func(w string) bool { return strings.Contains(w, "response.mode") }) {
			t.Errorf("%q: the mode warned: %q", y, c.LoadWarnings)
		}
	}
}

// v0.42.0 (owner): an ip_allowlist holding 0.0.0.0/0 or ::/0 stops every automatic block, so it is
// warned about whenever automated response runs, in the default mode too: one line (serve logs the
// load warnings once at each start). Not when the mode in force is off.
func TestSecurityResponseOpenAllowlistWarning(t *testing.T) {
	const v4 = "ip_allowlist contains 0.0.0.0/0: every address is protected, so no automatic block can be placed"
	const v6 = "ip_allowlist contains ::/0: every address is protected, so no automatic block can be placed"
	wide := func(entries, m string) []byte {
		return []byte(strings.Replace(validYAML(t, m), "ip_allowlist:\n", "ip_allowlist:\n"+entries, 1))
	}
	count := func(c *Config, w string) int {
		n := 0
		for _, x := range c.LoadWarnings {
			if x == w {
				n++
			}
		}
		return n
	}
	mode := func(m string) string { return "security_logs:\n  response:\n    mode: " + m + "\n" }
	both := "  - 0.0.0.0/0\n  - ::/0\n"
	for _, c := range []struct {
		name, entries, yaml string
		want                string // "" = neither warning
	}{
		{"default", "  - 0.0.0.0/0\n", "", v4},
		{"default, ::/0", "  - ::/0\n", "", v6},
		{"default, both", both, "", v4},
		{"default, empty mode", "  - 0.0.0.0/0\n", mode(""), v4},
		{"block", "  - 0.0.0.0/0\n", mode("block"), v4},
		{"recommend", "  - 0.0.0.0/0\n", mode("recommend"), v4},
		{"enforce", both, mode("enforce"), v4},
		{"off", both, mode(`"off"`), ""},
		{"default, detection off", both, "security_logs:\n  detection:\n    enabled: false\n", ""},
		{"default, security logs off", both, "security_logs:\n  enabled: false\n", ""},
		{"default, a /1", "  - 0.0.0.0/1\n  - 128.0.0.0/1\n", "", ""},
	} {
		cfg, err := Parse(wide(c.entries, c.yaml))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		n4, n6 := count(cfg, v4), count(cfg, v6)
		switch {
		case c.want == "" && n4+n6 != 0:
			t.Errorf("%s: warned %q", c.name, cfg.LoadWarnings)
		case c.want != "" && (count(cfg, c.want) != 1 || n4+n6 != 1):
			t.Errorf("%s: warnings %q, want %q once", c.name, cfg.LoadWarnings, c.want)
		}
	}

	// The mode in force decides, wherever it is set: a dashboard off silences it, a dashboard block
	// (or any other) gives it.
	raw := wide("  - 0.0.0.0/0\n", "")
	for m, warns := range map[string]bool{"off": false, "block": true, "recommend": true, "enforce": true} {
		doc, err := DocumentSet(nil, "security_logs.response.mode", m)
		if err != nil {
			t.Fatal(err)
		}
		c, _, err := Effective(raw, doc, "config.yaml")
		if err != nil {
			t.Fatalf("dashboard %s: %v", m, err)
		}
		if got := count(c, v4); got != map[bool]int{false: 0, true: 1}[warns] {
			t.Errorf("dashboard mode %s: warnings %q", m, c.LoadWarnings)
		}
	}
}

// The packaged example names the four values and shows the default without setting it: its
// security_logs block switched on leaves the mode unset (a mode set in config.yaml is the operator's
// choice: doctor then fails on a Caddy older than 2.11, and the dashboard can't change it).
func TestSecurityResponseModeExample(t *testing.T) {
	var line string
	for _, block := range docBlocks(t, "../../deploy/nfpm/config.example.yaml", "# ", "security_logs:") {
		cfg := parsed(t, block)
		if m := cfg.SecurityLogs.Response.Mode; m != "" || !cfg.SecurityResponseModeDefault() {
			t.Errorf("the example, switched on, sets mode %q; want it unset (the default)", m)
		}
		if FileSets([]byte(validYAML(t, block)))("security_logs.response.mode") {
			t.Error("the example, switched on, writes security_logs.response.mode")
		}
		for _, l := range strings.Split(block, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "# mode:") {
				line = l
			}
		}
	}
	if line == "" {
		t.Fatal("the example has no commented-out mode line")
	}
	for _, w := range []string{"block", "off", "recommend", "enforce", "default"} {
		if !strings.Contains(line, w) {
			t.Errorf("the example's mode line %q doesn't name %q", line, w)
		}
	}
}
