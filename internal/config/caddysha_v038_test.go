package config

import (
	"strings"
	"testing"
)

// edge.caddy_sha256 is the SHA-256 of a Caddy build as sha256sum prints it: 64 lower-case hexadecimal
// characters. Anything else is refused, without the value in the message.
func TestCaddySHA256Validated(t *testing.T) {
	const good = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg, err := Parse([]byte(validYAML(t, "  caddy_sha256: \""+good+"\"\n")))
	if err != nil {
		t.Fatalf("a SHA-256 refused: %v", err)
	}
	if cfg.Edge.CaddySHA256 != good {
		t.Errorf("CaddySHA256 = %q", cfg.Edge.CaddySHA256)
	}
	if cfg, err := Parse([]byte(validYAML(t, ""))); err != nil || cfg.Edge.CaddySHA256 != "" {
		t.Errorf("unset: %v %q; want accepted and empty (no pin)", err, cfg.Edge.CaddySHA256)
	}
	const msg = "edge.caddy_sha256: must be the SHA-256 of a Caddy build: 64 lower-case hexadecimal characters (sha256sum <file>)"
	for name, bad := range map[string]string{
		"upper case":    strings.ToUpper(good),
		"63 characters": good[:63],
		"65 characters": good + "0",
		"sha256: form":  "sha256:" + good,
		"space inside":  good[:32] + " " + good[33:],
		"leading space": " " + good[1:],
		"not hex":       "g" + good[1:],
		"whole line":    good + "  caddy",
		"empty quoted":  "",
	} {
		if bad == "" {
			continue // "" is unset
		}
		_, err := Parse([]byte(validYAML(t, "  caddy_sha256: \""+bad+"\"\n")))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		got := refusalText(err)
		if !strings.Contains(got, msg) {
			t.Errorf("%s: %q lacks %q", name, got, msg)
		}
		if strings.Contains(got, bad) {
			t.Errorf("%s: the refusal shows the value: %q", name, got)
		}
	}
}

// The pin is config.yaml's only: a dashboard session can't change which Caddy build is trusted.
func TestCaddySHA256IsFileOnly(t *testing.T) {
	found := false
	for _, f := range FileOnly {
		found = found || f == "edge.caddy_sha256"
	}
	if !found {
		t.Error("edge.caddy_sha256 is not in FileOnly")
	}
	if _, ok := MovableByPath("edge.caddy_sha256"); ok {
		t.Error("edge.caddy_sha256 is Movable")
	}
	if _, err := DocumentSet(nil, "edge.caddy_sha256", strings.Repeat("a", 64)); err == nil {
		t.Error("a settings document took edge.caddy_sha256")
	}
}
