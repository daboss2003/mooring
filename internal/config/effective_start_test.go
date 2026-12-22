package config

import (
	"errors"
	"strings"
	"testing"
)

// EffectiveAtStart starts on a config whose only problems belong to document values config.yaml
// overrides (not in force), returning them; every other refusal is Effective's.
func TestEffectiveAtStart(t *testing.T) {
	file := validYAML(t, "  trusted_proxies: [\"10.0.0.0/8\"]\n  client_ip_header: X-Real-IP\n")
	const doc = "edge:\n  trusted_proxies: []\n"
	const msg = "edge.client_ip_header is set but edge.trusted_proxies is empty (the header is read only from a trusted proxy) (edge.trusted_proxies is set in the dashboard settings; config.yaml overrides it)"

	// Effective refuses it (saves, check, reload) ...
	if _, _, err := Effective([]byte(file), []byte(doc), "config.yaml"); err == nil {
		t.Fatal("Effective accepted an overridden value that breaks a rule")
	}
	// ... a start runs on it, with the problem returned.
	c, src, over, err := EffectiveAtStart([]byte(file), []byte(doc), "config.yaml")
	if err != nil {
		t.Fatalf("EffectiveAtStart refused: %v", refusalText(err))
	}
	if c == nil || len(c.Edge.TrustedProxies) != 1 || !src["edge.trusted_proxies"].Overridden {
		t.Fatalf("config or sources wrong: %+v %+v", c, src["edge.trusted_proxies"])
	}
	if len(over) != 1 || over[0].Key != "edge.trusted_proxies" || over[0].Msg != msg {
		t.Fatalf("overridden = %+v, want key edge.trusted_proxies and %q", over, msg)
	}
	if c.Problems() != nil {
		t.Fatalf("the started config has problems: %v", c.Problems())
	}

	// A problem of a value in force still refuses, and lists the overridden one too.
	bad := file + "monitor:\n  poll_interval: 1s\n"
	_, _, over, err = EffectiveAtStart([]byte(bad), []byte(doc+"monitor:\n  metrics_retention: 1m\n"), "config.yaml")
	if err == nil || over != nil {
		t.Fatalf("a problem in force: err=%v over=%v, want a refusal and no list", err, over)
	}
	if text := refusalText(err); !strings.Contains(text, "monitor.metrics_retention") || !strings.Contains(text, "edge.client_ip_header is set but") {
		t.Fatalf("refusal misses a problem: %s", text)
	}

	// No problem: the same as Effective.
	if _, _, over, err := EffectiveAtStart([]byte(file), nil, "config.yaml"); err != nil || over != nil {
		t.Fatalf("clean: over=%v err=%v", over, err)
	}
	// A document that can't be read is refused as Effective refuses it.
	if _, _, _, err := EffectiveAtStart([]byte(file), []byte("nope: 1\n"), "config.yaml"); !errors.Is(err, ErrDocument) {
		t.Fatalf("bad document: err = %v, want ErrDocument", err)
	}
}
