package config

import (
	"strings"
	"testing"
)

// EffectiveAfterRemoval: removing one of several dashboard values config.yaml overrides that break a
// rule is accepted (owner decision); a change that also sets something, or that adds a problem, is
// judged as Effective judges it.
func TestEffectiveAfterRemoval(t *testing.T) {
	file := validYAML(t, "  trusted_proxies: [\"10.0.0.0/8\"]\n  client_ip_header: X-Real-IP\nbackups:\n  enabled: false\n  s3:\n    bucket: b\n")
	const both = "backups:\n  enabled: true\nedge:\n  trusted_proxies: []\n"
	const proxiesOnly = "edge:\n  trusted_proxies: []\n"
	const backupsOnly = "backups:\n  enabled: true\n"

	// The state: a start runs, Effective refuses both values.
	if _, _, over, err := EffectiveAtStart([]byte(file), []byte(both), "config.yaml"); err != nil || len(over) < 2 {
		t.Fatalf("setup: over=%v err=%v", over, err)
	}
	for _, next := range []string{proxiesOnly, backupsOnly} {
		// Effective alone refuses the removal (the other value is still there) ...
		if _, _, err := Effective([]byte(file), []byte(next), "config.yaml"); err == nil {
			t.Fatalf("Effective accepted %q", next)
		}
		// ... the removal is accepted.
		c, src, err := EffectiveAfterRemoval([]byte(file), []byte(both), []byte(next), "config.yaml")
		if err != nil || c == nil || src == nil {
			t.Fatalf("removing down to %q: err = %v", next, refusalText(err))
		}
	}
	// Removing the last one: no problem left.
	if c, _, err := EffectiveAfterRemoval([]byte(file), []byte(proxiesOnly), nil, "config.yaml"); err != nil || c == nil {
		t.Fatalf("removing the last: %v", refusalText(err))
	}

	// A change that sets something as well is not a removal: Effective's refusal.
	mixed := proxiesOnly + "monitor:\n  poll_interval: 1m\n"
	if _, _, err := EffectiveAfterRemoval([]byte(file), []byte(both), []byte(mixed), "config.yaml"); err == nil ||
		!strings.Contains(refusalText(err), "config.yaml overrides it") {
		t.Fatalf("a removal that also sets a key: err = %v", err)
	}
	// A removal that leaves config.yaml refused (a value in force it needed) is refused.
	needs := validYAML(t, "  client_ip_header: X-Real-IP\n")
	inForce := "edge:\n  trusted_proxies: [cloudflare]\n"
	if _, _, err := Effective([]byte(needs), []byte(inForce), "config.yaml"); err != nil {
		t.Fatalf("setup in force: %v", refusalText(err))
	}
	if _, _, err := EffectiveAfterRemoval([]byte(needs), []byte(inForce), nil, "config.yaml"); err == nil {
		t.Fatal("removing a value config.yaml needs was accepted")
	}
	// No change at all, and a plain valid removal: as Effective.
	if _, _, err := EffectiveAfterRemoval([]byte(file), nil, nil, "config.yaml"); err != nil {
		t.Fatalf("no change: %v", err)
	}
	// An old document that can't be read: the new one is judged as Effective judges it.
	if _, _, err := EffectiveAfterRemoval([]byte(file), []byte("nope: 1\n"), []byte(proxiesOnly), "config.yaml"); err == nil {
		t.Fatal("an unreadable old document let a refused one through")
	}
}
