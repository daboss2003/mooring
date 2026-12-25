package config

import (
	"slices"
	"testing"
)

// encryption_key_previous_leaked without encryption_key_previous does nothing now, but declares the old key
// of the next key change leaked: a load warning (shown by serve's start log and `mooring config check`)
// that says so, never a refusal. With the previous key, or with the flag off, there is no warning. The
// effective config (with the dashboard settings) carries it too.
func TestLeakedWithoutPreviousWarns(t *testing.T) {
	const prev = "encryption_key_previous: \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"\n"
	cases := []struct {
		name, extra string
		warn        bool
	}{
		{"flag alone", "encryption_key_previous_leaked: true\n", true},
		{"flag with the previous key", prev + "encryption_key_previous_leaked: true\n", false},
		{"flag off", "encryption_key_previous_leaked: false\n", false},
		{"previous key alone", prev, false},
		{"neither", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(validYAML(t, tc.extra))
			cfg, err := Parse(raw)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if got := slices.Contains(cfg.LoadWarnings, LeakedWithoutPreviousWarning); got != tc.warn {
				t.Errorf("file phase: warnings %q, want the warning %v", cfg.LoadWarnings, tc.warn)
			}
			eff, _, err := Effective(raw, []byte("monitor:\n  poll_interval: 45s\n"), "config.yaml")
			if err != nil {
				t.Fatalf("effective: %v", err)
			}
			if got := slices.Contains(eff.LoadWarnings, LeakedWithoutPreviousWarning); got != tc.warn {
				t.Errorf("effective: warnings %q, want the warning %v", eff.LoadWarnings, tc.warn)
			}
		})
	}
	if LeakedWithoutPreviousWarning != "encryption_key_previous_leaked is set without encryption_key_previous: it has no effect now, "+
		"but at the next change of encryption_key it declares that change's old key leaked. Remove it from config.yaml" {
		t.Errorf("text %q", LeakedWithoutPreviousWarning)
	}
}
