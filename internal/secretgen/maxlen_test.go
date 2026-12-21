package secretgen

import (
	"testing"
)

// MaxValueLens is exact for the single-value kinds and never below what a keypair mint produces; it
// has one length per Output, in Output order, and refuses what Mint refuses.
func TestMaxValueLensBoundsEveryMint(t *testing.T) {
	cases := []struct {
		spec  string
		runs  int
		exact bool
	}{
		{"hex:16", 3, true}, {"hex:1024", 3, true}, {"hex:333", 1, true},
		{"base64:16", 3, true}, {"base64:1024", 3, true}, {"base64:17", 1, true}, {"base64:18", 1, true},
		{"password:16", 3, true}, {"password:256", 3, true},
		{"ed25519", 5, false},
		{"rsa:2048", 3, false}, {"rsa:3072", 1, false}, {"rsa:4096", 1, false},
	}
	for _, tc := range cases {
		max, err := MaxValueLens(tc.spec)
		if err != nil {
			t.Fatalf("%s: %v", tc.spec, err)
		}
		for i := 0; i < tc.runs; i++ {
			outs, err := Mint(tc.spec)
			if err != nil {
				t.Fatal(err)
			}
			if len(outs) != len(max) {
				t.Fatalf("%s: %d outputs, MaxValueLens has %d", tc.spec, len(outs), len(max))
			}
			for j, o := range outs {
				if len(o.Value) > max[j] || (tc.exact && len(o.Value) != max[j]) {
					t.Fatalf("%s output %d: value %d bytes, MaxValueLens %d (exact=%v)", tc.spec, j, len(o.Value), max[j], tc.exact)
				}
			}
		}
	}
	for _, bad := range []string{"", "hex:8", "rsa:1024", "ed25519:1", "aes:32"} {
		if _, err := MaxValueLens(bad); err == nil {
			t.Errorf("MaxValueLens(%q) = nil error", bad)
		}
	}
}
