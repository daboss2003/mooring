package definition

import (
	"fmt"
	"strings"
	"testing"
)

// namesDef is a definition whose spec.secrets holds entries, one per line from secretsLine+1 on.
func namesDef(entries ...string) string {
	var b strings.Builder
	b.WriteString("apiVersion: mooring/v1\nkind: App\nmetadata:\n  slug: shop\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: ghcr.io/acme/web:1.2\n  secrets:\n")
	for _, e := range entries {
		fmt.Fprintf(&b, "    - %s\n", e)
	}
	return b.String()
}

// A keypair secret K makes K_PUB (its public half): a deploy that mints K_PUB for an entry of its own, listed
// before K, never mints K (both halves must come from one pair). A name declared twice is refused too. Each is
// refused at the entry the message names, with its line; a stored canonical with either still reads, and a new
// submission of it is refused the same way.
func TestSecretNamesClashRefused(t *testing.T) {
	ok := [][]string{
		{"{name: K, generate: ed25519}"},
		{"{name: K, generate: hex:32}", "{name: K_PUB, generate: hex:32}"},    // K is no keypair
		{"{name: K}", "{name: K_PUB}"},                                        // neither generated
		{"{name: K_PUB, generate: ed25519}"},                                  // makes K_PUB_PUB; no K
		{"{name: A, generate: ed25519}", "{name: B, generate: \"rsa:2048\"}"}, // two keypairs
	}
	for _, entries := range ok {
		if _, err := ParseNamed([]byte(namesDef(entries...)), "mooring.yaml"); err != nil {
			t.Errorf("%v: refused: %v", entries, err)
		}
	}
	clash := func(name, pair string) string {
		return fmt.Sprintf("secret %q: a keypair secret %q already makes %s (its public half); rename one of them", name, pair, name)
	}
	twice := func(name string) string {
		return fmt.Sprintf("secret %q is declared twice; remove one of them", name)
	}
	bad := []struct {
		name    string
		entries []string
		index   int
		msg     string
	}{
		{"K_PUB generated before keypair K", []string{"{name: K_PUB, generate: hex:32}", "{name: K, generate: ed25519}"}, 0, clash("K_PUB", "K")},
		{"K_PUB generated after keypair K", []string{"{name: K, generate: \"rsa:4096\"}", "{name: K_PUB, generate: hex:32}"}, 1, clash("K_PUB", "K")},
		{"K_PUB declared without generate", []string{"{name: DB}", "{name: K, generate: ed25519}", "{name: K_PUB}"}, 2, clash("K_PUB", "K")},
		{"keypair K_PUB next to keypair K", []string{"{name: K_PUB, generate: ed25519}", "{name: K, generate: ed25519}"}, 0, clash("K_PUB", "K")},
		{"a name declared twice", []string{"{name: DB, generate: hex:32}", "{name: API}", "{name: DB}"}, 2, twice("DB")},
		{"a keypair declared twice", []string{"{name: K, generate: ed25519}", "{name: K, generate: ed25519}"}, 1, twice("K")},
		{"the first problem in the file", []string{"{name: K_PUB}", "{name: K_PUB}", "{name: K, generate: ed25519}"}, 0, clash("K_PUB", "K")},
	}
	for _, tc := range bad {
		src := namesDef(tc.entries...)
		_, err := ParseNamed([]byte(src), "mooring.yaml")
		d := diagOf(t, err)
		if len(d.Problems) != 1 {
			t.Fatalf("%s: %+v", tc.name, d.Problems)
		}
		p := d.Problems[0]
		wantLine := secretsLine + 1 + tc.index
		if p.Msg != tc.msg || p.Path != fmt.Sprintf("spec.secrets[%d]", tc.index) || p.Line != wantLine {
			t.Errorf("%s: got %s line %d %q; want spec.secrets[%d] line %d %q", tc.name, p.Path, p.Line, p.Msg, tc.index, wantLine, tc.msg)
		}
		if want := strings.Split(src, "\n")[wantLine-1]; p.Excerpt != want {
			t.Errorf("%s: excerpt %q, want %q", tc.name, p.Excerpt, want)
		}
		stored, serr := ParseStored([]byte(src))
		if serr != nil {
			t.Fatalf("%s: ParseStored must still read a stored definition with the clash: %v", tc.name, serr)
		}
		if verr := ValidateForSubmit(stored); verr == nil || verr.Error() != tc.msg {
			t.Errorf("%s: ValidateForSubmit = %v, want %q", tc.name, verr, tc.msg)
		}
	}
}
