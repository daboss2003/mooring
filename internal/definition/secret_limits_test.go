package definition

import (
	"fmt"
	"strings"
	"testing"
)

// secretsDef is a definition whose spec.secrets lists plain secrets, then hex generate: secrets, then
// keypair ones; the secret list starts on line secretsLine+1.
func secretsDef(plain, hex, keypairs int) string {
	var b strings.Builder
	b.WriteString("apiVersion: mooring/v1\nkind: App\nmetadata:\n  slug: shop\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: ghcr.io/acme/web:1.2\n  secrets:\n")
	for i := 0; i < plain; i++ {
		fmt.Fprintf(&b, "    - name: P%04d\n", i)
	}
	for i := 0; i < hex; i++ {
		fmt.Fprintf(&b, "    - {name: G%04d, generate: hex:1024}\n", i)
	}
	for i := 0; i < keypairs; i++ {
		spec := "rsa:4096"
		if i%2 == 1 {
			spec = "ed25519"
		}
		fmt.Fprintf(&b, "    - {name: K%04d, generate: %q}\n", i, spec)
	}
	return b.String()
}

const secretsLine = 11 // the "  secrets:" line

func TestGenerateSecretCountLimits(t *testing.T) {
	if MaxGeneratedSecrets != 1024 || MaxGeneratedKeypairs != 64 {
		t.Fatalf("limits %d/%d, the owner's are 1024/64", MaxGeneratedSecrets, MaxGeneratedKeypairs)
	}
	ok := []struct {
		name                 string
		plain, hex, keypairs int
	}{
		{"1024 generate", 0, 1024, 0},
		{"1024 generate with 64 keypairs", 0, 960, 64},
		{"64 keypairs", 0, 0, 64},
		{"plain secrets don't count", 2000, 1024, 0},
	}
	for _, tc := range ok {
		if _, err := ParseNamed([]byte(secretsDef(tc.plain, tc.hex, tc.keypairs)), "mooring.yaml"); err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
	}
	bad := []struct {
		name                 string
		plain, hex, keypairs int
		index                int // the spec.secrets entry the refusal is about
		msg                  string
	}{
		{"1025 generate", 3, 1025, 0, 3 + 1024,
			`secret "G1024": an app may have at most 1024 generate: secrets, and this file has 1025; remove the ones the app does not use`},
		{"1025 generate, the 1025th a keypair", 0, 1000, 25, 1024,
			`secret "K0024": an app may have at most 1024 generate: secrets, and this file has 1025; remove the ones the app does not use`},
		{"65 keypairs", 1, 10, 65, 1 + 10 + 64,
			`secret "K0064": an app may have at most 64 generate: keypairs (rsa: or ed25519), and this file has 65; remove the ones the app does not use`},
	}
	for _, tc := range bad {
		src := secretsDef(tc.plain, tc.hex, tc.keypairs)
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
		// A stored canonical over the limits still reads; a new submission of it is refused.
		stored, serr := ParseStored([]byte(src))
		if serr != nil {
			t.Fatalf("%s: ParseStored must still read a stored definition over the limits: %v", tc.name, serr)
		}
		if verr := ValidateForSubmit(stored); verr == nil || verr.Error() != tc.msg {
			t.Errorf("%s: ValidateForSubmit = %v, want %q", tc.name, verr, tc.msg)
		}
	}
}
