package compose

import (
	"math/rand"
	"strings"
	"testing"
)

// composeEscapePattern is compose-go v2.16.1's escapeRegex (dotenv/parser.go), whose ReplaceAllStringFunc
// callback runs once per match.
const composeEscapePattern = `(\\(?:[abcfnrtv$"\\]|0\d{0,3}))`

// dotEnvEscapes counts each escape compose's callback rewrites, on random text of the pieces that matter, and
// compose's reading of an env file keeps that count for a double-quoted value only (none for a single-quoted
// or unquoted one, which compose doesn't rewrite).
func TestDotEnvEscapesCountsComposesCalls(t *testing.T) {
	if dotEnvEscapeRe.String() != composeEscapePattern {
		t.Fatalf("the pattern %q is not compose's %q", dotEnvEscapeRe, composeEscapePattern)
	}
	pieces := []string{`\`, `\`, `0`, `1`, `7`, `9`, `n`, `a`, `$`, `"`, `x`, `q`, " ", "\n"}
	r := rand.New(rand.NewSource(65))
	for i := 0; i < 50000; i++ {
		var b strings.Builder
		for m := r.Intn(24); m >= 0; m-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		calls := 0
		dotEnvEscapeRe.ReplaceAllStringFunc(s, func(m string) string { calls++; return m })
		if _, n := dotEnvEscapes(s); n != calls {
			t.Fatalf("dotEnvEscapes(%q) counted %d escapes, compose's callback runs %d times", s, n, calls)
		}
	}
	for s, want := range map[string]int{"": 0, `x`: 0, `\0`: 1, `\0\0`: 2, `\01234`: 1, `\\`: 1, `\\\`: 1, `\q\n`: 1, `\$\$`: 2} {
		if _, n := dotEnvEscapes(s); n != want {
			t.Errorf("dotEnvEscapes(%q) counted %d, want %d", s, n, want)
		}
	}
	stmts, _ := composeDotEnvStatements("D=\"\\0\\n\\\"x\"\nS='\\0\\n'\nU=\\0\\n\n")
	got := map[string]int{}
	for _, st := range stmts {
		got[st.key] = st.escapes
	}
	if got["D"] != 2 || got["S"] != 0 || got["U"] != 0 || len(got) != 3 {
		t.Fatalf("escapes per value = %v, want D 2 (\\\" is no escape to compose's rewrite), S 0, U 0", got)
	}
}
