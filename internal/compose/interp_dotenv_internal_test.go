package compose

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// composeNamePattern is docker compose's template name, as compose-go v2.16.1 writes it.
var composeNamePattern = regexp.MustCompile(`^(?i:[_a-z][_a-z0-9]*)`)

// The variable name refBound reads after a '$' or '${' is the one compose's own pattern matches, the two
// non-ASCII letters Go's case folding adds (U+212A, U+017F) included: another name would bound the wrong
// variable.
func TestRefBoundNamesAreComposesNames(t *testing.T) {
	pieces := []string{"A", "b", "_", "0", "9", "K", "K", "s", "ſ", "é", "-", ".", "{", "}", " ", "ß", "İ", "k"}
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 50000; i++ {
		var b strings.Builder
		for n := r.Intn(6); n >= 0; n-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		for _, prefix := range []string{"$", "${"} {
			var got []string
			refBound(prefix+s, func(name string) int { got = append(got, name); return 0 }, 1<<20)
			want := composeNamePattern.FindString(s)
			if prefix == "$" && strings.HasPrefix(s, "{") {
				want = composeNamePattern.FindString(s[1:])
			}
			switch {
			case want == "" && len(got) > 0:
				t.Fatalf("%q: bound a reference to %q, compose reads no name", prefix+s, got[0])
			case want != "" && (len(got) == 0 || got[0] != want):
				t.Fatalf("%q: bound the name %q, compose's pattern reads %q", prefix+s, got, want)
			}
		}
	}
}

// refBound counts each '$' that starts a reference once, `$$` as a literal, and stops past its limit.
func TestRefBound(t *testing.T) {
	size := func(name string) int { return map[string]int{"A": 10, "B": 100}[name] }
	for s, want := range map[string]int{
		"":           0,
		"$A":         2 + 10,
		"${A}${B}":   8 + 110,
		"$$A":        3,
		"$$$A":       4 + 10,
		"${U:-$A$B}": 10 + 110,
		"${A:+${B}}": 10 + 110,
		"$":          1,
		"x$":         2,
		"${}":        3,
		"$1A":        3,
		"\u212a$B.":  len("\u212a$B.") + 100,
		"$B\u212a":   len("$B\u212a"),
	} {
		if got := refBound(s, size, 1<<20); got != want {
			t.Errorf("refBound(%q) = %d, want %d", s, got, want)
		}
	}
	if got := refBound(strings.Repeat("$B", 1000), size, 500); got != 501 {
		t.Errorf("past the limit: %d, want 501", got)
	}
}

// dotEnvEscapes is compose-go's expandEscapes (dotenv/parser.go) for the cases that matter to the bound: an
// escape that makes a '$' (`\0044`, and `\$` → `$$`) and one Go refuses (kept as compose keeps it).
func TestDotEnvEscapes(t *testing.T) {
	for in, want := range map[string]string{
		`\0044{A}`:   "${A}",
		`\$A`:        "$$A",
		`a\nb`:       "a\nb",
		`\012`:       `\12`, // \0 rewritten to \, then refused by Go: compose keeps the rewritten text
		`\0`:         `\`,
		`\0101\0102`: "AB",
		`\q`:         `\q`,
		`\\$A`:       `\$A`,
		`\"`:         `"`,
	} {
		if got, _ := dotEnvEscapes(in); got != want {
			t.Errorf("dotEnvEscapes(%q) = %q, want %q", in, got, want)
		}
	}
}
