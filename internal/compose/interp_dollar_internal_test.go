package compose

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// composeTemplatePattern is docker compose's template pattern, as compose-go v2.16.1 builds it
// (template/template.go: DefaultPattern).
var composeTemplatePattern = regexp.MustCompile(`^\$(?i:(?P<escaped>\$)|(?P<named>[_a-z][_a-z0-9]*)|{(?:(?P<braced>[_a-z][_a-z0-9]*(?::?[-+?](.*))?)}|(?P<invalid>)))`)

// slowDollarWork is dollarWork by brute force: each '$' left to right ($$ one pair), charged when compose's own
// pattern matches there.
func slowDollarWork(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		m := composeTemplatePattern.FindStringSubmatchIndex(s[i:])
		if m == nil {
			continue
		}
		n += RescanPerDollar
		if m[2] >= 0 { // escaped: the pair is one match
			i++
		}
	}
	return n
}

// dollarWork charges exactly the '$' at which compose's pattern matches — `$$` once per pair, `$NAME` with the
// two non-ASCII letters Go's case folding adds, `${` whatever follows — on random text of the pieces that
// matter, and stops past its limit.
func TestDollarWorkMatchesComposesPattern(t *testing.T) {
	pieces := []string{"$", "$", "$$", "{", "}", "A", "b", "_", "1", "K", "ſ", "é", "-", ":", "+", "?", " ", "\n", "x", "\\"}
	r := rand.New(rand.NewSource(64))
	for n := 0; n < 50000; n++ {
		var b strings.Builder
		for m := r.Intn(24); m >= 0; m-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		want := slowDollarWork(s)
		if got := dollarWork(s, 1<<40); got != want {
			t.Fatalf("dollarWork(%q) = %d, compose's pattern matches %d times (%d)", s, got, want/RescanPerDollar, want)
		}
		if want > 100 {
			if got := dollarWork(s, 100); got != 101 {
				t.Fatalf("dollarWork(%q) with a limit of 100 = %d, want 101", s, got)
			}
		}
	}
	for s, matches := range map[string]int{
		"":                  0,
		"$":                 0,
		"x$":                0,
		"$$":                1,
		"$$$":               1,
		"$$$$":              2,
		"$A$1$-$ ${${}$B":   4, // $A, ${, ${, $B
		"$\u212a$\u017f$é":  2,
		"${NAME:-}":         1,
		"pa$$word $2y$10$x": 2, // $$ and $x
	} {
		if got := dollarWork(s, 1<<20); got != matches*RescanPerDollar {
			t.Errorf("dollarWork(%q) = %d, want %d matches", s, got, matches)
		}
	}
}
