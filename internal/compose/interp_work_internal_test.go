package compose

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// composeOperatorRef is the start of what docker compose's template (compose-go v2.16.1) reads with its
// `(.*)`: `${`, a name, then an operator.
var composeOperatorRef = regexp.MustCompile(`^\$\{(?i:[_a-z][_a-z0-9]*):?[-+?]`)

// slowRefWork is refWork by brute force: each line, each '$' left to right ($$ a literal), and for a
// reference compose's pattern reads with an operator, the rest of the line and refBound of it.
func slowRefWork(s string, size func(string) int) (rescan, recopy int) {
	for _, line := range strings.Split(s, "\n") {
		for i := 0; i < len(line); i++ {
			if line[i] != '$' || i+1 == len(line) {
				continue
			}
			if line[i+1] == '$' {
				i++
				continue
			}
			if composeOperatorRef.MatchString(line[i:]) {
				rescan += len(line) - i
				recopy += refBound(line[i:], size, 1<<40)
			}
		}
	}
	return rescan, recopy
}

// refWork's two passes agree with the brute force on random text made of the pieces that matter: '$', the
// braces, every operator, names (the Kelvin sign included), line breaks.
func TestRefWorkMatchesBruteForce(t *testing.T) {
	pieces := []string{"$", "$", "{", "}", "-", ":", "+", "?", "A", "B", "_", "1", "x", " ", "\n", "K", "${A:-", "${B-", "${A}", "$$"}
	size := func(name string) int { return map[string]int{"A": 10, "B": 1000}[name] + len(name) }
	r := rand.New(rand.NewSource(8))
	for n := 0; n < 50000; n++ {
		var b strings.Builder
		for m := r.Intn(30); m >= 0; m-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		wantRescan, wantRecopy := slowRefWork(s, size)
		gotRescan, gotRecopy := refWork(s, size, 1<<40, 1<<40)
		if gotRescan != wantRescan || gotRecopy != wantRecopy {
			t.Fatalf("refWork(%q) = %d, %d; brute force %d, %d", s, gotRescan, gotRecopy, wantRescan, wantRecopy)
		}
		// Past a limit, it stops at limit+1.
		if wantRescan > 5 {
			if got, _ := refWork(s, size, 5, 1<<40); got != 6 {
				t.Fatalf("refWork(%q) with a rescan limit of 5 = %d, want 6", s, got)
			}
		}
		if wantRecopy > 5 {
			if _, got := refWork(s, size, 1<<40, 5); got != 6 {
				t.Fatalf("refWork(%q) with a recopy limit of 5 = %d, want 6", s, got)
			}
		}
	}
	for s, want := range map[string][2]int{
		"${NAME:-}":        {9, 9 + 1004},                       // the generator's optional reference: its own text
		"KEY=${NAME:-}":    {9, 9 + 1004},                       // from its '$'
		"${B-}${B-}":       {10 + 5, 10 + 2008 + 5 + 1004},      // each one: the rest of the line, and what it fills in to
		"${B}${B}":         {0, 0},                              // no operator: read once
		"$B-x":             {0, 0},                              // not braced
		"$${B-}":           {0, 0},                              // a literal '$', then text
		"${B-}\n${B}":      {5, 5 + 1004},                       // a line ends at '\n'
		"${B-${A:+x}}tail": {16 + 12, 16 + 1004 + 14 + 12 + 14}, // nested: each its own rest of the line
	} {
		size := func(name string) int { return map[string]int{"NAME": 1004, "B": 1004, "A": 14}[name] }
		if r1, r2 := refWork(s, size, 1<<40, 1<<40); r1 != want[0] || r2 != want[1] {
			t.Errorf("refWork(%q) = %d, %d; want %d, %d", s, r1, r2, want[0], want[1])
		}
	}
}

// A line by line reading takes the text compose's own reading takes literally for text too, where every line
// reader agrees: a comment line, a single-quoted value on one line. Not a single-quoted value over several
// lines (a line reader reads its lines as values), nor anything past a line compose refuses.
func TestMaskLiteralOnlyWhereEveryReaderAgrees(t *testing.T) {
	cases := []struct {
		src, want string
	}{
		{"# $A\nB=1\n", "# _A\nB=1\n"},
		{"  # $A ${B}\n", "  # _A _{B}\n"},
		{"J='{\"$ref\": \"#/x\"}'\n", "J='{\"_ref\": \"#/x\"}'\n"},
		{"J='$A' # $B\n", "J='_A' # $B\n"},                         // a comment after a value: part of the value to a line reader
		{"Q='$A\n$B'\n", "Q='$A\n$B'\n"},                           // over several lines
		{"D=\"$A\"\n# $B\n", "D=\"$A\"\n# _B\n"},                   // double quotes are filled in
		{"U=$A # $B\n", "U=$A # $B\n"},                             // an unquoted value's comment is cut by compose only
		{"bad key=1\n# $A\nJ='$B'\n", "bad key=1\n# $A\nJ='$B'\n"}, // past a refused line
		{"X=\"unterminated\n# $A\n", "X=\"unterminated\n# $A\n"},
	}
	for _, c := range cases {
		_, literal := composeDotEnvStatements(c.src)
		if got := maskLiteral(c.src, literal); got != c.want {
			t.Errorf("%q: masked %q, want %q", c.src, got, c.want)
		}
	}
}

// 1023 values of 4 KiB each as compose can fill them in, then a single-quoted certificate over several lines:
// compose reads the certificate literally and the values stay under 4 MiB; read line by line, a line of the
// certificate is a KEY= line of its own and takes the values over. The refusal names no key: the name it
// would give is part of the certificate.
func TestAbuse_DotEnvBoundNamesNoKeyFromAValue(t *testing.T) {
	const outside, maxValue, maxTotal = 4096, 1 << 20, 4 << 20
	var b strings.Builder
	for i := 0; i < 1023; i++ {
		b.WriteString("R" + strings.Repeat("0", 4-len(itoa(i))) + itoa(i) + "=$X\n")
	}
	b.WriteString("PEM='-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n", 30) + "TOPSECRETTAIL==\n-----END PRIVATE KEY-----'\n") // gitleaks:allow
	data := []byte(b.String())

	stmts, literal := composeDotEnvStatements(string(data))
	if _, ex := boundDotEnv(stmts, outside, nil, maxValue, maxTotal); ex != nil {
		t.Fatalf("the test's premise: compose's own reading refuses it: %+v", ex)
	}
	lines := lineDotEnvStatements(maskLiteral(string(data), literal))
	if _, ex := boundDotEnv(lines, outside, nil, maxValue, maxTotal); ex == nil || ex.Key != "TOPSECRETTAIL" {
		t.Fatalf("the test's premise: the line reading refuses it at the certificate's line, got %+v", ex)
	}
	_, ex := DotEnvBound(data, outside, maxValue, maxTotal)
	if ex == nil || !ex.Other || ex.Key != "" || !ex.Total {
		t.Fatalf("refusal %+v, want the total passed in another reading, with no key", ex)
	}
}

// Past a line docker compose refuses the reading goes on (that can only add to the bound), but a refusal there
// names no key: compose reads nothing past that line, so what looks like a key may be part of a value.
func TestDotEnvBoundNamesNoKeyPastARefusedLine(t *testing.T) {
	var b strings.Builder
	b.WriteString("bad key=1\nA0=" + strings.Repeat("x", 64) + "\n")
	for i := 1; i <= 20; i++ {
		b.WriteString("A" + itoa(i) + "=${A" + itoa(i-1) + "}${A" + itoa(i-1) + "}\n")
	}
	_, ex := DotEnvBound([]byte(b.String()), 4096, 1<<20, 4<<20)
	if ex == nil || !ex.Other || ex.Key != "" {
		t.Fatalf("refusal %+v, want one with no key", ex)
	}
	_, ex = DotEnvBound([]byte(strings.TrimPrefix(b.String(), "bad key=1\n")), 4096, 1<<20, 4<<20)
	if ex == nil || ex.Other || !strings.HasPrefix(ex.Key, "A") {
		t.Fatalf("without the refused line: %+v, want the key named", ex)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}
