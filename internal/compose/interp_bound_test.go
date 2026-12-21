package compose_test

import (
	"math/rand"
	"runtime"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
)

// oldInterpolate is Interpolate as it was before it was split into a scanner shared with
// InterpolateLimit, kept to show the split changed no result.
func oldInterpolate(raw string, env compose.Env) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '$' {
			b.WriteByte(c)
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '{' {
			end := strings.IndexByte(raw[i+2:], '}')
			if end < 0 {
				b.WriteByte('$')
				continue
			}
			b.WriteString(oldResolveExpr(raw[i+2:i+2+end], env))
			i = i + 2 + end
			continue
		}
		j := i + 1
		if j < len(raw) && (raw[j] == '_' || raw[j] >= 'A' && raw[j] <= 'Z' || raw[j] >= 'a' && raw[j] <= 'z') {
			k := j + 1
			for k < len(raw) && (raw[k] == '_' || raw[k] >= 'A' && raw[k] <= 'Z' || raw[k] >= 'a' && raw[k] <= 'z' || raw[k] >= '0' && raw[k] <= '9') {
				k++
			}
			b.WriteString(env[raw[j:k]])
			i = k - 1
			continue
		}
		b.WriteByte('$')
	}
	return b.String()
}

func oldResolveExpr(expr string, env compose.Env) string {
	name, op, arg := expr, "", ""
	for idx := 0; idx < len(expr); idx++ {
		if expr[idx] == ':' || expr[idx] == '-' || expr[idx] == '?' || expr[idx] == '+' {
			name = expr[:idx]
			rest := expr[idx:]
			if len(rest) >= 2 && rest[0] == ':' {
				op, arg = rest[:2], rest[2:]
			} else {
				op, arg = rest[:1], rest[1:]
			}
			break
		}
	}
	val, set := env[name]
	switch op {
	case ":-", "-":
		if !set || (op == ":-" && val == "") {
			return arg
		}
		return val
	case ":+", "+":
		if set && (op == "+" || val != "") {
			return arg
		}
		return ""
	default:
		return val
	}
}

var interpEnv = compose.Env{"A": "alpha", "B": "", "C_1": "c$1", "D": "${A}", "": "empty-name"}

var interpCorpus = []string{
	"", "$", "$$", "$$$", "a$", "${", "${A", "$A", "$A$B", "${A}", "${A}${A}", "x${A}y", "$9", "$-", "$ A",
	"${A:-d}", "${B:-d}", "${B-d}", "${N-d}", "${A:+alt}", "${B:+alt}", "${B+alt}", "${N+alt}", "${A?m}", "${N:?m}",
	"${}", "${:-x}", "${A:-${A}}", "${A:-${A}}}", "$C_1x", "${C_1}", "$D", "pa$$word", "$${A}", "$$$A", "${A}$",
	"tail $", "${ A }", "${A}{B}", "\x00$A\x00", "é$Aé", "$_", "$__x", "${A-}", "${A:}", "${A:x}",
	"${B-}${B-}}}}", "${A-}${A}}", "${A:-x}y\n${B+}z", "${A?}${B:?}${N-${A}}}",
}

func TestInterpolateMatchesTheOldScanner(t *testing.T) {
	check := func(raw string) {
		t.Helper()
		want := oldInterpolate(raw, interpEnv)
		if got := compose.Interpolate(raw, interpEnv); got != want {
			t.Fatalf("Interpolate(%q) = %q, the old scanner gave %q", raw, got, want)
		}
		for _, max := range []int{len(want), len(want) + 1, 1 << 20} {
			if got, ok := compose.InterpolateLimit(raw, interpEnv.Get, max); !ok || got != want {
				t.Fatalf("InterpolateLimit(%q, %d) = %q %v, want %q", raw, max, got, ok, want)
			}
		}
		if len(want) > 0 {
			if got, ok := compose.InterpolateLimit(raw, interpEnv.Get, len(want)-1); ok || got != "" {
				t.Fatalf("InterpolateLimit(%q, %d) = %q %v, want refused (result is %d bytes)", raw, len(want)-1, got, ok, len(want))
			}
		}
	}
	for _, raw := range interpCorpus {
		check(raw)
	}
	r := rand.New(rand.NewSource(1))
	pieces := []string{"$", "{", "}", "A", "B", "C_1", "N", ":", "-", "+", "?", "x", "$$", "${A}", " ", "9", "_"}
	for i := 0; i < 20000; i++ {
		var b strings.Builder
		for n := r.Intn(12); n >= 0; n-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		check(b.String())
	}
}

func FuzzInterpolateLimit(f *testing.F) {
	for _, raw := range interpCorpus {
		f.Add(raw, 64)
	}
	f.Fuzz(func(t *testing.T, raw string, max int) {
		want := oldInterpolate(raw, interpEnv)
		if got := compose.Interpolate(raw, interpEnv); got != want {
			t.Fatalf("Interpolate(%q) = %q, the old scanner gave %q", raw, got, want)
		}
		got, ok := compose.InterpolateLimit(raw, interpEnv.Get, max)
		if ok != (len(want) <= max) || ok && got != want || !ok && got != "" {
			t.Fatalf("InterpolateLimit(%q, %d) = %q %v; the result is %q", raw, max, got, ok, want)
		}
	})
}

// allocated is the number of bytes fn allocates.
func allocated(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A string naming a 1 MiB variable 100,000 times would be 100 GiB: InterpolateLimit works out the length
// first and builds nothing.
func TestAbuse_InterpolateLimitBuildsNothingPastTheLimit(t *testing.T) {
	env := compose.Env{"BIG": strings.Repeat("x", 1<<20)}
	raw := strings.Repeat("${BIG}", 100_000)
	var ok bool
	n := allocated(func() {
		bounded(t, "InterpolateLimit", func() bool { _, ok = compose.InterpolateLimit(raw, env.Get, 16<<20); return ok })
	})
	if ok {
		t.Fatal("a 100 GiB result was accepted")
	}
	if n > 1<<20 {
		t.Errorf("refusing it allocated %d bytes", n)
	}
}

const bigVar = "BIG"

// docWithRefs is a compose document whose web service names ${BIG} in n environment entries.
func docWithRefs(n int) []byte {
	var b strings.Builder
	b.WriteString("services:\n  web:\n    image: nginx:1.27\n    environment:\n")
	for i := 0; i < n; i++ {
		b.WriteString("      - X")
		b.WriteString(strings.Repeat("A", i%7))
		b.WriteString("=${" + bigVar + "}\n")
	}
	return []byte(b.String())
}

// The validator interpolates every value that holds a variable, and each reference inserts the whole
// value: 10,000 references to a 1 MiB value would be 10 GiB in the validator (and then in docker
// compose). The document is refused once its interpolated values pass 16 MiB together, with the line,
// never the value, and without building them.
func TestAbuse_ValidatorBoundsTheInterpolatedValues(t *testing.T) {
	value := strings.Repeat("v", 1<<20)
	env := compose.Env{bigVar: value}
	cases := map[string]struct {
		doc  []byte
		line int
	}{
		"many references":    {docWithRefs(10_000), 20}, // the 16th reference (line 5 + 15) passes 16 MiB
		"one value, many":    {[]byte("services:\n  web:\n    image: nginx:1.27\n    environment:\n      - X=" + strings.Repeat("${BIG}", 10_000) + "\n"), 5},
		"anchored then used": {[]byte("x-a: &a [\"${BIG}\", \"${BIG}\", \"${BIG}\", \"${BIG}\"]\nx-b: &b [*a, *a, *a, *a, *a]\nservices:\n  web:\n    image: nginx:1.27\n    command: *b\n"), 1},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var res compose.Result
			n := allocated(func() { res = boundedValidate(t, c.doc, env) })
			if res.OK() {
				t.Fatal("accepted")
			}
			found := false
			for _, v := range res.Violations {
				if strings.Contains(v.Message, "more than 16 MiB together once") {
					found = true
					if v.Line != c.line {
						t.Errorf("line %d, want %d", v.Line, c.line)
					}
				}
			}
			if !found {
				t.Fatalf("no size finding: %s", res.Error())
			}
			if strings.Contains(res.Error(), "vvvvvvvv") {
				t.Error("the value is in the findings")
			}
			if limit := uint64(64 << 20); n > limit+uint64(len(c.doc))*8 {
				t.Errorf("validating allocated %d MiB", n>>20)
			}
			if fs := boundedFileSecrets(t, c.doc, env); fs != nil {
				t.Errorf("FileSecrets read a refused document: %v", fs)
			}
		})
	}
	// Just under the bound: 15 references to the 1 MiB value are judged as before.
	if res := boundedValidate(t, docWithRefs(15), env); !res.OK() {
		t.Errorf("15 MiB of interpolated values: %s", res.Error())
	}
}
