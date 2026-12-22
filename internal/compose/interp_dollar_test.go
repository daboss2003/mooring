package compose_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
)

// docker compose's template handles each '$' at which its pattern matches — `$$`, `$NAME`, `${` — with a call
// of its own, and reads an env file four times per call: `A=` and 1 MB of '$' took 1.44 s of compose's CPU per
// `config -q`, `A="` and 524,000 `\$` 1.66 s, a compose file of 1 MB of `$$` (what the generator writes for a
// mooring.yaml value of 520 KB of '$') 0.4 to 0.9 s (Apple M1), while none of them had a `${` the work bound
// counted. Each such '$' is now charged compose.RescanPerDollar bytes of compose.MaxRescan.

// dollars is how many '$' the work bound lets through in one value: MaxRescan / RescanPerDollar.
const dollars = compose.MaxRescan / compose.RescanPerDollar

// The reported env files are refused as work, naming the key, in milliseconds; up to the bound a value of `$$`
// passes, one more is refused; ordinary files with '$' in them pass.
func TestAbuse_DotEnvBoundChargesEveryDollar(t *testing.T) {
	for name, data := range map[string]string{
		"1 MB of $":                    "A=" + strings.Repeat("$", 1_048_000) + "\n",
		"524,000 \\$ in double quotes": "A=\"" + strings.Repeat(`\$`, 524_000) + "\"\n",
		"200,000 ${":                   "A=" + strings.Repeat("${", 200_000) + "\n",
	} {
		start := time.Now()
		ex := bounded(t, "DotEnvBound", func() *compose.DotEnvExcess {
			_, ex := compose.DotEnvBound([]byte(data), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
			return ex
		})
		if ex == nil || !ex.Work || ex.Key != "A" || ex.Other {
			t.Errorf("%s: refusal %+v, want the work bound at A", name, ex)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s: refusing it took %s", name, d)
		}
	}
	for n, accept := range map[int]bool{dollars: true, dollars + 1: false} {
		_, ex := compose.DotEnvBound([]byte("A="+strings.Repeat("$$", n)+"\n"), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
		if (ex == nil) != accept {
			t.Errorf("%d $$: refusal %+v, want accepted %v", n, ex, accept)
		}
	}
	// Single quotes and comments are never filled in: no charge.
	literal := "J='" + strings.Repeat("$x", 2*dollars) + "'\n# " + strings.Repeat("$HOME ", 2*dollars) + "\n"
	if _, ex := compose.DotEnvBound([]byte(literal), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal); ex != nil {
		t.Errorf("single-quoted and comment '$' charged: %+v", ex)
	}
	ordinary := "HASH='$2y$10$abcdefghijklmnopqrstuv'\nPASS=pa$$word\nPRICE=5$\n" + strings.Repeat("URL=${SCHEME:-https}://$HOST:${PORT}/$PATH_PREFIX\n", 100)
	if _, ex := compose.DotEnvBound([]byte(ordinary), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal); ex != nil {
		t.Errorf("an ordinary file refused: %+v", ex)
	}
}

// rescanFinding is the validator's work finding (MaxRescan), or nil.
func rescanFinding(res compose.Result) *compose.Violation {
	for i, v := range res.Violations {
		if strings.Contains(v.Message, "costs docker compose more than 1 MiB of text read") {
			return &res.Violations[i]
		}
	}
	return nil
}

// A compose file: every '$' that starts a match counts, `$$` included (a reference to a name counts at least
// 4 KiB against the 16 MiB budget, which stops those first). The generator writes each '$' of a mooring.yaml
// value as `$$`, so a value of many '$' is refused at its line; up to the bound it passes.
func TestAbuse_ValidatorChargesEveryDollar(t *testing.T) {
	res := boundedValidate(t, argDoc(strings.Repeat("$$", dollars+1)), nil)
	if f := rescanFinding(res); f == nil || f.Line != 5 || !f.Hard {
		t.Errorf("%d $$: finding %+v, want the work bound at line 5, hard: %s", dollars+1, f, res.Error())
	}
	for _, arg := range []string{strings.Repeat("$$", dollars), strings.Repeat("$-", 4*dollars), strings.Repeat("$$", dollars/2) + strings.Repeat("${B:-}", 100)} {
		if res := boundedValidate(t, argDoc(arg), nil); !res.OK() {
			t.Errorf("%.8s: %s", arg, res.Error())
		}
	}
	def := func(value string) string {
		return "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    services:\n      web:\n        image: nginx:1.27\n        env:\n          PRICES: \"" + value + "\"\n"
	}
	small := generated(t, def("costs 5$ or 4$"))
	if !strings.Contains(string(small), "costs 5$$ or 4$$") {
		t.Fatalf("the test's premise: the generator writes '$' as $$:\n%s", small)
	}
	if res := boundedValidate(t, small, nil); !res.OK() {
		t.Errorf("a value with two '$': %s", res.Error())
	}
	res = boundedValidate(t, generated(t, def(strings.Repeat("$", dollars+1))), nil)
	if f := rescanFinding(res); f == nil || f.Line == 0 {
		t.Errorf("a value of %d '$': %s", dollars+1, res.Error())
	}
}

// With docker compose installed (`config` needs no daemon and starts nothing): for each shape of '$', the
// largest env file and compose file Mooring accepts cost compose well under a second of CPU per call (logged:
// 0.07 to 0.22 s on an Apple M1, the most for 1 MB of '$' that start no match, which aren't charged), where the
// reported ones took 0.4 to 1.7 s.
func TestAbuse_AcceptedDollarsAreCheapForCompose(t *testing.T) {
	p := newComposeProbe(t)
	minimal := "services:\n  web:\n    image: nginx:1.27\n"
	// Intentional: the limit scales with this machine. A plain 1 MB .env costs compose ~0.06 s on an Apple M1
	// and about three times that on a CI runner, where the accepted 1 MB of '$-' took 0.65 s against 0.21 s on
	// the M1. 600 ms or ten plain files, whichever is more: the reported shapes cost 7 to 28 plain files.
	plain := []byte("A=" + strings.Repeat("a", 1_000_000) + "\n")
	base := p.composeCPU(minimal, plain)
	for i := 0; i < 2; i++ {
		base = min(base, p.composeCPU(minimal, plain))
	}
	limit := max(600*time.Millisecond, 10*base)
	t.Logf("plain 1 MB .env: %s CPU; limit %s", base.Round(time.Millisecond), limit.Round(time.Millisecond))
	report := func(name string, n int, cpu time.Duration) {
		t.Logf("%s: largest accepted n = %d, compose config -q: %s CPU", name, n, cpu.Round(time.Millisecond))
		if cpu > limit {
			t.Errorf("%s: %s of compose's CPU for an accepted file", name, cpu)
		}
	}
	dotenvs := map[string]func(n int) []byte{
		".env: n $$":                   func(n int) []byte { return []byte("A=" + strings.Repeat("$$", n) + "\n") },
		".env: n unset $B":             func(n int) []byte { return []byte("A=" + strings.Repeat("$B", n) + "\n") },
		".env: n unset ${B}":           func(n int) []byte { return []byte("A=" + strings.Repeat("${B}", n) + "\n") },
		".env: n \\$ in double quotes": func(n int) []byte { return []byte("A=\"" + strings.Repeat(`\$`, n) + "\"\n") },
		".env: n lines of $$":          func(n int) []byte { return []byte(strings.Repeat("A=$$\n", n)) },
		".env: n unset $B, then $- up to 1 MB": func(n int) []byte {
			return []byte("A=" + strings.Repeat("$B", n) + strings.Repeat("$-", (1_000_000-2*n)/2) + "\n")
		},
	}
	for name, data := range dotenvs {
		n := largest(t, 200_000, func(n int) bool {
			_, ex := compose.DotEnvBound(data(n), compose.ProcessEnvValueMax(), dotEnvMaxValue, dotEnvMaxTotal)
			return ex == nil
		})
		report(name, n, p.composeCPU(minimal, data(n)))
	}
	docs := map[string]func(n int) []byte{
		"compose file: n $$":       func(n int) []byte { return argDoc(strings.Repeat("$$", n)) },
		"compose file: n unset $B": func(n int) []byte { return argDoc(strings.Repeat("$B", n)) },
		"compose file: n $$ in 64 environment entries": func(n int) []byte {
			var b strings.Builder
			b.WriteString("services:\n  web:\n    image: nginx:1.27\n    environment:\n")
			for i := 0; i < 64; i++ {
				fmt.Fprintf(&b, "      - K%d=%s\n", i, strings.Repeat("$$", n/64))
			}
			return []byte(b.String())
		},
		"generated: a mooring.yaml value of n $": func(n int) []byte {
			return generated(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    services:\n      web:\n        image: nginx:1.27\n        env:\n          V: \""+strings.Repeat("$", n)+"\"\n")
		},
	}
	for name, doc := range docs {
		n := largest(t, 200_000, func(n int) bool { return boundedValidate(t, doc(n), nil).OK() })
		report(name, n, p.composeCPU(string(doc(n)), nil))
	}
}
