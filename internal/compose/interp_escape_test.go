package compose_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
)

// docker compose rewrites the escapes of a double-quoted .env value (`\0`, `\0NNN`, `\n`, `\\`, `\$` …) with a
// call of its own per escape (compose-go's expandEscapes), in each of the four readings of the file a call
// makes: `C="` and 1 MB of `\0` took 0.47 s of compose's CPU per `config -q`, with 16,000 `$$` added 0.52 s
// (Compose v5.6, Apple M1), and Mooring charged the escapes nothing. Each is now charged
// compose.RescanPerDollar bytes of compose.MaxRescan, as a '$' is; a `\$` becomes `$$`, which is charged too.

func dotEnvBoundOf(data string) *compose.DotEnvExcess {
	_, ex := compose.DotEnvBound([]byte(data), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
	return ex
}

// The reported files are refused as work at their key, in milliseconds; up to the bound a value of escapes
// passes and one more is refused, whatever the escape; escapes and '$' share the budget; escapes outside double
// quotes, which compose doesn't rewrite, cost nothing.
func TestAbuse_DotEnvBoundChargesEveryEscape(t *testing.T) {
	// Intentional: the limit scales with this machine, as in TestAbuse_AcceptedEscapesAreCheapForCompose. A
	// plain 1 MB value takes ~5 ms on an Apple M1 and the reported files 5 to 100 ms; under a loaded security
	// gate the same refusal took 1.7 s against a fixed 1 s limit. Each side is the best of three runs.
	fastest := func(data string) (time.Duration, *compose.DotEnvExcess) {
		best, ex := time.Duration(1<<62), (*compose.DotEnvExcess)(nil)
		for i := 0; i < 3; i++ {
			start := time.Now()
			ex = bounded(t, "DotEnvBound", func() *compose.DotEnvExcess { return dotEnvBoundOf(data) })
			best = min(best, time.Since(start))
		}
		return best, ex
	}
	plain, _ := fastest(`C="` + strings.Repeat("a", 1_048_000) + "\"\n")
	limit := max(time.Second, 60*plain)
	for name, data := range map[string]string{
		"1 MB of \\0":                   `C="` + strings.Repeat(`\0`, 524_000) + "\"\n",
		"1 MB of \\0 and 16,000 $$":     `C="` + strings.Repeat(`\0`, 500_000) + strings.Repeat("$$", 16_000) + "\"\n",
		"\\0101 on many lines":          `C="` + strings.Repeat(`\0101`+"\n", 100_000) + "\"\n",
		"one escape per value, n lines": strings.Repeat(`C="\n"`+"\n", dollars+1),
	} {
		d, ex := fastest(data)
		if ex == nil || !ex.Work || ex.Key != "C" || ex.Other {
			t.Errorf("%s: refusal %+v, want the work bound at C", name, ex)
		}
		if d > limit {
			t.Errorf("%s: refusing it took %s (plain 1 MB value %s, limit %s)", name, d, plain, limit)
		}
	}
	// (`\"` is not among them: compose keeps the quote and drops the backslash before it rewrites escapes.)
	for _, esc := range []string{`\0`, `\0101`, `\n`, `\\`, `\a`, `\012`} {
		for n, accept := range map[int]bool{dollars: true, dollars + 1: false} {
			if ex := dotEnvBoundOf(`C="` + strings.Repeat(esc, n) + "\"\n"); (ex == nil) != accept {
				t.Errorf("%d %s: refusal %+v, want accepted %v", n, esc, ex, accept)
			}
		}
	}
	// `\$` is an escape, and the `$$` it becomes is a match of compose's template: two charges.
	for n, accept := range map[int]bool{dollars / 2: true, dollars/2 + 1: false} {
		if ex := dotEnvBoundOf(`C="` + strings.Repeat(`\$`, n) + "\"\n"); (ex == nil) != accept {
			t.Errorf("%d \\$: refusal %+v, want accepted %v", n, ex, accept)
		}
	}
	for n, accept := range map[int]bool{dollars / 2: true, dollars/2 + 1: false} {
		if ex := dotEnvBoundOf(`C="` + strings.Repeat(`\0`, n) + strings.Repeat("$$", dollars/2) + "\"\n"); (ex == nil) != accept {
			t.Errorf("%d \\0 and %d $$: refusal %+v, want accepted %v", n, dollars/2, ex, accept)
		}
	}
	// Across values: the budget is the file's (each reading), not a value's.
	split := fmt.Sprintf("A=\"%s\"\nB=\"%s\"\n", strings.Repeat(`\0`, dollars/2), strings.Repeat(`\0`, dollars/2+1))
	if ex := dotEnvBoundOf(split); ex == nil || !ex.Work || ex.Key != "B" {
		t.Errorf("escapes of two values: refusal %+v, want the work bound at B", ex)
	}
	// Unquoted and single-quoted values are taken as written: no escape is charged.
	literal := "U=" + strings.Repeat(`\0`, 2*dollars) + "\nS='" + strings.Repeat(`\n`, 2*dollars) + "'\n"
	if ex := dotEnvBoundOf(literal); ex != nil {
		t.Errorf("escapes outside double quotes charged: %+v", ex)
	}
	ordinary := "CERT=\"-----BEGIN CERTIFICATE-----\\nMIIB\\nAQAB\\n-----END CERTIFICATE-----\"\nMSG=\"line one\\nline two \\\"quoted\\\" \\$5\"\n"
	if ex := dotEnvBoundOf(strings.Repeat(ordinary, 100)); ex != nil {
		t.Errorf("an ordinary file refused: %+v", ex)
	}
}

// With docker compose installed (`config` needs no daemon and starts nothing): for each escape, alone, with
// '$' or one per line, the largest .env Mooring accepts costs compose under 0.3 s of CPU per call on an
// Apple M1, or five plain 1 MB .env files on a slower or busier machine (logged: see the test's output),
// where 1 MB of `\0` took 0.47 s and 1 MB of `\$` 1.64 s.
func TestAbuse_AcceptedEscapesAreCheapForCompose(t *testing.T) {
	p := newComposeProbe(t)
	minimal := "services:\n  web:\n    image: nginx:1.27\n"
	// Intentional: the limit scales with this machine, as in TestAbuse_AcceptedDollarsAreCheapForCompose. A
	// plain 1 MB .env costs compose ~0.06 s on an Apple M1; the accepted shapes cost 1.5 to 2.7 plain files
	// and the reported ones 8 to 27. Under load the same run took 0.32 s against a fixed 0.3 s limit.
	plain := []byte("A=" + strings.Repeat("a", 1_000_000) + "\n")
	base := p.composeCPU(minimal, plain)
	for i := 0; i < 2; i++ {
		base = min(base, p.composeCPU(minimal, plain))
	}
	limit := max(300*time.Millisecond, 5*base)
	t.Logf("plain 1 MB .env: %s CPU; limit %s", base.Round(time.Millisecond), limit.Round(time.Millisecond))
	repeat := func(prefix, piece, suffix string) func(n int) []byte {
		return func(n int) []byte { return []byte(prefix + strings.Repeat(piece, n) + suffix) }
	}
	shapes := map[string]func(n int) []byte{
		"n \\0":    repeat(`C="`, `\0`, "\"\n"),
		"n \\0101": repeat(`C="`, `\0101`, "\"\n"),
		"n \\n":    repeat(`C="`, `\n`, "\"\n"),
		"n \\\\":   repeat(`C="`, `\\`, "\"\n"),
		"n \\$":    repeat(`C="`, `\$`, "\"\n"),
		"n \\0, then 1 MB of x": func(n int) []byte {
			return []byte(`C="` + strings.Repeat(`\0`, n) + strings.Repeat("x", 1_000_000) + "\"\n")
		},
		"n \\0 and as many $$":   func(n int) []byte { return []byte(`C="` + strings.Repeat(`\0$$`, n) + "\"\n") },
		"n lines of one \\0":     repeat("", `C="\0"`+"\n", ""),
		"n \\0 over 1000 values": func(n int) []byte { return manyValues(1000, `\0`, n) },
	}
	for name, data := range shapes {
		n := largest(t, 600_000, func(n int) bool {
			_, ex := compose.DotEnvBound(data(n), compose.ProcessEnvValueMax(), dotEnvMaxValue, dotEnvMaxTotal)
			return ex == nil
		})
		cpu := p.composeCPU(minimal, data(n))
		t.Logf("%s: largest accepted n = %d (%d bytes), compose config -q: %s CPU", name, n, len(data(n)), cpu.Round(time.Millisecond))
		if cpu > limit {
			t.Errorf("%s: %s of compose's CPU for an accepted file", name, cpu)
		}
	}
	// The test's premise: the reported file costs compose more than the limit.
	if cpu := p.composeCPU(minimal, []byte(`C="`+strings.Repeat(`\0`, 524_000)+"\"\n")); cpu <= limit {
		t.Logf("1 MB of \\0 took only %s here: the limit tells little on this machine", cpu)
	}
}

// manyValues is values double-quoted values that hold n escapes together.
func manyValues(values int, esc string, n int) []byte {
	var b strings.Builder
	for i := 0; i < values; i++ {
		k := n / values
		if i < n%values {
			k++
		}
		fmt.Fprintf(&b, "V%d=\"%s\"\n", i, strings.Repeat(esc, k))
	}
	return []byte(b.String())
}
