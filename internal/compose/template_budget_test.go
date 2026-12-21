package compose_test

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
)

// envRefDoc is a compose document whose web service has n environment entries, each holding ref.
func envRefDoc(n int, ref string) []byte {
	var b strings.Builder
	b.WriteString("services:\n  web:\n    image: nginx:1.27\n    environment:\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "      - Y%d=%s\n", i, ref)
	}
	return []byte(b.String())
}

// sizeFinding is the validator's finding of a document over its 16 MiB budget, or nil.
func sizeFinding(res compose.Result) *compose.Violation {
	for i, v := range res.Violations {
		if strings.Contains(v.Message, "more than 16 MiB together once") {
			return &res.Violations[i]
		}
	}
	return nil
}

// docker compose reads `${U:-${X}}` with U unset as X's whole value; Mooring's own reader takes the default
// up to the first '}', so it makes a few bytes of it. The 16 MiB budget charges each value the larger of the
// two: 15 such references to a 1 MiB value pass, the 16th is refused at its line, with no value in the
// finding.
func TestAbuse_ValidatorChargesComposesReadingOfNestedDefaults(t *testing.T) {
	env := compose.Env{"X": strings.Repeat("v", 1<<20)}
	for _, ref := range []string{"${U:-${X}}", "${U-${X}}", "${U:-$X}", "${U:-${U2:-${X}}}"} {
		t.Run(ref, func(t *testing.T) {
			if mooring := compose.Interpolate(ref, env); len(mooring) > 64 {
				t.Fatalf("the case is meant for a reference Mooring makes little of, got %d bytes", len(mooring))
			}
			if res := boundedValidate(t, envRefDoc(15, ref), env); !res.OK() {
				t.Fatalf("15 MiB refused: %s", res.Error())
			}
			doc := envRefDoc(17, ref)
			res := boundedValidate(t, doc, env)
			f := sizeFinding(res)
			if f == nil {
				t.Fatalf("17 MiB as compose reads it accepted, or refused for another reason: %s", res.Error())
			}
			if f.Line != 20 { // line 5 is the first entry; the 16th takes the document over
				t.Errorf("line %d, want 20", f.Line)
			}
			if strings.Contains(res.Error(), "vvvvvvvv") {
				t.Error("the value is in the findings")
			}
			if fs := boundedFileSecrets(t, doc, env); fs != nil {
				t.Errorf("FileSecrets read a refused document: %v", fs)
			}
		})
	}
}

// The other way round: Mooring's reader takes `${A B}` as the name "A B" (a .env key may hold a space), compose
// as A followed by text it refuses. Mooring builds A B's whole value, so that is what is charged: the
// validator's own work stays within the budget too.
func TestAbuse_ValidatorChargesMooringsOwnReading(t *testing.T) {
	env := compose.Env{"A B": strings.Repeat("v", 1<<20)}
	if res := boundedValidate(t, envRefDoc(15, "${A B}"), env); !res.OK() {
		t.Fatalf("15 MiB refused: %s", res.Error())
	}
	if f := sizeFinding(boundedValidate(t, envRefDoc(17, "${A B}"), env)); f == nil || f.Line != 20 {
		t.Fatalf("17 MiB as Mooring reads it: finding %+v, want one at line 20", f)
	}
}

// A name the env doesn't set can still be one of docker compose's own process variables (HOME, PATH, what the
// docker CLI adds), which compose fills in, and a process variable wins over the env file's value of the same
// name. Each reference is charged at least the longest value that environment can hold.
func TestAbuse_ValidatorChargesComposesOwnEnvironment(t *testing.T) {
	outside := compose.ProcessEnvValueMax()
	if outside < 4096 {
		t.Fatalf("ProcessEnvValueMax %d, want at least 4096", outside)
	}
	over := (16<<20)/outside + 1 // each entry is charged more than outside: these come to more than 16 MiB
	for _, env := range []compose.Env{nil, {"HOME": ""}} {
		if res := boundedValidate(t, envRefDoc(over, "${HOME}"), env); sizeFinding(res) == nil {
			t.Errorf("env %v: %d references to HOME accepted, or refused for another reason: %s", env, over, res.Error())
		}
		if res := boundedValidate(t, envRefDoc(over/2, "${HOME}"), env); !res.OK() {
			t.Errorf("env %v: %d references to HOME refused: %s", env, over/2, res.Error())
		}
	}
}

// With docker compose installed (its `config` needs no daemon and starts nothing): for each shape of reference,
// the largest number of them the validator accepts fills in, as compose reads the document, to no more than the
// validator's 16 MiB, and one more is refused.
func TestAbuse_ValidatorBudgetHoldsAsComposeReadsTheDocument(t *testing.T) {
	p := newComposeProbe(t)
	value := strings.Repeat("x", 256<<10)
	env := compose.Env{"X": value}
	envFile := []byte("X='" + value + "'\n") // as Mooring writes it (encodeEnvFileValue): taken literally
	const maxN = 100                         // 25 MiB of X with one reference per entry
	for _, ref := range []string{"${X}", "$X", "${U:-${X}}", "${U-${X}}", "${U:-$X$X}", "${U:-${U2:-${X}}}", "${X:-${X}}"} {
		t.Run(ref, func(t *testing.T) {
			ok := func(n int) bool { return boundedValidate(t, envRefDoc(n, ref), env).OK() }
			// The count accepted is monotonic in n: the largest one is found by bisection.
			lo, hi := 0, maxN+1 // ok(lo) or lo == 0; !ok(hi) or hi == maxN+1
			for hi-lo > 1 {
				if mid := (lo + hi) / 2; ok(mid) {
					lo = mid
				} else {
					hi = mid
				}
			}
			if lo == 0 {
				t.Fatal("not even one reference accepted")
			}
			out, err := p.run(string(envRefDoc(lo, ref)), envFile, "config", "--format", "json")
			if err != nil {
				t.Fatalf("docker compose config: %v", err)
			}
			var doc struct {
				Services map[string]struct {
					Environment map[string]*string `json:"environment"`
				} `json:"services"`
			}
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("compose config output: %v", err)
			}
			total := 0
			keys := make([]string, 0, lo)
			for k, v := range doc.Services["web"].Environment {
				if v != nil {
					total += len(*v)
				}
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if len(keys) != lo {
				t.Fatalf("compose read %d entries, want %d", len(keys), lo)
			}
			if total > compose.MaxInterpolated {
				t.Fatalf("the validator accepts %d references; compose fills them in to %d bytes, more than its %d", lo, total, compose.MaxInterpolated)
			}
			if hi > maxN {
				t.Fatalf("%d references accepted: the bound is never reached", maxN)
			}
			t.Logf("%s: %d accepted, compose makes %.1f MiB of them", ref, lo, float64(total)/(1<<20))
		})
	}
}
