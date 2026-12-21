package compose_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
)

// The work docker compose does to fill in variables (compose.MaxRescan, compose.MaxRecopy): each braced
// reference with an operator makes compose's template read the rest of its line again and copy what that rest
// fills in to, so the work grows with the number of them times the length of the line, which none of the length
// bounds counts. Reproduced with compose v5.6: 4 .env lines of 180 `${B-}` and 260 KB of '}' took 30 s of
// compose's CPU per call; one command argument of 3400 `${B-}` and 470 KiB of '}' 69 s.

// argDoc is a compose document whose web service has one command argument, arg.
func argDoc(arg string) []byte {
	return []byte("services:\n  web:\n    image: nginx:1.27\n    command:\n      - '" + arg + "'\n")
}

// workFinding is the validator's finding of a document over MaxRescan (rescan) or MaxRecopy, or nil.
func workFinding(res compose.Result, rescan bool) *compose.Violation {
	want := "make docker compose copy what the rest of their line fills in to"
	if rescan {
		want = "make docker compose read the rest of their line again"
	}
	for i, v := range res.Violations {
		if strings.Contains(v.Message, want) {
			return &res.Violations[i]
		}
	}
	return nil
}

// The reported compose file: refused at the argument's line, in milliseconds; the same argument with
// references without an operator is read once and passes; so do the generator's own references.
func TestAbuse_ValidatorChargesOperatorReferencesTheRestOfTheirLine(t *testing.T) {
	tail := strings.Repeat("}", 470<<10)
	start := time.Now()
	res := boundedValidate(t, argDoc(strings.Repeat("${B-}", 3400)+tail), nil)
	if f := workFinding(res, true); f == nil || f.Line != 5 {
		t.Fatalf("finding %+v, want the rescan bound at line 5: %s", f, res.Error())
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("refusing it took %s", d)
	}
	for _, ref := range []string{"${B}", "$B", "$${B-}"} {
		if res := boundedValidate(t, argDoc(strings.Repeat(ref, 3400)+tail), nil); workFinding(res, true) != nil || workFinding(res, false) != nil {
			t.Errorf("%s: %s", ref, res.Error())
		}
	}
	// Many on one line with nothing after them: each copies what the ones after it fill in to, at least 4 KiB
	// each (a name compose's own environment can set), so k·k/2·4 KiB: 64 MiB at k ≈ 181.
	if res := boundedValidate(t, argDoc(strings.Repeat("${B-}", 150)), nil); !res.OK() {
		t.Errorf("150 on a line refused: %s", res.Error())
	}
	if res := boundedValidate(t, argDoc(strings.Repeat("${B-}", 200)), nil); workFinding(res, false) == nil {
		t.Errorf("200 on a line: %s", res.Error())
	}
	// The generator writes an optional secret as `KEY=${NAME:-}`, one to a value, nothing after it: 4000 of
	// them read 4000 short texts again.
	var b strings.Builder
	b.WriteString("services:\n  web:\n    image: nginx:1.27\n    environment:\n")
	env := compose.Env{}
	for i := 0; i < 4000; i++ {
		fmt.Fprintf(&b, "      - K%d=${S%d:-}\n", i, i)
		env[fmt.Sprintf("S%d", i)] = "v"
	}
	if res := boundedValidate(t, []byte(b.String()), env); !res.OK() {
		t.Errorf("4000 optional references refused: %s", res.Error())
	}
}

// Each operator reference also copies what the rest of its line fills in to: 100 of them before a reference
// to a 1 MiB value copy 100 MiB, though the value fills in to 1 MiB and the text is read again only 25 KB.
func TestAbuse_ValidatorChargesWhatOperatorReferencesCopy(t *testing.T) {
	env := compose.Env{"X": strings.Repeat("x", 1<<20)}
	if res := boundedValidate(t, argDoc(strings.Repeat("${B-}", 50)+"${X}"), env); !res.OK() {
		t.Fatalf("50 before a 1 MiB value refused: %s", res.Error())
	}
	res := boundedValidate(t, argDoc(strings.Repeat("${B-}", 100)+"${X}"), env)
	if f := workFinding(res, false); f == nil || f.Line != 5 {
		t.Fatalf("finding %+v, want the recopy bound at line 5: %s", f, res.Error())
	}
	if strings.Contains(res.Error(), "xxxxxxxx") {
		t.Error("a value is in the findings")
	}
	// The same value without the operators is copied once.
	if res := boundedValidate(t, argDoc(strings.Repeat("${B}", 100)+"${X}"), env); !res.OK() {
		t.Errorf("no operators: %s", res.Error())
	}
}

// docker compose builds the create request of every new copy of a service at once, each with every filled-in
// value: a service's values count once for each copy (scale), however the count is written. A scale holding a
// variable is refused: compose would fill it in.
func TestAbuse_ValidatorCountsEachCopyOfAService(t *testing.T) {
	env := compose.Env{"X": strings.Repeat("x", 1<<20), "N": "20"}
	doc := func(scale string) []byte {
		s := "services:\n  web:\n    image: nginx:1.27\n"
		if scale != "" {
			s += "    scale: " + scale + "\n"
		}
		return []byte(s + "    environment:\n      - A=${X}\n  db:\n    image: postgres:16\n    environment:\n      - B=${X}\n")
	}
	for _, scale := range []string{"", "1", "0", "14", "\"14\""} {
		if res := boundedValidate(t, doc(scale), env); !res.OK() {
			t.Errorf("scale %q: %s", scale, res.Error())
		}
	}
	for _, scale := range []string{"16", "20", "\"20\"", "0x14", "99999999999999999999"} {
		res := boundedValidate(t, doc(scale), env)
		if f := sizeFinding(res); f == nil || !strings.Contains(f.Message, "come to more than 16 MiB together once their variables are filled in, a service's values counted once for each copy of it") {
			t.Errorf("scale %s: %s", scale, res.Error())
		}
	}
	res := boundedValidate(t, doc("${N}"), env)
	if len(res.Violations) != 1 || res.Violations[0].Service != "web" || res.Violations[0].Line != 4 ||
		!strings.Contains(res.Violations[0].Message, "scale holds a variable") {
		t.Errorf("a variable scale: %s", res.Error())
	}
	// A service without variables runs any number of copies.
	if res := boundedValidate(t, []byte("services:\n  web:\n    image: nginx:1.27\n    scale: 1000000\n"), env); !res.OK() {
		t.Errorf("no variables: %s", res.Error())
	}
	// InterpolationExcess counts copies too.
	size := func(string) int { return 1 << 20 }
	if _, ex := compose.InterpolationExcess(doc("20"), size); ex != compose.FillSize {
		t.Errorf("InterpolationExcess: %v", ex)
	}
	if _, ex := compose.InterpolationExcess(doc("${N}"), size); ex != compose.FillSize {
		t.Errorf("InterpolationExcess, a variable scale: %v", ex)
	}
}

// The 16 MiB refusal says what is limited: Mooring's own values, or the references as docker compose can fill
// them in (each at least 4 KiB, its own environment's longest value), which caps the number of references.
func TestValidatorSaysWhatTheSizeBoundCounts(t *testing.T) {
	res := boundedValidate(t, docWithRefs(17), compose.Env{bigVar: strings.Repeat("v", 1<<20)})
	if f := sizeFinding(res); f == nil || !strings.Contains(f.Message, "come to more than 16 MiB together once their variables are filled in") {
		t.Errorf("Mooring's own values: %s", res.Error())
	}
	res = boundedValidate(t, envRefDoc(5000, "${S}"), compose.Env{"S": "v"})
	want := fmt.Sprintf("so a document can hold at most about %d references", (16<<20)/compose.ProcessEnvValueMax())
	if f := sizeFinding(res); f == nil || !strings.Contains(f.Message, want) || strings.Contains(f.Message, "come to more than 16 MiB together once their variables are filled in") {
		t.Errorf("5000 references to a 1-byte value: %s, want %q", res.Error(), want)
	}
}

// The reported .env: refused, naming its first line; the same lines without the operator pass. A line of
// short operator references and a JSON blob in single quotes (compose takes it literally) pass.
func TestAbuse_DotEnvBoundChargesOperatorReferences(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&b, "A%d=%s%s\n", i, strings.Repeat("${B-}", 180), strings.Repeat("}", 260000))
	}
	start := time.Now()
	_, ex := compose.DotEnvBound([]byte(b.String()), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
	if ex == nil || !ex.Work || ex.Key != "A0" || ex.Other {
		t.Fatalf("refusal %+v, want the work bound at A0", ex)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("refusing it took %s", d)
	}
	if _, ex := compose.DotEnvBound([]byte(strings.ReplaceAll(b.String(), "${B-}", "${B}")), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal); ex != nil {
		t.Errorf("no operators: %+v", ex)
	}
	ok := "URL=${SCHEME:-https}://${HOST:-localhost}:${PORT:-8080}/${PATH_PREFIX:+${PATH_PREFIX}/}\n" +
		"J='{\"" + strings.Repeat("$ref\": \"#/definitions/x\", \"", 300) + "\"}'\n" +
		"# " + strings.Repeat("$HOME ", 300) + "\n"
	if _, ex := compose.DotEnvBound([]byte(ok), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal); ex != nil {
		t.Errorf("an ordinary file refused: %+v", ex)
	}
}

// What a multi-line single-quoted value holds still counts in the line reading: its lines are values to a
// parser that reads line by line. The refusal then names no key.
func TestDotEnvBoundCountsMultiLineSingleQuotesAsText(t *testing.T) {
	data := []byte("J='{\n\"" + strings.Repeat("$ref\": \"x\", \"", 300) + "\"}'\n")
	_, ex := compose.DotEnvBound(data, dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
	if ex == nil || !ex.Other || ex.Key != "" {
		t.Fatalf("refusal %+v, want one with no key from the line reading", ex)
	}
}

// composeCPU runs `docker compose config -q` on composeFile and envFile (nil: none) and returns the CPU time
// compose used. It starts nothing.
func (p *composeProbe) composeCPU(composeFile string, envFile []byte) time.Duration {
	p.t.Helper()
	dir := p.t.TempDir()
	cf := filepath.Join(dir, "compose.yml")
	if err := os.WriteFile(cf, []byte(composeFile), 0o600); err != nil {
		p.t.Fatal(err)
	}
	args := []string{"compose", "-p", "mooring-workprobe", "--project-directory", dir, "-f", cf}
	if envFile != nil {
		ef := filepath.Join(dir, "copy.env")
		if err := os.WriteFile(ef, envFile, 0o600); err != nil {
			p.t.Fatal(err)
		}
		args = append(args, "--env-file", ef)
	} else {
		args = append(args, "--env-file", os.DevNull)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append(args, "config", "-q")...)
	cmd.Env, cmd.Dir = p.env, dir
	if out, err := cmd.CombinedOutput(); err != nil {
		p.t.Fatalf("docker compose config: %v\n%.400s", err, out)
	}
	return cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()
}

// largest is the largest n in [0, hi] that ok accepts (ok is monotonic, ok(0) true); it fails the test when
// hi itself is accepted (the bound is never reached).
func largest(t *testing.T, hi int, ok func(n int) bool) int {
	t.Helper()
	if ok(hi) {
		t.Fatalf("%d accepted: the bound is never reached", hi)
	}
	lo := 0
	for hi-lo > 1 {
		if mid := (lo + hi) / 2; ok(mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo
}

// With docker compose installed (`config` needs no daemon and starts nothing): for each shape that costs
// compose the most for its size, the largest one Mooring accepts costs compose well under a second of CPU per
// call, and one more is refused.
func TestAbuse_AcceptedDocumentsAreCheapForCompose(t *testing.T) {
	p := newComposeProbe(t)
	const limit = time.Second
	report := func(name string, n int, cpu time.Duration) {
		t.Logf("%s: largest accepted n = %d, compose config -q: %s CPU", name, n, cpu.Round(time.Millisecond))
		if cpu > limit {
			t.Errorf("%s: %s of compose's CPU for an accepted document", name, cpu)
		}
	}
	big := strings.Repeat("x", 1<<20)
	// The compose file, with the app's variables passed literally (as Mooring writes the env file).
	envFile := []byte("X='" + big + "'\n")
	env := compose.Env{"X": big}
	docs := map[string]func(n int) []byte{
		"compose file: n operator references, then 470 KiB": func(n int) []byte {
			return argDoc(strings.Repeat("${B-}", n) + strings.Repeat("}", 470<<10))
		},
		"compose file: n operator references on a line": func(n int) []byte { return argDoc(strings.Repeat("${B-}", n)) },
		"compose file: n operator references before a 1 MiB value": func(n int) []byte {
			return argDoc(strings.Repeat("${B-}", n) + "${X}")
		},
	}
	for name, doc := range docs {
		n := largest(t, 100_000, func(n int) bool { return boundedValidate(t, doc(n), env).OK() })
		report(name, n, p.composeCPU(string(doc(n)), envFile))
	}
	// The generator's own references at the size bound: optional secrets, each its own value.
	var gen strings.Builder
	gen.WriteString("services:\n  web:\n    image: nginx:1.27\n    environment:\n")
	var genEnv strings.Builder
	for i := 0; i < 4000; i++ {
		fmt.Fprintf(&gen, "      - K%d=${S%d:-}\n", i, i)
		fmt.Fprintf(&genEnv, "S%d='%s'\n", i, strings.Repeat("s", 64))
	}
	report("generated: 4000 optional secrets", 4000, p.composeCPU(gen.String(), []byte(genEnv.String())))

	// A copy of .env, which compose reads with its own grammar more than once per call.
	minimal := "services:\n  web:\n    image: nginx:1.27\n"
	dotenvs := map[string]func(n int) []byte{
		".env: 4 lines of n operator references, then 260 KB": func(n int) []byte {
			var b strings.Builder
			for i := 0; i < 4; i++ {
				fmt.Fprintf(&b, "A%d=%s%s\n", i, strings.Repeat("${B-}", n), strings.Repeat("}", 260000))
			}
			return []byte(b.String())
		},
		".env: n operator references on a line": func(n int) []byte { return []byte("A=" + strings.Repeat("${B-}", n) + "\n") },
		".env: n operator references before a 900 KB value": func(n int) []byte {
			return []byte("X='" + strings.Repeat("x", 900_000) + "'\nY=" + strings.Repeat("${B-}", n) + "${X}\n")
		},
	}
	for name, data := range dotenvs {
		n := largest(t, 100_000, func(n int) bool {
			_, ex := compose.DotEnvBound(data(n), compose.ProcessEnvValueMax(), dotEnvMaxValue, dotEnvMaxTotal)
			return ex == nil
		})
		report(name, n, p.composeCPU(minimal, data(n)))
	}
}
