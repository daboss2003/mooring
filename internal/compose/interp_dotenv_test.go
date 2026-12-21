package compose_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
)

// The bounds Mooring passes for a .env (internal/web: maxEnvValue, maxEnvTotal) and the floor it gives a value
// of compose's own environment.
const (
	dotEnvMaxValue = 1 << 20
	dotEnvMaxTotal = 4 << 20
	dotEnvOutside  = 4096
)

// A line of 1 MiB of '${' has no '}' after any of them: each is literal text. Every later '${' used to
// search to the end again (2^39 byte reads, 8.6 s); it is one pass now, with the same result.
func TestAbuse_UnterminatedBracesAreReadOnce(t *testing.T) {
	raw := strings.Repeat("${", 1<<19)
	env := compose.Env{"A": "alpha"}
	cases := []struct {
		name string
		fn   func() string
		want string
	}{
		{"Interpolate", func() string { return compose.Interpolate(raw, env) }, raw},
		{"InterpolateLimit", func() string { s, _ := compose.InterpolateLimit(raw, env.Get, 4<<20); return s }, raw},
		{"a variable first", func() string { return compose.Interpolate("$A${A}"+raw, env) }, "alphaalpha" + raw},
	}
	for _, c := range cases {
		start := time.Now()
		got := bounded(t, c.name, c.fn)
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s: %s for 1 MiB", c.name, d)
		}
		if got != c.want {
			t.Errorf("%s: the result changed (%d bytes)", c.name, len(got))
		}
	}
	// The old scanner on a size it can do quickly, with '}' after some of the '${' and not others.
	for _, raw := range []string{"${${A}${", "${A}${${", "x${${${}", "${${A:-${A}}${${", strings.Repeat("${A}${", 300)} {
		if got, want := compose.Interpolate(raw, interpEnv), oldInterpolate(raw, interpEnv); got != want {
			t.Errorf("Interpolate(%q) = %q, the old scanner gave %q", raw, got, want)
		}
	}
}

// doubling is an env file of n+1 values, the first 64 bytes and each later one naming the one before it twice,
// in one of the shapes Mooring's own reader doesn't read the way compose does.
func doubling(shape string, n int) string {
	var b strings.Builder
	x := strings.Repeat("x", 64)
	for i := 0; i <= n; i++ {
		prev := fmt.Sprintf("A%d", i-1)
		switch shape {
		case "equals":
			if i == 0 {
				fmt.Fprintf(&b, "A0=%s\n", x)
			} else {
				fmt.Fprintf(&b, "A%d=${%s}${%s}\n", i, prev, prev)
			}
		case "colon":
			if i == 0 {
				fmt.Fprintf(&b, "A0: %s\n", x)
			} else {
				fmt.Fprintf(&b, "A%d: ${%s}${%s}\n", i, prev, prev)
			}
		case "nested default":
			if i == 0 {
				fmt.Fprintf(&b, "A0=%s\n", x)
			} else {
				fmt.Fprintf(&b, "A%d=${UNSET:-$%s$%s}\n", i, prev, prev)
			}
		case "multi-line double quotes":
			if i == 0 {
				fmt.Fprintf(&b, "A0=\"%s\"\n", x)
			} else {
				fmt.Fprintf(&b, "A%d=\"${%s}\n${%s}\"\n", i, prev, prev)
			}
		case "escaped dollars":
			if i == 0 {
				fmt.Fprintf(&b, "A0=%s\n", x)
			} else {
				fmt.Fprintf(&b, "A%d=\"\\0044{%s}\\0044{%s}\"\n", i, prev, prev)
			}
		}
	}
	return b.String()
}

var doublingShapes = []string{"equals", "colon", "nested default", "multi-line double quotes", "escaped dollars"}

// Each shape doubles a value per line: a few hundred bytes would be gigabytes in compose. The bound refuses
// it, naming the key, after at most a few lines past the point where compose's value passes 1 MiB, in a few
// milliseconds and without building a value.
func TestAbuse_DotEnvBoundRefusesEveryDoublingShape(t *testing.T) {
	for _, shape := range doublingShapes {
		t.Run(shape, func(t *testing.T) {
			data := []byte(doubling(shape, 40))
			var ex *compose.DotEnvExcess
			n := allocated(func() {
				ex = bounded(t, "DotEnvBound", func() *compose.DotEnvExcess {
					_, ex := compose.DotEnvBound(data, dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
					return ex
				})
			})
			if ex == nil {
				t.Fatalf("%d bytes accepted:\n%s", len(data), data)
			}
			// compose's own value of A_k is 64·2^k bytes: past 1 MiB at k = 15.
			var k int
			if _, err := fmt.Sscanf(ex.Key, "A%d", &k); err != nil || k > 15 || ex.Total {
				t.Errorf("refused at %+v, want a value at or before A15", ex)
			}
			if n > 16<<20 {
				t.Errorf("bounding allocated %d MiB", n>>20)
			}
		})
	}
}

// A file docker compose reads line by line would read the lines inside a single-quoted value as values of
// their own: the bound holds for that reading too, so they count.
func TestDotEnvBoundCountsLinesInsideQuotes(t *testing.T) {
	inner := doubling("equals", 30)
	data := []byte("Q='\n" + inner + "'\n")
	if _, ex := compose.DotEnvBound(data, dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal); ex == nil {
		t.Fatal("a doubling chain inside a single-quoted value was accepted")
	}
}

// Values each under 1 MiB that come to more than 4 MiB together are refused at the value that passes the
// total, naming it.
func TestAbuse_DotEnvBoundRefusesTheTotal(t *testing.T) {
	var b strings.Builder
	b.WriteString("A0=" + strings.Repeat("x", 600<<10) + "\n")
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&b, "A%d=${A0}\n", i)
	}
	_, ex := compose.DotEnvBound([]byte(b.String()), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
	if ex == nil || !ex.Total || ex.Key != "A6" {
		t.Fatalf("refusal %+v, want the total passed at A6", ex)
	}
}

// A real .env passes: comments, quotes, escapes, a multi-line key, references, `export`, CRLF, YAML-style
// lines, a 3 KiB certificate in double quotes, a hundred values built from others.
func TestDotEnvBoundAcceptsOrdinaryFiles(t *testing.T) {
	var b strings.Builder
	b.WriteString("# settings\nPORT=8080 # http\nSQ='single # not a comment $NOT'\nDQ=\"double\\nline\"\nESC=a$$b\nexport EXP=1\nSPACED = padded \nCR=crlf\r\nEMPTY=\nYAML: style\n")
	b.WriteString("CERT=\"-----BEGIN CERTIFICATE-----\n")
	for i := 0; i < 48; i++ {
		b.WriteString(strings.Repeat("QUJD", 16) + "\n")
	}
	b.WriteString("-----END CERTIFICATE-----\"\n")
	b.WriteString("PGUSER=app\nPGPASS=secret\nPGHOST=db\nHASH='$2y$10$abcdefghijklmnopqrstuv'\n")
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "URL_%d=postgres://${PGUSER}:${PGPASS}@${PGHOST}:5432/db%d?cert=${CERT_PATH:-/etc/c}&home=$HOME\n", i, i)
	}
	sizes, ex := compose.DotEnvBound([]byte(b.String()), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
	if ex != nil {
		t.Fatalf("an ordinary .env was refused at %+v", ex)
	}
	if sizes["CERT"] < 48*64 || sizes["URL_99"] == 0 {
		t.Errorf("sizes: CERT %d, URL_99 %d", sizes["CERT"], sizes["URL_99"])
	}
}

// requireCompose skips without docker compose (its `config` needs no daemon and starts nothing).
func requireCompose(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}
	if err := exec.Command("docker", "compose", "version").Run(); err != nil {
		t.Skip("docker compose not available")
	}
}

// composeProbe runs docker compose `config` the way the tests below need it: a fixed small process
// environment, a temporary project directory.
type composeProbe struct {
	t   *testing.T
	dir string
	env []string
}

func newComposeProbe(t *testing.T) *composeProbe {
	requireCompose(t)
	docker, _ := exec.LookPath("docker")
	return &composeProbe{t: t, dir: t.TempDir(), env: []string{"PATH=" + filepath.Dir(docker) + ":/usr/bin:/bin", "HOME=" + os.Getenv("HOME")}}
}

func (p *composeProbe) run(composeFile string, envFile []byte, args ...string) ([]byte, error) {
	p.t.Helper()
	cf := filepath.Join(p.dir, "compose.yml")
	ef := filepath.Join(p.dir, "copy.env")
	if err := os.WriteFile(cf, []byte(composeFile), 0o600); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(ef, envFile, 0o600); err != nil {
		p.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"compose", "-p", "mooring-boundprobe", "--project-directory", p.dir, "-f", cf, "--env-file", ef}, args...)...)
	cmd.Env, cmd.Dir = p.env, p.dir
	return cmd.Output()
}

// outside is the longest value of compose's own environment under this probe (PATH, HOME, what the docker CLI
// adds for its plugin, PWD).
func (p *composeProbe) outside() int {
	out, err := p.run("services: {}\n", nil, "config", "--environment")
	if err != nil {
		p.t.Fatalf("docker compose config --environment: %v", err)
	}
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		if _, v, ok := strings.Cut(l, "="); ok && len(v) > n {
			n = len(v)
		}
	}
	return n
}

// values is what compose makes of envFile for each of keys (variable names), or ok=false when compose refuses
// the file.
func (p *composeProbe) values(envFile []byte, keys []string) (map[string]string, bool) {
	p.t.Helper()
	var b strings.Builder
	b.WriteString("services:\n  probe:\n    image: alpine:3\n    environment:\n      - MOORING_CAL=a$$b\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "      - %s=${%s}\n", k, k)
	}
	out, err := p.run(b.String(), envFile, "config", "--format", "json")
	if err != nil {
		return nil, false
	}
	var doc struct {
		Services map[string]struct {
			Environment map[string]*string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		p.t.Fatalf("compose config: %v\n%s", err, out)
	}
	env := doc.Services["probe"].Environment
	doubled := env["MOORING_CAL"] != nil && *env["MOORING_CAL"] == "a$$b" // config writes a literal $ as $$
	got := map[string]string{}
	for _, k := range keys {
		if v := env[k]; v != nil {
			got[k] = *v
			if doubled {
				got[k] = strings.ReplaceAll(*v, "$$", "$")
			}
		}
	}
	return got, true
}

// check fails the test when a value compose makes of data is longer than DotEnvBound's bound for its name.
func (p *composeProbe) check(data []byte, keys []string, outside int) (accepted bool) {
	p.t.Helper()
	sizes, ex := compose.DotEnvBound(data, outside, dotEnvMaxValue, dotEnvMaxTotal)
	if ex != nil {
		return false
	}
	got, ok := p.values(data, keys)
	if !ok {
		return true
	}
	total := 0
	for _, k := range keys {
		v, set := got[k]
		if !set {
			continue
		}
		total += len(v)
		if bound := max(sizes[k], outside); len(v) > bound {
			p.t.Fatalf("compose made %d bytes of %s, the bound is %d:\n%s", len(v), k, bound, data)
		}
	}
	if total > dotEnvMaxTotal {
		p.t.Fatalf("compose made %d bytes of values, the bound is %d:\n%s", total, dotEnvMaxTotal, data)
	}
	return true
}

// For each shape, every file Mooring accepts (n doublings, up to the first it refuses) is one whose values
// docker compose itself fills in to no more than the bound says, and Mooring refuses each shape before
// compose's own values pass a few MiB. Real docker compose `config`: no daemon, nothing started.
func TestDotEnvBoundHoldsForComposesReading(t *testing.T) {
	p := newComposeProbe(t)
	outside := max(p.outside(), 128)
	for _, shape := range doublingShapes {
		t.Run(shape, func(t *testing.T) {
			for n := 0; ; n++ {
				keys := make([]string, n+1)
				for i := range keys {
					keys[i] = fmt.Sprintf("A%d", i)
				}
				data := []byte(doubling(shape, n))
				if !p.check(data, keys, outside) {
					if 64<<n > 8*dotEnvMaxValue {
						t.Fatalf("refused only at %d doublings (compose's value: %d bytes)", n, 64<<n)
					}
					t.Logf("refused at %d doublings (compose's last value would be about %d KiB)", n, 64<<n>>10)
					return
				}
				if got, ok := p.values(data, keys[n:]); !ok || len(got[keys[n]]) < 64<<n {
					t.Fatalf("the test's premise: compose's %s is %d bytes, want at least %d", keys[n], len(got[keys[n]]), 64<<n)
				}
			}
		})
	}
}

// A COMPOSE_ key is copied into compose's process environment after a first read, and the file is read again:
// a reference made before the key is defined then gets its value. The bound counts it there too.
func TestDotEnvBoundCountsComposeKeysReadTwice(t *testing.T) {
	p := newComposeProbe(t)
	outside := max(p.outside(), 128)
	big := strings.Repeat("y", 8*outside)
	data := []byte("A=${COMPOSE_B}${COMPOSE_B}${COMPOSE_B}\nCOMPOSE_B=" + big + "\n")
	got, ok := p.values(data, []string{"A"})
	if !ok || len(got["A"]) != 3*len(big) {
		t.Fatalf("the test's premise: compose gives A %d bytes (%v), want %d", len(got["A"]), ok, 3*len(big))
	}
	if !p.check(data, []string{"A", "COMPOSE_B"}, outside) {
		t.Fatal("refused")
	}
}

// A single-quoted value is taken literally by compose, however long and whatever its lines look like (here
// lines a line reader takes for values of their own): a reference to it inserts all of it, and the bound
// counts all of it.
func TestDotEnvBoundCountsSingleQuotedValues(t *testing.T) {
	p := newComposeProbe(t)
	outside := max(p.outside(), 128)
	body := strings.Repeat("q", 4*outside)
	data := []byte("Q='" + body + "\nB=1\nC: 2\n" + body + "'\nR=${Q}${Q}${Q}\n")
	got, ok := p.values(data, []string{"Q", "R"})
	if !ok || len(got["R"]) != 3*len(got["Q"]) || len(got["Q"]) < 2*len(body) {
		t.Fatalf("the test's premise: compose's Q is %d bytes, R %d (%v)", len(got["Q"]), len(got["R"]), ok)
	}
	if !p.check(data, []string{"Q", "R", "B", "C"}, outside) {
		t.Fatal("refused")
	}
}

// Random files from the pieces compose reads differently from Mooring: whatever compose makes of each, its
// values stay within the bound.
func TestDotEnvBoundHoldsForRandomFiles(t *testing.T) {
	p := newComposeProbe(t)
	outside := max(p.outside(), 64)
	keys := []string{"A", "B", "C", "COMPOSE_D", "E"}
	long := strings.Repeat("v", 3*outside)
	values := []string{"$A", "${B}", "${C:-$A$A}", "${U:-${A}${B}}", "${A:+$B$B}", "$$A", "\\$A", "\\0044{A}", "\\0044\\0044{B}",
		"x", long, " #c $A", "${COMPOSE_D}", "$E$E", "${E}${E}${E}", "\\n", "\\\"", "${A-$B}", "${B?$A}", "{$A}", "$\u212A", "\\\\$A"}
	lines := []func(k, v string) string{
		func(k, v string) string { return k + "=" + v },
		func(k, v string) string { return k + ": " + v },
		func(k, v string) string { return "export " + k + "=" + v },
		func(k, v string) string { return k + " = " + v },
		func(k, v string) string { return k + "=\"" + v + "\"" },
		func(k, v string) string { return k + "='" + v + "'" },
		func(k, v string) string { return k + "=\"" + v + "\n" + v + "\"" },
		func(k, _ string) string { return k },
		func(_, v string) string { return "# " + v },
		func(_, _ string) string { return "" },
	}
	r := rand.New(rand.NewSource(35))
	n := 160
	if testing.Short() {
		n = 20
	}
	accepted := 0
	for i := 0; i < n; i++ {
		var b strings.Builder
		for l := 2 + r.Intn(8); l > 0; l-- {
			var v strings.Builder
			for m := 1 + r.Intn(4); m > 0; m-- {
				v.WriteString(values[r.Intn(len(values))])
			}
			b.WriteString(lines[r.Intn(len(lines))](keys[r.Intn(len(keys))], v.String()) + "\n")
		}
		if p.check([]byte(b.String()), keys, outside) {
			accepted++
		}
	}
	if accepted < n/2 {
		t.Errorf("only %d of %d files accepted: the test checks little", accepted, n)
	}
}

// The compose document's variables fill in to more than the validator's 16 MiB when a 1 MiB value is named
// often enough, nested defaults included (compose reads `${U:-${X}}` as X; Mooring's own reader doesn't).
func TestAbuse_InterpolationWithinCountsEveryReference(t *testing.T) {
	size := func(name string) int {
		if name == "X" {
			return 1 << 20
		}
		return 16
	}
	doc := func(n int, ref string) []byte {
		var b strings.Builder
		b.WriteString("services:\n  web:\n    image: nginx:1.27\n    environment:\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "      - Y%d=%s\n", i, ref)
		}
		return []byte(b.String())
	}
	for _, ref := range []string{"${X}", "${U:-${X}}", "$X", "${U:-$X$X}"} {
		per := strings.Count(ref, "X")
		if line, ok := compose.InterpolationWithin(doc(15/per, ref), size); !ok {
			t.Errorf("%s: %d MiB refused at line %d", ref, 15/per*per, line)
		}
		line, ok := compose.InterpolationWithin(doc(17/per+1, ref), size)
		if ok || line == 0 {
			t.Errorf("%s: %d MiB accepted (line %d)", ref, (17/per+1)*per, line)
		}
	}
	// Anchors are expanded: five aliases of a list naming X four times.
	aliased := []byte("x-a: &a [\"${X}\", \"${X}\", \"${X}\", \"${X}\"]\nx-b: [*a, *a, *a, *a, *a]\nservices: {}\n")
	if _, ok := compose.InterpolationWithin(aliased, size); ok {
		t.Error("24 MiB through aliases accepted")
	}
	if _, ok := compose.InterpolationWithin([]byte("services: [unclosed\n"), size); !ok {
		t.Error("a document that doesn't parse has nothing to fill in")
	}
}

// FuzzDotEnvBound: any file is bounded without a panic, and an accepted one has every bound within the limits.
func FuzzDotEnvBound(f *testing.F) {
	for _, shape := range doublingShapes {
		f.Add([]byte(doubling(shape, 6)))
	}
	for _, s := range []string{"", "A", "A\n", "export", "export \n", "A='x", "A=\"x\\", "#c\nA=1 #c\n", "A: 1\nB=${A:-${A}}\n",
		"\uFEFFA=1", "A=\"\\0044{A}\"\nA=$A$A", "COMPOSE_X=${COMPOSE_X}${COMPOSE_X}\n", "a b=1\nc\td: 2\n", "=x\n:y\n", "K\u212A=1\nB=$K\u212A\n",
		"A=${B-}${B-}${B-}}}}}}\n", "A=\"${B:-x}\n${B+y}}}\"\n", "J='{\"$ref\": 1}' # $A\n# $A $A\n", "Q='x\nK=$A$A\n'\nR=$Q\n", "bad key=1\n# $A\nJ='$B'\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		const maxValue, maxTotal = 1 << 12, 1 << 14
		sizes, ex := compose.DotEnvBound(data, 64, maxValue, maxTotal)
		if ex != nil {
			if sizes != nil {
				t.Fatal("a refusal with sizes")
			}
			return
		}
		sum := 0
		for k, n := range sizes {
			if n < 0 || n > maxValue {
				t.Fatalf("%q: bound %d", k, n)
			}
			sum += n
		}
		// Each reading's values come to at most maxTotal; sizes holds the larger per name of two readings.
		if sum > 2*maxTotal {
			t.Fatalf("bounds come to %d", sum)
		}
	})
}
