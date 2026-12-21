package compose_test

import (
	"context"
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

// docker compose reads an env file it is given twice per load (Compose v5.6 runs compose-go v2.16.1's
// WithDotEnv twice): GetEnvFromFile with compose's process environment, Merge of what it read into that
// environment (Merge adds each name the environment lacks), then GetEnvFromFile again with the merged
// environment. A reference looks the environment up before the values read so far, so in the second read it
// finds the first read's value of a name wherever the file defines it, after the reference too. Three lines
// of 254 `$B` before `B: ` and 1 MB of text were accepted and took 1.78 GB of compose's memory per call.

// envLine is one KEY=VALUE line of an env file, VALUE unquoted, with only `$NAME` and `${NAME}` references: the
// grammar where compose's reading and Mooring's Interpolate agree.
type envLine struct{ key, value string }

func envFileOf(lines []envLine) []byte {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.key + "=" + l.value + "\n")
	}
	return []byte(b.String())
}

// composeEnvReads replays compose-go's sequence on lines: GetEnvFromFile (each value filled in from the
// environment first, then from the values read before it), Merge into process, GetEnvFromFile again. ok is
// false when a value would pass 64 MiB (not built; first is kept when only the second read does).
func composeEnvReads(lines []envLine, process compose.Env) (first, second compose.Env, ok bool) {
	read := func(environment compose.Env) (compose.Env, bool) {
		out := compose.Env{}
		for _, l := range lines {
			v, ok := compose.InterpolateLimit(l.value, func(name string) (string, bool) {
				if v, ok := environment[name]; ok {
					return v, true
				}
				v, ok := out[name]
				return v, ok
			}, 64<<20)
			if !ok {
				return nil, false
			}
			out[l.key] = v
		}
		return out, true
	}
	if first, ok = read(process); !ok {
		return nil, nil, false
	}
	merged := compose.Env{}
	for k, v := range process {
		merged[k] = v
	}
	for k, v := range first { // Merge: only the names the environment lacks
		if _, set := merged[k]; !set {
			merged[k] = v
		}
	}
	second, ok = read(merged)
	return first, second, ok
}

// boundHolds fails the test when DotEnvBound accepts lines and a value of compose's first or second read is
// longer than its bound, or the second read's values together pass maxTotal. It reports whether the file was
// accepted, and whether compose's second read makes more of it than the first.
func boundHolds(t *testing.T, lines []envLine, process compose.Env, outside, maxValue, maxTotal int) (accepted, grows bool) {
	t.Helper()
	data := envFileOf(lines)
	sizes, ex := compose.DotEnvBound(data, outside, maxValue, maxTotal)
	first, second, ok := composeEnvReads(lines, process)
	if ex != nil {
		return false, false
	}
	if !ok {
		t.Fatalf("accepted, and compose fills a value in to more than 64 MiB:\n%.2000s", data)
	}
	total := 0
	for _, l := range lines {
		bound := max(sizes[l.key], outside)
		for read, env := range []compose.Env{first, second} {
			if n := len(env[l.key]); n > bound {
				t.Fatalf("read %d: compose makes %d bytes of %s, the bound is %d:\n%.2000s", read+1, n, l.key, bound, data)
			}
		}
		if len(second[l.key]) > len(first[l.key]) {
			grows = true
		}
	}
	for _, v := range second {
		total += len(v)
	}
	if total > maxTotal {
		t.Fatalf("compose's second read makes %d bytes of values, the bound is %d:\n%.2000s", total, maxTotal, data)
	}
	return true, grows
}

// The reported files and the shapes like them are refused, naming the value compose's second read makes too
// large: the replay of compose-go's sequence makes each of them larger than the bound.
func TestAbuse_DotEnvBoundCountsComposesSecondRead(t *testing.T) {
	big := strings.Repeat("x", 1_040_000)
	refs := strings.Repeat("$B", 254)
	reported := "A0=" + refs + "\nA1=" + refs + "\nA2=" + refs + "\nB: " + big + "\n"
	cases := []struct {
		name  string
		data  string
		lines []envLine // the same file for the replay (nil: none)
		key   string
		total bool
	}{
		{"three lines of 254 $B before B: and 1 MB", reported, nil, "A0", false},
		{"100 $B before a 1 MB B", "A=" + strings.Repeat("$B", 100) + "\nB=" + strings.Repeat("y", 1_000_000) + "\n",
			[]envLine{{"A", strings.Repeat("$B", 100)}, {"B", strings.Repeat("y", 1_000_000)}}, "A", false},
		{"two ${B} before a 600 KiB B", "A=${B}${B}\nB=" + strings.Repeat("y", 600<<10) + "\n",
			[]envLine{{"A", "${B}${B}"}, {"B", strings.Repeat("y", 600<<10)}}, "A", false},
		{"seven $B before a 600 KiB B", "A=$B\nC=$B\nD=$B\nE=$B\nF=$B\nG=$B\nH=$B\nB=" + strings.Repeat("y", 600<<10) + "\n",
			nil, "H", true},
	}
	for _, c := range cases {
		ex := bounded(t, "DotEnvBound", func() *compose.DotEnvExcess {
			_, ex := compose.DotEnvBound([]byte(c.data), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
			return ex
		})
		if ex == nil || ex.Key != c.key || ex.Total != c.total || ex.Other || ex.Work {
			t.Errorf("%s: refusal %+v, want %s (total %v)", c.name, ex, c.key, c.total)
		}
		if c.lines != nil {
			first, second, ok := composeEnvReads(c.lines, compose.Env{})
			secondLen := len(second[c.key])
			if !ok {
				secondLen = 64<<20 + 1 // not built
			}
			if first == nil || len(first[c.key]) > dotEnvMaxValue || secondLen <= dotEnvMaxValue {
				t.Errorf("%s: the test's premise: compose's %s is %d bytes in the first read, %d in the second", c.name, c.key, len(first[c.key]), secondLen)
			}
		}
	}
	// A reference to a value defined before it was always counted, and still is, the same way.
	sizes, ex := compose.DotEnvBound([]byte("B="+strings.Repeat("y", 100<<10)+"\nA=$B$B$B\n"), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
	if ex != nil || sizes["A"] < 300<<10+6 || sizes["A"] > 300<<10+16 {
		t.Errorf("a backward reference: %+v, A bound %d", ex, sizes["A"])
	}
}

// Random files with references before and after the values they name, replayed through compose-go's sequence:
// whatever compose's first and second read make of an accepted file is within its bounds.
func TestDotEnvBoundHoldsForComposesSecondRead(t *testing.T) {
	const outside, maxValue, maxTotal = 64, 64 << 10, 256 << 10
	process := compose.Env{"HOME": "/home/u", "P": strings.Repeat("p", outside)}
	keys := []string{"A", "B", "C", "D", "E", "HOME"}
	pieces := []string{"$A", "${B}", "$C$C", "${D}${D}${D}", "$E", "$HOME", "${P}", "x", strings.Repeat("v", 5<<10), strings.Repeat("w", 20<<10), "$$A", "$UNSET"}
	r := rand.New(rand.NewSource(99))
	n := 3000
	if testing.Short() {
		n = 300
	}
	accepted, grew := 0, 0
	for i := 0; i < n; i++ {
		var lines []envLine
		for l := 2 + r.Intn(6); l > 0; l-- {
			var v strings.Builder
			for m := 1 + r.Intn(4); m > 0; m-- {
				v.WriteString(pieces[r.Intn(len(pieces))])
			}
			lines = append(lines, envLine{keys[r.Intn(len(keys))], v.String()})
		}
		ok, grows := boundHolds(t, lines, process, outside, maxValue, maxTotal)
		if ok {
			accepted++
		}
		if ok && grows {
			grew++
		}
	}
	if accepted < n/4 || grew < n/20 {
		t.Errorf("%d of %d files accepted, %d of them larger in compose's second read: the test checks little", accepted, n, grew)
	}
}

// composeUsage runs `docker compose config -q` on composeFile and envFile and returns the CPU time and the
// largest resident set of docker and compose. It starts nothing.
func (p *composeProbe) composeUsage(composeFile string, envFile []byte) (time.Duration, int64) {
	p.t.Helper()
	dir := p.t.TempDir()
	cf, ef := filepath.Join(dir, "compose.yml"), filepath.Join(dir, "copy.env")
	if err := os.WriteFile(cf, []byte(composeFile), 0o600); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(ef, envFile, 0o600); err != nil {
		p.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "compose", "-p", "mooring-usageprobe", "--project-directory", dir, "-f", cf, "--env-file", ef, "config", "-q")
	cmd.Env, cmd.Dir = p.env, dir
	if out, err := cmd.CombinedOutput(); err != nil {
		p.t.Fatalf("docker compose config: %v\n%.400s", err, out)
	}
	return cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime(), maxRSS(cmd.ProcessState)
}

// With docker compose installed (`config` needs no daemon and starts nothing): the largest file of each
// forward-reference shape Mooring accepts costs compose little memory, where one the earlier bound accepted
// (150 `$B` before a 1 MB B) took 350 to 500 MB.
func TestAbuse_DotEnvForwardReferencesAreCheapForCompose(t *testing.T) {
	p := newComposeProbe(t)
	const minimal = "services:\n  web:\n    image: nginx:1.27\n"
	const limit = 128 << 20
	_, before := p.composeUsage(minimal, []byte("A="+strings.Repeat("$B", 150)+"\nB="+strings.Repeat("y", 1_000_000)+"\n"))
	if before < 0 {
		t.Skip("no resident set size on this system")
	}
	t.Logf("150 $B before a 1 MB B (accepted before, refused now): compose config -q: %d MB", before>>20)
	if before < 2*limit {
		t.Fatalf("the test's premise: that file took only %d MB of compose's memory", before>>20)
	}
	shapes := map[string]func(n int) []byte{
		"3 lines of n $B before B: and 1 MB": func(n int) []byte {
			var b strings.Builder
			for i := 0; i < 3; i++ {
				fmt.Fprintf(&b, "A%d=%s\n", i, strings.Repeat("$B", n))
			}
			return []byte(b.String() + "B: " + strings.Repeat("x", 1_040_000) + "\n")
		},
		"n $B before a 64 KiB B": func(n int) []byte {
			return []byte("A=" + strings.Repeat("$B", n) + "\nB=" + strings.Repeat("y", 64<<10) + "\n")
		},
		"4 lines of n ${B} before a 32 KiB B": func(n int) []byte {
			var b strings.Builder
			for i := 0; i < 4; i++ {
				fmt.Fprintf(&b, "A%d=%s\n", i, strings.Repeat("${B}", n))
			}
			return []byte(b.String() + "B=" + strings.Repeat("y", 32<<10) + "\n")
		},
	}
	for name, data := range shapes {
		n := largest(t, 1000, func(n int) bool {
			_, ex := compose.DotEnvBound(data(n), compose.ProcessEnvValueMax(), dotEnvMaxValue, dotEnvMaxTotal)
			return ex == nil
		})
		cpu, rss := p.composeUsage(minimal, data(n))
		t.Logf("%s: largest accepted n = %d, compose config -q: %d MB, %s CPU", name, n, rss>>20, cpu.Round(time.Millisecond))
		if rss > limit {
			t.Errorf("%s: %d MB of compose's memory for an accepted file", name, rss>>20)
		}
	}
}
