package compose_test

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
)

// compose-go (v2.16.1, getStatementStart) skips each comment line where it looks for the next value with one more
// nested call: 1 MiB of "#\n" took 147 MB of compose's memory per call. More than MaxDotEnvCommentRun comment
// lines in a row are refused, with no key named; blank lines between them don't end a run, a value does.
func TestAbuse_DotEnvBoundRefusesLongCommentRuns(t *testing.T) {
	const run = compose.MaxDotEnvCommentRun
	refused := func(data string) *compose.DotEnvExcess {
		t.Helper()
		return bounded(t, "DotEnvBound", func() *compose.DotEnvExcess {
			_, ex := compose.DotEnvBound([]byte(data), dotEnvOutside, dotEnvMaxValue, dotEnvMaxTotal)
			return ex
		})
	}
	for name, data := range map[string]string{
		"1 MiB of #":                 strings.Repeat("#\n", 1<<19),
		"one more than the bound":    "A=1\n" + strings.Repeat("# c\n", run+1) + "B=2\n",
		"blank lines between":        strings.Repeat("#\n\n  \n\t\n", run/2+1) + strings.Repeat("  # x\n", run/2),
		"after a quoted value":       "A=\"x\"" + strings.Repeat(" #\n", run+1),
		"inside nothing but comment": strings.Repeat("#$A ${B-}\n", run+1),
	} {
		ex := refused(data)
		if ex == nil || !ex.Comments || ex.Key != "" || ex.Work || ex.Total || ex.Other {
			t.Errorf("%s: refusal %+v, want the comment run", name, ex)
		}
	}
	for name, data := range map[string]string{
		"exactly the bound":                strings.Repeat("#\n", run) + "A=1\n",
		"two runs a value apart":           strings.Repeat("#\n", run) + "A=1\n" + strings.Repeat("#\n", run),
		"comment lines inside a value":     "Q=\"" + strings.Repeat("# not a comment\n", 2*run) + "\"\n",
		"single-quoted lines":              "Q='" + strings.Repeat("#\n", 2*run) + "'\n",
		"after a line compose refuses":     "bad key=1\n" + strings.Repeat("#\n", 2*run),
		"a long file of ordinary comments": strings.Repeat("# about A\nA=1\n", 4*run),
	} {
		if ex := refused(data); ex != nil {
			t.Errorf("%s: refused %+v", name, ex)
		}
	}
}

// With docker compose installed (`config` needs no daemon and starts nothing): the longest run Mooring accepts
// costs compose a few MB, where 1 MiB of them took about 150.
func TestAbuse_AcceptedCommentRunsAreCheapForCompose(t *testing.T) {
	p := newComposeProbe(t)
	const minimal = "services:\n  web:\n    image: nginx:1.27\n"
	_, plain := p.composeUsage(minimal, []byte("A=1\n"))
	_, before := p.composeUsage(minimal, []byte(strings.Repeat("#\n", 1<<19)))
	_, after := p.composeUsage(minimal, []byte(strings.Repeat("#\n", compose.MaxDotEnvCommentRun)+"A=1\n"))
	if plain < 0 {
		t.Skip("no resident set size on this system")
	}
	t.Logf("compose config -q: %d MB with one value, %d MB with 1 MiB of # (refused), %d MB with %d # lines (accepted)", plain>>20, before>>20, after>>20, compose.MaxDotEnvCommentRun)
	if before < plain+64<<20 {
		t.Fatalf("the test's premise: 1 MiB of comment lines took only %d MB", before>>20)
	}
	if after > plain+16<<20 {
		t.Errorf("%d MB for the longest accepted run", after>>20)
	}
}
