package deploylog

import (
	"strings"
	"testing"
)

// Build output is the repository's: a control character other than a tab, written as it is, would reach the
// terminal of whoever prints the log (`sudo mooring deploy-logs`, cat). Each becomes '?'; text stays as written.
func TestLineControlCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b]0;title\x07 \x1b[31mred\x1b[0m": "?]0;title? ?[31mred?[0m",
		"nul\x00 del\x7f bs\x08":              "nul? del? bs?",
		"c1 \u009b2J":                         "c1 ?2J",  // CSI as a UTF-8 C1 character
		"raw \x9b2J":                          "raw ?2J", // CSI as a lone byte (8-bit terminals)
		"tab\tkept, café … ok":                "tab\tkept, café … ok",
		"bad \xff byte":                       "bad \xff byte", // not UTF-8, not a control: as written
	} {
		if got := oneLine(in); got != want {
			t.Errorf("oneLine(%q) = %q, want %q", in, got, want)
		}
	}
	s := newTestStore(t)
	m := testMeta("shop")
	m.Actor = "ops\x1b[2J"
	l := mustBegin(t, s, m, nil, t0)
	l.Line("step \x1b[2K done")
	mustFinish(t, l, OutcomeFailed, "exit \x1b[1m1", t0)
	got := fileLines(content(t, s, "shop", 1))
	for i, w := range []string{"by ops?[2J)", "step ?[2K done", "result: failed: exit ?[1m1"} {
		if i >= len(got) || !strings.Contains(got[i], w) {
			t.Errorf("line %d = %q, want it to hold %q", i, got, w)
		}
	}
}
