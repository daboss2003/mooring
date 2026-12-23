package deploylog

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// setCaps shrinks the head and tail budgets for one test.
func setCaps(t *testing.T, head, tail int) {
	t.Helper()
	oldHead, oldTail := headBytes, tailBytes
	headBytes, tailBytes = head, tail
	t.Cleanup(func() { headBytes, tailBytes = oldHead, oldTail })
}

// headerLen is the size of the header line Begin writes for testMeta("shop") at t0, newline included.
func headerLen(t *testing.T) int {
	t.Helper()
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	mustFinish(t, l, OutcomeOK, "", t0)
	return len(fileLines(content(t, s, "shop", 1))[0]) + 1
}

func numbered(from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("l%02d", i))
	}
	return out
}

func TestHeadAndTail(t *testing.T) {
	h := headerLen(t)
	const result = "result: deployed, finished 2026-12-01T10:00:01Z after 1s"
	for _, c := range []struct {
		name         string
		head, tail   int // budgets beyond the header; every line "lNN" costs 4 bytes
		lines        []string
		wantRunning  []string // the lines in the file before Finish
		wantFinished []string
		wantLines    int
		wantLeftOut  int
	}{
		{
			name: "all in the head", head: 40, tail: 16, lines: numbered(1, 5),
			wantRunning:  numbered(1, 5),
			wantFinished: append(numbered(1, 5), result),
			wantLines:    5,
		},
		{
			name: "tail kept whole", head: 12, tail: 16, lines: numbered(1, 5),
			wantRunning:  numbered(1, 3),
			wantFinished: append(numbered(1, 5), result),
			wantLines:    5,
		},
		{
			name: "lines left out", head: 12, tail: 16, lines: numbered(1, 20),
			wantRunning:  numbered(1, 3),
			wantFinished: append(append(append(numbered(1, 3), "… 13 lines left out …"), numbered(17, 20)...), result),
			wantLines:    7, wantLeftOut: 13,
		},
		{
			name: "one line left out", head: 12, tail: 16, lines: numbered(1, 8),
			wantRunning:  numbered(1, 3),
			wantFinished: append(append(append(numbered(1, 3), "… 1 line left out …"), numbered(5, 8)...), result),
			wantLines:    7, wantLeftOut: 1,
		},
		{
			// After the first line that doesn't fit, a shorter line that would still fit goes to the tail too.
			name: "head closes at the first miss", head: 14, tail: 16, lines: append(numbered(1, 4), "x"),
			wantRunning:  numbered(1, 3),
			wantFinished: append(append(numbered(1, 4), "x"), result),
			wantLines:    5,
		},
		{
			name: "no head", head: 0, tail: 8, lines: numbered(1, 3),
			wantRunning:  nil,
			wantFinished: []string{"… 1 line left out …", "l02", "l03", result},
			wantLines:    2, wantLeftOut: 1,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			setCaps(t, h+c.head, c.tail)
			s := newTestStore(t)
			l := mustBegin(t, s, testMeta("shop"), nil, t0)
			for _, line := range c.lines {
				l.Line(line)
			}
			if got := fileLines(content(t, s, "shop", 1))[1:]; !reflect.DeepEqual(got, c.wantRunning) && len(got)+len(c.wantRunning) > 0 {
				t.Errorf("running:\n got %q\nwant %q", got, c.wantRunning)
			}
			mustFinish(t, l, OutcomeOK, "", t0.Add(time.Second))
			if got := fileLines(content(t, s, "shop", 1))[1:]; !reflect.DeepEqual(got, c.wantFinished) {
				t.Errorf("finished:\n got %q\nwant %q", got, c.wantFinished)
			}
			list, err := s.List("shop")
			if err != nil {
				t.Fatal(err)
			}
			if list[0].Lines != c.wantLines || list[0].LeftOut != c.wantLeftOut {
				t.Errorf("Lines %d LeftOut %d, want %d %d", list[0].Lines, list[0].LeftOut, c.wantLines, c.wantLeftOut)
			}
		})
	}
}

func TestRealBudgets(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	line := strings.Repeat("x", 99) // 100 bytes with its newline
	const total = 3 * (HeadBytes + TailBytes) / 100
	for i := 0; i < total; i++ {
		l.Line(line)
	}
	mustFinish(t, l, OutcomeOK, "", t0)
	list, _ := s.List("shop")
	m := list[0]
	if m.Lines+m.LeftOut != total || m.LeftOut == 0 {
		t.Errorf("Lines %d + LeftOut %d, want %d with some left out", m.Lines, m.LeftOut, total)
	}
	if m.Bytes > HeadBytes+TailBytes+1024 || m.Bytes < HeadBytes+TailBytes-1024 {
		t.Errorf("file of %d bytes, want about HeadBytes+TailBytes (%d)", m.Bytes, HeadBytes+TailBytes)
	}
}

func TestLineCut(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }
	for _, c := range []struct {
		name, in, want string
	}{
		{"at the limit", a(MaxLineBytes), a(MaxLineBytes)},
		{"one over", a(MaxLineBytes + 1), a(MaxLineBytes) + "…"},
		{"two-byte rune across the limit", a(MaxLineBytes-1) + "é" + "zz", a(MaxLineBytes-1) + "…"},
		{"three-byte rune across the limit", a(MaxLineBytes-2) + "€" + "z", a(MaxLineBytes-2) + "…"},
		{"rune ending at the limit", a(MaxLineBytes-2) + "é" + "z", a(MaxLineBytes-2) + "é" + "…"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newTestStore(t)
			l := mustBegin(t, s, testMeta("shop"), nil, t0)
			l.Line(c.in)
			mustFinish(t, l, OutcomeOK, "", t0)
			got := fileLines(content(t, s, "shop", 1))[1]
			if got != c.want {
				t.Errorf("line of %d bytes kept as %d bytes, want %d", len(c.in), len(got), len(c.want))
			}
			if !utf8.ValidString(got) {
				t.Error("cut inside a rune")
			}
		})
	}
}

func TestLineBreaksInsideALine(t *testing.T) {
	s := newTestStore(t)
	m := testMeta("shop")
	m.Actor = "operator\nresult: deployed"
	l := mustBegin(t, s, m, nil, t0)
	l.Line("a\rb\nc\r\nd")
	mustFinish(t, l, OutcomeFailed, "first\nsecond", t0)
	got := fileLines(content(t, s, "shop", 1))
	if len(got) != 3 {
		t.Fatalf("want 3 lines, got %q", got)
	}
	if !strings.Contains(got[0], "by operator result: deployed)") {
		t.Errorf("header %q: a line break in a field must become a space", got[0])
	}
	if got[1] != "a b c  d" {
		t.Errorf("line %q, want %q", got[1], "a b c  d")
	}
	if !strings.HasPrefix(got[2], "result: failed: first second, finished ") {
		t.Errorf("result %q", got[2])
	}
}

func TestLineAfterFinishAndDoubleFinish(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	l.Line("one")
	mustFinish(t, l, OutcomeOK, "", t0.Add(time.Second))
	before := content(t, s, "shop", 1)
	l.Line("late")
	if err := l.Finish(OutcomeFailed, "again", t0.Add(time.Hour)); err != nil {
		t.Errorf("second Finish: %v", err)
	}
	if after := content(t, s, "shop", 1); after != before {
		t.Errorf("log changed after Finish:\n%q\n%q", before, after)
	}
	list, _ := s.List("shop")
	if list[0].Outcome != OutcomeOK || list[0].Lines != 1 || !list[0].Finished.Equal(t0.Add(time.Second)) {
		t.Errorf("sidecar changed after Finish: %+v", list[0])
	}
}

func TestWriteError(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	l.Line("before")
	// The file fails under the log: every further write fails.
	if err := l.f.Close(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Line("lost")
		l.Line("lost too")
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Line blocked")
	}
	werr := l.Err()
	if werr == nil || !errors.Is(werr, os.ErrClosed) {
		t.Fatalf("Err() = %v, want the write error", werr)
	}
	if err := l.Finish(OutcomeOK, "", t0.Add(time.Second)); err != werr {
		t.Errorf("Finish = %v, want the first error %v", err, werr)
	}
	if err := l.Finish(OutcomeOK, "", t0.Add(time.Second)); err != werr {
		t.Errorf("second Finish = %v, want %v", err, werr)
	}
	got := fileLines(content(t, s, "shop", 1))
	if len(got) != 2 || got[1] != "before" {
		t.Errorf("log %q", got)
	}
	// The sidecar still records how the deploy ended.
	list, _ := s.List("shop")
	if list[0].Outcome != OutcomeOK || list[0].Unfinished() || list[0].Lines != 1 {
		t.Errorf("sidecar after a write error: %+v", list[0])
	}
}

func TestConcurrentLines(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	const workers, each = 8, 200
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				l.Line(fmt.Sprintf("worker %d line %03d", w, i))
			}
		}()
	}
	wg.Wait()
	mustFinish(t, l, OutcomeOK, "", t0)
	got := fileLines(content(t, s, "shop", 1))
	body := got[1 : len(got)-1]
	if len(body) != workers*each {
		t.Fatalf("%d lines, want %d", len(body), workers*each)
	}
	re := regexp.MustCompile(`^worker [0-7] line [0-9]{3}$`)
	seen := map[string]bool{}
	for _, line := range body {
		if !re.MatchString(line) || seen[line] {
			t.Fatalf("torn or repeated line %q", line)
		}
		seen[line] = true
	}
	if list, _ := s.List("shop"); list[0].Lines != workers*each {
		t.Errorf("Lines = %d", list[0].Lines)
	}
}

func TestErrorTextCappedInSidecar(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	// "<" is six bytes in JSON (\u003c): the sidecar must still be readable.
	mustFinish(t, l, OutcomeFailed, strings.Repeat("<", 100<<10), t0)
	list, err := s.List("shop")
	if err != nil {
		t.Fatal(err)
	}
	if list[0].Outcome != OutcomeFailed || list[0].Error == "" || len(list[0].Error) > maxErrorBytes+len("…") {
		t.Errorf("sidecar outcome %q, error of %d bytes", list[0].Outcome, len(list[0].Error))
	}
	if res := fileLines(content(t, s, "shop", 1))[1]; len(res) > MaxLineBytes+200 {
		t.Errorf("result line of %d bytes", len(res))
	}
}
