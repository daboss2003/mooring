package deploylog

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/safefs"
)

func mustFollow(t *testing.T, s *Store, app string, id int64) *Follower {
	t.Helper()
	fl, err := s.Follow(app, id)
	if err != nil {
		t.Fatalf("Follow(%q, %d): %v", app, id, err)
	}
	t.Cleanup(func() { fl.Close() })
	return fl
}

// readOnce is one Read that must not fail.
func readOnce(t *testing.T, fl *Follower, writerGone bool) ([]FollowLine, Meta, bool) {
	t.Helper()
	lines, m, done, err := fl.Read(writerGone)
	if err != nil {
		t.Fatalf("Read(%v): %v", writerGone, err)
	}
	return lines, m, done
}

// readAvailable calls Read while it returns lines, as the follow handler does.
func readAvailable(t *testing.T, fl *Follower, writerGone bool) ([]FollowLine, Meta, bool) {
	t.Helper()
	var all []FollowLine
	for {
		lines, m, done := readOnce(t, fl, writerGone)
		all = append(all, lines...)
		if done || len(lines) == 0 {
			return all, m, done
		}
	}
}

// appendRaw appends b to log id of app, as a write the Log did not make (a crash mid-write, or Finish's own
// writes before its sidecar).
func appendRaw(t *testing.T, s *Store, app string, id int64, b string) {
	t.Helper()
	f, err := os.OpenFile(s.path(app, id, extLog), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(b); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// sidecarOf reads log id's sidecar file as it is on disk.
func sidecarOf(t *testing.T, s *Store, app string, id int64) Meta {
	t.Helper()
	b, err := os.ReadFile(s.path(app, id, extJSON))
	if err != nil {
		t.Fatal(err)
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func texts(lines []FollowLine) []string {
	var out []string
	for _, l := range lines {
		out = append(out, l.Text)
	}
	return out
}

// checkNumbering checks that lines are the whole log from line 1 on, numbered without a gap: each line's
// number is one more than the last line before it (the left-out line counts as the LeftOut lines it stands
// for), and each deploy line's text is want[N-2] (line 1 is the header). It returns the last number.
func checkNumbering(t *testing.T, lines []FollowLine, want []string) int {
	t.Helper()
	last := 0
	for i, l := range lines {
		first := l.N
		if l.LeftOut > 0 {
			first = l.N - l.LeftOut + 1
			if l.Text != LeftOutLine(l.LeftOut) {
				t.Fatalf("line %d (N %d, LeftOut %d) is %q, want the left-out line", i, l.N, l.LeftOut, l.Text)
			}
		}
		if first != last+1 {
			t.Fatalf("line %d %q: N %d (LeftOut %d) follows %d", i, l.Text, l.N, l.LeftOut, last)
		}
		last = l.N
		switch {
		case l.N == 1:
			if !strings.HasPrefix(l.Text, "deploy ") {
				t.Fatalf("line 1 is %q, want the header", l.Text)
			}
		case l.LeftOut > 0:
		case l.N-2 >= len(want):
			t.Fatalf("line %d: N %d %q is past the %d lines written", i, l.N, l.Text, len(want))
		case l.Text != want[l.N-2]:
			t.Fatalf("line %d: N %d is %q, want %q", i, l.N, l.Text, want[l.N-2])
		}
	}
	return last
}

func TestHeadIsRecordedWhenTheHeadFills(t *testing.T) {
	h := headerLen(t)
	setCaps(t, h+12, 16) // three "lNN" lines fill the head
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	for _, line := range numbered(1, 3) {
		l.Line(line)
	}
	if m := sidecarOf(t, s, "shop", 1); m.HeadLines != 0 || m.HeadBytes != 0 {
		t.Fatalf("head recorded before a line went to the tail: %+v", m)
	}
	l.Line("l04")
	m := sidecarOf(t, s, "shop", 1)
	fi, err := os.Stat(s.path("shop", 1, extLog))
	if err != nil {
		t.Fatal(err)
	}
	if m.HeadLines != 3 || m.HeadBytes != fi.Size() || m.HeadBytes != int64(h+12) {
		t.Fatalf("sidecar once the tail began: HeadLines %d HeadBytes %d, want 3 and the file's size %d", m.HeadLines, m.HeadBytes, fi.Size())
	}
	if !m.Unfinished() || m.Outcome != "" {
		t.Errorf("the head's sidecar must still read as running: %+v", m)
	}
	// Written once: every sidecar write is a new file renamed over the name.
	before, err := os.Stat(s.path("shop", 1, extJSON))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range numbered(5, 20) {
		l.Line(line)
	}
	after, err := os.Stat(s.path("shop", 1, extJSON))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Error("the sidecar was written again after the head closed")
	}
	mustFinish(t, l, OutcomeOK, "", t0.Add(time.Second))
	list, err := s.List("shop")
	if err != nil {
		t.Fatal(err)
	}
	if got := list[0]; got.HeadLines != 3 || got.HeadBytes != int64(h+12) || got.Lines != 7 || got.LeftOut != 13 {
		t.Errorf("finished sidecar: HeadLines %d HeadBytes %d Lines %d LeftOut %d, want 3 %d 7 13", got.HeadLines, got.HeadBytes, got.Lines, got.LeftOut, h+12)
	}

	t.Run("no tail, no head fields", func(t *testing.T) {
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		l.Line("l01")
		mustFinish(t, l, OutcomeOK, "", t0)
		b, err := os.ReadFile(s.path("shop", 1, extJSON))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "head_") {
			t.Errorf("a log that never tailed records head fields: %s", b)
		}
	})

	t.Run("a failed sidecar write stops the log", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("safefs")
		}
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		for _, line := range numbered(1, 3) {
			l.Line(line)
		}
		head := content(t, s, "shop", 1)
		// A directory at the sidecar's name: the head's sidecar can't be written.
		side := s.path("shop", 1, extJSON)
		if err := os.Remove(side); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(side, 0o700); err != nil {
			t.Fatal(err)
		}
		l.Line("l04")
		l.Line("l05")
		werr := l.Err()
		if werr == nil {
			t.Fatal("Err() = nil after the head's sidecar could not be written")
		}
		if err := os.Remove(side); err != nil {
			t.Fatal(err)
		}
		if err := l.Finish(OutcomeOK, "", t0.Add(time.Second)); err != werr {
			t.Errorf("Finish = %v, want the first error %v", err, werr)
		}
		if got := content(t, s, "shop", 1); got != head {
			t.Errorf("the file grew past the head after the error:\n%q\nwant\n%q", got, head)
		}
		got := sidecarOf(t, s, "shop", 1)
		if got.Lines != 3 || got.LeftOut != 0 || got.HeadLines != 3 || got.Outcome != OutcomeOK {
			t.Errorf("sidecar %+v: want Lines 3, LeftOut 0, HeadLines 3, ok", got)
		}
	})
}

func TestFollowFromTheStart(t *testing.T) {
	for _, c := range []struct {
		outcome, errText string
		writerGone       bool
	}{
		{OutcomeOK, "", false},
		{OutcomeProblems, "", true},
		{OutcomeFailed, "compose up: exit status 1", false},
	} {
		t.Run(c.outcome, func(t *testing.T) {
			s := newTestStore(t)
			l := mustBegin(t, s, testMeta("shop"), nil, t0)
			want := []string{"one", "two", "three"}
			for _, line := range want {
				l.Line(line)
			}
			mustFinish(t, l, c.outcome, c.errText, t0.Add(time.Second))
			fl := mustFollow(t, s, "shop", 1)
			lines, m, done := readOnce(t, fl, c.writerGone)
			if !done {
				t.Error("a finished log read whole must be done")
			}
			if len(lines) != 4 || checkNumbering(t, lines, want) != 4 {
				t.Fatalf("lines %q, want the header and the 3 lines", texts(lines))
			}
			for _, line := range lines {
				if line.LeftOut != 0 || strings.HasPrefix(line.Text, "result: ") {
					t.Errorf("line %+v", line)
				}
			}
			if m.Outcome != c.outcome || m.Unfinished() || m.Lines != 3 || m.ID != 1 || m.App != "shop" {
				t.Errorf("meta %+v", m)
			}
			if c.outcome == OutcomeFailed && m.Error != c.errText {
				t.Errorf("meta error %q", m.Error)
			}
			lines, _, done = readOnce(t, fl, false)
			if len(lines) != 0 || !done {
				t.Errorf("a Read after done: %q, done %v", texts(lines), done)
			}
		})
	}
}

func TestFollowAsTheLogGrows(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	fl := mustFollow(t, s, "shop", 1)
	var got []FollowLine
	step := func(add ...string) {
		t.Helper()
		for _, line := range add {
			l.Line(line)
		}
		lines, m, done := readAvailable(t, fl, false)
		if done || !m.Unfinished() {
			t.Fatalf("done %v, meta %+v while the log runs", done, m)
		}
		want := len(add)
		if len(got) == 0 {
			want++ // the header
		}
		if len(lines) != want {
			t.Fatalf("after %q: got %q", add, texts(lines))
		}
		got = append(got, lines...)
	}
	step()
	step("a")
	step("b", "c")
	step()
	step("d", "e", "f")
	mustFinish(t, l, OutcomeOK, "", t0.Add(time.Second))
	lines, m, done := readAvailable(t, fl, false)
	if len(lines) != 0 || !done || m.Outcome != OutcomeOK {
		t.Fatalf("after Finish: %q, done %v, meta %+v", texts(lines), done, m)
	}
	if last := checkNumbering(t, got, []string{"a", "b", "c", "d", "e", "f"}); last != 7 {
		t.Errorf("last line %d, want 7", last)
	}
}

func TestFollowNumbersAcrossTheCap(t *testing.T) {
	h := headerLen(t)
	setCaps(t, h+12, 16)
	want := numbered(1, 300)

	check := func(t *testing.T, lines []FollowLine) {
		t.Helper()
		if last := checkNumbering(t, lines, want); last != 301 {
			t.Fatalf("last line %d, want 301", last)
		}
		var marker *FollowLine
		for i := range lines {
			if lines[i].LeftOut > 0 {
				if marker != nil {
					t.Fatal("two left-out lines")
				}
				marker = &lines[i]
			}
		}
		// Head: 3 lines; tail: the last 3 ("l298\n" … is 5 bytes); 294 left out.
		if marker == nil || marker.LeftOut != 294 || marker.N != 1+3+294 {
			t.Fatalf("left-out line %+v, want N %d LeftOut 294", marker, 1+3+294)
		}
	}

	t.Run("finished", func(t *testing.T) {
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		for _, line := range want {
			l.Line(line)
		}
		mustFinish(t, l, OutcomeOK, "", t0)
		lines, _, done := readAvailable(t, mustFollow(t, s, "shop", 1), false)
		if !done {
			t.Error("not done")
		}
		check(t, lines)
	})

	t.Run("followed as it runs", func(t *testing.T) {
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		fl := mustFollow(t, s, "shop", 1)
		var got []FollowLine
		for i, line := range want {
			l.Line(line)
			if i%37 == 0 {
				lines, _, done := readAvailable(t, fl, false)
				if done {
					t.Fatal("done while running")
				}
				got = append(got, lines...)
			}
		}
		if len(got) != 4 {
			t.Fatalf("while tailing: %q, want the header and the 3 head lines", texts(got))
		}
		mustFinish(t, l, OutcomeOK, "", t0)
		lines, _, done := readAvailable(t, fl, false)
		if !done {
			t.Error("not done")
		}
		check(t, append(got, lines...))
	})
}

func TestFollowWaitsForTheTailWhileRunning(t *testing.T) {
	h := headerLen(t)
	setCaps(t, h+12, 16)
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	t.Cleanup(func() { l.f.Close() })
	for _, line := range numbered(1, 10) {
		l.Line(line)
	}
	// What Finish writes before its sidecar, as a reader may find it then.
	appendRaw(t, s, "shop", 1, LeftOutLine(3)+"\nl08\nl09\nl10\nresult: deployed, finished 2026-12-01T10:00:00Z after 0s\n")
	fl := mustFollow(t, s, "shop", 1)
	for _, writerGone := range []bool{false, true} {
		lines, m, done := readAvailable(t, fl, writerGone)
		if !m.Unfinished() || m.HeadBytes != int64(h+12) {
			t.Fatalf("meta %+v", m)
		}
		if done != writerGone {
			t.Errorf("Read(%v): done %v", writerGone, done)
		}
		for _, line := range lines {
			if line.N > 4 {
				t.Errorf("Read(%v) returned %q (N %d), past the head of an unfinished log", writerGone, line.Text, line.N)
			}
		}
	}

	t.Run("more than one read past the head", func(t *testing.T) {
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		t.Cleanup(func() { l.f.Close() })
		for _, line := range numbered(1, 10) {
			l.Line(line)
		}
		appendRaw(t, s, "shop", 1, strings.Repeat(strings.Repeat("z", 99)+"\n", 3*followReadMax/100))
		fl := mustFollow(t, s, "shop", 1)
		for calls := 0; ; calls++ {
			lines, _, done := readOnce(t, fl, true)
			for _, line := range lines {
				if line.N > 4 {
					t.Fatalf("returned %q (N %d), past the head", line.Text, line.N)
				}
			}
			if done {
				break
			}
			if calls == 3 {
				t.Fatal("not done at the head's end with the writer gone")
			}
		}
	})
}

// Finish writes the file, then its sidecar: a Read whose file read comes before Finish and whose sidecar read
// comes after must read on.
func TestFollowReadsOnAfterAFinishedSidecar(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	l.Line("a")
	fl := mustFollow(t, s, "shop", 1)
	if lines, _, _ := readAvailable(t, fl, false); len(lines) != 2 {
		t.Fatalf("%q", texts(lines))
	}
	followFilled = func() {
		followFilled = nil
		l.Line("b")
		mustFinish(t, l, OutcomeOK, "", t0)
	}
	t.Cleanup(func() { followFilled = nil })
	lines, m, done := readOnce(t, fl, false)
	if !done || m.Outcome != OutcomeOK || len(lines) != 1 || lines[0] != (FollowLine{N: 3, Text: "b"}) {
		t.Fatalf("%+v, done %v, meta %+v", lines, done, m)
	}
}

func TestFollowOfAStoppedLog(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	l.Line("a")
	l.Line("b")
	t.Cleanup(func() { l.f.Close() })
	appendRaw(t, s, "shop", 1, "half a li")
	// Mooring stopped during the deploy: a new Store on the same root.
	fl := mustFollow(t, NewStore(s.Root()), "shop", 1)
	lines, _, done := readAvailable(t, fl, false)
	if done || len(lines) != 3 {
		t.Fatalf("Read(false): %q, done %v; want the header, a, b", texts(lines), done)
	}
	rest, m, done := readAvailable(t, fl, true)
	if !done || !m.Unfinished() {
		t.Fatalf("Read(true): done %v, meta %+v", done, m)
	}
	if len(rest) != 1 || rest[0] != (FollowLine{N: 4, Text: "half a li"}) {
		t.Fatalf("Read(true): %+v, want the partial line as line 4", rest)
	}
	if lines, _, done := readOnce(t, fl, true); len(lines) != 0 || !done {
		t.Errorf("after done: %q, %v", texts(lines), done)
	}

	t.Run("nothing after the last newline", func(t *testing.T) {
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		l.Line("a")
		t.Cleanup(func() { l.f.Close() })
		lines, m, done := readAvailable(t, mustFollow(t, s, "shop", 1), true)
		if !done || !m.Unfinished() || len(lines) != 2 || lines[1] != (FollowLine{N: 2, Text: "a"}) {
			t.Fatalf("%+v, done %v, meta %+v", lines, done, m)
		}
	})
}

func TestFollowPartialLine(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	l.Line("a")
	appendRaw(t, s, "shop", 1, "par")
	fl := mustFollow(t, s, "shop", 1)
	lines, _, _ := readAvailable(t, fl, false)
	if len(lines) != 2 || lines[1].Text != "a" {
		t.Fatalf("got %q, want the header and a", texts(lines))
	}
	appendRaw(t, s, "shop", 1, "ti")
	if lines, _, _ := readAvailable(t, fl, false); len(lines) != 0 {
		t.Fatalf("a line without its newline was returned: %q", texts(lines))
	}
	appendRaw(t, s, "shop", 1, "al\n")
	lines, _, _ = readAvailable(t, fl, false)
	if len(lines) != 1 || lines[0] != (FollowLine{N: 3, Text: "partial"}) {
		t.Fatalf("got %+v, want the completed line as line 3", lines)
	}
	// The raw writes stand for the Log's own writes seen part-way; the Log's file offset doesn't know of them,
	// so the Log itself writes nothing more here.
	t.Cleanup(func() { l.f.Close() })
	appendRaw(t, s, "shop", 1, "b\n")
	lines, _, done := readAvailable(t, fl, false)
	if done || len(lines) != 1 || lines[0] != (FollowLine{N: 4, Text: "b"}) {
		t.Fatalf("got %+v, done %v", lines, done)
	}
}

func TestFollowNotFound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	s := newTestStore(t)
	same := func(t *testing.T, app string, id int64) error {
		t.Helper()
		fl, err := s.Follow(app, id)
		_, rc, oerr := s.Open(app, id)
		if rc != nil {
			rc.Close()
		}
		if fl != nil {
			fl.Close()
		}
		if (err == nil) != (oerr == nil) || errors.Is(err, ErrNotFound) != errors.Is(oerr, ErrNotFound) {
			t.Errorf("Follow(%q, %d) = %v; Open gives %v", app, id, err, oerr)
		}
		if err != nil && fl != nil {
			t.Errorf("Follow(%q, %d) returned a follower with %v", app, id, err)
		}
		return err
	}
	if err := same(t, "shop", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("no root: %v, want ErrNotFound", err)
	}
	mustFinish(t, mustBegin(t, s, testMeta("shop"), nil, t0), OutcomeOK, "", t0)
	for _, id := range []int64{0, -1, 2, math.MaxInt64} {
		if err := same(t, "shop", id); !errors.Is(err, ErrNotFound) {
			t.Errorf("id %d: %v, want ErrNotFound", id, err)
		}
	}
	if err := same(t, "other", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("an app with no folder: %v, want ErrNotFound", err)
	}
	for _, app := range []string{"", "A", "../shop", "shop/1", ".."} {
		if err := same(t, app, 1); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Follow(%q): %v, want the bad-name error", app, err)
		}
	}

	outside := t.TempDir()
	target := filepath.Join(outside, "target.log")
	if err := os.WriteFile(target, []byte("outside content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.Root(), "shop")
	mustFinish(t, mustBegin(t, s, testMeta("shop"), nil, t0), OutcomeOK, "", t0)
	if err := os.Remove(filepath.Join(dir, "2.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "2.log")); err != nil {
		t.Fatal(err)
	}
	if err := same(t, "shop", 2); !errors.Is(err, safefs.ErrSymlink) {
		t.Errorf("a link at the log's name: %v, want a link error", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "3.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := same(t, "shop", 3); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a folder at the log's name: %v, want an error", err)
	}
	if err := os.Symlink(outside, filepath.Join(s.Root(), "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "1.log"), []byte("outside content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := same(t, "linked", 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a linked app folder: %v, want a link error", err)
	}
}

func TestFollowOldSidecarWithoutHead(t *testing.T) {
	h := headerLen(t)
	setCaps(t, h+12, 16)
	for _, c := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"v0.39.0", func(m map[string]any) { delete(m, "head_lines"); delete(m, "head_bytes") }},
		{"head lines past the lines", func(m map[string]any) { m["head_lines"] = 1000 }},
		{"negative head lines", func(m map[string]any) { m["head_lines"] = -5 }},
		{"left out past any line number", func(m map[string]any) { m["left_out"] = math.MaxInt64 }},
		{"negative head bytes", func(m map[string]any) { m["head_bytes"] = -1 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newTestStore(t)
			l := mustBegin(t, s, testMeta("shop"), nil, t0)
			for _, line := range numbered(1, 20) {
				l.Line(line)
			}
			mustFinish(t, l, OutcomeOK, "", t0)
			file := fileLines(content(t, s, "shop", 1))
			b, err := os.ReadFile(s.path("shop", 1, extJSON))
			if err != nil {
				t.Fatal(err)
			}
			var raw map[string]any
			if err := json.Unmarshal(b, &raw); err != nil {
				t.Fatal(err)
			}
			c.edit(raw)
			if b, err = json.Marshal(raw); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(s.path("shop", 1, extJSON), b, 0o600); err != nil {
				t.Fatal(err)
			}
			lines, _, done := readAvailable(t, mustFollow(t, s, "shop", 1), false)
			if !done {
				t.Error("not done")
			}
			// Identity: file line k is N = k, the result line left out.
			if len(lines) != len(file)-1 {
				t.Fatalf("%d lines, want %d: %q", len(lines), len(file)-1, texts(lines))
			}
			for i, line := range lines {
				if line != (FollowLine{N: i + 1, Text: file[i]}) {
					t.Errorf("line %d: %+v, want N %d %q", i, line, i+1, file[i])
				}
			}
		})
	}
}

func TestFollowWhileWriting(t *testing.T) {
	for _, c := range []struct {
		name       string
		head, tail int // 0: the real budgets
		n          int
	}{
		{"head only", 0, 0, 3000},
		{"across the cap", 4 << 10, 2 << 10, 3000},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.head > 0 {
				setCaps(t, c.head, c.tail)
			}
			s := newTestStore(t)
			l := mustBegin(t, s, testMeta("shop"), nil, t0)
			fl := mustFollow(t, s, "shop", 1)
			want := make([]string, c.n)
			for i := range want {
				want[i] = fmt.Sprintf("line %04d", i)
				if i%97 == 0 {
					want[i] = fmt.Sprintf("result: step %d passed", i) // reads like the result line
				}
			}
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i, line := range want {
					l.Line(line)
					if i%50 == 0 {
						runtime.Gosched()
					}
				}
				_ = l.Finish(OutcomeOK, "", t0)
			}()
			var got []FollowLine
			var readErr error
			wg.Add(1)
			go func() {
				defer wg.Done()
				deadline := time.Now().Add(20 * time.Second)
				for time.Now().Before(deadline) {
					lines, _, done, err := fl.Read(false)
					if err != nil {
						readErr = err
						return
					}
					got = append(got, lines...)
					if done {
						return
					}
					if len(lines) == 0 {
						time.Sleep(50 * time.Microsecond)
					}
				}
				readErr = errors.New("not done in time")
			}()
			wg.Wait()
			if readErr != nil {
				t.Fatal(readErr)
			}
			if last := checkNumbering(t, got, want); last != 1+c.n {
				t.Fatalf("last line %d, want %d", last, 1+c.n)
			}
		})
	}
}

// Finish writes its result line before its sidecar: a reader may find it while the sidecar still reads as
// running.
func TestFollowHoldsBackALastResultLine(t *testing.T) {
	t.Run("Finish's result line", func(t *testing.T) {
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		l.Line("a")
		fl := mustFollow(t, s, "shop", 1)
		if lines, _, _ := readAvailable(t, fl, false); len(lines) != 2 {
			t.Fatalf("%q", texts(lines))
		}
		appendRaw(t, s, "shop", 1, "result: deployed, finished 2026-12-01T10:00:00Z after 0s\n")
		if lines, _, done := readAvailable(t, fl, false); len(lines) != 0 || done {
			t.Fatalf("before the sidecar: %q, done %v", texts(lines), done)
		}
		m := l.meta
		m.Finished, m.Outcome, m.Lines = t0, OutcomeOK, 1
		if err := s.writeMeta(m); err != nil {
			t.Fatal(err)
		}
		if lines, m, done := readAvailable(t, fl, false); len(lines) != 0 || !done || m.Outcome != OutcomeOK {
			t.Fatalf("after the sidecar: %q, done %v, meta %+v", texts(lines), done, m)
		}
		l.f.Close()
	})

	t.Run("deploy lines that read the same", func(t *testing.T) {
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		fl := mustFollow(t, s, "shop", 1)
		l.Line("result: 3 passed")
		lines, _, _ := readAvailable(t, fl, false)
		if len(lines) != 1 {
			t.Fatalf("%q: want only the header while the line may be the result", texts(lines))
		}
		l.Line("next")
		more, _, _ := readAvailable(t, fl, false)
		if len(more) != 2 || more[0] != (FollowLine{N: 2, Text: "result: 3 passed"}) || more[1] != (FollowLine{N: 3, Text: "next"}) {
			t.Fatalf("%+v", more)
		}
		l.Line("result: last")
		if lines, _, _ := readAvailable(t, fl, false); len(lines) != 0 {
			t.Fatalf("%q", texts(lines))
		}
		mustFinish(t, l, OutcomeOK, "", t0)
		lines, _, done := readAvailable(t, fl, false)
		if !done || len(lines) != 1 || lines[0] != (FollowLine{N: 4, Text: "result: last"}) {
			t.Fatalf("after Finish: %+v, done %v", lines, done)
		}
	})
}

func TestFollowWithAnUnreadableSidecar(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("safefs")
	}
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	l.Line("a")
	t.Cleanup(func() { l.f.Close() })
	side := s.path("shop", 1, extJSON)
	if err := os.Remove(side); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(side, 0o700); err != nil {
		t.Fatal(err)
	}
	fl := mustFollow(t, s, "shop", 1)
	// Whether lines went to the tail is not known: nothing is numbered while the deploy runs.
	if lines, _, done := readAvailable(t, fl, false); len(lines) != 0 || done {
		t.Fatalf("Read(false): %q, done %v", texts(lines), done)
	}
	lines, m, done := readAvailable(t, fl, true)
	if !done || !m.Unfinished() || m.ID != 1 || m.App != "shop" || len(lines) != 2 || lines[1] != (FollowLine{N: 2, Text: "a"}) {
		t.Fatalf("Read(true): %+v, done %v, meta %+v", lines, done, m)
	}
}

func TestFollowReadIsBounded(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	want := make([]string, 6000)
	for i := range want {
		want[i] = fmt.Sprintf("%04d %s", i, strings.Repeat("x", 95)) // 101 bytes with its newline
	}
	for _, line := range want {
		l.Line(line)
	}
	mustFinish(t, l, OutcomeOK, "", t0)
	fl := mustFollow(t, s, "shop", 1)
	var got []FollowLine
	for calls := 0; ; calls++ {
		if calls > 10 {
			t.Fatal("not done after 10 reads")
		}
		lines, _, done := readOnce(t, fl, false)
		size := 0
		for _, line := range lines {
			size += len(line.Text) + 1
		}
		if size > followReadMax || len(lines) == 0 && !done {
			t.Fatalf("read %d: %d lines of %d bytes, done %v", calls, len(lines), size, done)
		}
		got = append(got, lines...)
		if done {
			break
		}
	}
	if last := checkNumbering(t, got, want); last != 1+len(want) {
		t.Errorf("last line %d", last)
	}

	t.Run("a line longer than a read", func(t *testing.T) {
		s := newTestStore(t)
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		t.Cleanup(func() { l.f.Close() })
		appendRaw(t, s, "shop", 1, strings.Repeat("y", followReadMax+10))
		fl := mustFollow(t, s, "shop", 1)
		var err error
		for i := 0; i < 3 && err == nil; i++ {
			_, _, _, err = fl.Read(true)
		}
		if err == nil {
			t.Fatal("a line no Log writes was read without an error")
		}
	})
}
