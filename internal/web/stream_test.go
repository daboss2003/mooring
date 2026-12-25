package web

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeStream is an http.ResponseWriter with Flush and SetWriteDeadline that records what the writer does to it.
type fakeStream struct {
	delay  time.Duration // each Write sleeps this long
	failAt int           // the failAt-th Write fails (1-based; 0: none)

	inflight atomic.Int32
	overlap  atomic.Bool // two Writes ran at once
	closed   atomic.Bool // set by the test once Close returned
	late     atomic.Int32

	mu        sync.Mutex
	header    http.Header
	code      int
	buf       bytes.Buffer
	writes    []fakeWrite
	deadline  time.Time // the last deadline set
	fresh     bool      // a deadline was set since the last Write
	unbounded int       // Writes with no deadline set just before them
}

type fakeWrite struct {
	at       time.Time
	text     string
	deadline time.Time // the deadline set just before it (zero: none)
}

func newFakeStream() *fakeStream { return &fakeStream{header: http.Header{}} }

func (f *fakeStream) Header() http.Header { return f.header }

func (f *fakeStream) WriteHeader(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.code == 0 {
		f.code = code
	}
}

func (f *fakeStream) Write(p []byte) (int, error) {
	if f.inflight.Add(1) > 1 {
		f.overlap.Store(true)
	}
	defer f.inflight.Add(-1)
	if f.closed.Load() {
		f.late.Add(1)
	}
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.code == 0 {
		f.code = http.StatusOK
	}
	w := fakeWrite{at: time.Now(), text: string(p)}
	if f.fresh {
		w.deadline = f.deadline
	} else {
		f.unbounded++
	}
	f.fresh = false
	f.writes = append(f.writes, w)
	if f.failAt > 0 && len(f.writes) == f.failAt {
		return 0, errors.New("broken pipe")
	}
	f.buf.Write(p)
	return len(p), nil
}

func (f *fakeStream) Flush() {}

func (f *fakeStream) SetWriteDeadline(t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadline, f.fresh = t, true
	return nil
}

func (f *fakeStream) body() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.buf.String()
}

func (f *fakeStream) written() []fakeWrite {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeWrite(nil), f.writes...)
}

func (f *fakeStream) status() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.code
}

var keepaliveLineRe = regexp.MustCompile(`^… still working \((\d+h)?(\d+m)?\d+s\)$`)

// waitFor polls cond for up to 5s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// Writes from many goroutines and the keepalive never overlap: every body line is whole.
func TestStreamWriterLinesNeverInterleave(t *testing.T) {
	setStreamKeepalive(t, time.Millisecond)
	f := newFakeStream()
	f.delay = time.Millisecond
	sw := newLineStream(f)
	const goroutines, each = 8, 200
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				sw.Line(fmt.Sprintf("g%d line %d", g, i))
			}
		}()
	}
	wg.Wait()
	sw.Close()
	if f.overlap.Load() {
		t.Fatal("two writes ran at once")
	}
	seen := map[string]int{}
	for _, l := range strings.Split(strings.TrimSuffix(f.body(), "\n"), "\n") {
		if keepaliveLineRe.MatchString(l) {
			continue
		}
		seen[l]++
	}
	for g := 0; g < goroutines; g++ {
		for i := 0; i < each; i++ {
			l := fmt.Sprintf("g%d line %d", g, i)
			if seen[l] != 1 {
				t.Fatalf("%q written %d times", l, seen[l])
			}
			delete(seen, l)
		}
	}
	if len(seen) != 0 {
		t.Fatalf("lines that are neither written nor a keepalive: %v", seen)
	}
}

// After Close returns nothing is written: no keepalive, no line, and the keepalive goroutine has ended.
func TestStreamWriterNothingAfterClose(t *testing.T) {
	setStreamKeepalive(t, time.Millisecond)
	f := newFakeStream()
	f.delay = 2 * time.Millisecond
	sw := newLineStream(f)
	waitFor(t, "a keepalive", func() bool { return strings.Contains(f.body(), keepaliveMark) })
	sw.Close()
	f.closed.Store(true)
	select {
	case <-sw.done:
	default:
		t.Fatal("the keepalive goroutine runs on after Close")
	}
	if sw.Line("late") {
		t.Fatal("a Line after Close reports it was written")
	}
	sw.Linef("late %d", 2)
	if sw.Event("", 1, "late") {
		t.Fatal("an Event after Close reports it was written")
	}
	sw.Flush()
	time.Sleep(20 * time.Millisecond)
	if n := f.late.Load(); n != 0 {
		t.Fatalf("%d writes after Close", n)
	}
	if strings.Contains(f.body(), "late") {
		t.Fatalf("written after Close:\n%s", f.body())
	}
	sw.Close() // idempotent

	// Close waits for the keepalive goroutine, also when it is idle (parked on its timer).
	for i := 0; i < 20; i++ {
		sw := newLineStream(newFakeStream())
		sw.Close()
		select {
		case <-sw.done:
		default:
			t.Fatal("the keepalive goroutine runs on after Close")
		}
	}
}

// The keepalive is written only after streamKeepalive of silence, never while lines go out.
func TestStreamWriterKeepaliveOnlyAfterSilence(t *testing.T) {
	const every = 30 * time.Millisecond
	setStreamKeepalive(t, every)
	f := newFakeStream()
	sw := newLineStream(f)
	defer sw.Close()
	for end := time.Now().Add(150 * time.Millisecond); time.Now().Before(end); {
		sw.Line("busy")
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	sw.Close()
	writes, keepalives := f.written(), 0
	for i, w := range writes {
		if !strings.HasPrefix(w.text, keepaliveMark) {
			continue
		}
		keepalives++
		// Intentional: judged by the gap to the write before it, not by the phase, so a slow machine (a 5 ms
		// sleep that took longer than every) doesn't fail the test.
		if i > 0 && w.at.Sub(writes[i-1].at) < every {
			t.Fatalf("a keepalive %s after the write before it (want at least %s)", w.at.Sub(writes[i-1].at), every)
		}
	}
	if keepalives == 0 {
		t.Fatalf("no keepalive after %s of silence:\n%s", 100*time.Millisecond, f.body())
	}
}

// The first failed write stops the writer: no write is tried after it, the keepalive included.
func TestStreamWriterStopsAfterAWriteError(t *testing.T) {
	setStreamKeepalive(t, 2*time.Millisecond)
	f := newFakeStream()
	f.failAt = 2
	sw := newLineStream(f)
	defer sw.Close()
	if !sw.Line("one") {
		t.Fatal("the first line failed")
	}
	if sw.Err() != nil {
		t.Fatal(sw.Err())
	}
	if sw.Line("two") {
		t.Fatal("the failed write reports it was written")
	}
	if sw.Err() == nil {
		t.Fatal("Err is nil after a failed write")
	}
	if sw.Line("three") || sw.Event("end", 0, "x") {
		t.Fatal("a write after the failure reports it was written")
	}
	time.Sleep(30 * time.Millisecond) // many keepalive periods
	if n := len(f.written()); n != 2 {
		t.Fatalf("%d writes, want 2: %+v", n, f.written())
	}
}

// Status sets the status only while nothing has gone out: not after a line, nor after a keepalive.
func TestStreamWriterStatusOnlyBeforeTheFirstByte(t *testing.T) {
	setStreamKeepalive(t, time.Hour)
	f := newFakeStream()
	sw := newLineStream(f)
	if !sw.Status(http.StatusConflict) {
		t.Fatal("Status before any write did not apply")
	}
	sw.Line("blocked")
	if sw.Status(http.StatusInternalServerError) || f.status() != http.StatusConflict {
		t.Fatalf("status %d", f.status())
	}
	sw.Close()

	f = newFakeStream()
	sw = newLineStream(f)
	sw.Line("x")
	if sw.Status(http.StatusConflict) || f.status() != http.StatusOK {
		t.Fatalf("Status after a line: status %d", f.status())
	}
	sw.Close()

	setStreamKeepalive(t, 2*time.Millisecond)
	f = newFakeStream()
	sw = newLineStream(f)
	defer sw.Close()
	waitFor(t, "a keepalive", func() bool { return strings.Contains(f.body(), keepaliveMark) })
	if sw.Status(http.StatusConflict) || f.status() != http.StatusOK {
		t.Fatalf("Status after a keepalive: status %d", f.status())
	}
}

// An event's data can't carry a line break: CR and LF become spaces. An event stream's keepalive is a comment.
func TestStreamWriterEventFraming(t *testing.T) {
	setStreamKeepalive(t, time.Hour)
	f := newFakeStream()
	sw := newEventStream(f)
	sw.Event("end", 0, "a\r\nb")
	sw.Event("", 7, "x")
	sw.Event("", 0, "c\rd\ne")
	sw.Close()
	if got, want := f.body(), "event: end\ndata: a  b\n\nid: 7\ndata: x\n\ndata: c d e\n\n"; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if h := f.Header(); h.Get("Content-Type") != "text/event-stream" || h.Get("Cache-Control") != "no-store" || h.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("headers %v", h)
	}

	setStreamKeepalive(t, 2*time.Millisecond)
	f = newFakeStream()
	sw = newEventStream(f)
	waitFor(t, "a ping", func() bool { return f.body() != "" })
	sw.Close()
	for _, w := range f.written() {
		if w.text != pingComment {
			t.Fatalf("event-stream keepalive %q, want %q", w.text, pingComment)
		}
	}

	f = newFakeStream()
	sw = newLineStream(f)
	sw.Close()
	if h := f.Header(); h.Get("Content-Type") != "text/plain; charset=utf-8" || h.Get("Cache-Control") != "no-store" || h.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("line stream headers %v", h)
	}
}

// Each write gets its own deadline, streamWriteWait from when it starts; Close gives the server's last write a
// fresh one.
func TestStreamWriterBoundsEachWrite(t *testing.T) {
	old := streamWriteWait
	streamWriteWait = 7 * time.Minute
	t.Cleanup(func() { streamWriteWait = old })
	setStreamKeepalive(t, 3*time.Millisecond)
	f := newFakeStream()
	sw := newLineStream(f)
	sw.Line("one")
	sw.Event("", 2, "two")
	sw.Linef("three %d", 3)
	waitFor(t, "a keepalive", func() bool { return strings.Contains(f.body(), keepaliveMark) })
	sw.Close()
	closedAt := time.Now()
	for _, w := range f.written() {
		if w.deadline.IsZero() {
			t.Fatalf("write %q had no deadline of its own", w.text)
		}
		if d := w.deadline.Sub(w.at) - streamWriteWait; d > 0 || d < -time.Second {
			t.Fatalf("write %q: deadline %s after it, want about %s", w.text, w.deadline.Sub(w.at), streamWriteWait)
		}
	}
	f.mu.Lock()
	last, unbounded := f.deadline, f.unbounded
	f.mu.Unlock()
	if unbounded != 0 {
		t.Fatalf("%d writes without a deadline", unbounded)
	}
	if d := last.Sub(closedAt) - streamWriteWait; d > 0 || d < -time.Second {
		t.Fatalf("after Close the deadline is %s away, want about %s", last.Sub(closedAt), streamWriteWait)
	}
}

func TestStreamLines(t *testing.T) {
	for _, c := range []struct {
		got, want string
	}{
		{keepaliveLine(0), "… still working (0s)"},
		{keepaliveLine(21400 * time.Millisecond), "… still working (21s)"},
		{keepaliveLine(time.Hour + 2*time.Minute + 3*time.Second), "… still working (1h2m3s)"},
		{skippedLinesLine(1, true), "… 1 line not shown here (the deploy log has them) …"},
		{skippedLinesLine(7, true), "… 7 lines not shown here (the deploy log has them) …"},
		{skippedLinesLine(1, false), "… 1 line not shown here …"},
		{skippedLinesLine(12, false), "… 12 lines not shown here …"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}
