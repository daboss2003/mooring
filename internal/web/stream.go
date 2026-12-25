package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// streamKeepalive is how long a streamed response may stay silent before its writer writes a keepalive, so a
// proxy or browser doesn't drop it during a quiet phase (a wait for the docker slot, an image export).
var streamKeepalive = 20 * time.Second

// streamWriteWait bounds each write of a streamed response. A client that takes none of a write for this long is
// gone: the write fails and every later write is dropped (the action itself goes on).
var streamWriteWait = 60 * time.Second

// pingComment is an event stream's keepalive: a comment, which EventSource and the deploy-log reader ignore.
const pingComment = ": ping\n\n"

// streamWriter is the only writer of a streamed response. Writes are serialised. After streamKeepalive of
// silence it writes a keepalive. After Close (deferred by the handler right after it is made) nothing is written.
type streamWriter struct {
	w     http.ResponseWriter
	rc    *http.ResponseController
	every time.Duration // streamKeepalive, read once
	ping  func(elapsed time.Duration) string
	begun time.Time

	mu     sync.Mutex
	wrote  bool      // a byte (or the status) has gone out
	last   time.Time // the last write
	err    error     // the first write error; it stops every later write
	closed bool

	stop      chan struct{}
	done      chan struct{} // closed when the keepalive goroutine has returned
	closeOnce sync.Once
}

// newLineStream starts a text/plain stream of lines. Its keepalive is keepaliveLine(time since start).
func newLineStream(w http.ResponseWriter) *streamWriter {
	return newStream(w, "text/plain; charset=utf-8", func(elapsed time.Duration) string { return keepaliveLine(elapsed) + "\n" })
}

// newEventStream starts a text/event-stream. Its keepalive is pingComment.
func newEventStream(w http.ResponseWriter) *streamWriter {
	return newStream(w, "text/event-stream", func(time.Duration) string { return pingComment })
}

// newStream sets the stream's headers and lifts the server's write timeout for this response; it writes nothing.
func newStream(w http.ResponseWriter, contentType string, ping func(time.Duration) string) *streamWriter {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // disable proxy buffering for live output
	clearWriteDeadline(w)
	now := time.Now()
	sw := &streamWriter{
		w: w, rc: http.NewResponseController(w), every: streamKeepalive, ping: ping, begun: now, last: now,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go sw.keepalive()
	return sw
}

// keepalive writes the stream's ping once it has been silent for every, until Close or a failed write.
func (sw *streamWriter) keepalive() {
	defer close(sw.done)
	timer := time.NewTimer(sw.every)
	defer timer.Stop()
	for {
		select {
		case <-sw.stop:
			return
		case <-timer.C:
		}
		sw.mu.Lock()
		if sw.closed || sw.err != nil {
			sw.mu.Unlock()
			return
		}
		if time.Since(sw.last) >= sw.every {
			sw.writeLocked(sw.ping(time.Since(sw.begun)))
		}
		next := sw.every - time.Since(sw.last)
		sw.mu.Unlock()
		timer.Reset(next)
	}
}

// Status sets the response's status, only while nothing has gone out yet; it reports whether it did.
func (sw *streamWriter) Status(code int) bool {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.wrote || sw.closed || sw.err != nil {
		return false
	}
	sw.wrote = true
	sw.w.WriteHeader(code)
	return true
}

// Line writes line and a line break in one write, then flushes it. It reports false once a write failed or the
// stream is closed.
func (sw *streamWriter) Line(line string) bool {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.writeLocked(line + "\n")
}

// Linef is Line(fmt.Sprintf(format, a...)).
func (sw *streamWriter) Linef(format string, a ...any) {
	sw.Line(fmt.Sprintf(format, a...))
}

// eventEscaper keeps a field of an event on one line: an interior CR or LF would end the field early and let
// what follows it be read as another field or event.
var eventEscaper = strings.NewReplacer("\r", " ", "\n", " ")

// Event writes one event: "event: name" when name isn't "", "id: id" when id > 0, and data on one line.
func (sw *streamWriter) Event(name string, id int64, data string) bool {
	var b strings.Builder
	if name != "" {
		b.WriteString("event: " + eventEscaper.Replace(name) + "\n")
	}
	if id > 0 {
		b.WriteString("id: " + strconv.FormatInt(id, 10) + "\n")
	}
	b.WriteString("data: " + eventEscaper.Replace(data) + "\n\n")
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.writeLocked(b.String())
}

// Flush sends the headers (and anything written) now.
func (sw *streamWriter) Flush() {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed || sw.err != nil || !sw.bound() {
		return
	}
	sw.wrote = true
	sw.flushLocked()
}

// Err is the first write error, nil while every write went out.
func (sw *streamWriter) Err() error {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.err
}

// Close stops and waits for the keepalive goroutine; nothing is written after it returns. It is idempotent.
func (sw *streamWriter) Close() {
	sw.closeOnce.Do(func() {
		close(sw.stop)
		<-sw.done
		sw.mu.Lock()
		sw.closed = true
		sw.mu.Unlock()
		// The handler returns next, and the server then writes what is buffered and the end of the response:
		// that write gets the same bound as the stream's own.
		_ = sw.rc.SetWriteDeadline(time.Now().Add(streamWriteWait))
	})
}

// writeLocked writes s and flushes it; sw.mu is held.
func (sw *streamWriter) writeLocked(s string) bool {
	if sw.closed || sw.err != nil || !sw.bound() {
		return false
	}
	sw.wrote = true
	// Intentional: Write, not io.WriteString: a wrapper that embeds a writer with its own WriteString (as a
	// test's line probe does) would otherwise be passed by.
	if _, err := sw.w.Write([]byte(s)); err != nil { // #nosec G705 -- the stream's Content-Type is text/plain or text/event-stream (set by newStream), with nosniff (securityHeadersMiddleware)
		sw.err = err
		return false
	}
	if !sw.flushLocked() {
		return false
	}
	sw.last = time.Now()
	return true
}

// bound gives the next write its own deadline; sw.mu is held.
// Intentional: this replaces the server's 60 s deadline for the whole response (clearWriteDeadline lifted it)
// with a deadline of streamWriteWait for each write. A client that has silently gone then blocks a writer, and
// with it whoever calls Line, for at most streamWriteWait rather than until TCP gives up; the failed write stops
// the stream, and the action goes on. docker's output reader never calls Line itself: its lines go through a
// lineQueue (or streamDeploy's queue). A writer without deadlines (a test recorder) is written to without one.
func (sw *streamWriter) bound() bool {
	if err := sw.rc.SetWriteDeadline(time.Now().Add(streamWriteWait)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		sw.err = err
		return false
	}
	return true
}

// flushLocked flushes what was written; sw.mu is held. A writer that can't flush is left to the server.
func (sw *streamWriter) flushLocked() bool {
	if err := sw.rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		sw.err = err
		return false
	}
	return true
}

// lineQueueLen is how many lines a lineQueue holds while the client is slow to take them.
const lineQueueLen = 512

// lineQueue hands lines to a line stream for a caller that must never wait for the client: docker's output reader
// (dockerexec) holds the docker child's output while it hands a line on, and output still unread a few seconds
// after the child exited makes the docker call fail. Until Settle, Line puts the line in a queue of lineQueueLen
// lines and returns at once; when the queue is full the line is dropped and counted, and the next line that goes in
// is written after skippedLinesLine(n, false) (these streams have no saved log). One goroutine writes the queue to
// the stream. Settle waits until every queued line, and the count of the lines dropped last, is written; from then
// on Line writes to the stream itself, so an action's result line, written after Settle, is never dropped.
type lineQueue struct {
	sw    *streamWriter
	lines chan queuedLine
	done  chan struct{} // closed when the writer has written the queue

	mu       sync.Mutex
	pending  int  // lines dropped since the last one that went in
	settled  bool // lines is closed
	trailing int  // pending when lines was closed; the writer reads it after the close
}

// queuedLine is a line of a lineQueue and the number of lines dropped before it.
type queuedLine struct {
	text    string
	skipped int
}

// newLineQueue starts a lineQueue writing to sw. The caller settles it before its result line (and defers Settle).
func newLineQueue(sw *streamWriter) *lineQueue {
	q := &lineQueue{sw: sw, lines: make(chan queuedLine, lineQueueLen), done: make(chan struct{})}
	go q.write()
	return q
}

// write writes the queue to the stream until Settle closes it. A failed write fails every later one at once, so a
// client that is gone never slows it down.
func (q *lineQueue) write() {
	defer close(q.done)
	for l := range q.lines {
		if l.skipped > 0 {
			q.sw.Line(skippedLinesLine(l.skipped, false))
		}
		q.sw.Line(l.text)
	}
	if q.trailing > 0 {
		q.sw.Line(skippedLinesLine(q.trailing, false))
	}
}

// Line queues line; dropped, a line that holds line breaks counts as that many lines more. After Settle it waits
// for the queue to be written and writes line to the stream.
func (q *lineQueue) Line(line string) {
	q.mu.Lock()
	if q.settled {
		q.mu.Unlock()
		<-q.done
		q.sw.Line(line)
		return
	}
	defer q.mu.Unlock()
	select {
	case q.lines <- queuedLine{text: line, skipped: q.pending}:
		q.pending = 0
	default: // Intentional: the client is slow or gone: the line is dropped and counted, never waited for
		q.pending += strings.Count(line, "\n") + 1
	}
}

// Settle ends the queue and waits until the writer has written it. It is idempotent; a nil queue's does nothing.
func (q *lineQueue) Settle() {
	if q == nil {
		return
	}
	q.mu.Lock()
	if !q.settled {
		q.settled = true
		q.trailing = q.pending
		close(q.lines)
	}
	q.mu.Unlock()
	<-q.done
}

// keepaliveLine is a line stream's keepalive: "… still working (21s)". The page matches it.
func keepaliveLine(elapsed time.Duration) string {
	return "… still working (" + elapsed.Round(time.Second).String() + ")"
}

// skippedLinesLine stands in the live deploy output for n lines the page was too slow to take.
// "… 1 line not shown here (the deploy log has them) …"; without a saved log the parenthesis is left out.
func skippedLinesLine(n int, saved bool) string {
	s := "… " + strconv.Itoa(n) + " line"
	if n != 1 {
		s += "s"
	}
	s += " not shown here"
	if saved {
		s += " (the deploy log has them)"
	}
	return s + " …"
}
