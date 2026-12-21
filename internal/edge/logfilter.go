package edge

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"unicode/utf8"
)

// NewNoticeFilter returns a writer that passes Caddy's log lines to w, except the start-up
// notices that are expected with the config Mooring renders. It works on whole lines; Flush writes
// out a final partial line (and flushes w when w has a Flush).
func NewNoticeFilter(w io.Writer) io.Writer { return &noticeFilter{w: w} }

// The notices Caddy logs at warn level on every start and every /load of a Render document:
//   - the admin endpoint is a unix socket, which has no Host header to check (access is the socket's
//     file mode plus enforce_origin);
//   - the edge server listens on :80 as well as :443, and :80 is plain HTTP, where Caddy serves neither
//     HTTP/2 nor HTTP/3.
//
// The same two HTTP messages for :443 are NOT expected and pass through: they are the only log sign
// that the HTTPS port is serving without TLS. Caddy writes them at every start, and at every /load of
// a changed document, while the document has no hostname at all (no route and no dashboard hostname).
const (
	noticeAdminMsg = "admin endpoint on open interface; host checking disabled"
	noticeH2Msg    = "HTTP/2 skipped because it requires TLS"
	noticeH3Msg    = "HTTP/3 skipped because it requires TLS"
)

// noticeMarks: every notice contains one of these, so a line with neither is passed on unparsed.
var noticeMarks = [][]byte{[]byte("host checking disabled"), []byte("skipped because it requires TLS")}

// noticeLineMax is the longest line the filter holds back; a longer one is passed on as it is.
const noticeLineMax = redactLineMax

type noticeFilter struct {
	mu      sync.Mutex
	w       io.Writer
	buf     []byte // the start of a line whose end has not been written yet
	out     []byte // scratch for one Write's output
	passing bool   // inside a line longer than noticeLineMax: pass on up to its newline
}

// Write always reports len(p) written — a dropped line included — so the copy loop feeding it never
// sees a short write. An error of the inner writer is returned with that count, as the redact writer does.
func (f *noticeFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(p)
	out := f.out[:0]
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if f.passing {
			// Intentional: the rest of an over-long line is never looked at, even when it reads as
			// a notice by itself. Only whole lines are dropped.
			if i < 0 {
				out = append(out, p...)
				break
			}
			out = append(out, p[:i+1]...)
			p = p[i+1:]
			f.passing = false
			continue
		}
		if i < 0 {
			f.buf = append(f.buf, p...)
			if len(f.buf) >= noticeLineMax {
				out = append(out, f.buf...)
				f.buf = f.buf[:0]
				f.passing = true
			}
			break
		}
		line := p[:i+1]
		if len(f.buf) > 0 {
			f.buf = append(f.buf, line...)
			line = f.buf
		}
		if !isExpectedNotice(line) {
			out = append(out, line...)
		}
		f.buf = f.buf[:0]
		p = p[i+1:]
	}
	var err error
	if len(out) > 0 {
		_, err = f.w.Write(out)
	}
	f.out = out[:0]
	if cap(f.out) > 2*noticeLineMax {
		f.out = nil // one large write must not pin its buffer for the life of the child
	}
	if cap(f.buf) > 2*noticeLineMax {
		f.buf = nil
	}
	return n, err
}

// Flush writes out, unfiltered, whatever partial line is held back, then flushes the inner writer
// when it has a Flush.
func (f *noticeFilter) Flush() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var err error
	if len(f.buf) > 0 {
		_, err = f.w.Write(f.buf)
		f.buf = f.buf[:0]
	}
	f.passing = false
	if fl, ok := f.w.(interface{ Flush() error }); ok {
		if ferr := fl.Flush(); err == nil {
			err = ferr
		}
	}
	return err
}

// isExpectedNotice reports whether line (with its newline) is exactly one of the three notices:
// one JSON object and nothing else on the line, level warn, a numeric ts, and
//
//	logger admin, the admin message, address a string starting with "unix/"; or
//	logger http, the HTTP/2 or HTTP/3 message, network "tcp", addr ":80"
//
// with no other key and no key twice. Everything else — a TCP admin address above all — is not one.
func isExpectedNotice(line []byte) bool {
	if len(line) > noticeLineMax || len(line) < 3 {
		return false
	}
	body := line[:len(line)-1]
	if body[0] != '{' || body[len(body)-1] != '}' {
		return false // leading or trailing bytes (a "\r" too): not what Caddy writes
	}
	if !bytes.Contains(body, noticeMarks[0]) && !bytes.Contains(body, noticeMarks[1]) {
		return false
	}
	if !utf8.Valid(body) || !json.Valid(body) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	var (
		level, logger, msg, address, network, addr string
		seen                                       [7]bool
		keys                                       int
	)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return false
		}
		key, _ := kt.(string)
		vt, err := dec.Token()
		if err != nil {
			return false
		}
		var idx int
		var dst *string
		switch key {
		case "ts":
			idx = 0
		case "level":
			idx, dst = 1, &level
		case "logger":
			idx, dst = 2, &logger
		case "msg":
			idx, dst = 3, &msg
		case "address":
			idx, dst = 4, &address
		case "network":
			idx, dst = 5, &network
		case "addr":
			idx, dst = 6, &addr
		default:
			return false // a field the notices do not have (an "error", say): keep the line
		}
		// Intentional: a repeated key is refused instead of resolved, so no reader of the log can
		// disagree with this filter about which value counts.
		if seen[idx] {
			return false
		}
		seen[idx] = true
		keys++
		if dst == nil {
			if _, ok := vt.(float64); !ok {
				return false
			}
			continue
		}
		s, ok := vt.(string) // an object or array value arrives as a json.Delim and fails here
		if !ok {
			return false
		}
		*dst = s
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	if !seen[0] || level != "warn" {
		return false
	}
	switch {
	case logger == "admin" && msg == noticeAdminMsg:
		// Intentional: only a unix-socket admin endpoint. The same message for a TCP address means the
		// admin API is reachable without host checking, which the operator must see.
		return keys == 5 && seen[4] && strings.HasPrefix(address, "unix/")
	case logger == "http" && (msg == noticeH2Msg || msg == noticeH3Msg):
		// Intentional: only the plain-HTTP listener. The same message for ":443" means the HTTPS port
		// has no TLS, which the operator must see.
		return keys == 6 && network == "tcp" && addr == ":80"
	}
	return false
}
