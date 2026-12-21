package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// Lines Caddy v2.11.9 wrote on stderr when started on (and /load-ed with) a Render document; only the
// socket path was changed.
const (
	noticeAdmin  = `{"level":"warn","ts":1795645627.6532006,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"unix//run/mooring/caddy-admin.sock"}` + "\n"
	noticeH2on80 = `{"level":"warn","ts":1795645627.6567326,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}` + "\n"
	noticeH3on80 = `{"level":"warn","ts":1795645627.6567357,"logger":"http","msg":"HTTP/3 skipped because it requires TLS","network":"tcp","addr":":80"}` + "\n"
	// A document with no hostname at all has no TLS on :443 either. These two are NOT dropped: they are
	// the only log sign that the HTTPS port is serving without TLS.
	noticeH2on443 = `{"level":"warn","ts":1795645627.6566575,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":443"}` + "\n"
	noticeH3on443 = `{"level":"warn","ts":1795645627.656697,"logger":"http","msg":"HTTP/3 skipped because it requires TLS","network":"tcp","addr":":443"}` + "\n"

	// Real lines that must stay.
	keptInfo  = `{"level":"info","ts":1795645627.6571,"msg":"serving initial configuration"}` + "\n"
	keptACME  = `{"level":"warn","ts":1795645682.6735497,"logger":"http.acme_client","msg":"HTTP request failed; retrying","url":"https://acme.example/directory","error":"performing request: Get \"https://acme.example/directory\": dial tcp: lookup acme.example: no such host"}` + "\n"
	keptError = `{"level":"error","ts":1795645683.1825795,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"app.example.com","issuer":"acme.example-directory","error":"registering account"}` + "\n"
)

var realNotices = []string{noticeAdmin, noticeH2on80, noticeH3on80}

// keptOn443 are the lines for the HTTPS port, which pass through.
var keptOn443 = []string{noticeH2on443, noticeH3on443}

// filterChunks writes in through a notice filter in pieces of at most chunk bytes (0 = one write),
// flushes, and returns what reached the inner writer.
func filterChunks(t testing.TB, in string, chunk int) string {
	t.Helper()
	var out bytes.Buffer
	w := NewNoticeFilter(&out)
	b := []byte(in)
	if chunk <= 0 {
		chunk = len(b)
	}
	for len(b) > 0 {
		n := min(chunk, len(b))
		got, err := w.Write(b[:n])
		if got != n || err != nil {
			t.Fatalf("Write(%d bytes) = %d, %v; want %d, nil", n, got, err, n)
		}
		b = b[n:]
	}
	f, ok := w.(interface{ Flush() error })
	if !ok {
		t.Fatalf("NewNoticeFilter returned %T, which has no Flush() error", w)
	}
	if err := f.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	return out.String()
}

// filterAll runs in through the filter with several write sizes and requires the same output from each.
func filterAll(t *testing.T, in string) string {
	t.Helper()
	want := filterChunks(t, in, 0)
	for _, chunk := range []int{1, 7, 4096} {
		if got := filterChunks(t, in, chunk); got != want {
			t.Fatalf("output differs with %d-byte writes:\n got %q\nwant %q", chunk, got, want)
		}
	}
	return want
}

func TestNoticeFilterDropsTheThreeNotices(t *testing.T) {
	for _, n := range realNotices {
		if got := filterAll(t, n); got != "" {
			t.Errorf("notice was not dropped: %q", got)
		}
	}
	// A real start: notices between lines that stay, order and bytes of the kept lines unchanged.
	in := keptInfo + noticeAdmin + keptACME + noticeH2on80 + noticeH3on80 + keptError + keptInfo
	want := keptInfo + keptACME + keptError + keptInfo
	if got := filterAll(t, in); got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// The HTTP/2 and HTTP/3 lines for :443 say the HTTPS port is serving without TLS. They pass through
// byte for byte, in every chunking, alone and in the start of a document with no hostname (where
// Caddy v2.11.9 writes the :443 pair right before the :80 pair).
func TestNoticeFilterKeepsThePlaintext443Lines(t *testing.T) {
	for _, n := range keptOn443 {
		if got := filterAll(t, n); got != n {
			t.Errorf("the :443 line must pass through, got %q", got)
		}
	}
	in := keptInfo + noticeAdmin + noticeH2on443 + noticeH3on443 + noticeH2on80 + noticeH3on80 + keptInfo
	want := keptInfo + noticeH2on443 + noticeH3on443 + keptInfo
	if got := filterAll(t, in); got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestNoticeFilterKeepsNearMisses(t *testing.T) {
	bigPath := strings.Repeat("a", 100<<10)
	cases := map[string]string{
		"tcp admin wildcard":      `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"0.0.0.0:2019"}`,
		"tcp admin port only":     `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":":2019"}`,
		"tcp admin with network":  `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"tcp/0.0.0.0:2019"}`,
		"admin unixgram":          `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"unixgram//run/x.sock"}`,
		"admin host named unix":   `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"unix:2019"}`,
		"admin upper-case UNIX":   `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"UNIX//run/x.sock"}`,
		"admin address missing":   `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled"}`,
		"admin address number":    `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":2019}`,
		"admin address array":     `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":["unix//run/x.sock"]}`,
		"admin address object":    `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":{"a":"unix//run/x.sock"}}`,
		"level error":             `{"level":"error","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"level info":              `{"level":"info","ts":1.5,"logger":"http","msg":"HTTP/3 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"level upper case":        `{"level":"WARN","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"level warning":           `{"level":"warning","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"unix//run/x.sock"}`,
		"level missing":           `{"ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"level number":            `{"level":1,"ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"other logger":            `{"level":"warn","ts":1.5,"logger":"http.log","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"admin msg, http logger":  `{"level":"warn","ts":1.5,"logger":"http","msg":"admin endpoint on open interface; host checking disabled","address":"unix//run/x.sock"}`,
		"http msg, admin logger":  `{"level":"warn","ts":1.5,"logger":"admin","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"logger missing":          `{"level":"warn","ts":1.5,"msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"logger upper case":       `{"level":"warn","ts":1.5,"logger":"HTTP","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"msg suffix":              `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS; upstream down","network":"tcp","addr":":80"}`,
		"msg prefix":              `{"level":"warn","ts":1.5,"logger":"http","msg":"not HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"msg lower case":          `{"level":"warn","ts":1.5,"logger":"http","msg":"http/2 skipped because it requires tls","network":"tcp","addr":":80"}`,
		"msg double space":        `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped  because it requires TLS","network":"tcp","addr":":80"}`,
		"msg trailing space":      `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled ","address":"unix//run/x.sock"}`,
		"msg HTTP/1":              `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/1 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"other port":              `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":8443"}`,
		"addr with host":          `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":"203.0.113.7:443"}`,
		"addr missing":            `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp"}`,
		"addr number":             `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":80}`,
		"network udp":             `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/3 skipped because it requires TLS","network":"udp","addr":":80"}`,
		"network missing":         `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/3 skipped because it requires TLS","addr":":80"}`,
		"ts missing":              `{"level":"warn","logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"ts string":               `{"level":"warn","ts":"now","logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"extra error field":       `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80","error":"listener closed"}`,
		"http with address field": `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80","address":"unix//run/x.sock"}`,
		"admin with addr field":   `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"unix//run/x.sock","addr":":80"}`,
		"duplicate address":       `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"0.0.0.0:2019","address":"unix//run/x.sock"}`,
		"duplicate level":         `{"level":"error","level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"key upper case":          `{"LEVEL":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"msg in another field":    `{"level":"warn","ts":1.5,"logger":"http.log.error","msg":"upstream failed","error":"HTTP/2 skipped because it requires TLS"}`,
		"notice nested":           `{"level":"warn","ts":1.5,"logger":"http.log.access","msg":"handled request","request":{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}}`,
		"notice as a string":      `{"level":"warn","ts":1.5,"logger":"http.log.access","msg":"{\"level\":\"warn\",\"ts\":1.5,\"logger\":\"http\",\"msg\":\"HTTP/2 skipped because it requires TLS\",\"network\":\"tcp\",\"addr\":\":80\"}"}`,
		"json array":              `[{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}]`,
		"json string":             `"HTTP/2 skipped because it requires TLS"`,
		"plain text":              `2026/11/25 10:00:00 WARN http HTTP/2 skipped because it requires TLS`,
		"console format":          "2026/11/25 10:00:00.000\tWARN\tadmin\tadmin endpoint on open interface; host checking disabled\t{\"address\": \"unix//run/x.sock\"}",
		"trailing text":           `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"} and more`,
		"two objects":             `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}{"level":"error","msg":"real"}`,
		"leading text":            `caddy: {"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"leading space":           ` {"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}`,
		"trailing space":          `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"} `,
		"CRLF":                    `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}` + "\r",
		"truncated":               `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"`,
		"single quotes":           `{'level':'warn','ts':1.5,'logger':'http','msg':'HTTP/2 skipped because it requires TLS','network':'tcp','addr':':80'}`,
		"invalid utf-8 address":   `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"unix//run/` + "\xff\xfe" + `.sock"}`,
		"invalid utf-8 text":      "\xff\xfeHTTP/2 skipped because it requires TLS\xc3",
		"NUL byte":                `{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}` + "\x00",
		"100 KiB notice":          `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"unix//run/` + bigPath + `.sock"}`,
		"100 KiB text":            bigPath,
		"empty":                   ``,
		"empty object":            `{}`,
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			in := noticeAdmin + line + "\n" + noticeH2on80 + keptInfo + noticeH3on80
			want := line + "\n" + keptInfo
			if got := filterAll(t, in); got != want {
				t.Errorf("near-miss was not passed through unchanged:\n got %q\nwant %q", clip(got), clip(want))
			}
		})
	}
}

func clip(s string) string {
	if len(s) > 600 {
		return s[:300] + "…" + s[len(s)-300:]
	}
	return s
}

// A line built to pass for a notice while carrying something an operator must see stays in the log.
func TestNoticeFilterAbuse(t *testing.T) {
	const adminMsg = `"msg":"admin endpoint on open interface; host checking disabled"`
	kept := []string{
		// The admin API on a TCP port without host checking is a real finding.
		`{"level":"warn","ts":1.5,"logger":"admin",` + adminMsg + `,"address":"0.0.0.0:2019"}`,
		`{"level":"warn","ts":1.5,"logger":"admin",` + adminMsg + `,"address":"[::]:2019"}`,
		`{"level":"warn","ts":1.5,"logger":"admin",` + adminMsg + `,"address":"tcp/unix/:2019"}`,
		// A unix address first, the real one last (and the other way round).
		`{"level":"warn","ts":1.5,"logger":"admin",` + adminMsg + `,"address":"unix//run/x.sock","address":"0.0.0.0:2019"}`,
		`{"level":"warn","ts":1.5,"logger":"admin",` + adminMsg + `,"address":"0.0.0.0:2019","address":"unix//run/x.sock"}`,
		// An escaped key that decodes to a second "address".
		`{"level":"warn","ts":1.5,"logger":"admin",` + adminMsg + `,"address":"unix//run/x.sock","address":"0.0.0.0:2019"}`,
		// A notice with an error attached.
		`{"level":"warn","ts":1.5,"logger":"admin",` + adminMsg + `,"address":"unix//run/x.sock","error":"permission denied"}`,
		`{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/3 skipped because it requires TLS","network":"tcp","addr":":443","error":"tls: no certificates configured"}`,
		// A higher level smuggled in after the expected one.
		`{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80","level":"error"}`,
		// A second message.
		`{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","msg":"listener failed","network":"tcp","addr":":80"}`,
		// A listener Mooring never renders.
		`{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":9000"}`,
		`{"level":"warn","ts":1.5,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"unix","addr":":80"}`,
	}
	for _, line := range kept {
		in := line + "\n"
		if got := filterAll(t, in); got != in {
			t.Errorf("crafted line was dropped or changed:\n in %q\ngot %q", in, got)
		}
	}

	// A notice at the end of an over-long line is part of that line, whatever the write boundaries:
	// the whole line is passed on.
	long := strings.Repeat("x", redactLineMax) + strings.TrimSuffix(noticeH2on80, "\n")
	in := long + "\n" + noticeH2on80 + keptInfo
	want := long + "\n" + keptInfo
	if got := filterAll(t, in); got != want {
		t.Errorf("over-long line: got %d bytes, want %d", len(got), len(want))
	}
	var out bytes.Buffer
	w := NewNoticeFilter(&out)
	for _, part := range []string{strings.Repeat("x", redactLineMax), noticeH2on80, noticeH2on80, keptInfo} {
		if n, err := w.Write([]byte(part)); n != len(part) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if want := strings.Repeat("x", redactLineMax) + noticeH2on80 + keptInfo; out.String() != want {
		t.Errorf("notice written right after the line cap: got %d bytes, want %d (tail %q)", out.Len(), len(want), clip(out.String()))
	}
}

func TestNoticeFilterPartialLineAndFlush(t *testing.T) {
	var out bytes.Buffer
	w := NewNoticeFilter(&out)
	partial := strings.TrimSuffix(noticeH2on80, "\n")
	if n, err := w.Write([]byte(keptInfo + partial)); n != len(keptInfo)+len(partial) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if out.String() != keptInfo {
		t.Fatalf("before Flush: got %q, want only the complete line", out.String())
	}
	if err := w.(interface{ Flush() error }).Flush(); err != nil {
		t.Fatal(err)
	}
	// A line with no newline is not a whole line: it is written out as it is.
	if want := keptInfo + partial; out.String() != want {
		t.Errorf("after Flush: got %q, want %q", out.String(), want)
	}
	if err := w.(interface{ Flush() error }).Flush(); err != nil || out.String() != keptInfo+partial {
		t.Errorf("second Flush wrote again: %q, %v", out.String(), err)
	}
	// The filter keeps working after a Flush.
	_, _ = w.Write([]byte("\n" + noticeAdmin + keptError))
	if want := keptInfo + partial + "\n" + keptError; out.String() != want {
		t.Errorf("after Flush + more writes: got %q, want %q", out.String(), want)
	}
}

func TestNoticeFilterTwoLinesInOneWrite(t *testing.T) {
	var out bytes.Buffer
	w := NewNoticeFilter(&out)
	for _, in := range []string{noticeAdmin + noticeH2on80, keptInfo + noticeH3on80, noticeH2on443 + noticeH3on80, noticeH2on80 + keptACME, keptError + keptInfo} {
		if n, err := w.Write([]byte(in)); n != len(in) || err != nil {
			t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(in))
		}
	}
	if want := keptInfo + noticeH2on443 + keptACME + keptError + keptInfo; out.String() != want {
		t.Errorf("got %q\nwant %q", out.String(), want)
	}
}

// recWriter records every write and counts Flush calls.
type recWriter struct {
	writes  []string
	flushes int
	err     error
}

func (r *recWriter) Write(p []byte) (int, error) {
	r.writes = append(r.writes, string(p))
	if r.err != nil {
		return 0, r.err
	}
	return len(p), nil
}
func (r *recWriter) Flush() error { r.flushes++; return r.err }

func TestNoticeFilterWriteCountsAndInner(t *testing.T) {
	rec := &recWriter{}
	w := NewNoticeFilter(rec)
	// A dropped line still counts as written, and nothing of it reaches the inner writer.
	for _, n := range realNotices {
		for _, part := range []string{n[:10], n[10:]} {
			if got, err := w.Write([]byte(part)); got != len(part) || err != nil {
				t.Fatalf("Write of a dropped line = %d, %v; want %d, nil", got, err, len(part))
			}
		}
	}
	if len(rec.writes) != 0 {
		t.Fatalf("dropped lines reached the inner writer: %q", rec.writes)
	}
	if got, err := w.Write(nil); got != 0 || err != nil {
		t.Errorf("Write(nil) = %d, %v", got, err)
	}
	if got, err := w.Write([]byte(keptInfo)); got != len(keptInfo) || err != nil {
		t.Errorf("Write = %d, %v", got, err)
	}
	if strings.Join(rec.writes, "") != keptInfo {
		t.Errorf("inner got %q", rec.writes)
	}
	if err := w.(interface{ Flush() error }).Flush(); err != nil || rec.flushes != 1 {
		t.Errorf("Flush = %v, inner flushed %d times; want nil, 1", err, rec.flushes)
	}

	// An inner writer without Flush is fine.
	var plain bytes.Buffer
	if err := NewNoticeFilter(&plain).(interface{ Flush() error }).Flush(); err != nil {
		t.Errorf("Flush over a writer without Flush: %v", err)
	}

	// An inner error is reported, with the full count like the redact writer.
	boom := errors.New("boom")
	bad := &recWriter{err: boom}
	w = NewNoticeFilter(bad)
	if got, err := w.Write([]byte(keptInfo)); got != len(keptInfo) || !errors.Is(err, boom) {
		t.Errorf("Write over a failing writer = %d, %v; want %d, boom", got, err, len(keptInfo))
	}
	if got, err := w.Write([]byte(noticeAdmin)); got != len(noticeAdmin) || err != nil {
		t.Errorf("dropped line over a failing writer = %d, %v; want %d, nil", got, err, len(noticeAdmin))
	}
	_, _ = w.Write([]byte("partial"))
	if err := w.(interface{ Flush() error }).Flush(); !errors.Is(err, boom) || bad.flushes != 1 {
		t.Errorf("Flush over a failing writer = %v (inner flushes %d); want boom, 1", err, bad.flushes)
	}
}

// The order serve wires them: the filter outside, the redact writer inside.
func TestNoticeFilterOverRedactWriter(t *testing.T) {
	const token = "s3cr3t-dns-token-value"
	rec := &recWriter{}
	w := NewNoticeFilter(NewRedactWriter(rec, []string{token}))
	leak := `{"level":"error","ts":1.5,"logger":"admin.api","msg":"request error","error":"loading module: api_token ` + token + ` rejected"}` + "\n"
	// A notice carrying the token is dropped like any other: nothing of it reaches the output.
	tokenNotice := `{"level":"warn","ts":1.5,"logger":"admin","msg":"admin endpoint on open interface; host checking disabled","address":"unix//run/` + token + `.sock"}` + "\n"
	in := noticeAdmin + leak + noticeH2on80 + tokenNotice + keptInfo + "tail " + token
	for i := 0; i < len(in); i += 5 {
		part := in[i:min(i+5, len(in))]
		if n, err := w.Write([]byte(part)); n != len(part) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if err := w.(interface{ Flush() error }).Flush(); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rec.writes, "")
	want := strings.ReplaceAll(leak+keptInfo+"tail "+token, token, "[redacted]")
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if strings.Contains(got, token) || strings.Contains(got, "host checking disabled") || strings.Contains(got, "skipped because") {
		t.Errorf("a token or a dropped line reached the output: %q", got)
	}
	if rec.flushes != 0 {
		t.Errorf("the redact writer does not flush its inner writer, yet inner was flushed %d times", rec.flushes)
	}
}

func TestNoticeFilterConcurrentWrites(t *testing.T) {
	var mu sync.Mutex
	var out bytes.Buffer
	w := NewNoticeFilter(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return out.Write(p)
	}))
	const writers, rounds = 8, 200
	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				for _, line := range []string{noticeAdmin, keptInfo, noticeH3on80, keptError} {
					if n, err := w.Write([]byte(line)); n != len(line) || err != nil {
						t.Errorf("Write = %d, %v", n, err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	_ = w.(interface{ Flush() error }).Flush()
	counts := map[string]int{}
	for _, line := range strings.SplitAfter(out.String(), "\n") {
		counts[line]++
	}
	delete(counts, "")
	if len(counts) != 2 || counts[keptInfo] != writers*rounds || counts[keptError] != writers*rounds {
		t.Errorf("unexpected lines after concurrent writes: %d distinct, info %d, error %d", len(counts), counts[keptInfo], counts[keptError])
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// The filter holds back at most one line (up to the cap), whatever it is fed.
func TestNoticeFilterBoundedMemory(t *testing.T) {
	var out bytes.Buffer
	w := NewNoticeFilter(&out)
	chunk := bytes.Repeat([]byte("y"), 1000)
	total := 0
	for range 500 { // 500 KB, no newline
		_, _ = w.Write(chunk)
		total += len(chunk)
		if held := total - out.Len(); held >= redactLineMax {
			t.Fatalf("filter holds %d bytes, cap is %d", held, redactLineMax)
		}
	}
	_ = w.(interface{ Flush() error }).Flush()
	if out.Len() != total {
		t.Errorf("got %d bytes out, want %d", out.Len(), total)
	}
}

// noticeOracle is the fuzz target's own statement of the three shapes, written against a decoded map
// instead of the filter's token walk.
func noticeOracle(line []byte) bool {
	if len(line) > redactLineMax || len(line) < 3 || line[len(line)-1] != '\n' {
		return false
	}
	body := line[:len(line)-1]
	if body[0] != '{' || body[len(body)-1] != '}' || !utf8.Valid(body) {
		return false
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return false
	}
	if _, ok := m["ts"].(float64); !ok || m["level"] != "warn" {
		return false
	}
	switch {
	case m["logger"] == "admin" && m["msg"] == "admin endpoint on open interface; host checking disabled":
		addr, ok := m["address"].(string)
		return ok && strings.HasPrefix(addr, "unix/") && len(m) == 5
	case m["logger"] == "http" && (m["msg"] == "HTTP/2 skipped because it requires TLS" || m["msg"] == "HTTP/3 skipped because it requires TLS"):
		return m["network"] == "tcp" && m["addr"] == ":80" && len(m) == 6
	}
	return false
}

func FuzzNoticeFilter(f *testing.F) {
	for _, n := range realNotices {
		f.Add([]byte(n), uint16(0))
		f.Add([]byte(keptInfo+n+keptACME+n), uint16(3))
		f.Add([]byte(strings.TrimSuffix(n, "\n")+"\r\n"+n), uint16(1))
		f.Add([]byte(strings.TrimSuffix(n, "\n")), uint16(9))
		f.Add([]byte(strings.Replace(n, `"level":"warn"`, `"level":"error"`, 1)), uint16(0))
		f.Add([]byte(strings.Replace(n, `}`, `,"error":"x"}`, 1)), uint16(0))
	}
	for _, n := range keptOn443 {
		f.Add([]byte(n), uint16(0))
		f.Add([]byte(noticeH2on80+n+noticeH3on80), uint16(5))
	}
	f.Add([]byte(strings.Replace(noticeAdmin, "unix//run/mooring/caddy-admin.sock", "0.0.0.0:2019", 1)), uint16(0))
	f.Add([]byte(strings.Replace(noticeAdmin, `"}`, `","address":"0.0.0.0:2019"}`, 1)), uint16(0))
	f.Add([]byte(strings.Repeat("x", redactLineMax)+noticeH2on80+noticeH2on80), uint16(4096))
	f.Add([]byte("\xff\n{}\n[]\n\n"), uint16(2))
	f.Fuzz(func(t *testing.T, in []byte, chunk uint16) {
		var out bytes.Buffer
		w := NewNoticeFilter(&out)
		step := int(chunk)
		if step == 0 {
			step = len(in)
		}
		for b := in; len(b) > 0; {
			n := min(step, len(b))
			if got, err := w.Write(b[:n]); got != n || err != nil {
				t.Fatalf("Write = %d, %v; want %d, nil", got, err, n)
			}
			b = b[n:]
		}
		if err := w.(interface{ Flush() error }).Flush(); err != nil {
			t.Fatal(err)
		}
		// The output is the input with whole lines removed, each of them one of the three shapes.
		rest := out.Bytes()
		for _, line := range bytes.SplitAfter(in, []byte("\n")) {
			switch {
			case bytes.HasPrefix(rest, line):
				rest = rest[len(line):] // kept
			case noticeOracle(line):
				// dropped, and allowed to be
			default:
				t.Fatalf("line %q is not a notice but is missing from the output (remaining output %q)", clip(string(line)), clip(string(rest)))
			}
		}
		if len(rest) != 0 {
			t.Fatalf("output has %d bytes that are not in the input: %q", len(rest), clip(string(rest)))
		}
	})
}
