package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

// What reaches the journal from the Caddy child: the dns01 tokens and every webhook path's URL token rewritten,
// Caddy's start notices dropped, every other line kept, and a final partial line written out at Flush.
func TestCaddyStderrRewritesAndFilters(t *testing.T) {
	dns := "tok-" + "dns01-stderr-test"
	hook := strings.Repeat("aZ0_9-", 8)[:43] // shaped like a webhook URL token; no secret
	const notice = `{"level":"warn","ts":1795645627.6567326,"logger":"http","msg":"HTTP/2 skipped because it requires TLS","network":"tcp","addr":":80"}` + "\n"
	in := `{"level":"error","logger":"http.log.error","msg":"dial tcp 127.0.0.1:8080: connect: connection refused","request":{"method":"POST","host":"m.example.com","uri":"/webhook/` + hook + `?x=1"},"status":502}` + "\n" +
		`{"level":"error","logger":"admin.api","msg":"request error","error":"loading config: provider: invalid api_token ` + dns + `"}` + "\n" +
		notice +
		`{"level":"info","ts":1.5,"msg":"serving initial configuration"}` + "\n" +
		`{"level":"warn","msg":"aborting with incomplete response","request":{"uri":"/webhook/pr/` + hook + `"}}`
	want := `{"level":"error","logger":"http.log.error","msg":"dial tcp 127.0.0.1:8080: connect: connection refused","request":{"method":"POST","host":"m.example.com","uri":"/webhook/…"},"status":502}` + "\n" +
		`{"level":"error","logger":"admin.api","msg":"request error","error":"loading config: provider: invalid api_token [redacted]"}` + "\n" +
		`{"level":"info","ts":1.5,"msg":"serving initial configuration"}` + "\n" +
		`{"level":"warn","msg":"aborting with incomplete response","request":{"uri":"/webhook/pr/…"}}`

	var out bytes.Buffer
	w := caddyStderr(&out, []string{dns})
	if _, err := w.Write([]byte(in)); err != nil {
		t.Fatal(err)
	}
	f, ok := w.(interface{ Flush() error })
	if !ok {
		t.Fatal("the Caddy stderr writer has no Flush: the supervisor couldn't write out a final partial line")
	}
	if err := f.Flush(); err != nil {
		t.Fatal(err)
	}
	if out.String() != want {
		t.Errorf("journal got\n%s\nwant\n%s", out.String(), want)
	}
	for _, secret := range []string{dns, hook} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("%q reached the journal", secret)
		}
	}
}

// serve gives its only Caddy supervisor that writer as Stderr, once the tokens are known.
func TestServeGivesCaddyTheRedactingStderr(t *testing.T) {
	src, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range caddyStderrWiringProblems(string(src)) {
		t.Error("cmd_serve.go: " + p)
	}
}

// caddyStderrWiringProblems lists what is wrong with serve's source s for TestServeGivesCaddyTheRedactingStderr.
func caddyStderrWiringProblems(s string) []string {
	const wire = "sup.Stderr = caddyStderr(os.Stderr, tokens)"
	var out []string
	if n := strings.Count(s, wire); n != 1 {
		return append(out, fmt.Sprintf("has %q %d times, want once", wire, n))
	}
	if n := strings.Count(s, ".Stderr = "); n != 1 {
		out = append(out, fmt.Sprintf("sets a Stderr %d times, want only the Caddy supervisor's", n))
	}
	if n := strings.Count(s, "&edge.Supervisor{"); n != 1 {
		out = append(out, fmt.Sprintf("builds %d edge supervisors, want 1 (each needs this Stderr)", n))
	}
	sup, tok, at := strings.Index(s, "sup := &edge.Supervisor{"), strings.Index(s, "tokens := edgeRedactTokens("), strings.Index(s, wire)
	if sup < 0 || tok < 0 || at < sup || at < tok || at-tok > 200 {
		out = append(out, fmt.Sprintf("%q at %d; want it right after the tokens (%d), after the supervisor is built (%d)", wire, at, tok, sup))
	}
	return out
}
