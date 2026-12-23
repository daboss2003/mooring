package edge

import (
	"bytes"
	"io"
	"math/rand"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/webhookpath"
)

// The writer serve passes as Caddy's Stderr rewrites every webhook path in Caddy's own log lines (journald) as
// webhookpath.Redact has it, so a webhook delivery Caddy logs an error for leaves no URL token in the journal.

// hookTok has the form of a webhook URL token (gitstore.WebhookTokenShaped) and is no secret.
var hookTok = strings.Repeat("hookTok-", 6)[:43]

// hookTokB uses every kind of byte a real token can hold (base64url: letters, digits, "-" and "_"), so a rewrite that
// stops at one of them fails here. Also no secret.
var hookTokB = strings.Repeat("aZ0_9-", 8)[:43]

// caddyErrorLine and caddyAbortLine are the two lines Caddy 2.11 writes to stderr that quote a request: a handler
// error answered with a 5xx (here a reverse_proxy that can't dial its upstream: 502), and a proxied response cut
// short by the upstream. Shapes captured from a real Caddy 2.11 (the error line is the same in 2.7.6); uri is the
// request target as sent.
func caddyErrorLine(uri string) string {
	return `{"level":"error","ts":1798045493.3781307,"logger":"http.log.error.log0","msg":"dial tcp 127.0.0.1:8080: connect: connection refused","request":{"remote_ip":"192.0.2.10","remote_port":"57148","client_ip":"192.0.2.10","proto":"HTTP/1.1","method":"POST","host":"mooring.example.com","uri":"` + uri + `","headers":{"Accept":["*/*"],"X-Github-Event":["push"],"User-Agent":["GitHub-Hookshot/abc"],"Content-Type":["application/json"],"Content-Length":["2"]}},"duration":0.001121,"status":502,"err_id":"g7ddxuxjj","err_trace":"reverseproxy.statusError (reverseproxy.go:1776)"}` + "\n"
}

func caddyAbortLine(uri string) string {
	return `{"level":"warn","ts":1798045507.59243,"logger":"http.handlers.reverse_proxy","msg":"aborting with incomplete response","upstream":"127.0.0.1:8080","duration":0.001219709,"request":{"remote_ip":"192.0.2.10","remote_port":"59052","client_ip":"192.0.2.10","proto":"HTTP/1.1","method":"POST","host":"mooring.example.com","uri":"` + uri + `","headers":{"User-Agent":["GitHub-Hookshot/abc"],"X-Forwarded-For":["192.0.2.10"],"X-Forwarded-Proto":["https"],"X-Forwarded-Host":["mooring.example.com"],"Via":["2.0 Caddy"]}},"error":"reading: unexpected EOF"}` + "\n"
}

// hookCases are input lines and the line the writer must pass on.
func hookCases() []struct{ in, want string } {
	return []struct{ in, want string }{
		// What Caddy writes for a failed delivery: the request's uri, in every form a delivery's path may take.
		{caddyErrorLine("/webhook/" + hookTok), caddyErrorLine("/webhook/…")},
		{caddyErrorLine("/webhook/" + hookTok + "?x=1&t=" + hookTok), caddyErrorLine("/webhook/…")},
		{caddyErrorLine("//Webhook//pr/" + hookTok), caddyErrorLine("/webhook/pr/…")},
		{caddyErrorLine("/WEBHOOK/PR/" + hookTok + "/more#f"), caddyErrorLine("/webhook/pr/…")},
		{caddyErrorLine("/webhook?" + hookTok), caddyErrorLine("/webhook/…")},
		{caddyErrorLine("/webhook/pr%2F" + hookTok), caddyErrorLine("/webhook/…")},
		{caddyErrorLine("/webhook/" + hookTok + `\"x`), caddyErrorLine(`/webhook/…\"x`)},
		{caddyAbortLine("/webhook/pr/" + hookTok), caddyAbortLine("/webhook/pr/…")},
		{caddyErrorLine("/webhook/" + hookTokB), caddyErrorLine("/webhook/…")},
		{caddyAbortLine("/webhook/pr/" + hookTokB + "?a_1=0_9"), caddyAbortLine("/webhook/pr/…")},
		{"2026/12/23 12:00:00 http: POST /webhook/" + hookTokB + " HTTP/1.1\n", "2026/12/23 12:00:00 http: POST /webhook/… HTTP/1.1\n"},
		// Any key that holds a URI or a path, a scheme+host prefix, a quoted URL inside a message, plain text.
		{`{"msg":"redirect","location":"https://mooring.example.com/webhook/pr/` + hookTok + `?x","Referer":["http://user@mooring.example.com:8443/Webhook/` + hookTok + `"]}` + "\n",
			`{"msg":"redirect","location":"https://mooring.example.com/webhook/pr/…","Referer":["http://user@mooring.example.com:8443/webhook/…"]}` + "\n"},
		{`{"level":"error","msg":"Post \"https://[2001:db8::1]:8443/webhook/` + hookTok + `\": dial tcp 192.0.2.1:443: connect: connection refused"}` + "\n",
			`{"level":"error","msg":"Post \"https://[2001:db8::1]:8443/webhook/…\": dial tcp 192.0.2.1:443: connect: connection refused"}` + "\n"},
		{"2026/12/23 12:00:00 http: POST /webhook/" + hookTok + " HTTP/1.1 from 192.0.2.1:5000\n",
			"2026/12/23 12:00:00 http: POST /webhook/… HTTP/1.1 from 192.0.2.1:5000\n"},
		{"uri=/webhook/pr/" + hookTok + " status=502 path='/webhook/" + hookTok + "'\n", "uri=/webhook/pr/… status=502 path='/webhook/…'\n"},
		{`{"uri":"/login?next=/webhook/` + hookTok + `&x=1"}` + "\n", `{"uri":"/login?next=/webhook/…"}` + "\n"},
		{`{"path":"/webhook","url":"https://h.example.com//webhook//PR//` + hookTok + `"}` + "\n",
			`{"path":"/webhook/…","url":"https://h.example.com/webhook/pr/…"}` + "\n"},
		// Not a webhook path: passed on as it is.
		{caddyErrorLine("/webhooks/" + hookTok), caddyErrorLine("/webhooks/" + hookTok)},
		{caddyErrorLine("/hooks/webhook/" + hookTok), caddyErrorLine("/hooks/webhook/" + hookTok)},
		{caddyErrorLine("/apps/shop/git/webhook-rotate"), caddyErrorLine("/apps/shop/git/webhook-rotate")},
		{caddyErrorLine("/webhook../x"), caddyErrorLine("/webhook../x")},
		{`{"url":"https://example.com/api/webhook/x","u2":"http:///x/webhook/y","h":"ftp://webhook.example.com/x"}` + "\n",
			`{"url":"https://example.com/api/webhook/x","u2":"http:///x/webhook/y","h":"ftp://webhook.example.com/x"}` + "\n"},
		{"GET /web/hook/x a/webhook/y\n", "GET /web/hook/x a/webhook/y\n"},
		{`{"level":"info","ts":1.5,"msg":"serving initial configuration"}` + "\n", `{"level":"info","ts":1.5,"msg":"serving initial configuration"}` + "\n"},
	}
}

// writeAll writes in through a fresh NewRedactWriter(secrets) cut into the writes split gives, flushes it and
// returns what reached the inner writer.
func writeAll(t *testing.T, secrets []string, in string, split func(string) []string) string {
	t.Helper()
	var out bytes.Buffer
	w := NewRedactWriter(&out, secrets)
	for _, p := range split(in) {
		if n, err := w.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	f, ok := w.(interface{ Flush() error })
	if !ok {
		t.Fatalf("NewRedactWriter(%d secrets) returned %T, which has no Flush", len(secrets), w)
	}
	if err := f.Flush(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func whole(s string) []string { return []string{s} }

func byteByByte(s string) []string {
	parts := make([]string, len(s))
	for i := range s {
		parts[i] = s[i : i+1]
	}
	return parts
}

// Each webhook path in a line is rewritten, with or without dns01 secrets, whatever the writes the line arrives in;
// every other byte is passed on as it is.
func TestRedactWriterRewritesWebhookPaths(t *testing.T) {
	if !gitstore.WebhookTokenShaped(hookTok) || !gitstore.WebhookTokenShaped(hookTokB) {
		t.Fatal("a fixture token is not shaped like a webhook token")
	}
	for _, secrets := range [][]string{nil, {"dns01-0123456789-token"}} {
		for _, c := range hookCases() {
			if got := writeAll(t, secrets, c.in, whole); got != c.want {
				t.Errorf("secrets %v:\n in   %q\n got  %q\n want %q", secrets, c.in, got, c.want)
				continue
			}
			if got := writeAll(t, secrets, c.in, byteByByte); got != c.want {
				t.Errorf("secrets %v, byte by byte:\n in   %q\n got  %q\n want %q", secrets, c.in, got, c.want)
			}
			for i := 1; i < len(c.in); i++ {
				if got := writeAll(t, secrets, c.in, func(s string) []string { return []string{s[:i], s[i:]} }); got != c.want {
					t.Errorf("secrets %v, cut at %d:\n in   %q\n got  %q\n want %q", secrets, i, c.in, got, c.want)
					break
				}
			}
		}
	}
	// All the lines in one write.
	var in, want strings.Builder
	for _, c := range hookCases() {
		in.WriteString(c.in)
		want.WriteString(c.want)
	}
	if got := writeAll(t, nil, in.String(), whole); got != want.String() {
		t.Errorf("all lines in one write:\n got  %q\n want %q", got, want.String())
	}
}

// A line longer than the writer holds back is passed on in parts; a webhook path cut by that, at any byte, is
// still rewritten — also in the order serve wires the writers (the notice filter outside).
func TestRedactWriterWebhookPathAcrossTheLongLineCut(t *testing.T) {
	for _, form := range []struct{ uri, want string }{
		{"//Webhook//pr/" + hookTok + "?t=" + hookTok, "/webhook/pr/…"},
		{"/webhook/" + hookTok, "/webhook/…"},
		{"https://mooring.example.com/webhook/" + hookTok, "https://mooring.example.com/webhook/…"},
		{"/webhooks/" + hookTok, "/webhooks/" + hookTok},
	} {
		for d := -len(form.uri) - 4; d <= 4; d++ {
			// The uri starts d bytes past the point where the writer passes the line on (redactLineMax).
			pad := strings.Repeat("a", redactLineMax+d-len(`{"msg":"`)-len(`","uri":"`))
			in := `{"msg":"` + pad + `","uri":"` + form.uri + `","status":502}` + "\n"
			want := `{"msg":"` + pad + `","uri":"` + form.want + `","status":502}` + "\n"
			cut := func(s string) []string { return []string{s[:redactLineMax], s[redactLineMax:]} }
			if got := writeAll(t, nil, in, cut); got != want {
				t.Fatalf("uri %.30q starting %d bytes past the cut: got …%q, want …%q", form.uri, d, tail(got), tail(want))
			}
			var out bytes.Buffer
			w := NewNoticeFilter(NewRedactWriter(&out, []string{"dns01-0123456789-token"}))
			for _, p := range []string{in[:redactLineMax-1], in[redactLineMax-1 : redactLineMax+1], in[redactLineMax+1:]} {
				_, _ = w.Write([]byte(p))
			}
			_ = w.(interface{ Flush() error }).Flush()
			if out.String() != want {
				t.Fatalf("through the notice filter, uri %.30q starting %d bytes past the cut: got …%q, want …%q", form.uri, d, tail(out.String()), tail(want))
			}
		}
	}
}

func tail(s string) string { return s[max(0, len(s)-120):] }

// The dns01 secrets are replaced before the webhook paths are rewritten, so a path rewrite never cuts a secret
// apart (a cut secret is no longer recognised and part of it would reach the journal).
func TestRedactWriterSecretsBeforeWebhookPaths(t *testing.T) {
	secret := "key=/webhook/0123456789-dns01"
	in := `{"msg":"loading module: api_token ` + secret + ` rejected"}` + "\n"
	got := writeAll(t, []string{secret}, in, whole)
	if want := `{"msg":"loading module: api_token [redacted] rejected"}` + "\n"; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// Flush (the child exited) writes out a final partial line rewritten as a whole line would be, and the next child's
// output starts afresh.
func TestRedactWriterWebhookPathFlush(t *testing.T) {
	for in, want := range map[string]string{
		"last /webhook/" + hookTok:     "last /webhook/…",
		"last /webhook/pr/" + hookTok:  "last /webhook/pr/…",
		"last /webhook":                "last /webhook/…",
		"last //webhook//":             "last /webhook/…",
		"last /webhook/p":              "last /webhook/…",
		"last /webhook/pr":             "last /webhook/pr/…",
		"last /webho":                  "last /webho",
		"last /webh":                   "last /webh",
		"last //":                      "last //",
		"last https://":                "last https://",
		"last https://mooring.example": "last https://mooring.example",
	} {
		var out bytes.Buffer
		w := NewRedactWriter(&out, nil)
		_, _ = w.Write([]byte(in))
		if out.Len() != 0 {
			t.Errorf("%q: a partial line must wait for its end, got %q", in, out.String())
		}
		f := w.(interface{ Flush() error })
		if err := f.Flush(); err != nil || out.String() != want {
			t.Errorf("Flush after %q: %q, %v; want %q", in, out.String(), err, want)
		}
		out.Reset()
		_, _ = w.Write([]byte("ook/" + hookTok + "\n"))
		if out.String() != "ook/"+hookTok+"\n" {
			t.Errorf("after the Flush of %q, the next line %q became %q", in, "ook/…", out.String())
		}
	}
}

// refRewrite is the rewrite the writer makes, written out plainly over a whole text: a path starts at a "/" at the
// start of the text or after a byte that can't continue a path (anything but an ASCII letter or digit, "-", ".",
// "_", "~", "%", "/" or a byte ≥ 0x80), and at the first "/" after a URL's "<scheme>://<host>". It runs to the first
// byte that ends it (ASCII control, space, DEL, `"`, "'", "\", "<", ">", "`"). When Redact recognises its part before
// "?" or "#", the whole run is replaced by Redact's result.
func refRewrite(s string) string {
	// runEnd[i] / partEnd[i]: the first byte at or after i that ends a run / that ends a run or is "?" or "#".
	runEnd, partEnd := make([]int, len(s)+1), make([]int, len(s)+1)
	runEnd[len(s)], partEnd[len(s)] = len(s), len(s)
	for i := len(s) - 1; i >= 0; i-- {
		runEnd[i], partEnd[i] = runEnd[i+1], partEnd[i+1]
		if refEnds(s[i]) {
			runEnd[i], partEnd[i] = i, i
		} else if s[i] == '?' || s[i] == '#' {
			partEnd[i] = i
		}
	}
	var b strings.Builder
	forced := -1
	for i := 0; i < len(s); {
		if s[i] == '/' && (i == 0 || !refPathByte(s[i-1]) || i == forced) {
			if r, ok := webhookpath.Redact(s[i:partEnd[i]]); ok {
				b.WriteString(r)
				i = runEnd[i]
				continue
			}
			if run := s[i:runEnd[i]]; i > 0 && s[i-1] == ':' && strings.HasPrefix(run, "//") && !strings.HasPrefix(run, "///") {
				if k := strings.IndexAny(run[2:], "/?#"); k >= 0 && run[2+k] == '/' {
					forced = i + 2 + k
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func refPathByte(c byte) bool {
	return c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~%/", c) >= 0
}

func refEnds(c byte) bool {
	return c <= ' ' || c == 0x7f || c == '"' || c == '\'' || c == '\\' || c == '<' || c == '>' || c == '`'
}

// hookFragments build hostile lines: path starts, separators, URL prefixes, case and slash variants, escapes, long
// runs, the token.
var hookFragments = []string{
	"/", "//", "///", "webhook", "WebHook", "WEBHOOK", "webhooks", "webhoo", "pr", "PR", "pR", "prs", "p", hookTok, hookTokB,
	"?", "#", "&", "=", ",", ":", "://", "https://", "h.example.com", "[::1]:8443", "@", " ", "\"", `\"`, "\\", "'", "\n",
	"\t", "%2F", "%77", "%", "x", "-", "_", "0", "9", ".", "~", "…", "\xff", "{", "}", "[", "]", "<", ">", "`",
	strings.Repeat("a", 20), strings.Repeat("/", 40),
}

// A hostile line: whatever its bytes and however it is cut into writes, the writer passes on exactly refRewrite's
// result, and that result has no webhook path left to rewrite.
func TestRedactWriterWebhookPathsDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(20261223))
	for n := 0; n < 3000; n++ {
		var b strings.Builder
		for k := rng.Intn(24); k >= 0; k-- {
			b.WriteString(hookFragments[rng.Intn(len(hookFragments))])
		}
		in := b.String()
		want := refRewrite(in)
		if refRewrite(want) != want {
			t.Fatalf("refRewrite is not idempotent on %q: %q", in, want)
		}
		got := writeAll(t, nil, in, func(s string) []string {
			var parts []string
			for len(s) > 0 {
				k := 1 + rng.Intn(len(s))
				parts, s = append(parts, s[:k]), s[k:]
			}
			return parts
		})
		if got != want {
			t.Fatalf("in   %q\ngot  %q\nwant %q", in, got, want)
		}
	}
}

// FuzzRedactWriterWebhookPaths: no input makes the writer panic; cut into writes anywhere it passes on what one write
// gives, which is refRewrite's result; and what it passes on has no webhook path left (rewriting it again changes
// nothing).
func FuzzRedactWriterWebhookPaths(f *testing.F) {
	for _, c := range hookCases() {
		f.Add(c.in, uint16(7))
	}
	f.Add("x://webhook/"+hookTok+" https://a//x/webhook/b", uint16(3))
	f.Fuzz(func(t *testing.T, in string, step uint16) {
		once := writeAll(t, nil, in, whole)
		size := 1 + int(step)%64
		cut := writeAll(t, nil, in, func(s string) []string {
			var parts []string
			for len(s) > size {
				parts, s = append(parts, s[:size]), s[size:]
			}
			return append(parts, s)
		})
		if cut != once {
			t.Fatalf("in %q: in writes of %d bytes %q, in one %q", in, size, cut, once)
		}
		if again := writeAll(t, nil, once, whole); again != once {
			t.Fatalf("in %q: output %q still has a webhook path (%q)", in, once, again)
		}
		if want := refRewrite(in); once != want {
			t.Fatalf("in %q: got %q, want %q", in, once, want)
		}
	})
}

// With no dns01 secret the writer still rewrites webhook paths (it used to be w itself).
func TestRedactWriterWithoutSecrets(t *testing.T) {
	for _, secrets := range [][]string{nil, {}, {"", " "}} {
		var out bytes.Buffer
		w := NewRedactWriter(&out, secrets)
		if w == io.Writer(&out) {
			t.Fatalf("secrets %q: the inner writer itself was returned", secrets)
		}
		_, _ = io.WriteString(w, caddyErrorLine("/webhook/"+hookTok))
		if want := caddyErrorLine("/webhook/…"); out.String() != want {
			t.Errorf("secrets %q: got %q, want %q", secrets, out.String(), want)
		}
	}
}
