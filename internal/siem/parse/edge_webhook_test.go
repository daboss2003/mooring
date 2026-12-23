package parse

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/webhookpath"
)

// hookToken has the form of a webhook URL token (gitstore.WebhookTokenShaped) and is no secret.
var hookToken = strings.Repeat("hookTok-", 6)[:43]

// caddyAccessLine is an access-log line as Caddy 2.11 writes it for a request (shape captured from a real Caddy).
func caddyAccessLine(ts float64, host, uri string, status int) []byte {
	return []byte(fmt.Sprintf(`{"level":"info","ts":%f,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"192.0.2.10","remote_port":"57148","client_ip":"192.0.2.10","proto":"HTTP/1.1","method":"POST","host":%q,"uri":%q,"headers":{"User-Agent":["GitHub-Hookshot/abc"],"Content-Type":["application/json"],"X-Github-Event":["push"]},"tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"http/1.1","server_name":%q}},"bytes_read":2,"user_id":"","duration":0.001121,"size":0,"status":%d,"resp_headers":{"Server":["Caddy"]}}`, ts, host, uri, host, status))
}

// With security logs on, every request the edge serves is parsed here. A request whose path's first non-empty
// segment is "webhook" (any letter case) is recorded as /webhook/… or /webhook/pr/… (webhookpath.Redact) in the path
// field AND the message, with no query, on every host: a delivery's URL token is never stored. Any other request
// keeps its path and query.
func TestEdgeAccessWebhookPath(t *testing.T) {
	if !gitstore.WebhookTokenShaped(hookToken) {
		t.Fatal("the fixture token is not shaped like a webhook token")
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	ts := float64(now.Unix())
	cases := []struct {
		host, uri string
		path      string // want F["path"]
		query     string // want F["query"] ("" = none)
	}{
		{"mooring.example.com", "/webhook/" + hookToken, "/webhook/…", ""},
		{"mooring.example.com", "/webhook/pr/" + hookToken, "/webhook/pr/…", ""},
		{"mooring.example.com", "/webhook/" + hookToken + "?x=1&token=" + hookToken, "/webhook/…", ""},
		{"mooring.example.com", "//Webhook//pr/" + hookToken, "/webhook/pr/…", ""},
		{"api.example.com", "/WEBHOOK/PR/" + hookToken + "/more?y", "/webhook/pr/…", ""},
		{"api.example.com", "/webhook/" + hookToken + "/pr", "/webhook/…", ""},
		{"api.example.com", "/webhook?" + hookToken, "/webhook/…", ""},
		{"api.example.com", "/webhook/?a=" + hookToken, "/webhook/…", ""},
		{"203.0.113.7", "webhook/" + hookToken, "/webhook/…", ""},
		// Not a webhook path: kept as it is.
		{"api.example.com", "/webhooks/" + hookToken + "?q=1", "/webhooks/" + hookToken, "q=1"},
		{"api.example.com", "/hooks/webhook/" + hookToken, "/hooks/webhook/" + hookToken, ""},
		{"api.example.com", "/v1/login?next=%2F", "/v1/login", "next=%2F"},
		{"api.example.com", "/apps/shop/git/webhook-rotate", "/apps/shop/git/webhook-rotate", ""},
	}
	for _, c := range cases {
		e, ok := EdgeAccess(caddyAccessLine(ts, c.host, c.uri, 401), now)
		if !ok {
			t.Fatalf("%s %s: not parsed", c.host, c.uri)
		}
		if got := e.F["path"]; got != c.path {
			t.Errorf("%s %.40s: path %q, want %q", c.host, c.uri, got, c.path)
		}
		got, has := e.F["query"]
		switch {
		case c.query == "" && has:
			t.Errorf("%s %.40s: query %q, want none", c.host, c.uri, got)
		case c.query != "" && got != c.query:
			t.Errorf("%s %.40s: query %v, want %q", c.host, c.uri, got, c.query)
		}
		if want := "POST " + c.host + c.path + " 401"; e.Msg != want {
			t.Errorf("%s %.40s: Msg %q, want %q", c.host, c.uri, e.Msg, want)
		}
		if _, hook := webhookpath.Redact(c.path); hook && strings.Contains(fmt.Sprintf("%+v", e), hookToken[:16]) {
			t.Errorf("LEAK: %s %.40s: the event holds the token: %+v", c.host, c.uri, e)
		}
		checkEvent(t, e)
	}
}
