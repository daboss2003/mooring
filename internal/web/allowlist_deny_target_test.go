package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// An allowlist denial records no webhook URL token (allowlist_deny's target: denyTarget).

// The target an allowlist denial records: a path whose first non-empty segment is "webhook" in any letter case keeps
// "/webhook/…", or "/webhook/pr/…" when its next non-empty segment is "pr" in any letter case; any other path is
// kept as it is.
func TestAllowlistDenyTargetRule(t *testing.T) {
	for path, want := range map[string]string{
		"/webhook/tok-example":          "/webhook/…",
		"/webhook/pr/tok-example":       "/webhook/pr/…",
		"/Webhook/PR/tok-example":       "/webhook/pr/…",
		"/WEBHOOK/tok-example/more/x":   "/webhook/…",
		"//webhook///pr//tok-example/":  "/webhook/pr/…",
		"webhook/tok-example":           "/webhook/…",
		"/webhook":                      "/webhook/…",
		"/webhook/":                     "/webhook/…",
		"/webhook/pr":                   "/webhook/pr/…",
		"/webhook/prs/tok-example":      "/webhook/…",
		"/webhook/tok-example/pr/x":     "/webhook/…",
		"/webhooks/tok-example":         "/webhooks/tok-example",
		"/hooks/webhook/tok-example":    "/hooks/webhook/tok-example",
		"/apps/shop/git/webhook-rotate": "/apps/shop/git/webhook-rotate",
		"/":                             "/",
		"":                              "",
		"/api/v1/apps/shop/deploy":      "/api/v1/apps/shop/deploy",
		"/webhook../x":                  "/webhook../x",
		"/WebHook/pR/" + strings.Repeat("t", 2000): "/webhook/pr/…",
	} {
		if got := denyTarget(path); got != want {
			t.Errorf("denyTarget(%.60q) = %q, want %q", path, got, want)
		}
	}
}

// A request refused before its path is checked (on the edge listener from a peer that isn't loopback; from a trusted
// proxy without one valid X-Forwarded-For) can be a webhook delivery, as can one refused for its address or its
// path's length. Its allowlist_deny event records a path whose first non-empty segment is "webhook", in any letter
// case, as /webhook/… or /webhook/pr/…: the token is in neither the events row, nor the event the security-log sink
// gets, nor (when the row can't be written) Mooring's "audit write failed" line. Any other path is recorded as it is.
func TestAllowlistDenyAuditKeepsNoWebhookToken(t *testing.T) {
	ctx := context.Background()
	e := buildServer(t, []string{"203.0.113.0/24"}, true, []string{"192.0.2.0/24"}, "")
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{
		Project: "shop", RepoURL: "https://github.com/o/shop.git", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.srv.gitStore.RotateWebhook(ctx, "shop")
	if err != nil || !gitstore.WebhookTokenShaped(tok) {
		t.Fatalf("webhook token %v", err)
	}
	e.srv.outsideAudit.total.limit = 1 << 20
	alogs := &syncBuffer{}
	e.srv.audit = audit.New(e.srv.db, newTextLog(alogs))
	var mu sync.Mutex
	var sunk []audit.Event
	e.srv.audit.SetSink(func(_ time.Time, ev audit.Event) {
		mu.Lock()
		sunk = append(sunk, ev)
		mu.Unlock()
	})
	lastSunk := func() (audit.Event, int) {
		mu.Lock()
		defer mu.Unlock()
		if len(sunk) == 0 {
			return audit.Event{}, 0
		}
		return sunk[len(sunk)-1], len(sunk)
	}
	h := e.srv.Handler()

	paths := []struct{ path, want string }{ // want "" = recorded as it is
		{"/webhook/" + tok, "/webhook/…"},
		{"/webhook/pr/" + tok, "/webhook/pr/…"},
		{"/WebHook/pR/" + tok, "/webhook/pr/…"},
		{"/WEBHOOK/" + tok, "/webhook/…"},
		{"//webhook//pr/" + tok, "/webhook/pr/…"},
		{"/webhook/" + tok + "/more", "/webhook/…"},
		{"/apps/shop/git", ""},
		{"/webhooks/shop", ""},
	}
	n := 0
	peer := func(prefix string) string { n++; return fmt.Sprintf("%s.%d:40000", prefix, n) }
	send := func(r *http.Request) *http.Response {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Result()
	}
	kinds := []struct {
		name string
		req  func(path string) *http.Request
	}{
		{"edge listener, peer not loopback", func(path string) *http.Request {
			r := httptest.NewRequest("POST", path, nil)
			r.RemoteAddr = peer("198.51.100")
			r.Header.Set("X-Forwarded-For", "203.0.113.7")
			return r.WithContext(withFromEdge(r.Context()))
		}},
		{"trusted proxy, no X-Forwarded-For", func(path string) *http.Request {
			r := httptest.NewRequest("POST", path, nil)
			r.RemoteAddr = peer("192.0.2")
			return r
		}},
		{"trusted proxy, X-Forwarded-For not an address", func(path string) *http.Request {
			r := httptest.NewRequest("POST", path, nil)
			r.RemoteAddr = peer("192.0.2")
			r.Header.Set("X-Forwarded-For", "unknown")
			return r
		}},
		{"outside ip_allowlist", func(path string) *http.Request {
			r := httptest.NewRequest("GET", path, nil)
			r.RemoteAddr = peer("198.51.100")
			return r
		}},
		{"path too long", func(path string) *http.Request {
			r := httptest.NewRequest("POST", path+"/"+strings.Repeat("a", maxRequestPath), nil)
			r.RemoteAddr = peer("203.0.113")
			return r
		}},
	}
	// badTarget is what is wrong with target as the record of a denial of sent (the request's path) whose target
	// must be want ("" = sent, as audit.Log cuts it); "" when nothing is.
	badTarget := func(sent, want, target string) string {
		switch {
		case strings.Contains(target, tok[:16]):
			return fmt.Sprintf("LEAK: target %q holds the token", target)
		case want != "" && target != want:
			return fmt.Sprintf("target %q, want %q", target, want)
		case want == "" && target != sent && !(strings.HasSuffix(target, "…[cut]") && strings.HasPrefix(sent, strings.TrimSuffix(target, "…[cut]"))):
			return fmt.Sprintf("target %q, want the path as sent (%.40s…)", target, sent)
		}
		return ""
	}
	for _, failInsert := range []bool{false, true} {
		if failInsert {
			if _, err := e.srv.db.ExecContext(ctx, `CREATE TRIGGER refuse_events BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'events refused by the test'); END`); err != nil {
				t.Fatal(err)
			}
		}
		for _, k := range kinds {
			for _, c := range paths {
				what := fmt.Sprintf("%s, %.60s (insert fails: %v)", k.name, c.path, failInsert)
				r := k.req(c.path)
				sent := r.URL.Path
				rows := len(secAuditRows(t, e, "allowlist_deny"))
				_, nSunk := lastSunk()
				logsBefore := len(alogs.String())
				if resp := send(r); resp.StatusCode != http.StatusNotFound {
					t.Fatalf("%s: status %d, want 404", what, resp.StatusCode)
				}
				ev, nSunkAfter := lastSunk()
				if nSunkAfter != nSunk+1 || ev.Action != "allowlist_deny" {
					t.Fatalf("%s: the sink got %d events (last %+v), want 1 allowlist_deny", what, nSunkAfter-nSunk, ev)
				}
				if bad := badTarget(sent, c.want, ev.Target); bad != "" {
					t.Errorf("%s: sink event: %s", what, bad)
					continue
				}
				after := secAuditRows(t, e, "allowlist_deny")
				if !failInsert {
					if len(after) != rows+1 {
						t.Fatalf("%s: %d new allowlist_deny rows, want 1", what, len(after)-rows)
					}
					if bad := badTarget(sent, c.want, after[len(after)-1].Target); bad != "" {
						t.Errorf("%s: events row: %s", what, bad)
					}
					continue
				}
				if len(after) != rows {
					t.Fatalf("%s: the refused insert wrote a row", what)
				}
				if newLogs := alogs.String()[logsBefore:]; !strings.Contains(newLogs, `msg="audit write failed" action=allowlist_deny target=`+ev.Target+" ") {
					t.Errorf("%s: no \"audit write failed\" line with target=%s:\n%s", what, ev.Target, newLogs)
				}
			}
		}
	}
	leaks := 0
	for _, r := range secAuditRows(t, e, "allowlist_deny") {
		if strings.Contains(fmt.Sprintf("%+v", r), tok[:16]) {
			leaks++
		}
	}
	mu.Lock()
	for _, ev := range sunk {
		if strings.Contains(fmt.Sprintf("%+v", ev), tok[:16]) {
			leaks++
		}
	}
	mu.Unlock()
	if leaks > 0 {
		t.Errorf("LEAK: %d allowlist_deny rows and sink events hold the token", leaks)
	}
	if out := alogs.String(); strings.Contains(out, tok[:16]) {
		t.Fatalf("LEAK: Mooring's log holds the webhook token:\n%s", out)
	}
}
