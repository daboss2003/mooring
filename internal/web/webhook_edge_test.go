package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// edgeReq sends one request as the managed edge forwards it: on the edge listener (a loopback
// peer), with X-Forwarded-For overwritten by the edge to the client's address.
func edgeReq(t *testing.T, e *testEnv, method, target, client string) *http.Response {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(""))
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("X-Forwarded-For", client)
	r = r.WithContext(withFromEdge(r.Context()))
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, r)
	return rec.Result()
}

// Abuse test: the edge passes POST under /webhook/ on the dashboard hostname from any address. The
// dashboard is the second gate: for an address outside ip_allowlist it refuses (allowlist_deny, 404)
// every request target that is not exactly /webhook/<token> or /webhook/pr/<token> — including every
// target the edge's matcher would forward that the dashboard reads differently (/WEBHOOK/) and every
// traversal the edge already stops — and lets a real webhook path through to its handler.
func TestWebhookExemptionThroughEdgeListener(t *testing.T) {
	e := buildServer(t, []string{"203.0.113.0/24"}, false, nil, "")
	const outsider, allowed = "198.51.100.77", "203.0.113.7"
	denied := func() int { return len(secAuditRows(t, e, "allowlist_deny")) }
	e.srv.outsideAudit.total.limit = 1 << 20 // one row per refusal below; the budget has its own tests
	shaped := strings.Repeat("a", 43)        // the form of a token, and no app's
	// Each refused request below comes from another address: one address gets only a few
	// allowlist_deny rows a minute (TestDeniedFloodFromOneAddressWritesBoundedAudit).
	n := 0
	nextOutsider := func() string { n++; return fmt.Sprintf("198.51.100.%d", n) }

	for _, target := range []string{
		"/webhook/../login", "/webhook/%2e%2e/login", "/webhook/%2E%2E/login", "/webhook/..%2fsetup",
		"/webhook/tok/../../login", "/webhook/./../settings", "/WEBHOOK/tok", "/webhookx/tok",
		"/x/../webhook/../login", "/login", "/", "/api/v1/apps", "/webhook/%2e%2e%2fapi/v1/apps",
		// Under /webhook/ but not /webhook/<token> or /webhook/pr/<token> with a value of a
		// token's form, written with nothing encoded.
		"/webhook/not-a-real-token", "/webhook/pr/not-a-real-token", "/webhook/%252e%252e/login", "/webhook", "/webhook/",
		"/apps/..%2Fwebhook%2F" + shaped + "/deploy", "/webhook/" + shaped + "/", "/webhook/" + shaped + "/x",
	} {
		for _, method := range []string{"POST", "GET"} {
			before := denied()
			resp := edgeReq(t, e, method, target, nextOutsider())
			if resp.StatusCode != http.StatusNotFound || denied() != before+1 {
				t.Errorf("%s %s from outside ip_allowlist: status %d, allowlist denials +%d; want the allowlist's 404", method, target, resp.StatusCode, denied()-before)
			}
		}
	}
	// A webhook path passes the allowlist gate and gets the webhook handler's own answer for an
	// unknown token (404, with no allowlist denial recorded).
	for _, target := range []string{"/webhook/" + shaped, "/webhook/pr/" + shaped, "/webhook/" + shaped + "?ref=main"} {
		before := denied()
		resp := edgeReq(t, e, "POST", target, outsider)
		if denied() != before {
			t.Errorf("POST %s: refused by the allowlist; the webhook path must reach its handler", target)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s: status %d", target, resp.StatusCode)
		}
	}
	// The exemption is POST only: another method on a real webhook path is refused like any page.
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		before := denied()
		if resp := edgeReq(t, e, method, "/webhook/"+shaped, nextOutsider()); resp.StatusCode != http.StatusNotFound || denied() != before+1 {
			t.Errorf("%s /webhook/<token> from outside ip_allowlist: status %d, denials +%d; want the allowlist's 404", method, resp.StatusCode, denied()-before)
		}
	}
	// Control: the allowlisted address reaches the dashboard for an ordinary page.
	before := denied()
	if resp := edgeReq(t, e, "GET", "/login", allowed); resp.StatusCode != http.StatusOK || denied() != before {
		t.Errorf("allowlisted GET /login: status %d", resp.StatusCode)
	}
	// A request on the edge listener that carries a client-appended X-Forwarded-For chain is refused
	// outright, webhook path or not: the edge always overwrites the header with one address.
	r := httptest.NewRequest("POST", "/webhook/not-a-real-token", strings.NewReader(""))
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("X-Forwarded-For", allowed+", "+outsider)
	r = r.WithContext(withFromEdge(r.Context()))
	rec := httptest.NewRecorder()
	before = denied()
	e.srv.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusNotFound || denied() != before+1 {
		t.Errorf("an X-Forwarded-For chain on the edge listener: status %d, denials +%d", rec.Code, denied()-before)
	}
}
