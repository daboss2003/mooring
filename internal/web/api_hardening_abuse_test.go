package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/store"
)

func (pe *planeEnv) apiStatus(client, bearer string) *http.Response {
	return pe.do(planeReq{method: "GET", target: "/api/v1/status", client: client, hdr: map[string]string{"Authorization": "Bearer " + bearer}})
}

// mintCLI inserts a token straight into the store, as `mooring token create` does: no handler of
// the running server sees it.
func (pe *planeEnv) mintCLI(t *testing.T, cidr string, scopes ...string) (bearer, id string) {
	t.Helper()
	now := time.Now()
	m, err := apitoken.Mint(scopes, []string{cidr}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := pe.srv.apiTokens.Insert(context.Background(), m.Record, "test", now); err != nil {
		t.Fatal(err)
	}
	return m.Plaintext, m.Record.ID
}

// Revoking a token on the dashboard takes its networks out of the IP gate at once: the next call
// from them gets the allowlist's 404, not the API's 401.
func TestAbuse_TokenUnionNarrowsWhenATokenIsRevoked(t *testing.T) {
	pe := newPlaneEnv(t)
	if resp := pe.apiStatus(planeAPIPeer, pe.bearer); resp.StatusCode != http.StatusOK {
		t.Fatalf("setup: status %d, want 200", resp.StatusCode)
	}
	id, _, _ := apitoken.SplitBearer(pe.bearer)
	r := httptest.NewRequest("POST", "/settings/api-tokens/revoke", strings.NewReader(url.Values{"id": {id}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	pe.srv.handleAPITokenRevoke(rec, r)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("revoke: status %d", rec.Code)
	}
	resp := pe.apiStatus(planeAPIPeer, pe.bearer)
	if resp.StatusCode != http.StatusNotFound || readBody(resp) != "404 page not found\n" {
		t.Errorf("after the revoke: status %d, want the allowlist's 404 (the token's network is still admitted)", resp.StatusCode)
	}
	if u := pe.srv.security().tokenCIDRUnion; len(u) != 0 {
		t.Errorf("union after the revoke = %v, want empty", u)
	}
}

// A token minted, expired or revoked outside this process (the CLI) is picked up by a refresh;
// the rest of the security state is untouched, and a failed read keeps the union.
func TestAbuse_TokenUnionRefreshFollowsTheStore(t *testing.T) {
	pe := newPlaneEnv(t)
	const cliPeer = "192.0.2.9"
	bearer, id := pe.mintCLI(t, "192.0.2.0/24", "status:read")
	if resp := pe.apiStatus(cliPeer, bearer); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("before a refresh: status %d, want 404 (the gate is not widened by a store insert alone)", resp.StatusCode)
	}
	before := pe.srv.security()
	pe.srv.refreshTokenUnion(context.Background())
	if resp := pe.apiStatus(cliPeer, bearer); resp.StatusCode != http.StatusOK {
		t.Errorf("after a refresh: status %d, want 200", resp.StatusCode)
	}
	after := pe.srv.security()
	if len(after.allowlist) != len(before.allowlist) || len(after.users) != len(before.users) || after.dummyHash != before.dummyHash || after.trustProxy != before.trustProxy {
		t.Errorf("the refresh changed more than the token union")
	}
	// Expired: out at the next refresh.
	if _, err := pe.srv.db.Exec(`UPDATE api_tokens SET expires_at=? WHERE id=?`, time.Now().Add(-time.Minute).Unix(), id); err != nil {
		t.Fatal(err)
	}
	pe.srv.refreshTokenUnion(context.Background())
	if resp := pe.apiStatus(cliPeer, bearer); resp.StatusCode != http.StatusNotFound {
		t.Errorf("expired token after a refresh: status %d, want 404", resp.StatusCode)
	}
	// Revoked from the CLI: out at the next refresh.
	if err := pe.srv.apiTokens.Revoke(context.Background(), mustID(t, pe.bearer)); err != nil {
		t.Fatal(err)
	}
	if resp := pe.apiStatus(planeAPIPeer, pe.bearer); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked in the store, before a refresh: status %d, want 401 (admitted by the gate, refused by the token check)", resp.StatusCode)
	}
	pe.srv.refreshTokenUnion(context.Background())
	if resp := pe.apiStatus(planeAPIPeer, pe.bearer); resp.StatusCode != http.StatusNotFound {
		t.Errorf("revoked token after a refresh: status %d, want 404", resp.StatusCode)
	}
	// A refresh that cannot read the store keeps what it had.
	bearer2, _ := pe.mintCLI(t, "192.0.2.0/24", "status:read")
	pe.srv.refreshTokenUnion(context.Background())
	want := fmt.Sprint(pe.srv.security().tokenCIDRUnion)
	real := pe.srv.apiTokens
	closed := openClosedDB(t)
	pe.srv.apiTokens = apitoken.NewStore(closed)
	pe.srv.refreshTokenUnion(context.Background())
	pe.srv.apiTokens = real
	if got := fmt.Sprint(pe.srv.security().tokenCIDRUnion); got != want || want == "[]" {
		t.Errorf("union after a failed refresh = %s, want %s kept", got, want)
	}
	_ = bearer2
}

// openClosedDB is a database whose every statement fails.
func openClosedDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	return db
}

func mustID(t *testing.T, bearer string) string {
	t.Helper()
	id, _, ok := apitoken.SplitBearer(bearer)
	if !ok {
		t.Fatal("bad bearer")
	}
	return id
}

// The running server (Run) refreshes on its own every tokenUnionRefreshEvery, and the refresh
// stops with the server.
func TestTokenUnionRefreshLoop(t *testing.T) {
	old := tokenUnionRefreshEvery
	tokenUnionRefreshEvery = 10 * time.Millisecond
	t.Cleanup(func() { tokenUnionRefreshEvery = old })
	pe := newPlaneEnv(t)
	pe.srv.cfg.BindAddr = "127.0.0.1:0"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- pe.srv.Run(ctx) }()
	bearer, _ := pe.mintCLI(t, "192.0.2.0/24", "status:read")
	deadline := time.Now().Add(5 * time.Second)
	for pe.apiStatus("192.0.2.9", bearer).StatusCode != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("the running server never picked up the new token")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not stop with its context")
	}
	// Stopped: a token minted now is not picked up.
	bearer2, _ := pe.mintCLI(t, "192.0.3.0/24", "status:read")
	time.Sleep(100 * time.Millisecond)
	if resp := pe.apiStatus("192.0.3.9", bearer2); resp.StatusCode != http.StatusNotFound {
		t.Errorf("after the server stopped: status %d, want 404 (the refresh loop is still running)", resp.StatusCode)
	}
}

// The argon2 pool in front of the API: a request that finds it full waits a bounded time and gets
// 503 with Retry-After, whatever its token is; with the pool free the same request is served.
func TestAbuse_APIVerifyPoolWaitIsBounded(t *testing.T) {
	oldWait, oldMax := apiVerifyWait, apiVerifyMaxWaiters
	t.Cleanup(func() { apiVerifyWait, apiVerifyMaxWaiters = oldWait, oldMax })
	apiVerifyWait = 80 * time.Millisecond
	pe := newPlaneEnv(t)
	for i := 0; i < cap(pe.srv.apiVerifySem); i++ {
		pe.srv.apiVerifySem <- struct{}{}
	}
	unknown := strings.Replace(pe.bearer, mustID(t, pe.bearer), strings.Repeat("0", len(mustID(t, pe.bearer))), 1)
	for name, bearer := range map[string]string{"valid token": pe.bearer, "unknown token": unknown} {
		before := pe.rows(t, "api_request")
		start := time.Now()
		resp := pe.apiStatus(planeAPIPeer, bearer)
		took := time.Since(start)
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
			t.Errorf("%s, pool full: status %d Retry-After %q, want 503 with Retry-After", name, resp.StatusCode, resp.Header.Get("Retry-After"))
		}
		if took < 60*time.Millisecond || took > 3*time.Second {
			t.Errorf("%s: answered after %s, want about the %s wait", name, took, apiVerifyWait)
		}
		if got := pe.rows(t, "api_request") - before; got != 0 {
			t.Errorf("%s: %d audit rows for a busy answer, want 0", name, got)
		}
	}
	// A request whose own context ends stops waiting at once.
	apiVerifyWait = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if pe.srv.apiVerifySlot(ctx) || time.Since(start) > 2*time.Second {
		t.Errorf("a cancelled request kept waiting for the pool")
	}
	// No more than apiVerifyMaxWaiters wait at once: the next one is answered immediately.
	apiVerifyMaxWaiters = 1
	waiting := make(chan bool, 1)
	wctx, wcancel := context.WithCancel(context.Background())
	go func() { waiting <- pe.srv.apiVerifySlot(wctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for apiVerifyWaiting.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the first waiter never queued")
		}
		time.Sleep(time.Millisecond)
	}
	start = time.Now()
	if resp := pe.apiStatus(planeAPIPeer, pe.bearer); resp.StatusCode != http.StatusServiceUnavailable || time.Since(start) > 2*time.Second {
		t.Errorf("past the waiter cap: status %d after %s, want an immediate 503", resp.StatusCode, time.Since(start))
	}
	wcancel()
	if <-waiting {
		t.Errorf("the cancelled waiter reported a slot")
	}
	if n := apiVerifyWaiting.Load(); n != 0 {
		t.Errorf("waiter count = %d after everyone left, want 0", n)
	}
	// Pool free again: served, and the slots are given back.
	for i := 0; i < cap(pe.srv.apiVerifySem); i++ {
		<-pe.srv.apiVerifySem
	}
	apiVerifyWait = oldWait
	if resp := pe.apiStatus(planeAPIPeer, pe.bearer); resp.StatusCode != http.StatusOK {
		t.Errorf("pool free: status %d, want 200", resp.StatusCode)
	}
	if n := len(pe.srv.apiVerifySem); n != 0 {
		t.Errorf("%d verify slots still held", n)
	}
}

// A signed push call whose timestamp is older than this process is refused as stale: the
// used-nonce cache was empty at the start, so it may be a replay. Rows are written within the
// caller's outside budget. A call signed since the start is accepted as before.
func TestAbuse_WebhookSignedBeforeProcessStartIsRefused(t *testing.T) {
	old := processStart
	t.Cleanup(func() { processStart = old })
	pe := newPlaneEnv(t)
	holdGitGate(t, pe.testEnv)
	pe.srv.outsideAudit = newOutsideAudit() // the real per-address budget
	target := "/webhook/" + pe.token

	processStart = time.Now().Add(30 * time.Second) // "the process started after this call was signed"
	const calls = 40
	for i := 0; i < calls; i++ {
		hdr := signedPushHdr(pe.secret, fmt.Sprint("old-", i))
		resp := pe.do(planeReq{method: "POST", target: target, client: planeOutsider(3), hdr: hdr})
		if resp.StatusCode != http.StatusUnauthorized || readBody(resp) != "unauthorized\n" {
			t.Fatalf("call %d signed before the start: status %d, want 401 unauthorized", i, resp.StatusCode)
		}
	}
	var stale int
	for _, r := range secAuditRows(t, pe.testEnv, "git_webhook") {
		if strings.Contains(r.Detail, "signed before this Mooring process started") {
			stale++
		}
	}
	if stale < 1 || stale > outsideAuditPerAddr {
		t.Errorf("%d stale-timestamp rows for %d calls from one address, want 1..%d", stale, calls, outsideAuditPerAddr)
	}
	if len(pe.srv.deployQueue.keys()) != 0 {
		t.Errorf("a refused call queued a deploy")
	}
	// The refused call's nonce was not consumed, and after the start the same sender is accepted.
	processStart = time.Now().Add(-time.Second)
	if resp := pe.do(planeReq{method: "POST", target: target, client: planeOutsider(4), hdr: signedPushHdr(pe.secret, "old-0")}); resp.StatusCode != http.StatusAccepted {
		t.Errorf("a call signed after the start: status %d, want 202", resp.StatusCode)
	}
	// To the second: a call signed in the second of the start is accepted, one second earlier is not.
	at := time.Unix(1_800_000_000, 999_000_000)
	if webhookSignedBefore("1800000000", at) || !webhookSignedBefore("1799999999", at) || !webhookSignedBefore("x", at) {
		t.Errorf("webhookSignedBefore boundary is wrong")
	}
}

func headerSet(resp *http.Response) string {
	var out []string
	for k, v := range resp.Header {
		if k == "Date" {
			continue
		}
		out = append(out, k+"="+strings.Join(v, ","))
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// A 404 on an outside plane is the allowlist's 404, header for header: an unknown webhook token,
// an unknown API path and "nothing is served to you here" cannot be told apart.
func TestAbuse_OutsidePlane404IsTheAllowlist404(t *testing.T) {
	pe := newPlaneEnv(t)
	for _, viaEdge := range []bool{false, true} {
		base := pe.do(planeReq{method: "GET", target: "/login", client: planeOutsider(5), viaEdge: viaEdge})
		if base.StatusCode != http.StatusNotFound {
			t.Fatalf("setup: allowlist answer %d", base.StatusCode)
		}
		wantBody, wantHdr := readBody(base), headerSet(base)
		cases := map[string]*http.Response{
			"unknown webhook token":    pe.do(planeReq{method: "POST", target: "/webhook/" + fmt.Sprintf("%043d", 7), client: planeOutsider(5), viaEdge: viaEdge}),
			"unknown PR webhook token": pe.do(planeReq{method: "POST", target: "/webhook/pr/" + fmt.Sprintf("%043d", 7), client: planeOutsider(5), viaEdge: viaEdge}),
			"unknown API path":         pe.do(planeReq{method: "GET", target: "/api/v1/nothing-here", client: planeAPIPeer, viaEdge: viaEdge, hdr: map[string]string{"Authorization": "Bearer " + pe.bearer}}),
		}
		for name, resp := range cases {
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s (edge=%v): status %d, want 404", name, viaEdge, resp.StatusCode)
				continue
			}
			if body := readBody(resp); body != wantBody {
				t.Errorf("%s (edge=%v): body %q, want %q", name, viaEdge, body, wantBody)
			}
			if got := headerSet(resp); got != wantHdr {
				t.Errorf("%s (edge=%v): headers differ from the allowlist's 404\n--- got\n%s\n--- want\n%s", name, viaEdge, got, wantHdr)
			}
		}
	}
	// Other answers on those planes, and every answer inside ip_allowlist, keep the headers.
	if resp := pe.do(planeReq{method: "POST", target: "/webhook/" + pe.token, client: planeOutsider(6)}); resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("an unsigned call to a known token: status %d CSP %q, want 401 with the headers", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))
	}
	if resp := pe.do(planeReq{method: "GET", target: "/no-such-page", client: planeOperator}); resp.Header.Get("Strict-Transport-Security") == "" {
		t.Errorf("inside ip_allowlist the headers must stay on every answer (status %d)", resp.StatusCode)
	}
}

// A valid token's denials are audited once per token and kind of denial per window: the first is
// always written, a flood of them is not, and a new window writes again.
func TestAbuse_ValidTokenDenialsAreDeduplicated(t *testing.T) {
	pe := newPlaneEnv(t, "127.0.0.1/32", "203.0.113.0/24")
	deny := func(detail string) int {
		n := 0
		for _, r := range secAuditRows(t, pe.testEnv, "api_request") {
			if strings.Contains(r.Detail, detail) && r.Outcome == "deny" {
				n++
			}
		}
		return n
	}
	// Wrong scope, varying the path (and so the scope asked for) on every call.
	for i := 0; i < 25; i++ {
		resp := pe.do(planeReq{method: "POST", target: fmt.Sprintf("/api/v1/apps/app%d/deploy", i), client: planeAPIPeer, hdr: map[string]string{"Authorization": "Bearer " + pe.bearer}})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("call %d: status %d, want 403", i, resp.StatusCode)
		}
	}
	if got := deny("token lacks scope"); got != 1 {
		t.Errorf("%d scope-denial rows for 25 denials of one token, want 1", got)
	}
	// Used from outside its own CIDR set (an operator's address reaches the API on the full mux).
	for i := 0; i < 25; i++ {
		if resp := pe.apiStatus(planeOperator, pe.bearer); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("call %d from outside the token's CIDR: status %d, want 403", i, resp.StatusCode)
		}
	}
	if got := deny("outside its CIDR set"); got != 1 {
		t.Errorf("%d CIDR-denial rows for 25 denials of one token, want 1 (a different kind of denial is its own row)", got)
	}
	// Another token's first denial is never dropped.
	other, _ := pe.mintCLI(t, planeTokenCIDR, "status:read")
	if resp := pe.do(planeReq{method: "POST", target: "/api/v1/apps/shop/deploy", client: planeAPIPeer, hdr: map[string]string{"Authorization": "Bearer " + other}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("other token: status %d, want 403", resp.StatusCode)
	}
	if got := deny("token lacks scope"); got != 2 {
		t.Errorf("%d scope-denial rows after a second token's first denial, want 2", got)
	}
	// A new window writes again.
	apiTokenDenySeen.mu.Lock()
	for k := range apiTokenDenySeen.seen {
		apiTokenDenySeen.seen[k] = time.Now().Add(-tokenUseWindow - time.Second)
	}
	apiTokenDenySeen.mu.Unlock()
	pe.do(planeReq{method: "POST", target: "/api/v1/apps/shop/deploy", client: planeAPIPeer, hdr: map[string]string{"Authorization": "Bearer " + pe.bearer}})
	if got := deny("token lacks scope"); got != 3 {
		t.Errorf("%d scope-denial rows after the window passed, want 3", got)
	}
}
