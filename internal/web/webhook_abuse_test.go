package web

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/gitstore"
)

// The edge forwards POST under /webhook/ on the dashboard hostname from any address, and its path
// matcher ignores case. These tests are the abuse cases for what a sender outside ip_allowlist
// can make the dashboard store or spend before any authentication.

// eventTotals returns the number of audit rows and the bytes of their text columns.
func eventTotals(t *testing.T, e *testEnv) (rows, size int) {
	t.Helper()
	if err := e.srv.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(actor AS BLOB))+LENGTH(CAST(ip AS BLOB))+LENGTH(CAST(action AS BLOB))
		 +LENGTH(CAST(target AS BLOB))+LENGTH(CAST(detail AS BLOB))+LENGTH(CAST(user_agent AS BLOB))),0) FROM events`).Scan(&rows, &size); err != nil {
		t.Fatal(err)
	}
	return rows, size
}

// edgeReqUA is edgeReq with a User-Agent and cookies.
func edgeReqUA(t *testing.T, e *testEnv, method, target, client, ua string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(""))
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("X-Forwarded-For", client)
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	r = r.WithContext(withFromEdge(r.Context()))
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, r)
	return rec.Result()
}

// abuseEnv is a server whose allowlist is 203.0.113.0/24 with one connected app "shop" that has
// a webhook; it returns the webhook's URL token.
func abuseEnv(t *testing.T) (e *testEnv, token string) {
	t.Helper()
	e, token, _ = abuseEnvSigned(t)
	return e, token
}

// abuseEnvSigned is abuseEnv that also returns the webhook's signing secret.
func abuseEnvSigned(t *testing.T) (e *testEnv, token, secret string) {
	t.Helper()
	e = buildServer(t, []string{"203.0.113.0/24"}, false, nil, "")
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "https://github.com/o/shop.git", Ref: "refs/heads/main",
		ComposePath: "docker-compose.yml", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	token, secret, err := e.srv.gitStore.RotateWebhook(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	return e, token, secret
}

// holdGitGate takes the single-flight git gate for the test, so an accepted push webhook is
// queued (202) instead of starting a fetch.
func holdGitGate(t *testing.T, e *testEnv) {
	t.Helper()
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("could not take the git gate")
	}
	t.Cleanup(e.srv.gitDeploy.Release)
}

// signedPush sends one correctly signed push-webhook call through the edge listener from client.
func signedPush(t *testing.T, e *testEnv, token, secret, client, nonce string) *http.Response {
	t.Helper()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	r := httptest.NewRequest("POST", "/webhook/"+token, strings.NewReader(""))
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("X-Forwarded-For", client)
	r.Header.Set("X-Mooring-Timestamp", ts)
	r.Header.Set("X-Mooring-Nonce", nonce)
	r.Header.Set("X-Mooring-Signature", whSign(secret, ts, nonce))
	r = r.WithContext(withFromEdge(r.Context()))
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, r)
	return rec.Result()
}

const (
	abuseOutsider = "198.51.100.77"
	abuseAllowed  = "203.0.113.7"
)

// H1. One address sends many POSTs the edge forwards and the dashboard refuses (/WEBHOOK/<long>,
// /Webhook/<long>): every one is refused, and together they write a handful of small audit rows.
func TestDeniedFloodFromOneAddressWritesBoundedAudit(t *testing.T) {
	e, token := abuseEnv(t)
	ua := strings.Repeat("U", 8000)
	const n = 300
	for i := 0; i < n; i++ {
		var target string
		switch i % 4 {
		case 0:
			target = "/WEBHOOK/" + strings.Repeat("A", 16000) // over the path limit
		case 1:
			target = "/Webhook/" + strings.Repeat("é", 480) // under it, over the audit target limit
		case 2:
			target = "/WeBhOoK/" + token // a real token under another case is no webhook path
		default:
			target = "/webhook/../" + strings.Repeat("b", 900)
		}
		if resp := edgeReqUA(t, e, "POST", target, abuseOutsider, ua); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("request %d (%.20s…): status %d, want the allowlist's 404", i, target, resp.StatusCode)
		}
	}
	denies := secAuditRows(t, e, "allowlist_deny")
	if len(denies) == 0 || len(denies) > outsideAuditPerAddr {
		t.Fatalf("%d refused requests from one address wrote %d allowlist_deny rows, want 1..%d", n, len(denies), outsideAuditPerAddr)
	}
	for _, d := range denies {
		if len(d.Target) > 256 || !utf8.ValidString(d.Target) {
			t.Errorf("a stored target has %d bytes (valid UTF-8: %v), limit 256", len(d.Target), utf8.ValidString(d.Target))
		}
		if !strings.Contains(d.Detail, "resolved client "+abuseOutsider) {
			t.Errorf("deny row detail %q does not name the client", d.Detail)
		}
	}
	// The last row an address gets says that later ones are missing.
	if last := denies[len(denies)-1].Detail; !strings.Contains(last, "not recorded") {
		t.Errorf("the last row before the budget ran out does not say so: %q", last)
	}
	if first := denies[0].Detail; strings.Contains(first, "not recorded") {
		t.Errorf("the first row already carries the note: %q", first)
	}
	rows, size := eventTotals(t, e)
	if limit := outsideAuditPerAddr * 1024; rows > outsideAuditPerAddr || size > limit {
		t.Errorf("the flood left %d audit rows with %d bytes of text, want at most %d rows and %d bytes", rows, size, outsideAuditPerAddr, limit)
	}

	// Another address still gets its own rows: the budget is per address.
	before := len(denies)
	edgeReq(t, e, "POST", "/WEBHOOK/x", "198.51.100.78")
	if got := len(secAuditRows(t, e, "allowlist_deny")); got != before+1 {
		t.Errorf("a first refusal from another address: +%d rows, want +1", got-before)
	}

	// The real webhook path still reaches its handler from the flooding address: a known token
	// with no signature is the handler's 401.
	if resp := edgeReq(t, e, "POST", "/webhook/"+token, abuseOutsider); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("POST /webhook/<token> from the flooding address: status %d, want the handler's 401", resp.StatusCode)
	}
	// An allowlisted operator is unaffected, and a long path from them is refused the same way.
	rowsBefore, _ := eventTotals(t, e)
	if resp := edgeReq(t, e, "GET", "/login", abuseAllowed); resp.StatusCode != http.StatusOK {
		t.Errorf("allowlisted GET /login: status %d", resp.StatusCode)
	}
	if rowsAfter, _ := eventTotals(t, e); rowsAfter != rowsBefore {
		t.Errorf("an allowlisted GET /login wrote %d audit rows", rowsAfter-rowsBefore)
	}
	// A path over the limit is refused for an allowlisted address too, and the row says why; a
	// path at the limit is not refused here.
	for _, c := range []struct {
		target string
		denied bool
	}{
		{"/" + strings.Repeat("p", maxRequestPath), true},
		{"/webhook/" + strings.Repeat("p", maxRequestPath), true},
		{"/" + strings.Repeat("p", maxRequestPath-1), false},
	} {
		before := secAuditRows(t, e, "allowlist_deny")
		resp := edgeReq(t, e, "POST", c.target, abuseAllowed)
		after := secAuditRows(t, e, "allowlist_deny")
		if resp.StatusCode != http.StatusNotFound || (len(after) == len(before)+1) != c.denied {
			t.Errorf("allowlisted POST of a %d-byte path: status %d, deny rows +%d, want refused here = %v", len(c.target), resp.StatusCode, len(after)-len(before), c.denied)
		}
		if c.denied && len(after) > 0 && !strings.Contains(after[len(after)-1].Detail, "request path over") {
			t.Errorf("the row for an over-long path does not say so: %q", after[len(after)-1].Detail)
		}
	}
}

// H1. The budget is per IPv4 address and per IPv6 /64, and all outside addresses together share
// a second one, so a sender with many addresses is bounded too.
func TestDeniedFloodFromManyAddressesWritesBoundedAudit(t *testing.T) {
	e, _ := abuseEnv(t)
	long := "/WEBHOOK/" + strings.Repeat("A", 16000)

	// One /64: 40 addresses, one budget.
	for i := 0; i < 40; i++ {
		edgeReq(t, e, "POST", long, fmt.Sprintf("2001:db8:1:2::%x", i+1))
	}
	if got := len(secAuditRows(t, e, "allowlist_deny")); got != outsideAuditPerAddr {
		t.Errorf("40 addresses of one IPv6 /64 wrote %d rows, want %d (one budget)", got, outsideAuditPerAddr)
	}

	// Many /64s and many IPv4 addresses: the total budget holds.
	for i := 0; i < 400; i++ {
		edgeReq(t, e, "POST", long, fmt.Sprintf("2001:db8:%x::1", i+16))
		edgeReq(t, e, "POST", long, fmt.Sprintf("198.51.%d.%d", 100+i/200, i%200+1))
	}
	denies := secAuditRows(t, e, "allowlist_deny")
	if len(denies) != outsideAuditTotal {
		t.Errorf("840 refused requests from 801 address groups wrote %d rows, want the total budget %d", len(denies), outsideAuditTotal)
	}
	if last := denies[len(denies)-1].Detail; !strings.Contains(last, "from outside ip_allowlist are not recorded") {
		t.Errorf("the last row before the total budget ran out does not say so: %q", last)
	}
	if rows, size := eventTotals(t, e); size > rows*1024 {
		t.Errorf("%d rows hold %d bytes of text", rows, size)
	}
	// Memory: the per-address table is capped, and every key is short.
	g := e.srv.outsideAudit.perAddr
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.windows) > outsideAuditAddrs {
		t.Errorf("the per-address table holds %d keys, cap %d", len(g.windows), outsideAuditAddrs)
	}
	for k := range g.windows {
		if len(k) > 64 {
			t.Fatalf("a table key has %d bytes", len(k))
		}
	}
}

// H1. The per-address table of the audit budget is bounded: with it full, a new address gets no
// row (and no entry), and is refused all the same.
func TestOutsideAuditTableIsBounded(t *testing.T) {
	e, _ := abuseEnv(t)
	e.srv.outsideAudit.perAddr.max = 8
	e.srv.outsideAudit.total.limit = 1 << 20
	for i := 0; i < 50; i++ {
		if resp := edgeReq(t, e, "POST", "/WEBHOOK/x", fmt.Sprintf("198.51.100.%d", i+1)); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if got := len(secAuditRows(t, e, "allowlist_deny")); got != 8 {
		t.Errorf("50 addresses with a table of 8: %d rows, want 8", got)
	}
	if n := len(e.srv.outsideAudit.perAddr.windows); n != 8 {
		t.Errorf("the table holds %d keys, cap 8", n)
	}
}

func limiterKeys(rl *rateLimiter) []string {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	out := make([]string, 0, len(rl.windows))
	for k := range rl.windows {
		out = append(out, k)
	}
	return out
}

// M1. Made-up tokens of any length never become keys of the per-token limiter, are all answered
// with 404 (the allowlist's for a value that does not have a token's form, the handler's for one
// that does), write a bounded number of audit rows, and cannot push the real token out of its
// budget — even with the limiter's table as small as it can be. Unsigned calls to the real token
// do not become a key either: only correctly signed calls are counted.
func TestUnknownTokenFloodDoesNotReachTokenLimiter(t *testing.T) {
	e, token, secret := abuseEnvSigned(t)
	holdGitGate(t, e)
	e.srv.webhookRL.max = 1 // room for one key: the real token's
	shaped := func(i int) string { return fmt.Sprintf("%043d", i) }
	n := 0
	for i := 0; i < 60; i++ {
		client := fmt.Sprintf("198.51.100.%d", i%50+1)
		for _, tok := range []string{
			strings.Repeat("x", 800) + fmt.Sprint(i), // long
			fmt.Sprintf("short-%d", i),
			shaped(i),               // the form of a real token
			token[:42] + "=",        // a real token's prefix with a character outside the alphabet
			token + "A", token[:42], // one longer, one shorter
		} {
			for _, p := range []string{"/webhook/", "/webhook/pr/"} {
				n++
				if resp := edgeReq(t, e, "POST", p+tok, client); resp.StatusCode != http.StatusNotFound {
					t.Fatalf("POST %s<unknown token %.12s…>: status %d, want 404", p, tok, resp.StatusCode)
				}
			}
		}
	}
	if keys := limiterKeys(e.srv.webhookRL); len(keys) != 0 {
		t.Fatalf("%d unknown-token requests made %d per-token limiter keys", n, len(keys))
	}
	unknown := 0
	for _, r := range secAuditRows(t, e, "git_webhook") {
		if !strings.HasPrefix(r.Detail, "unknown token") {
			t.Errorf("unexpected webhook audit detail %q", r.Detail)
		}
		unknown++
	}
	// Both kinds of row come out of one budget.
	denied := len(secAuditRows(t, e, "allowlist_deny"))
	if unknown == 0 || denied == 0 || unknown+denied > outsideAuditTotal {
		t.Errorf("%d unknown-token requests wrote %d unknown-token rows and %d allowlist_deny rows, want some of each and at most %d together", n, unknown, denied, outsideAuditTotal)
	}

	// The real token is served: known token + no signature = 401, and it is not counted.
	if resp := edgeReq(t, e, "POST", "/webhook/"+token, abuseOutsider); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the real token after the flood: status %d, want 401", resp.StatusCode)
	}
	if keys := limiterKeys(e.srv.webhookRL); len(keys) != 0 {
		t.Fatalf("an unsigned call to the real token made %d per-token limiter keys", len(keys))
	}
	if resp := signedPush(t, e, token, secret, abuseOutsider, "n-0"); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("a signed call to the real token: status %d, want 202", resp.StatusCode)
	}
	// Its limiter key is a fixed-size hash, not the token.
	keys := limiterKeys(e.srv.webhookRL)
	if len(keys) != 1 || len(keys[0]) != len("wh:")+64 || strings.Contains(keys[0], token) {
		t.Fatalf("per-token limiter keys after one signed call: %d key(s)", len(keys))
	}
	// More unknown tokens do not take that entry away or use its budget.
	for i := 0; i < 100; i++ {
		edgeReq(t, e, "POST", "/webhook/"+shaped(1000+i), fmt.Sprintf("198.51.101.%d", i+1))
	}
	// The known token keeps its own budget of 30 signed calls a minute: the 30th is served, the
	// 31st is not.
	for i := 1; i < 30; i++ {
		if resp := signedPush(t, e, token, secret, abuseOutsider, fmt.Sprintf("n-%d", i)); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("signed call %d: status %d, want 202", i+1, resp.StatusCode)
		}
	}
	if resp := signedPush(t, e, token, secret, abuseOutsider, "n-30"); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("31st signed call in a minute: status %d, want 429", resp.StatusCode)
	}
	// An unknown token still gets 404 while the known one is limited (no status that tells them apart
	// beyond 404 for unknown).
	if resp := edgeReq(t, e, "POST", "/webhook/"+shaped(5000), abuseOutsider); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown token while the known one is limited: status %d, want 404", resp.StatusCode)
	}
}

// M1. A value that does not have the form of a token is refused before the lookup: it gets the
// unknown token's 404 even when a stored hash matches it.
func TestWebhookTokenFormCheckedBeforeLookup(t *testing.T) {
	e, _ := abuseEnv(t)
	for _, odd := range []string{"not-token-shaped", strings.Repeat("z", 44), strings.Repeat("z", 42) + "."} {
		sum := sha256.Sum256([]byte(odd))
		if _, err := e.srv.db.ExecContext(context.Background(), `UPDATE app_git SET webhook_token_hash = ? WHERE project = 'shop'`, sum[:]); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := e.srv.gitStore.WebhookLookup(odd); !ok {
			t.Fatal("setup: the planted hash does not resolve")
		}
		for _, p := range []string{"/webhook/", "/webhook/pr/"} {
			if resp := edgeReq(t, e, "POST", p+odd, abuseOutsider); resp.StatusCode != http.StatusNotFound {
				t.Errorf("POST %s%s: status %d, want 404 without a lookup", p, odd, resp.StatusCode)
			}
		}
	}
	if keys := limiterKeys(e.srv.webhookRL); len(keys) != 0 {
		t.Errorf("%d per-token limiter keys", len(keys))
	}
}

// M1. The push webhook and the PR webhook of one token have separate budgets.
func TestWebhookKindsHaveSeparateBudgets(t *testing.T) {
	e, token, secret := abuseEnvSigned(t)
	holdGitGate(t, e)
	for i := 0; i < 30; i++ {
		signedPush(t, e, token, secret, abuseOutsider, fmt.Sprintf("n-%d", i))
	}
	if resp := signedPush(t, e, token, secret, abuseOutsider, "n-over"); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("push webhook over its budget: status %d, want 429", resp.StatusCode)
	}
	// Previews are off, so the PR webhook's own answer for a known token is 404.
	if resp := edgeReq(t, e, "POST", "/webhook/pr/"+token, abuseOutsider); resp.StatusCode != http.StatusNotFound {
		t.Errorf("PR webhook while the push webhook is limited: status %d, want its own 404", resp.StatusCode)
	}
	for _, k := range limiterKeys(e.srv.webhookRL) {
		if len(k) != 3+64 {
			t.Errorf("limiter key of %d bytes", len(k))
		}
	}
}

func TestLimiterKey(t *testing.T) {
	key := func(s string) string { return limiterKey(netip.MustParseAddr(s)) }
	if key("2001:db8:1:2::1") != key("2001:db8:1:2:ffff:ffff:ffff:ffff") {
		t.Error("two addresses of one IPv6 /64 have different keys")
	}
	if key("2001:db8:1:2::1") == key("2001:db8:1:3::1") {
		t.Error("two IPv6 /64s share a key")
	}
	if key("198.51.100.1") == key("198.51.100.2") {
		t.Error("two IPv4 addresses share a key")
	}
	if key("::ffff:198.51.100.1") != key("198.51.100.1") {
		t.Error("an IPv4-mapped address has another key than the IPv4 address")
	}
	if got := key("2001:db8:1:2::1"); got != "2001:db8:1:2::/64" {
		t.Errorf("IPv6 key = %q", got)
	}
}

// M2. Webhook callers outside ip_allowlist are counted in their own table. Filling it — one key
// per IPv4 address or IPv6 /48 — leaves the operators' table empty, so an allowlisted address is
// served.
func TestOutsidersCannotFillOperatorsLimiter(t *testing.T) {
	e, _ := abuseEnv(t)
	// A made-up token: the handler answers 404, so a 429 can only be the general limiter's.
	token := strings.Repeat("a", 43)
	const room = 40
	e.srv.limiter.max, e.srv.outsideLimiter.max = room, room

	refused := 0
	for i := 0; i < 3*room; i++ {
		client := fmt.Sprintf("2001:db8:%x::1", i+1)
		if i%2 == 1 {
			client = fmt.Sprintf("198.51.100.%d", i+1)
		}
		switch resp := edgeReq(t, e, "POST", "/webhook/"+token, client); resp.StatusCode {
		case http.StatusTooManyRequests:
			refused++
		case http.StatusNotFound:
		default:
			t.Fatalf("outsider webhook call: status %d", resp.StatusCode)
		}
	}
	if refused != 2*room {
		t.Errorf("%d outsider addresses against a table of %d: %d refused, want %d", 3*room, room, refused, 2*room)
	}
	if n := len(limiterKeys(e.srv.outsideLimiter)); n != room {
		t.Errorf("the outsiders' table holds %d keys, want it full at %d", n, room)
	}
	if keys := limiterKeys(e.srv.limiter); len(keys) != 0 {
		t.Fatalf("outsiders made %d keys in the operators' table", len(keys))
	}
	// The allowlisted operator is a new key, and is served: pages and a webhook call alike.
	if resp := edgeReq(t, e, "GET", "/login", abuseAllowed); resp.StatusCode != http.StatusOK {
		t.Errorf("allowlisted GET /login with the outsiders' table full: status %d, want 200", resp.StatusCode)
	}
	if resp := edgeReq(t, e, "POST", "/webhook/"+token, "203.0.113.9"); resp.StatusCode == http.StatusTooManyRequests {
		t.Error("an allowlisted webhook caller was refused because the outsiders' table is full")
	}
	if keys := limiterKeys(e.srv.limiter); len(keys) != 2 {
		t.Errorf("the operators' table holds %d keys, want the two allowlisted addresses", len(keys))
	}
}

// M2. Addresses of one IPv6 /64 (and of one /48: outsideLimiterKey) share one budget and one table
// entry, and a full table does not hand a limited sender a new budget.
func TestOutsideLimiterPerSlash64AndNoReset(t *testing.T) {
	e, _ := abuseEnv(t)
	// A made-up token: the handler answers 404, so a 429 can only be the general limiter's.
	token := strings.Repeat("a", 43)
	e.srv.outsideLimiter.limit = 10
	e.srv.outsideLimiter.max = 5
	for i := 0; i < 10; i++ {
		if resp := edgeReq(t, e, "POST", "/webhook/"+token, fmt.Sprintf("2001:db8:9:9::%x", i+1)); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("call %d from the /64: status %d", i+1, resp.StatusCode)
		}
	}
	if resp := edgeReq(t, e, "POST", "/webhook/"+token, "2001:db8:9:9:abcd::1"); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("an 11th call from a new address of the same /64: status %d, want 429", resp.StatusCode)
	}
	if n := len(limiterKeys(e.srv.outsideLimiter)); n != 1 {
		t.Errorf("eleven addresses of one /64 made %d table entries", n)
	}
	// The sender fills the table from other prefixes; its own entry and count stay.
	for i := 0; i < 50; i++ {
		edgeReq(t, e, "POST", "/webhook/"+token, fmt.Sprintf("2001:db9:%x::1", i))
	}
	if resp := edgeReq(t, e, "POST", "/webhook/"+token, "2001:db8:9:9::1"); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("the limited /64 after it filled the table: status %d, want 429", resp.StatusCode)
	}
}

func sessionLastSeen(t *testing.T, e *testEnv) int64 {
	t.Helper()
	var ts int64
	if err := e.srv.db.QueryRowContext(context.Background(), `SELECT last_seen_at FROM sessions`).Scan(&ts); err != nil {
		t.Fatal(err)
	}
	return ts
}

// L2. A request on a webhook path never touches the session, from any address, and no request
// from outside ip_allowlist does: a cookie that is no session is not answered with a clearing
// Set-Cookie, and a live one is not kept alive.
func TestWebhookPathNeverTouchesSession(t *testing.T) {
	e, _ := webhookEnv(t) // allowlist 127.0.0.1/32
	sess, _ := e.detLogin(t, "operator")
	old := time.Now().Add(-90 * time.Second).Unix()
	setOld := func() {
		if _, err := e.srv.db.ExecContext(context.Background(), `UPDATE sessions SET last_seen_at = ?`, old); err != nil {
			t.Fatal(err)
		}
	}
	bogus := &http.Cookie{Name: e.srv.cookieName(), Value: "no-such-session"}

	// Control: on an ordinary page both effects exist, so the checks below can see them.
	setOld()
	if resp := e.req(t, "GET", "/", secPeer, nil, []*http.Cookie{sess}, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("control GET /: status %d", resp.StatusCode)
	}
	if sessionLastSeen(t, e) == old {
		t.Fatal("control: an ordinary page did not advance last_seen")
	}
	if resp := e.req(t, "GET", "/login", secPeer, nil, []*http.Cookie{bogus}, nil); !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), "\n"), e.srv.cookieName()+"=;") {
		t.Fatal("control: an ordinary page did not clear a dead session cookie")
	}

	// A webhook path is /webhook/<token> or /webhook/pr/<token> with a value of a token's form.
	// From outside ip_allowlist nothing else is let in at all; from inside it, another path under
	// /webhook is an ordinary request of the operator's and is not exempt from the session.
	shaped := strings.Repeat("a", 43)
	for _, peer := range []string{"8.8.8.8:5000", secPeer} {
		targets := []string{"/webhook/" + shaped, "/webhook/pr/" + shaped}
		if peer != secPeer {
			targets = append(targets, "/webhook/not-a-real-token", "/webhook/pr/not-a-real-token", "/webhook", "/webhook/"+shaped+"/", "/apps/..%2Fwebhook%2F"+shaped+"/deploy")
		}
		for _, target := range targets {
			setOld()
			for _, c := range []*http.Cookie{sess, bogus} {
				resp := e.req(t, "POST", target, peer, nil, []*http.Cookie{c}, nil)
				if sc := resp.Header.Values("Set-Cookie"); len(sc) != 0 {
					t.Errorf("POST %s from %s with cookie %.8s…: answered Set-Cookie %v", target, peer, c.Value, sc)
				}
			}
			if got := sessionLastSeen(t, e); got != old {
				t.Errorf("POST %s from %s advanced the session's last_seen by %ds", target, peer, got-old)
			}
		}
	}
	// The session is still the operator's afterwards.
	if resp := e.req(t, "GET", "/", secPeer, nil, []*http.Cookie{sess}, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("the session after the webhook calls: status %d", resp.StatusCode)
	}
}

// The allowlist exemption is POST only, as at the edge: another method on a webhook path from
// outside ip_allowlist is the allowlist's 404.
func TestWebhookExemptionIsPostOnly(t *testing.T) {
	e, token := abuseEnv(t)
	for i, method := range []string{"GET", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"} {
		before := len(secAuditRows(t, e, "allowlist_deny"))
		resp := edgeReq(t, e, method, "/webhook/"+token, fmt.Sprintf("198.51.100.%d", i+1))
		if resp.StatusCode != http.StatusNotFound || len(secAuditRows(t, e, "allowlist_deny")) != before+1 {
			t.Errorf("%s /webhook/<token> from outside: status %d, want the allowlist's 404 and a deny row", method, resp.StatusCode)
		}
	}
}
