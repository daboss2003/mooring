package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/gitstore"
)

// The webhook's signing secret is shown once, on the Automation page, right after a create or a
// rotate. These tests pin where it may appear (that one render, for the session of the owner who
// rotated) and that the value shown is the one both webhooks verify with.

const whOrigin = "https://example.com"

var (
	whURLRe     = regexp.MustCompile(`<code id="webhook-url"[^>]*>([^<]*)</code>`)
	whPRURLRe   = regexp.MustCompile(`<code id="webhook-pr-url"[^>]*>([^<]*)</code>`)
	whSecretRe  = regexp.MustCompile(`<code id="webhook-secret"[^>]*>([^<]*)</code>`)
	whSnippetRe = regexp.MustCompile(`(?s)<pre class="mono" id="webhook-ci-snippet">(.*?)</pre>`)
	whHandleRe  = regexp.MustCompile(`^/apps/[a-z]+/git/automation\?wh=([A-Za-z0-9_-]{20,})$`)
)

// syncBuf is a log sink safe to read while handlers write.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// webhookEnv is a server with the owner "operator", a deployer "dep" and a viewer "vie", two
// connected apps, and the logger captured.
func webhookEnv(t *testing.T) (*testEnv, *syncBuf) {
	t.Helper()
	e := securityEnv(t, nil)
	logs := &syncBuf{}
	e.srv.log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	for _, slug := range []string{"shop", "blog"} {
		if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
			Project: slug, RepoURL: "https://github.com/o/" + slug + ".git", Ref: "refs/heads/main",
			ComposePath: "docker-compose.yml", BuildPolicy: "never",
		}); err != nil {
			t.Fatal(err)
		}
	}
	return e, logs
}

// whRotate posts the rotate form and returns the response.
func whRotate(t *testing.T, e *testEnv, project string, sess, csrf *http.Cookie) *http.Response {
	t.Helper()
	return e.req(t, "POST", "/apps/"+project+"/git/webhook-rotate", secPeer,
		map[string]string{"Origin": whOrigin}, []*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
}

// whRotateOK rotates as the given session and returns the redirect target and its handle.
func whRotateOK(t *testing.T, e *testEnv, project string, sess, csrf *http.Cookie) (location, handle string) {
	t.Helper()
	resp := whRotate(t, e, project, sess, csrf)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("rotate: status %d, want 303", resp.StatusCode)
	}
	location = resp.Header.Get("Location")
	m := whHandleRe.FindStringSubmatch(location)
	if m == nil {
		t.Fatalf("rotate redirect %q is not the automation page with an opaque handle", location)
	}
	return location, m[1]
}

type whShown struct {
	url, prURL, secret, token string
}

// whParse reads the one-time values out of a rendered Automation page; ok=false when it shows none.
func whParse(t *testing.T, body string) (whShown, bool) {
	t.Helper()
	u, p, s := whURLRe.FindStringSubmatch(body), whPRURLRe.FindStringSubmatch(body), whSecretRe.FindStringSubmatch(body)
	if u == nil && p == nil && s == nil {
		return whShown{}, false
	}
	if u == nil || p == nil || s == nil {
		t.Fatalf("the page shows only part of the one-time values: url=%v pr=%v secret=%v", u != nil, p != nil, s != nil)
	}
	out := whShown{url: html.UnescapeString(u[1]), prURL: html.UnescapeString(p[1]), secret: html.UnescapeString(s[1])}
	i := strings.LastIndex(out.url, "/webhook/")
	if i < 0 {
		t.Fatalf("webhook URL %q has no /webhook/ path", out.url)
	}
	out.token = out.url[i+len("/webhook/"):]
	if out.token == "" || out.secret == "" {
		t.Fatalf("empty one-time value: %+v", out)
	}
	if !strings.HasSuffix(out.prURL, "/webhook/pr/"+out.token) {
		t.Fatalf("PR webhook URL %q does not carry the same token", out.prURL)
	}
	return out, true
}

// whRotateAndRead rotates as the owner and returns the values the page showed.
func whRotateAndRead(t *testing.T, e *testEnv, project string) whShown {
	t.Helper()
	sess, csrf := e.detLogin(t, "operator")
	loc, _ := whRotateOK(t, e, project, sess, csrf)
	resp, body := e.get(t, loc, sess)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("automation page: status %d", resp.StatusCode)
	}
	shown, ok := whParse(t, body)
	if !ok {
		t.Fatal("the page did not show the URL and secret after a rotate")
	}
	return shown
}

// whSign computes the push webhook's signature the way the page's snippet does: lowercase hex
// HMAC-SHA256 of "<timestamp>.<nonce>" under the secret's text.
func whSign(secret, ts, nonce string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "." + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// whAllEventText returns every audit row as text, all columns.
func whAllEventText(t *testing.T, e *testEnv) string {
	t.Helper()
	rows, err := e.srv.db.QueryContext(context.Background(), `SELECT * FROM events`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for _, v := range vals {
			switch x := v.(type) {
			case []byte:
				sb.Write(x)
			case string:
				sb.WriteString(x)
			}
			sb.WriteByte('\n')
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return sb.String()
}

func TestWebhookSecretShownOnceAndNowhereElse(t *testing.T) {
	e, logs := webhookEnv(t)
	sess, csrf := e.detLogin(t, "operator")

	rot := whRotate(t, e, "shop", sess, csrf)
	if rot.StatusCode != http.StatusSeeOther {
		t.Fatalf("rotate: status %d, want 303", rot.StatusCode)
	}
	loc := rot.Header.Get("Location")
	if whHandleRe.FindStringSubmatch(loc) == nil {
		t.Fatalf("rotate redirect %q is not the automation page with an opaque handle", loc)
	}
	rotBody := readBody(rot)

	page, body := e.get(t, loc, sess)
	if page.StatusCode != http.StatusOK {
		t.Fatalf("automation page: status %d", page.StatusCode)
	}
	if cc := page.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control on the page showing the secret = %q, want no-store", cc)
	}
	shown, ok := whParse(t, body)
	if !ok {
		t.Fatal("the page did not show the URL and secret after a rotate")
	}
	if !strings.Contains(body, "shown once") || !strings.Contains(body, "Rotating again replaces both") {
		t.Error("the page does not say the values are shown once and that a rotate replaces both")
	}

	// The value shown is the stored one.
	project, stored, found := e.srv.gitStore.WebhookLookup(shown.token)
	if !found || project != "shop" {
		t.Fatalf("the token on the page does not resolve to the app: found=%v project=%q", found, project)
	}
	if string(stored) != shown.secret {
		t.Fatal("the secret on the page is not the one the webhook verifies with")
	}

	// Neither value left the server anywhere but that one page body.
	for name, hay := range map[string]string{
		"redirect Location": loc,
		"redirect body":     rotBody,
		"redirect cookies":  strings.Join(rot.Header.Values("Set-Cookie"), "\n"),
		"page cookies":      strings.Join(page.Header.Values("Set-Cookie"), "\n"),
		"page headers":      headerText(page.Header),
		"redirect headers":  headerText(rot.Header),
		"log":               logs.String(),
		"audit events":      whAllEventText(t, e),
	} {
		if strings.Contains(hay, shown.secret) {
			t.Errorf("the signing secret appears in the %s", name)
		}
		if strings.Contains(hay, shown.token) {
			t.Errorf("the URL token appears in the %s", name)
		}
	}
	if !strings.Contains(whAllEventText(t, e), "git_webhook_rotate") {
		t.Error("the rotate was not audited")
	}

	// A reload of the same URL, and the plain page, show neither.
	for _, path := range []string{loc, "/apps/shop/git/automation"} {
		_, again := e.get(t, path, sess)
		if _, ok := whParse(t, again); ok {
			t.Errorf("%s shows the one-time values again", path)
		}
		if strings.Contains(again, shown.secret) || strings.Contains(again, shown.token) {
			t.Errorf("%s contains the secret or the token on a later render", path)
		}
		if !strings.Contains(again, "Rotate to get a new URL and secret") {
			t.Errorf("%s does not say how to get a new URL and secret", path)
		}
	}
}

func headerText(h http.Header) string {
	var sb strings.Builder
	for k, vs := range h {
		sb.WriteString(k + ": " + strings.Join(vs, ",") + "\n")
	}
	return sb.String()
}

func TestWebhookPageStates(t *testing.T) {
	e, _ := webhookEnv(t)
	sess, csrf := e.detLogin(t, "operator")

	// No webhook yet.
	_, none := e.get(t, "/apps/shop/git/automation", sess)
	if !strings.Contains(none, "Webhook is <strong>not configured</strong>") || !strings.Contains(none, ">Create webhook</button>") {
		t.Error("the page for an app without a webhook does not offer to create one")
	}
	if _, ok := whParse(t, none); ok {
		t.Error("an app without a webhook shows one-time values")
	}
	// The how-to is static text in every state.
	if whSnippetRe.FindStringSubmatch(none) == nil {
		t.Error("the CI how-to is missing")
	}

	// Just rotated.
	loc, _ := whRotateOK(t, e, "shop", sess, csrf)
	_, rotated := e.get(t, loc, sess)
	if _, ok := whParse(t, rotated); !ok {
		t.Fatal("the page after a create shows no URL and secret")
	}
	if strings.Contains(rotated, "Webhook is <strong>") {
		t.Error("the just-rotated page also renders the status sentence")
	}

	// Exists, not shown.
	_, exists := e.get(t, "/apps/shop/git/automation", sess)
	if !strings.Contains(exists, "Webhook is <strong>configured</strong>") || !strings.Contains(exists, ">Rotate webhook</button>") {
		t.Error("the page for an app with a webhook does not say so or offer a rotate")
	}
	if !strings.Contains(exists, "Rotate to get a new URL and secret") {
		t.Error("the page does not say a rotate gives a new URL and secret")
	}
}

func TestWebhookHandleSingleUse(t *testing.T) {
	e, _ := webhookEnv(t)
	sess, csrf := e.detLogin(t, "operator")
	loc, _ := whRotateOK(t, e, "shop", sess, csrf)
	if _, body := e.get(t, loc, sess); func() bool { _, ok := whParse(t, body); return !ok }() {
		t.Fatal("first render shows nothing")
	}
	for i := 0; i < 3; i++ {
		_, body := e.get(t, loc, sess)
		if _, ok := whParse(t, body); ok {
			t.Fatalf("render %d of the same handle shows the values again", i+2)
		}
	}
}

func TestWebhookHandleBoundToProject(t *testing.T) {
	e, _ := webhookEnv(t)
	sess, csrf := e.detLogin(t, "operator")
	_, handle := whRotateOK(t, e, "shop", sess, csrf)
	secret := whPeekFlash(t, e, handle)

	_, other := e.get(t, "/apps/blog/git/automation?wh="+handle, sess)
	if _, ok := whParse(t, other); ok {
		t.Error("app B's page shows values for app A's handle")
	}
	if strings.Contains(other, secret) {
		t.Error("app B's page contains app A's signing secret")
	}
	// The mismatch consumed it.
	_, own := e.get(t, "/apps/shop/git/automation?wh="+handle, sess)
	if _, ok := whParse(t, own); ok {
		t.Error("the handle survived a use on another app")
	}
}

// whPeekFlash returns the secret a pending handle holds, without consuming it.
func whPeekFlash(t *testing.T, e *testEnv, handle string) string {
	t.Helper()
	f := e.srv.webhookFlash
	f.mu.Lock()
	defer f.mu.Unlock()
	ent, ok := f.m[handle]
	if !ok || ent.secret == "" {
		t.Fatalf("no pending flash with a secret for handle (ok=%v)", ok)
	}
	return ent.secret
}

func TestWebhookHandleBoundToSession(t *testing.T) {
	// Another signed-in user, of any role, presenting the owner's handle gets nothing — and so
	// does a second session of the same owner.
	for _, user := range []string{"vie", "dep", "operator"} {
		t.Run(user, func(t *testing.T) {
			e, _ := webhookEnv(t)
			ownerSess, ownerCSRF := e.detLogin(t, "operator")
			loc, handle := whRotateOK(t, e, "shop", ownerSess, ownerCSRF)
			secret := whPeekFlash(t, e, handle)

			otherSess, _ := e.detLogin(t, user)
			resp, body := e.get(t, loc, otherSess)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if _, ok := whParse(t, body); ok {
				t.Errorf("%s's session read the owner's one-time values", user)
			}
			if strings.Contains(body, secret) {
				t.Errorf("%s's page contains the signing secret", user)
			}
			// The attempt consumed the handle: the secret is gone, not left for a retry.
			_, own := e.get(t, loc, ownerSess)
			if _, ok := whParse(t, own); ok {
				t.Error("the handle survived another session's attempt")
			}
		})
	}
}

func TestWebhookSecretNeverRenderedToNonOwnerRole(t *testing.T) {
	// Even a flash bound to the non-owner's OWN session is not rendered: the page shows the
	// secret only to a role that may rotate.
	for _, user := range []string{"vie", "dep"} {
		t.Run(user, func(t *testing.T) {
			e, _ := webhookEnv(t)
			sess, csrf := e.detLogin(t, user)

			if resp := whRotate(t, e, "shop", sess, csrf); resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s rotate: status %d, want 403", user, resp.StatusCode)
			}
			if cfg, _, _ := e.srv.gitStore.Get(context.Background(), "shop"); cfg.HasWebhook {
				t.Fatalf("%s created a webhook", user)
			}

			r := httptest.NewRequest("GET", "/", nil)
			r.AddCookie(sess)
			owner := e.srv.flashOwner(r)
			if owner == "" {
				t.Fatal("no session binding for a signed-in request")
			}
			handle := e.srv.webhookFlash.put("shop", owner, "planted-url-token", "planted-signing-value")
			_, body := e.get(t, "/apps/shop/git/automation?wh="+handle, sess)
			if _, ok := whParse(t, body); ok {
				t.Errorf("%s was shown the one-time section", user)
			}
			if strings.Contains(body, "planted-signing-value") || strings.Contains(body, "planted-url-token") {
				t.Errorf("%s's page contains the planted values", user)
			}
		})
	}
}

func TestWebhookHandleOnOtherGitPagesShowsNothing(t *testing.T) {
	e, _ := webhookEnv(t)
	sess, csrf := e.detLogin(t, "operator")
	_, handle := whRotateOK(t, e, "shop", sess, csrf)
	secret := whPeekFlash(t, e, handle)
	for _, p := range []string{"/apps/shop/git", "/apps/shop/git/connection", "/apps/shop/git/history"} {
		_, body := e.get(t, p+"?wh="+handle, sess)
		if strings.Contains(body, secret) {
			t.Errorf("%s contains the signing secret", p)
		}
	}
}

func TestWebhookFlashExpiresOnPage(t *testing.T) {
	e, _ := webhookEnv(t)
	e.srv.webhookFlash = newTokenFlash(20 * time.Millisecond)
	sess, csrf := e.detLogin(t, "operator")
	loc, handle := whRotateOK(t, e, "shop", sess, csrf)
	secret := whPeekFlash(t, e, handle)
	time.Sleep(50 * time.Millisecond)
	_, body := e.get(t, loc, sess)
	if _, ok := whParse(t, body); ok {
		t.Error("an expired handle still shows the values")
	}
	if strings.Contains(body, secret) {
		t.Error("an expired handle's page contains the secret")
	}
}

func TestWebhookFlashLifetimeIsShort(t *testing.T) {
	e, _ := webhookEnv(t)
	if ttl := e.srv.webhookFlash.ttl; ttl <= 0 || ttl > 5*time.Minute {
		t.Errorf("webhook flash lifetime = %v, want a few minutes at most", ttl)
	}
}

// End to end for the push webhook: rotate, read the secret from the page, sign the way the page
// says, and the handler accepts; a wrong secret answers 401.
func TestWebhookPageSecretSignsPushWebhook(t *testing.T) {
	e, _ := webhookEnv(t)
	shown := whRotateAndRead(t, e, "shop")

	// Hold single-flight so the valid call queues instead of starting a live fetch.
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("could not pre-acquire single-flight")
	}
	defer e.srv.gitDeploy.Release()

	const ciPeer = "8.8.8.8:5000"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	call := func(secret, nonce string) int {
		hdr := map[string]string{"X-Mooring-Timestamp": ts, "X-Mooring-Nonce": nonce, "X-Mooring-Signature": whSign(secret, ts, nonce)}
		return e.req(t, "POST", "/webhook/"+shown.token, ciPeer, hdr, nil, nil).StatusCode
	}
	if got := call("not-the-signing-value", "n-wrong"); got != http.StatusUnauthorized {
		t.Errorf("wrong secret: status %d, want 401", got)
	}
	if got := call(shown.token, "n-token"); got != http.StatusUnauthorized {
		t.Errorf("the URL token used as the secret: status %d, want 401", got)
	}
	if got := call(shown.secret, "n-right"); got != http.StatusAccepted {
		t.Errorf("signed with the secret from the page: status %d, want 202", got)
	}
	if got := call(shown.secret, "n-right"); got != http.StatusConflict {
		t.Errorf("replay: status %d, want 409", got)
	}

	// A rotate replaces both: the old URL is gone and the old secret no longer signs the new one.
	next := whRotateAndRead(t, e, "shop")
	if next.token == shown.token || next.secret == shown.secret {
		t.Fatal("a rotate did not replace both values")
	}
	if got := call(shown.secret, "n-old"); got != http.StatusNotFound {
		t.Errorf("old URL after a rotate: status %d, want 404", got)
	}
	hdr := map[string]string{"X-Mooring-Timestamp": ts, "X-Mooring-Nonce": "n-cross", "X-Mooring-Signature": whSign(shown.secret, ts, "n-cross")}
	if got := e.req(t, "POST", "/webhook/"+next.token, ciPeer, hdr, nil, nil).StatusCode; got != http.StatusUnauthorized {
		t.Errorf("old secret on the new URL: status %d, want 401", got)
	}
}

// End to end for the PR webhook: the secret from the page, used as GitHub uses a webhook secret
// (X-Hub-Signature-256: sha256=<hex HMAC-SHA256 of the raw body>), is accepted; a wrong one is 401.
func TestWebhookPageSecretSignsPRWebhook(t *testing.T) {
	e, _ := webhookEnv(t)
	shown := whRotateAndRead(t, e, "shop")
	if err := e.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	i := strings.Index(shown.prURL, "/webhook/pr/")
	path := shown.prURL[i:]
	body := `{"zen":"Keep it logically awesome.","hook_id":1}`
	call := func(secret, event string) int {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(body))
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.RemoteAddr = "8.8.8.8:5000"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-GitHub-Event", event)
		r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
		rec := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(rec, r)
		return rec.Code
	}
	if got := call("not-the-signing-value", "ping"); got != http.StatusUnauthorized {
		t.Errorf("wrong secret: status %d, want 401", got)
	}
	if got := call(shown.token, "ping"); got != http.StatusUnauthorized {
		t.Errorf("the URL token used as the secret: status %d, want 401", got)
	}
	// GitHub's ping after the webhook is added: signature accepted, nothing to do.
	if got := call(shown.secret, "ping"); got != http.StatusNoContent {
		t.Errorf("ping signed with the secret from the page: status %d, want 204", got)
	}
}

// whSnippetSignLines returns the lines of a shell snippet that compute ts, nonce and sig (all
// lines before the curl call).
func whSnippetSignLines(t *testing.T, snippet string) string {
	t.Helper()
	i := strings.Index(snippet, "curl ")
	if i < 0 {
		t.Fatalf("snippet has no curl call:\n%s", snippet)
	}
	var out []string
	for _, l := range strings.Split(snippet[:i], "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	if len(out) != 3 {
		t.Fatalf("want 3 signing lines before curl, got %d:\n%s", len(out), snippet)
	}
	return strings.Join(out, "\n")
}

func whPageSnippet(t *testing.T) string {
	t.Helper()
	e, _ := webhookEnv(t)
	sess, _ := e.detLogin(t, "operator")
	_, body := e.get(t, "/apps/shop/git/automation", sess)
	m := whSnippetRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("the page has no CI snippet")
	}
	return html.UnescapeString(m[1])
}

// The page's shell snippet, run as written, produces a signature verifyWebhookSig accepts under
// the same secret — and one it rejects under another.
func TestWebhookPageSnippetSignatureVerifies(t *testing.T) {
	snippet := whPageSnippet(t)
	for _, h := range []string{"X-Mooring-Timestamp: $ts", "X-Mooring-Nonce: $nonce", "X-Mooring-Signature: $sig"} {
		if !strings.Contains(snippet, h) {
			t.Errorf("snippet does not send %q", h)
		}
	}
	// The URL is read from a CI secret: the token in it is a credential, so the snippet carries
	// neither a host nor a token to paste over.
	if !strings.Contains(snippet, `curl -sS -X POST "$MOORING_WEBHOOK_URL" \`) {
		t.Errorf("snippet does not post to \"$MOORING_WEBHOOK_URL\":\n%s", snippet)
	}
	if strings.Contains(snippet, "<token>") || strings.Contains(snippet, "https://") {
		t.Errorf("snippet still carries a URL to edit:\n%s", snippet)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	script := whSnippetSignLines(t, snippet) + "\nprintf '%s %s %s' \"$ts\" \"$nonce\" \"$sig\"\n"
	// Secrets are base64url text: cover one that starts with '-' and one with '_'.
	for _, secret := range []string{"fixture-signing-value-0001", "-leading-dash_fixture-0002", "_under-score-fixture-0003"} {
		cmd := exec.Command(sh, "-c", script)
		cmd.Env = append(os.Environ(), "MOORING_WEBHOOK_SECRET="+secret)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("snippet failed for %q: %v", secret, err)
		}
		f := strings.Fields(string(out))
		if len(f) != 3 {
			t.Fatalf("snippet output %q, want ts nonce sig", out)
		}
		ts, nonce, sig := f[0], f[1], f[2]
		if sig != whSign(secret, ts, nonce) {
			t.Errorf("snippet signature for %q differs from hex(HMAC-SHA256(secret, ts.nonce))", secret)
		}
		if !verifyWebhookSig([]byte(secret), ts, nonce, sig) {
			t.Errorf("verifyWebhookSig rejects the snippet's signature for %q", secret)
		}
		if verifyWebhookSig([]byte(secret+"x"), ts, nonce, sig) {
			t.Error("verifyWebhookSig accepts the snippet's signature under another secret")
		}
	}
}

// docs/gitops.md carries the same signing lines as the page.
func TestWebhookDocsSnippetMatchesPage(t *testing.T) {
	raw, err := os.ReadFile("../../docs/gitops.md")
	if err != nil {
		t.Skipf("docs not readable: %v", err)
	}
	doc := string(raw)
	i := strings.Index(doc, "ts=$(date +%s)")
	if i < 0 {
		t.Fatal("docs/gitops.md has no webhook signing snippet")
	}
	end := strings.Index(doc[i:], "```")
	if end < 0 {
		t.Fatal("docs snippet is not in a fenced block")
	}
	if got, want := whSnippetSignLines(t, doc[i:i+end]), whSnippetSignLines(t, whPageSnippet(t)); got != want {
		t.Errorf("docs signing lines differ from the page's:\n docs: %s\n page: %s", got, want)
	}
	// The whole step is the page's snippet, line for line (the docs indent it inside a list).
	var docLines []string
	for _, l := range strings.Split(strings.TrimSpace(doc[i:i+end]), "\n") {
		docLines = append(docLines, strings.TrimSpace(l))
	}
	var pageLines []string
	for _, l := range strings.Split(strings.TrimSpace(whPageSnippet(t)), "\n") {
		pageLines = append(pageLines, strings.TrimSpace(l))
	}
	if strings.Join(docLines, "\n") != strings.Join(pageLines, "\n") {
		t.Errorf("docs CI step differs from the page's:\n docs:\n%s\n page:\n%s", strings.Join(docLines, "\n"), strings.Join(pageLines, "\n"))
	}
	for _, want := range []string{"`MOORING_WEBHOOK_SECRET`", "`MOORING_WEBHOOK_URL`"} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/gitops.md does not name the CI secret %s", want)
		}
	}
	if strings.Contains(doc, "<!-- verify: the Automation page shows the webhook path once") {
		t.Error("docs/gitops.md still carries the signing-secret marker comment")
	}
}

// The two sentences about previews say what the code does: only non-secret env is copied, and a
// fixed-hostname route is rewritten to the preview's own subdomain.
func TestAutomationPagePreviewSentences(t *testing.T) {
	e, _ := webhookEnv(t)
	if err := e.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	sess, _ := e.detLogin(t, "operator")
	_, body := e.get(t, "/apps/shop/git/automation", sess)
	for _, falseText := range []string{"inherits this app's env &amp; secrets", "can't have previews", "can&#39;t have previews"} {
		if strings.Contains(body, falseText) {
			t.Errorf("the page still says %q", falseText)
		}
	}
	// With previews on, the GitHub how-to is shown too.
	for _, want := range []string{
		"env values that are not secrets", "served at the preview's own subdomain",
		"/webhook/pr/<token>", "application/json", "X-Hub-Signature-256", "Pull requests only",
	} {
		if !strings.Contains(html.UnescapeString(body), want) {
			t.Errorf("the page does not say %q", want)
		}
	}
}

// automationPages returns the Automation page of "shop" for the owner in its three webhook
// states — none, just created, exists — with previews on (so the GitHub how-to renders).
func automationPages(t *testing.T, e *testEnv) (none, created, exists string) {
	t.Helper()
	if err := e.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	sess, csrf := e.detLogin(t, "operator")
	_, none = e.get(t, "/apps/shop/git/automation", sess)
	loc, _ := whRotateOK(t, e, "shop", sess, csrf)
	_, created = e.get(t, loc, sess)
	_, exists = e.get(t, "/apps/shop/git/automation", sess)
	return none, created, exists
}

// A long line in a <pre> made the whole page scroll sideways on a phone: every command block is
// in a .table-scroll box of its own, and the one-time values are in the box that wraps anywhere.
func TestAutomationPageLongLinesStayInTheirBoxes(t *testing.T) {
	e, _ := webhookEnv(t)
	none, created, exists := automationPages(t, e)
	for name, body := range map[string]string{"no webhook": none, "just created": created, "webhook exists": exists} {
		pres := strings.Count(body, `<pre class="mono"`)
		if pres != 2 {
			t.Errorf("%s: %d command blocks, want the CI snippet and the GitHub settings", name, pres)
		}
		if got := strings.Count(body, `<div class="table-scroll"><pre class="mono"`); got != pres {
			t.Errorf("%s: %d of %d command blocks are in .table-scroll", name, got, pres)
		}
		if got := strings.Count(body, `</pre></div>`); got != pres {
			t.Errorf("%s: %d of %d command blocks close their .table-scroll", name, got, pres)
		}
	}
	// Each one-time value: its label on a line of its own, the value alone in a wrapping box.
	for _, c := range []struct{ label, id string }{
		{"Webhook URL", "webhook-url"}, {"PR preview URL (GitHub)", "webhook-pr-url"}, {"Signing secret", "webhook-secret"},
	} {
		want := `<p class="mb1">` + c.label + "</p>\n    " + `<pre class="stream"><code id="` + c.id + `" class="mono">`
		if !strings.Contains(created, want) {
			t.Errorf("the just-created page does not show %q as a label above its own box", c.label)
		}
		if strings.Contains(created, c.label+": <code") {
			t.Errorf("%q shares a line with its value", c.label)
		}
	}
	if got := strings.Count(created, `</code></pre>`); got != 3 {
		t.Errorf("%d one-time value boxes, want 3", got)
	}
}

const whNoHostNotice = `<div class="notice notice-warn" role="status">The dashboard has no hostname of its own, so CI and GitHub can't reach the webhook. Set <code>admin.hostname</code> in <code>/etc/mooring/config.yaml</code>; the webhook URL then works as it is, without rotating.</div>`

// The webhook URLs are shown under the configured dashboard hostname only. Without one (the
// dashboard is reached through the SSH tunnel) the page shows a placeholder host and says why —
// before the create too — and never the address the request came in on.
func TestAutomationPageWebhookHost(t *testing.T) {
	t.Run("no dashboard hostname", func(t *testing.T) {
		e, _ := webhookEnv(t)
		none, created, exists := automationPages(t, e)
		shown, ok := whParse(t, created)
		if !ok {
			t.Fatal("no one-time values")
		}
		if want := "https://<dashboard hostname>/webhook/" + shown.token; shown.url != want {
			t.Errorf("webhook URL = %q, want the placeholder host", shown.url)
		}
		if want := "https://<dashboard hostname>/webhook/pr/" + shown.token; shown.prURL != want {
			t.Errorf("PR URL = %q, want the placeholder host", shown.prURL)
		}
		for name, body := range map[string]string{"no webhook": none, "just created": created, "webhook exists": exists} {
			if strings.Count(body, whNoHostNotice) != 1 {
				t.Errorf("%s: the page shows the no-hostname notice %d times, want once", name, strings.Count(body, whNoHostNotice))
			}
			for _, bad := range []string{"127.0.0.1", "http://example.com", "https://example.com/webhook", "http://&lt;"} {
				if strings.Contains(body, bad) {
					t.Errorf("%s: the page contains %q", name, bad)
				}
			}
		}
		// Before a create or a rotate, the notice is above the button.
		for name, body := range map[string]string{"no webhook": none, "webhook exists": exists} {
			n, b := strings.Index(body, whNoHostNotice), strings.Index(body, "/git/webhook-rotate")
			if n < 0 || b < 0 || n > b || strings.Contains(body[n+len(whNoHostNotice):b], "<p") {
				t.Errorf("%s: the notice is not directly above the webhook button", name)
			}
		}
		// Just created: above the URLs.
		if n, u := strings.Index(created, whNoHostNotice), strings.Index(created, `id="webhook-url"`); n < 0 || n > u {
			t.Error("just created: the notice is not above the URLs")
		}
	})
	t.Run("dashboard hostname set", func(t *testing.T) {
		e, _ := webhookEnv(t)
		e.srv.cfg.Admin.Hostname = "admin.example.test"
		if err := e.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", true); err != nil {
			t.Fatal(err)
		}
		sess, csrf := e.detLogin(t, "operator")
		_, handle := whRotateOK(t, e, "shop", sess, csrf)
		// The request names another host: the page must not echo it.
		r := httptest.NewRequest("GET", "/apps/shop/git/automation?wh="+handle, nil)
		r.Host = "attacker.example.net"
		r.RemoteAddr = secPeer
		r.AddCookie(sess)
		rec := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(rec, r)
		body := rec.Body.String()
		shown, ok := whParse(t, body)
		if !ok {
			t.Fatalf("no one-time values (status %d)", rec.Code)
		}
		if shown.url != "https://admin.example.test/webhook/"+shown.token || shown.prURL != "https://admin.example.test/webhook/pr/"+shown.token {
			t.Errorf("URLs = %q, %q; want them under the configured hostname", shown.url, shown.prURL)
		}
		if strings.Contains(body, "attacker.example.net") {
			t.Error("the page echoes the request's Host")
		}
		if strings.Contains(body, "no hostname of its own") || strings.Contains(body, "&lt;dashboard hostname&gt;") {
			t.Error("the page shows the no-hostname notice or placeholder although the dashboard has a hostname")
		}
		if !strings.Contains(body, "Payload URL:  https://admin.example.test/webhook/pr/&lt;token&gt;") {
			t.Error("the GitHub settings do not name the dashboard hostname")
		}
	})
}

// A rotate cancels the URL and secret in use, so its form asks first; a first create does not.
func TestAutomationPageRotateAsksFirst(t *testing.T) {
	e, _ := webhookEnv(t)
	none, created, exists := automationPages(t, e)
	const confirm = `/git/webhook-rotate" class="inline" data-confirm="Rotate the webhook? The current URL and signing secret stop working at once, in CI and in GitHub.">`
	if strings.Contains(none, "Rotate the webhook?") || !strings.Contains(none, `/git/webhook-rotate" class="inline">`) {
		t.Error("the Create webhook form should not ask for confirmation")
	}
	for name, body := range map[string]string{"just created": created, "webhook exists": exists} {
		if !strings.Contains(body, confirm) {
			t.Errorf("%s: the Rotate webhook form has no data-confirm", name)
		}
	}
}

// The how-to leads with what to do, then the snippet, then the details in small muted text.
func TestAutomationPageHowToOrder(t *testing.T) {
	e, _ := webhookEnv(t)
	none, _, _ := automationPages(t, e)
	idx := func(sub string) int {
		i := strings.Index(none, sub)
		if i < 0 {
			t.Fatalf("the page lacks %q", sub)
		}
		return i
	}
	lead := idx("<p>Add this step to your CI job after a push. First save the signing secret as a CI secret named <code>MOORING_WEBHOOK_SECRET</code>.")
	second := idx("Save the webhook URL as a second CI secret named <code>MOORING_WEBHOOK_URL</code>: the token in it is a credential too.")
	snippet := idx(`id="webhook-ci-snippet"`)
	details := idx(`<p class="muted small">Each call carries three headers; the body is ignored. The signature is the lowercase hex HMAC-SHA256`)
	answer := idx(`<p class="muted small">A valid call answers <code>202</code>`)
	if !(lead < second && second < snippet && snippet < details && details < answer) {
		t.Errorf("order: lead %d, second secret %d, snippet %d, signature details %d, answer %d", lead, second, snippet, details, answer)
	}
}

// A viewer or a deployer cannot rotate the webhook or switch previews (both answer 403), so the
// page shows them no such button.
func TestAutomationPageOwnerFormsHiddenFromOtherRoles(t *testing.T) {
	e, _ := webhookEnv(t)
	for _, on := range []bool{false, true} {
		if err := e.srv.gitStore.SetPreviewEnabled(context.Background(), "shop", on); err != nil {
			t.Fatal(err)
		}
		state := "disabled"
		if on {
			state = "enabled"
		}
		for _, user := range []string{"vie", "dep"} {
			sess, _ := e.detLogin(t, user)
			resp, body := e.get(t, "/apps/shop/git/automation", sess)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d", user, resp.StatusCode)
			}
			for _, bad := range []string{"/git/webhook-rotate", `/apps/shop/preview"`, "<button type=\"submit\">Create webhook", "Rotate webhook</button>", "previews</button>", "no hostname of its own", "Rotate to get a new URL"} {
				if strings.Contains(body, bad) {
					t.Errorf("%s (previews %s) is shown %q", user, state, bad)
				}
			}
			for _, want := range []string{
				`<p class="muted">An owner can create or rotate the webhook.</p>`,
				`<p class="muted">Currently <strong>` + state + `</strong>. An owner can turn previews on or off.</p>`,
				`id="webhook-ci-snippet"`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("%s (previews %s): the page lacks %q", user, state, want)
				}
			}
		}
		sess, _ := e.detLogin(t, "operator")
		_, body := e.get(t, "/apps/shop/git/automation", sess)
		for _, want := range []string{"/git/webhook-rotate", `/apps/shop/preview"`, ">Create webhook</button>", "previews</button>", "Currently <strong>" + state + "</strong>."} {
			if !strings.Contains(body, want) {
				t.Errorf("owner (previews %s): the page lacks %q", state, want)
			}
		}
		if strings.Contains(body, "An owner can") {
			t.Errorf("owner (previews %s) is told to ask an owner", state)
		}
	}
}
