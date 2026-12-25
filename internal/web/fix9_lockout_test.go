package web

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/retention"
	"github.com/daboss2003/mooring/internal/session"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// The sign-in lockout refuses an attempt past its threshold without checking it, answers a sign-in or re-auth whose
// 2FA code's use can't be recorded as unavailable (not counted), and its records are removed by the retention pass
// once their window and lock have ended.

const (
	fix9LLocked     = "Too many attempts. Try again later."
	fix9LDeleteBusy = "too many attempts — try again later"
	fix9LRaw2FA     = "fix9 2fa write refused"
	fix9L2FALog     = "the 2FA code's use could not be recorded"
	fix9LCSRF       = "fix9-csrf-token"
)

// recordAttempt counts one attempt toward both counters as sign-in and re-auth do (recordAttemptOver), without its
// report of the threshold. The fix8 tests seed the lockout with it.
func (s *Server) recordAttempt(ctx context.Context, peer, user string) error {
	_, _, err := s.recordAttemptOver(ctx, peer, user)
	return err
}

// countAttempt counts one attempt toward the counter (scope, key) (countAttemptIn), without the count it made.
func (s *Server) countAttempt(ctx context.Context, scope, key string, window time.Duration) error {
	_, _, err := s.countAttemptIn(ctx, scope, key, window, 0)
	return err
}

// fix9LSeed sets the counter (scope, key) to failures within its window (begun a minute ago), not locked.
func fix9LSeed(t *testing.T, e *testEnv, scope, key string, failures int) {
	t.Helper()
	if _, err := e.srv.db.Exec(`INSERT INTO login_attempts(scope, key, failures, first_failure, locked_until) VALUES(?, ?, ?, ?, 0)
		ON CONFLICT(scope, key) DO UPDATE SET failures = excluded.failures, first_failure = excluded.first_failure, locked_until = 0`,
		scope, key, failures, time.Now().Unix()-60); err != nil {
		t.Fatal(err)
	}
}

// fix9LNotArmed fails the test if a lock was armed: a locked_until set on a row, or a login_lockout event.
func fix9LNotArmed(t *testing.T, e *testEnv) {
	t.Helper()
	var n int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM login_attempts WHERE locked_until != 0`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d lockout rows were armed", n)
	}
	if rows := gapEvents(t, e.srv.db, "login_lockout"); len(rows) != 0 {
		t.Errorf("lockout events %+v, want none", rows)
	}
}

// fix9LLastDeny fails the test unless the last audit row of action is a deny/security entry of "operator" from
// fix8LPeer with detail.
func fix9LLastDeny(t *testing.T, e *testEnv, action, detail string) {
	t.Helper()
	rows := secAuditRows(t, e, action)
	if len(rows) == 0 {
		t.Fatalf("no %s audit row", action)
	}
	r := rows[len(rows)-1]
	if r.Outcome != string(audit.Deny) || r.Level != string(audit.Security) || r.Detail != detail || r.Actor != "operator" || r.IP != fix8LPeer {
		t.Fatalf("last %s audit row %+v, want deny/security %q", action, r, detail)
	}
}

// fix9LCode is a valid 2FA code of secret now.
func fix9LCode(t *testing.T, secret string) string {
	t.Helper()
	c, err := crypto.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fix9LSecret is a new 2FA secret.
func fix9LSecret(t *testing.T) string {
	t.Helper()
	s, err := crypto.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// fix9LLogin signs in as "operator" with password and code through the whole middleware chain.
func fix9LLogin(t *testing.T, e *testEnv, password, code string) (*http.Cookie, int, string) {
	t.Helper()
	sess, post := e.login(t, secPeer, password, code)
	return sess, post.StatusCode, readBody(post)
}

// fix9LReauthRequest is a re-auth form of "operator" from fix8LPeer (no session cookie), as reauth reads it.
func fix9LReauthRequest(password, code string) *http.Request {
	form := url.Values{"password": {password}, "totp": {code}}
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/delete", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r.WithContext(withClientIP(withSession(context.Background(), &session.Session{Username: "operator"}), netip.MustParseAddr(fix8LPeer)))
}

// --- over the limit ---

// fix9LOverCases are the two scopes' "already at the threshold, not armed yet" states, and the counts the next
// attempt from fix8LPeer leaves.
var fix9LOverCases = []struct {
	name           string
	seed           func(t *testing.T, e *testEnv)
	byPeer, byUser int64
}{
	{"this address", func(t *testing.T, e *testEnv) {
		fix9LSeed(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures)
		fix9LSeed(t, e, "user", "operator", peerMaxFailures)
	}, peerMaxFailures + 1, peerMaxFailures + 1},
	{"any address", func(t *testing.T, e *testEnv) {
		fix9LSeed(t, e, "user", "operator", userMaxFailures)
	}, 1, userMaxFailures + 1},
}

// An attempt whose count is past the threshold of either counter (5 from this address, 50 from any) before the lock
// was armed is refused as locked, the right password included: its password is not checked (with the verify gate
// full a check would wait for it; the refusal comes at once), no session is made, the lock is not armed by it, and
// it stays counted.
func TestFix9LoginOverTheLimitIsRefusedUnchecked(t *testing.T) {
	for _, c := range fix9LOverCases {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			c.seed(t, e)
			fix8MFillVerifyGate(t, e)
			began := time.Now()
			rec := fix8LPost(t, e, context.Background(), testPassword)
			took := time.Since(began)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fix9LLocked) {
				t.Fatalf("login: %d %q, want 200 with %q", rec.Code, strings.TrimSpace(rec.Body.String()), fix9LLocked)
			}
			if took > time.Second {
				t.Errorf("the refusal took %s: the password check ran (and waited for the verify gate) first", took)
			}
			for _, ck := range rec.Result().Cookies() {
				if ck.Name == e.srv.cookieName() && ck.Value != "" {
					t.Fatal("a session was made")
				}
			}
			if p, u := fix8LCounts(t, e, fix8LPeer); p != c.byPeer || u != c.byUser {
				t.Errorf("failures %d from the address, %d for the user; want %d and %d (counted)", p, u, c.byPeer, c.byUser)
			}
			fix9LNotArmed(t, e)
			fix9LLastDeny(t, e, "login", "locked out")
		})
	}
}

// The attempt that reaches the threshold is still checked: the right password signs in and clears both counters.
func TestFix9LoginReachingTheLimitIsChecked(t *testing.T) {
	for _, c := range []struct {
		name string
		seed func(t *testing.T, e *testEnv)
	}{
		{"this address", func(t *testing.T, e *testEnv) {
			fix9LSeed(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures-1)
			fix9LSeed(t, e, "user", "operator", peerMaxFailures-1)
		}},
		{"any address", func(t *testing.T, e *testEnv) { fix9LSeed(t, e, "user", "operator", userMaxFailures-1) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			c.seed(t, e)
			if sess, code, body := fix9LLogin(t, e, testPassword, ""); sess == nil {
				t.Fatalf("the right password as the threshold's attempt: %d, no session:\n%s", code, body)
			}
			fix8LWantCounts(t, e, "after the right password", -1)
			fix9LNotArmed(t, e)
		})
	}
}

// Refused past the threshold, a sign-in with the right password and a valid 2FA code does not use the code up: once
// the counters are gone, the same code signs in.
func TestFix9LoginOverTheLimitLeavesThe2FACode(t *testing.T) {
	secret := fix9LSecret(t)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, secret)
	fix9LOverCases[0].seed(t, e)
	code := fix9LCode(t, secret)
	if sess, status, body := fix9LLogin(t, e, testPassword, code); sess != nil || !strings.Contains(body, fix9LLocked) {
		t.Fatalf("past the threshold: %d, session %v:\n%s", status, sess != nil, body)
	}
	var n int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM settings WHERE key = ?`, totpLastStepKey+":operator").Scan(&n); err != nil || n != 0 {
		t.Fatalf("the 2FA watermark was written (%d rows, %v): the code was checked", n, err)
	}
	fix8LExec(t, e, `DELETE FROM login_attempts`)
	if sess, status, body := fix9LLogin(t, e, testPassword, code); sess == nil {
		t.Fatalf("the same code once the counters are gone: %d, no session:\n%s", status, body)
	}
}

// fix9LLockedAnswer is each page behind reauth's answer to reauthLocked; within the page when page.
var fix9LLockedAnswer = map[string]struct {
	answer string
	page   bool
}{
	"app delete":         {fix9LDeleteBusy, false},
	"provisioned delete": {fix9LDeleteBusy, false},
	"settings save":      {"Too many attempts. Try again later. Nothing was saved.", true},
	"settings restart":   {"Too many attempts. Try again later. Mooring was not restarted.", true},
}

// Past the threshold, every page behind reauth answers 429 and its own "too many attempts", the right password
// included, at once with the verify gate full: nothing is checked, deleted, saved or restarted, the attempt stays
// counted and arms nothing, and the refusal is audited as "locked out".
func TestFix9ReauthOverTheLimitIsRefusedUnchecked(t *testing.T) {
	for _, c := range fix8LCallers {
		want := fix9LLockedAnswer[c.name]
		t.Run(c.name, func(t *testing.T) {
			tg := c.setup(t)
			fix9LOverCases[0].seed(t, tg.e)
			fix8MFillVerifyGate(t, tg.e)
			began := time.Now()
			code, body := tg.post(t, testPassword)
			took := time.Since(began)
			ok := body == want.answer
			if want.page {
				ok = strings.Contains(body, want.answer)
			}
			if code != http.StatusTooManyRequests || !ok {
				t.Fatalf("%d %q, want 429 %q", code, body, want.answer)
			}
			if took > time.Second {
				t.Errorf("the refusal took %s: the password check ran (and waited for the verify gate) first", took)
			}
			tg.unchanged(t)
			fix8LWantCounts(t, tg.e, "the refused attempt", peerMaxFailures+1)
			fix9LNotArmed(t, tg.e)
			fix9LLastDeny(t, tg.e, c.action, "locked out")
		})
	}
}

// reauth itself: past either threshold it answers reauthLocked; the attempt that reaches a threshold is checked.
func TestFix9ReauthAtAndOverTheLimit(t *testing.T) {
	for _, c := range fix9LOverCases {
		t.Run("over: "+c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			c.seed(t, e)
			if got := e.srv.reauth(fix9LReauthRequest(testPassword, ""), "app_delete", "shop", false); got != reauthLocked {
				t.Fatalf("reauth = %v, want reauthLocked", got)
			}
			if p, u := fix8LCounts(t, e, fix8LPeer); p != c.byPeer || u != c.byUser {
				t.Errorf("failures %d from the address, %d for the user; want %d and %d", p, u, c.byPeer, c.byUser)
			}
			fix9LNotArmed(t, e)
		})
	}
	t.Run("reaching the threshold", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix9LSeed(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures-1)
		fix9LSeed(t, e, "user", "operator", userMaxFailures-1)
		if got := e.srv.reauth(fix9LReauthRequest(testPassword, ""), "app_delete", "shop", false); got != reauthOK {
			t.Fatalf("reauth = %v, want reauthOK", got)
		}
		fix8LWantCounts(t, e, "after the right password", -1)
	})
}

// A burst of concurrent wrong sign-ins from one address, all past locked() before any lock is armed, gets exactly
// the threshold's number of password checks: every other attempt is refused as locked without its check. The verify
// gate is widened so that no attempt waits for it (a busy refusal is taken back and would blur the count); a check
// is seen as its "invalid password" audit row, which only a checked attempt writes.
func TestFix9LoginBurstChecksAtMostTheLimit(t *testing.T) {
	const n = 16
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.verifySem = make(chan struct{}, n)
	h := e.srv.Handler()
	reqs := make([]*http.Request, n)
	for i := range reqs {
		get := e.req(t, "GET", "/login", secPeer, nil, nil, nil)
		csrf := cookieByName(get, e.srv.csrfCookieName())
		if csrf == nil {
			t.Fatal("no CSRF cookie on GET /login")
		}
		form := url.Values{"username": {"operator"}, "password": {"not-the-password"}, "csrf_token": {csrf.Value}}
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		r.RemoteAddr = secPeer
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://example.com")
		r.AddCookie(csrf)
		reqs[i] = r
	}
	start := make(chan struct{})
	bodies := make([]string, n)
	var wg sync.WaitGroup
	for i := range reqs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, reqs[i])
			bodies[i] = rec.Body.String()
		}()
	}
	close(start)
	wg.Wait()
	var checked, refused int
	for i, b := range bodies {
		switch {
		case strings.Contains(b, "Invalid credentials."):
			checked++
		case strings.Contains(b, fix9LLocked):
			refused++
		default:
			t.Errorf("attempt %d: %q", i+1, strings.TrimSpace(b))
		}
	}
	if checked != peerMaxFailures || refused != n-peerMaxFailures {
		t.Fatalf("%d answered after a password check, %d refused as locked; want %d and %d", checked, refused, peerMaxFailures, n-peerMaxFailures)
	}
	var invalid, locked int
	for _, r := range gapEvents(t, e.srv.db, "login") {
		switch r.Detail {
		case "invalid password":
			invalid++
		case "locked out":
			locked++
		}
	}
	if invalid != peerMaxFailures || locked != n-peerMaxFailures {
		t.Fatalf("audit: %d checked, %d locked out; want %d and %d", invalid, locked, peerMaxFailures, n-peerMaxFailures)
	}
	if rows := gapEvents(t, e.srv.db, "login_lockout"); len(rows) != 1 || rows[0].Target != "peer_user" {
		t.Fatalf("lockout events %+v, want one for the address", rows)
	}
}

// The same for concurrent re-auths: exactly the threshold's number are checked (reauthFailed), the rest reauthLocked.
func TestFix9ReauthBurstChecksAtMostTheLimit(t *testing.T) {
	const n = 16
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.verifySem = make(chan struct{}, n)
	start := make(chan struct{})
	got := make([]reauthResult, n)
	var wg sync.WaitGroup
	for i := range got {
		r := fix9LReauthRequest("not-the-password", "")
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got[i] = e.srv.reauth(r, "app_delete", "shop", false)
		}()
	}
	close(start)
	wg.Wait()
	var failed, locked int
	for i, g := range got {
		switch g {
		case reauthFailed:
			failed++
		case reauthLocked:
			locked++
		default:
			t.Errorf("re-auth %d: %v", i+1, g)
		}
	}
	if failed != peerMaxFailures || locked != n-peerMaxFailures {
		t.Fatalf("%d checked, %d locked; want %d and %d", failed, locked, peerMaxFailures, n-peerMaxFailures)
	}
}

// --- the 2FA code's use can't be recorded ---

// fix9LBreak2FAWrite makes the write of "operator"'s 2FA watermark (checkTOTPOnce) fail, as a full disk would; the
// other settings rows and the lockout still work. secret is the user's 2FA secret.
func fix9LBreak2FAWrite(t *testing.T, e *testEnv, secret string) {
	t.Helper()
	for _, op := range []string{"INSERT", "UPDATE"} {
		fix8LExec(t, e, `CREATE TRIGGER fix9_no_2fa_`+strings.ToLower(op)+` BEFORE `+op+` ON settings WHEN NEW.key = '`+totpLastStepKey+`:operator'
			BEGIN SELECT RAISE(ABORT, '`+fix9LRaw2FA+`'); END`)
	}
	if res, err := e.srv.checkTOTPOnce(context.Background(), "operator", fix9LCode(t, secret)); res != totpCheckFailed || err == nil || !strings.Contains(err.Error(), fix9LRaw2FA) {
		t.Fatalf("premise: the 2FA write must fail, got %v %v", res, err)
	}
	if locked, err := e.srv.locked(context.Background(), fix8LPeer, "operator"); locked || err != nil {
		t.Fatalf("premise: the lockout must still work, got %v %v", locked, err)
	}
}

func fix9LRestore2FAWrite(t *testing.T, e *testEnv) {
	t.Helper()
	fix8LExec(t, e, `DROP TRIGGER fix9_no_2fa_insert`)
	fix8LExec(t, e, `DROP TRIGGER fix9_no_2fa_update`)
}

// A sign-in with the right password and a valid 2FA code whose use can't be recorded is answered as the lockout's
// unavailable page (503), audited as "lockout unavailable", and not counted: the counters stay as they were, no lock
// is armed. The log names the 2FA write and has the database's error. Once the database works, the same code signs in.
func TestFix9Login2FAWriteFailureIsUnavailable(t *testing.T) {
	secret := fix9LSecret(t)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, secret)
	for range 2 {
		if sess, _, body := fix9LLogin(t, e, "not-the-password", ""); sess != nil || !strings.Contains(body, "Invalid credentials.") {
			t.Fatalf("premise: a wrong password is refused:\n%s", body)
		}
	}
	fix8LWantCounts(t, e, "two wrong passwords", 2)
	logs := fix4Logs(e, slog.LevelWarn)
	fix9LBreak2FAWrite(t, e, secret)
	code := fix9LCode(t, secret)
	sess, post := e.login(t, secPeer, testPassword, code)
	body := readBody(post)
	if post.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, fix8LLoginUnavailable) {
		t.Fatalf("%d, want 503 with %q:\n%s", post.StatusCode, fix8LLoginUnavailable, body)
	}
	if sess != nil {
		t.Fatal("a session was made")
	}
	if strings.Contains(body, fix9LRaw2FA) || strings.Contains(body, "Invalid credentials") || !strings.Contains(body, `action="/login"`) {
		t.Fatalf("the page must be the login form without the database's error:\n%s", body)
	}
	fix8LWantCounts(t, e, "an attempt whose 2FA use can't be recorded", 2)
	fix9LNotArmed(t, e)
	fix9LLastDeny(t, e, "login", lockoutUnavailable)
	if l := logs.String(); !strings.Contains(l, fix9L2FALog) || !strings.Contains(l, fix9LRaw2FA) {
		t.Fatalf("Mooring's log must name the 2FA write and have the database's error:\n%s", l)
	}
	fix9LRestore2FAWrite(t, e)
	if sess, status, body := fix9LLogin(t, e, testPassword, code); sess == nil {
		t.Fatalf("once the database works: %d, no session:\n%s", status, body)
	}
	fix8LWantCounts(t, e, "after the sign-in", -1)
}

// fix9LReauth2FACallers are the pages behind reauth with a 2FA user: setup returns the page and the user's secret.
var fix9LReauth2FACallers = []struct {
	name, action, answer string
	page                 bool
	setup                func(t *testing.T) (fix8LTarget, string)
}{
	{"app delete", "app_delete", fix8LDeleteUnavailable, false, fix9LAppDelete2FA},
	{"provisioned delete", "provision_delete", fix8LDeleteUnavailable, false, fix9LProvDelete2FA},
	{"settings save", settingsstore.AuditSave, fix8LSaveUnavailable, true, func(t *testing.T) (fix8LTarget, string) {
		tg := fix8LSettingsSave(t)
		return tg, fix9LWebSecret(tg)
	}},
	{"settings restart", settingsstore.AuditRestart, fix8LRestartUnavailable, true, func(t *testing.T) (fix8LTarget, string) {
		tg := fix8LSettingsRestart(t)
		return tg, fix9LWebSecret(tg)
	}},
}

// fix9LWebSecret is the owner's 2FA secret of a webSetup page.
func fix9LWebSecret(tg fix8LTarget) string {
	sec, _ := tg.e.srv.security().user("operator")
	return sec.totpSecret
}

// fix9LAppDelete2FA is the delete of the repository app "shop" by an owner with 2FA, from a session of its own (a
// sign-in would use up the step's code).
func fix9LAppDelete2FA(t *testing.T) (fix8LTarget, string) {
	secret := fix9LSecret(t)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, secret)
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	raw, err := e.srv.sessions.Create(context.Background(), "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	cookies := []*http.Cookie{{Name: e.srv.cookieName(), Value: raw}, {Name: e.srv.csrfCookieName(), Value: fix9LCSRF}}
	return fix8LTarget{e: e,
		post: func(t *testing.T, password string) (int, string) {
			resp := e.req(t, "POST", "/apps/shop/delete", secPeer, map[string]string{"Origin": "https://example.com"}, cookies,
				url.Values{"csrf_token": {fix9LCSRF}, "password": {password}, "totp": {fix9LCode(t, secret)}})
			return resp.StatusCode, strings.TrimSpace(readBody(resp))
		},
		unchanged: func(t *testing.T) {
			if _, ok, err := e.srv.gitStore.Get(context.Background(), "shop"); !ok || err != nil {
				t.Errorf("the app was deleted (%v, %v)", ok, err)
			}
		},
	}, secret
}

// fix9LProvDelete2FA is the delete of the provisioned app "shop" by an owner with 2FA.
func fix9LProvDelete2FA(t *testing.T) (fix8LTarget, string) {
	secret := fix9LSecret(t)
	f := newFix7PDEnv(t, secret)
	return fix8LTarget{e: f.testEnv,
		post: func(t *testing.T, password string) (int, string) {
			resp, body := f.del(t, "shop", url.Values{"password": {password}, "totp": {fix9LCode(t, secret)}})
			return resp.StatusCode, body
		},
		unchanged: func(t *testing.T) { f.intact(t, "shop") },
	}, secret
}

// A re-auth with the right password and a valid 2FA code whose use can't be recorded is answered as each page's
// "lockout unavailable" 503, audited as "lockout unavailable", and not counted; nothing is deleted, saved or
// restarted; the log names the 2FA write.
func TestFix9Reauth2FAWriteFailureIsUnavailable(t *testing.T) {
	for _, c := range fix9LReauth2FACallers {
		t.Run(c.name, func(t *testing.T) {
			tg, secret := c.setup(t)
			for range 2 {
				if code, body := tg.post(t, "not-the-password"); code != http.StatusForbidden {
					t.Fatalf("premise: a wrong password is refused with 403, got %d %q", code, body)
				}
			}
			fix8LWantCounts(t, tg.e, "two wrong passwords", 2)
			logs := fix4Logs(tg.e, slog.LevelWarn)
			fix9LBreak2FAWrite(t, tg.e, secret)
			code, body := tg.post(t, testPassword)
			ok := body == c.answer
			if c.page {
				ok = strings.Contains(body, c.answer)
			}
			if code != http.StatusServiceUnavailable || !ok || strings.Contains(body, fix9LRaw2FA) {
				t.Fatalf("%d %q, want 503 %q", code, body, c.answer)
			}
			tg.unchanged(t)
			fix8LWantCounts(t, tg.e, "an attempt whose 2FA use can't be recorded", 2)
			fix9LNotArmed(t, tg.e)
			fix9LLastDeny(t, tg.e, c.action, lockoutUnavailable)
			if l := logs.String(); !strings.Contains(l, fix9L2FALog) || !strings.Contains(l, fix9LRaw2FA) {
				t.Fatalf("Mooring's log must name the 2FA write and have the database's error:\n%s", l)
			}
		})
	}
}

// reauth itself: reauthUnavailable while the 2FA write fails, reauthOK with the same code once it works.
func TestFix9Reauth2FAWriteFailureThenWorks(t *testing.T) {
	secret := fix9LSecret(t)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, secret)
	fix9LBreak2FAWrite(t, e, secret)
	code := fix9LCode(t, secret)
	if got := e.srv.reauth(fix9LReauthRequest(testPassword, code), "app_delete", "shop", false); got != reauthUnavailable {
		t.Fatalf("reauth = %v, want reauthUnavailable", got)
	}
	fix8LWantCounts(t, e, "taken back", 0)
	fix9LRestore2FAWrite(t, e)
	if got := e.srv.reauth(fix9LReauthRequest(testPassword, code), "app_delete", "shop", false); got != reauthOK {
		t.Fatalf("once the database works: reauth = %v, want reauthOK", got)
	}
	fix8LWantCounts(t, e, "after the right password", -1)
}

// --- the retention pass removes ended records ---

// The retention pass keeps every lockout record for at least the longest counting window.
func TestFix9LockoutRecordAgeCoversTheWindows(t *testing.T) {
	if retention.LockoutRecordAge < userLockWindow || retention.LockoutRecordAge < peerLockWindow {
		t.Fatalf("retention.LockoutRecordAge = %s, shorter than a lockout window (%s, %s)", retention.LockoutRecordAge, peerLockWindow, userLockWindow)
	}
}

// A retention pass on Mooring's database leaves what still counts or locks: a lock armed by five wrong passwords
// still refuses the right one, and four wrong passwords inside the window still make the fifth arm the lock.
func TestFix9RetentionLeavesWhatStillCounts(t *testing.T) {
	ret := func(t *testing.T, e *testEnv) {
		t.Helper()
		r := retention.New(e.srv.db, slog.New(slog.DiscardHandler), t.TempDir(), retention.Config{Interval: time.Hour, EventsMaxAge: time.Hour, EventsMaxRows: 1000, ArchiveMaxBytes: 1 << 20})
		if _, err := r.PruneLockoutRecords(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a lock", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		for range peerMaxFailures {
			fix9LLogin(t, e, "not-the-password", "")
		}
		// The window began over an hour ago; the lock still holds.
		fix8LExec(t, e, `UPDATE login_attempts SET first_failure = first_failure - 7200`)
		ret(t, e)
		if sess, _, body := fix9LLogin(t, e, testPassword, ""); sess != nil || !strings.Contains(body, fix9LLocked) {
			t.Fatalf("the right password after the pass: session %v:\n%s", sess != nil, body)
		}
	})
	t.Run("a count inside the window", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		for range peerMaxFailures - 1 {
			fix9LLogin(t, e, "not-the-password", "")
		}
		ret(t, e)
		fix8LWantCounts(t, e, "after the pass", peerMaxFailures-1)
		fix9LLogin(t, e, "not-the-password", "")
		if rows := gapEvents(t, e.srv.db, "login_lockout"); len(rows) != 1 {
			t.Fatalf("lockout events %+v, want one", rows)
		}
	})
	t.Run("an ended record", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix9LLogin(t, e, "not-the-password", "")
		fix8LExec(t, e, `UPDATE login_attempts SET first_failure = first_failure - 7200`)
		ret(t, e)
		fix8LWantCounts(t, e, "an ended record after the pass", -1)
		var n int
		if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM login_attempts`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%d records left", n)
		}
	})
}
