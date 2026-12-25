package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Once the lock armed in a counter's window has ended, one attempt past the limit is checked at a time: it sets the
// lock again before its check, so attempts sent meanwhile are refused as locked; a wrong one keeps the lock (one
// login_lockout event), the right one signs in and clears it, and one that ends up not checked gives it back. A
// count is taken back only from the window it was counted in. A re-auth's audit entries carry the User-Agent.

const (
	fix11UA     = "fix11-browser/1.0"
	fix11BurstN = 24 // more attempts than the address limit
)

// fix11SeedEndedUserLock gives "operator" the username counter of a lock that has ended in its window: 50 failures
// 40 minutes ago, the 30-minute lock armed then and ended a second ago; the 1-hour window still runs. It returns that
// lock's locked_until.
func fix11SeedEndedUserLock(t *testing.T, e *testEnv) int64 {
	t.Helper()
	fix9MSeedRow(t, e, "user", "operator", userMaxFailures, 40*60, -1)
	_, _, lockedUntil := fix11Row(t, e, "user", "operator")
	return lockedUntil
}

// fix11Row is the lockout row (scope, key); the test fails without it.
func fix11Row(t *testing.T, e *testEnv, scope, key string) (failures, first, lockedUntil int64) {
	t.Helper()
	if err := e.srv.db.QueryRow(`SELECT failures, first_failure, locked_until FROM login_attempts WHERE scope = ? AND key = ?`,
		scope, key).Scan(&failures, &first, &lockedUntil); err != nil {
		t.Fatalf("the %s lockout row %q: %v", scope, key, err)
	}
	return failures, first, lockedUntil
}

// fix11WantUserRow fails the test unless the username counter of "operator" has failures and locked_until.
func fix11WantUserRow(t *testing.T, e *testEnv, what string, failures, lockedUntil int64) {
	t.Helper()
	if n, _, lu := fix11Row(t, e, "user", "operator"); n != failures || lu != lockedUntil {
		t.Fatalf("%s: the username counter has %d failures, locked_until %d; want %d and %d", what, n, lu, failures, lockedUntil)
	}
}

// fix11WantUserLocked fails the test unless the username lock of "operator" runs.
func fix11WantUserLocked(t *testing.T, e *testEnv, what string) {
	t.Helper()
	if _, _, lu := fix11Row(t, e, "user", "operator"); lu <= time.Now().Unix() {
		t.Fatalf("%s: the username lock is not set (locked_until %d)", what, lu)
	}
}

// fix11Details counts action's audit rows by detail.
func fix11Details(t *testing.T, e *testEnv, action string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, r := range gapEvents(t, e.srv.db, action) {
		out[r.Detail]++
	}
	return out
}

// fix11WantLockouts fails the test unless the login_lockout events are one per scope in scopes, in that order.
func fix11WantLockouts(t *testing.T, e *testEnv, scopes ...string) {
	t.Helper()
	rows := gapEvents(t, e.srv.db, "login_lockout")
	ok := len(rows) == len(scopes)
	for i := 0; ok && i < len(rows); i++ {
		ok = rows[i].Target == scopes[i]
	}
	if !ok {
		t.Fatalf("login_lockout events %+v, want one for each of %q", rows, scopes)
	}
}

// fix11SignInRequest is a sign-in of "operator" with password from peer (host:port) with its CSRF cookie, for the
// whole middleware chain.
func fix11SignInRequest(t *testing.T, e *testEnv, peer, password string) *http.Request {
	t.Helper()
	get := e.req(t, "GET", "/login", peer, nil, nil, nil)
	csrf := cookieByName(get, e.srv.csrfCookieName())
	if csrf == nil {
		t.Fatal("no CSRF cookie on GET /login")
	}
	form := url.Values{"username": {"operator"}, "password": {password}, "csrf_token": {csrf.Value}}
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	r.RemoteAddr = peer
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://example.com")
	r.AddCookie(csrf)
	return r
}

// fix11Serve serves r through the whole middleware chain.
func fix11Serve(e *testEnv, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, r)
	return rec
}

// fix11FillGate holds every slot of the password-verify gate; the returned func frees them (once).
func fix11FillGate(t *testing.T, e *testEnv) (drain func()) {
	t.Helper()
	for range cap(e.srv.verifySem) {
		e.srv.verifySem <- struct{}{}
	}
	var once sync.Once
	drain = func() {
		once.Do(func() {
			for range cap(e.srv.verifySem) {
				<-e.srv.verifySem
			}
		})
	}
	t.Cleanup(drain)
	return drain
}

// fix11WaitUserLocked waits until the username lock of "operator" runs (an attempt set it again and waits for the
// verify gate), at most 1.5 s: less than the 2 s an attempt waits for the gate.
func fix11WaitUserLocked(t *testing.T, e *testEnv) {
	t.Helper()
	for deadline := time.Now().Add(1500 * time.Millisecond); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		var lu int64
		if err := e.srv.db.QueryRow(`SELECT locked_until FROM login_attempts WHERE scope = 'user' AND key = 'operator'`).Scan(&lu); err == nil && lu > time.Now().Unix() {
			return
		}
	}
	t.Fatal("the attempt counted past the limit after the lock ended did not set the lock again before its check")
}

// --- one check per lock end ---

// A burst of wrong sign-ins sent once this window's username lock has ended, each from its own address (no address
// counter reaches its limit): exactly one is checked, every other is refused as locked, the lock is set again and
// one login_lockout event is written. The verify gate is widened so that no attempt waits for it (a busy refusal is
// taken back and would blur the count).
func TestFix11BurstAtALocksEndChecksOneSignIn(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32", "198.51.100.0/24"}, false, nil, "")
	e.srv.verifySem = make(chan struct{}, fix11BurstN)
	fix11SeedEndedUserLock(t, e)
	reqs := make([]*http.Request, fix11BurstN)
	for i := range reqs {
		reqs[i] = fix11SignInRequest(t, e, fmt.Sprintf("198.51.100.%d:1", 1+i), "not-the-password")
	}
	h := e.srv.Handler()
	start := make(chan struct{})
	bodies := make([]string, len(reqs))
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
			t.Errorf("attempt %d: %.200q", i+1, b)
		}
	}
	if checked != 1 || refused != fix11BurstN-1 {
		t.Fatalf("%d answered after a password check, %d refused as locked; want 1 and %d", checked, refused, fix11BurstN-1)
	}
	if d := fix11Details(t, e, "login"); d["invalid password"] != 1 || d["locked out"] != fix11BurstN-1 {
		t.Fatalf("login audit rows by detail %v; want 1 %q and %d %q", d, "invalid password", fix11BurstN-1, "locked out")
	}
	fix11WantUserLocked(t, e, "after the burst")
	fix11WantLockouts(t, e, "user")
}

// The same for a page behind reauth (app delete), all from one address: exactly one password check (403), every
// other attempt 429 "too many attempts", one login_lockout event; nothing deleted.
func TestFix11BurstAtALocksEndChecksOneReauth(t *testing.T) {
	c := fix8LCallers[0]
	if c.name != "app delete" {
		t.Fatalf("premise: fix8LCallers[0] is %q", c.name)
	}
	tg := c.setup(t)
	tg.e.srv.verifySem = make(chan struct{}, fix11BurstN)
	fix11SeedEndedUserLock(t, tg.e)
	start := make(chan struct{})
	codes := make([]int, fix11BurstN)
	bodies := make([]string, fix11BurstN)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			codes[i], bodies[i] = tg.post(t, "not-the-password")
		}()
	}
	close(start)
	wg.Wait()
	var checked, refused int
	for i := range codes {
		switch {
		case codes[i] == http.StatusForbidden && bodies[i] == "password or 2FA code incorrect — app not deleted":
			checked++
		case codes[i] == http.StatusTooManyRequests && bodies[i] == fix9LDeleteBusy:
			refused++
		default:
			t.Errorf("attempt %d: %d %q", i+1, codes[i], bodies[i])
		}
	}
	if checked != 1 || refused != fix11BurstN-1 {
		t.Fatalf("%d checked (403), %d refused (429); want 1 and %d", checked, refused, fix11BurstN-1)
	}
	if d := fix11Details(t, tg.e, c.action); d["re-auth failed"] != 1 || d["locked out"] != fix11BurstN-1 {
		t.Fatalf("%s audit rows by detail %v; want 1 %q and %d %q", c.action, d, "re-auth failed", fix11BurstN-1, "locked out")
	}
	tg.unchanged(t)
	fix11WantUserLocked(t, tg.e, "after the burst")
	// The attempts that passed the lockout check before the username lock was set again also counted toward this
	// address's counter: when it reached its limit, the failed check armed the address lock too.
	byScope := map[string]int{}
	for _, r := range gapEvents(t, tg.e.srv.db, "login_lockout") {
		byScope[r.Target]++
	}
	if byScope["user"] != 1 || byScope["peer_user"] > 1 || len(byScope) > 2 {
		t.Fatalf("login_lockout events by scope %v; want one for the username, at most one for the address", byScope)
	}
	if byScope["peer_user"] == 1 {
		if _, _, lu := fix11Row(t, tg.e, "peer_user", fix8LPeer+"|operator"); lu <= time.Now().Unix() {
			t.Fatalf("an address lockout event without the address lock (locked_until %d)", lu)
		}
	}
}

// One wrong sign-in at the lock's end keeps the lock it set again and writes exactly one login_lockout event.
func TestFix11AWrongAttemptAtALocksEndKeepsTheLock(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix11SeedEndedUserLock(t, e)
	if sess, _, body := fix9LLogin(t, e, "not-the-password", ""); sess != nil || !strings.Contains(body, "Invalid credentials.") {
		t.Fatalf("a wrong password at the lock's end: session %v:\n%.300s", sess != nil, body)
	}
	fix11WantUserLocked(t, e, "after the wrong password")
	fix11WantLockouts(t, e, "user")
	if sess, _, body := fix9LLogin(t, e, testPassword, ""); sess != nil || !strings.Contains(body, fix9LLocked) {
		t.Fatalf("the right password after it: session %v:\n%.300s", sess != nil, body)
	}
}

// The right password at the lock's end, no other attempt: a session, and the counters are gone.
func TestFix11RightPasswordAtALocksEndSignsInAndClears(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix11SeedEndedUserLock(t, e)
	if sess, code, body := fix9LLogin(t, e, testPassword, ""); sess == nil {
		t.Fatalf("the right password at the lock's end: %d %.300q, want a session", code, body)
	}
	fix8LWantCounts(t, e, "after the right password", -1)
	fix11WantLockouts(t, e)
}

// The right password while another attempt holds the lock it set again is refused as locked, no session.
func TestFix11RightPasswordWhileAnotherAttemptIsCheckedIsRefused(t *testing.T) {
	t.Run("a lock set again now", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		// 51 failures, the lock set again a moment ago by an attempt past the limit.
		fix9MSeedRow(t, e, "user", "operator", userMaxFailures+1, 40*60, int64(userLockFor/time.Second))
		if sess, _, body := fix9LLogin(t, e, testPassword, ""); sess != nil || !strings.Contains(body, fix9LLocked) {
			t.Fatalf("session %v:\n%.300s", sess != nil, body)
		}
	})
	t.Run("an attempt being checked", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32", "198.51.100.0/24"}, false, nil, "")
		ended := fix11SeedEndedUserLock(t, e)
		drain := fix11FillGate(t, e)
		checking := fix11SignInRequest(t, e, "198.51.100.20:1", "not-the-password")
		done := make(chan string, 1)
		go func() { done <- fix11Serve(e, checking).Body.String() }()
		fix11WaitUserLocked(t, e)
		began := time.Now()
		if sess, _, body := fix9LLogin(t, e, testPassword, ""); sess != nil || !strings.Contains(body, fix9LLocked) {
			t.Fatalf("the right password while the other attempt waits for its check: session %v:\n%.300s", sess != nil, body)
		}
		if took := time.Since(began); took > time.Second {
			t.Errorf("the refusal took %s: the right password was checked (and waited for the verify gate)", took)
		}
		drain()
		if body := <-done; !strings.Contains(body, "Invalid credentials.") {
			t.Fatalf("the attempt that set the lock again: %.300q, want it checked", body)
		}
		if _, _, lu := fix11Row(t, e, "user", "operator"); lu <= ended || lu <= time.Now().Unix() {
			t.Fatalf("the lock after the wrong attempt: locked_until %d", lu)
		}
		fix11WantLockouts(t, e, "user")
		if d := fix11Details(t, e, "login"); d["invalid password"] != 1 || d["locked out"] != 1 {
			t.Fatalf("login audit rows by detail %v", d)
		}
	})
}

// fix11Trigger installs a trigger on login_attempts, dropped when the test ends.
func fix11Trigger(t *testing.T, e *testEnv, name, body string) {
	t.Helper()
	fix8LExec(t, e, `CREATE TRIGGER `+name+` `+body)
	t.Cleanup(func() { _, _ = e.srv.db.Exec(`DROP TRIGGER IF EXISTS ` + name) })
}

// fix11ClaimedMeanwhile makes another attempt set the username lock again right after this attempt's count: the
// count still returns the ended lock (RETURNING does not see an AFTER trigger's change), the row has the new one.
func fix11ClaimedMeanwhile(t *testing.T, e *testEnv) {
	fix11Trigger(t, e, "fix11_claimed_meanwhile", `AFTER UPDATE OF failures ON login_attempts
		WHEN NEW.scope = 'user' AND NEW.failures > OLD.failures BEGIN
		UPDATE login_attempts SET locked_until = CAST(strftime('%s', 'now') AS INTEGER) + 1800 WHERE scope = NEW.scope AND key = NEW.key;
		END`)
}

// fix11WindowMovedMeanwhile moves the username counter to a newer window right after this attempt's count.
func fix11WindowMovedMeanwhile(t *testing.T, e *testEnv) {
	fix11Trigger(t, e, "fix11_window_moved", `AFTER UPDATE OF failures ON login_attempts
		WHEN NEW.scope = 'user' AND NEW.failures > OLD.failures BEGIN
		UPDATE login_attempts SET first_failure = NEW.first_failure + 1 WHERE scope = NEW.scope AND key = NEW.key;
		END`)
}

// fix11ClaimRefused makes every write of a username counter's locked_until fail, as a full disk would.
func fix11ClaimRefused(t *testing.T, e *testEnv) {
	fix11Trigger(t, e, "fix11_claim_refused", `BEFORE UPDATE OF locked_until ON login_attempts
		WHEN NEW.scope = 'user' BEGIN SELECT RAISE(ABORT, 'fix11 claim refused'); END`)
}

// An attempt counted at the lock's end whose lock another attempt set again first (between this one's count and its
// claim), or whose window moved meanwhile, is refused as locked unchecked, the right password included, and stays
// counted. One whose claim can't be written is refused as unavailable, unchecked, and stays counted.
func TestFix11AClaimLostOrRefusedIsNotChecked(t *testing.T) {
	for _, c := range []struct {
		name    string
		install func(t *testing.T, e *testEnv)
		answer  string
	}{
		{"another attempt set the lock again first", fix11ClaimedMeanwhile, fix9LLocked},
		{"the window moved", fix11WindowMovedMeanwhile, fix9LLocked},
		{"the claim can't be written", fix11ClaimRefused, fix8LLoginUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			fix11SeedEndedUserLock(t, e)
			c.install(t, e)
			fix8MFillVerifyGate(t, e)
			began := time.Now()
			if sess, _, body := fix9LLogin(t, e, testPassword, ""); sess != nil || !strings.Contains(body, c.answer) {
				t.Fatalf("session %v:\n%.300s\nwant %q", sess != nil, body, c.answer)
			}
			if took := time.Since(began); took > time.Second {
				t.Errorf("the refusal took %s: the password was checked (and waited for the verify gate)", took)
			}
			if n, _, _ := fix11Row(t, e, "user", "operator"); n != userMaxFailures+1 {
				t.Fatalf("the username counter has %d failures, want %d (counted)", n, userMaxFailures+1)
			}
			if n, _, _ := fix11Row(t, e, "peer_user", fix8LPeer+"|operator"); n != 1 {
				t.Fatalf("the address counter has %d failures, want 1 (counted)", n)
			}
			fix11WantLockouts(t, e)
		})
	}
}

// When the address lock has ended too (its 15-minute window and lock fit only in the window's last second; a try
// whose second changed is run again), the attempt sets both locks again; when the second claim is lost or can't be
// written, the first is given back.
func TestFix11AClaimLostGivesTheOtherBack(t *testing.T) {
	for _, c := range []struct {
		name     string
		install  func(t *testing.T, e *testEnv)
		over, ok bool
	}{
		{"both claimed", func(*testing.T, *testEnv) {}, false, true},
		{"the second lost", fix11ClaimedMeanwhile, true, true},
		{"the second can't be written", fix11ClaimRefused, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			for try := 0; ; try++ {
				e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
				start := time.Now().Unix()
				fix9MSeedRow(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures, int64(peerLockWindow/time.Second), 0)
				fix11SeedEndedUserLock(t, e)
				c.install(t, e)
				a, over, err := e.srv.recordAttemptOver(context.Background(), fix8LPeer, "operator")
				if time.Now().Unix() != start {
					if try < 5 {
						continue
					}
					t.Skip("the clock's second changed during every try")
				}
				if over != c.over || (err == nil) != c.ok {
					t.Fatalf("recordAttemptOver = over %v, %v; want over %v, error %v", over, err, c.over, !c.ok)
				}
				_, _, peerUntil := fix11Row(t, e, "peer_user", fix8LPeer+"|operator")
				if !c.over && c.ok {
					if !a.counts[0].claimed || !a.counts[1].claimed || peerUntil <= start {
						t.Fatalf("both locks ended: claimed %v/%v, the address lock until %d", a.counts[0].claimed, a.counts[1].claimed, peerUntil)
					}
					return
				}
				if peerUntil != start {
					t.Fatalf("the address lock until %d, want it given back (%d)", peerUntil, start)
				}
				return
			}
		})
	}
}

// A refused attempt takes no claim: past the address limit with no lock in that window, it is refused even though
// the username lock has ended, and the username lock stays as it was (ended); nothing was set.
func TestFix11ARefusedAttemptTakesNoClaim(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(t *testing.T, e *testEnv)
	}{
		{"sign-in", func(t *testing.T, e *testEnv) {
			if sess, _, body := fix9LLogin(t, e, testPassword, ""); sess != nil || !strings.Contains(body, fix9LLocked) {
				t.Fatalf("session %v:\n%.300s", sess != nil, body)
			}
		}},
		{"re-auth", func(t *testing.T, e *testEnv) {
			if got := e.srv.reauth(fix9LReauthRequest(testPassword, ""), "app_delete", "shop", false); got != reauthLocked {
				t.Fatalf("reauth = %v, want reauthLocked", got)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			fix9LSeed(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures)
			ended := fix11SeedEndedUserLock(t, e)
			c.run(t, e)
			fix11WantUserRow(t, e, "after the refusal", userMaxFailures+1, ended)
			if n, _, lu := fix11Row(t, e, "peer_user", fix8LPeer+"|operator"); n != peerMaxFailures+1 || lu != 0 {
				t.Fatalf("the address counter: %d failures, locked_until %d; want %d, 0", n, lu, peerMaxFailures+1)
			}
			fix11WantLockouts(t, e)
		})
	}
}

// A claimer the server is too busy to check: while it waits for the verify gate, another attempt is refused as
// locked at once; then it answers 503 "server busy", its count is taken back and the lock is back to its ended
// value, so the next attempt is checked (once) and keeps the lock.
func TestFix11AClaimerTooBusyToCheckGivesTheLockBack(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32", "198.51.100.0/24"}, false, nil, "")
	ended := fix11SeedEndedUserLock(t, e)
	drain := fix11FillGate(t, e)
	claimer := fix11SignInRequest(t, e, "198.51.100.30:1", "not-the-password")
	other := fix11SignInRequest(t, e, "198.51.100.31:1", "not-the-password")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- fix11Serve(e, claimer) }()
	fix11WaitUserLocked(t, e)
	if body := fix11Serve(e, other).Body.String(); !strings.Contains(body, fix9LLocked) {
		t.Fatalf("another attempt while the claimer waits: %.300q, want it refused as locked", body)
	}
	rec := <-done
	if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != "server busy, try again" {
		t.Fatalf("the claimer: %d %q, want 503 %q", rec.Code, rec.Body.String(), "server busy, try again")
	}
	fix11WantUserRow(t, e, "after the busy claimer", userMaxFailures, ended)
	if n, _, _ := fix11Row(t, e, "peer_user", "198.51.100.30|operator"); n != 0 {
		t.Fatalf("the busy claimer's address counter has %d failures, want 0", n)
	}
	fix11WantLockouts(t, e)
	drain()
	if body := fix11Serve(e, fix11SignInRequest(t, e, "198.51.100.32:1", "not-the-password")).Body.String(); !strings.Contains(body, "Invalid credentials.") {
		t.Fatalf("the next attempt: %.300q, want it checked", body)
	}
	if d := fix11Details(t, e, "login"); d["invalid password"] != 1 || d["locked out"] != 1 {
		t.Fatalf("login audit rows by detail %v; want 1 %q and 1 %q", d, "invalid password", "locked out")
	}
	fix11WantUserLocked(t, e, "after the next attempt")
	fix11WantLockouts(t, e, "user")
}

// Every other attempt that ends up not checked or not counted gives the lock it set again back, and its count.
func TestFix11NotCheckedGivesTheClaimBack(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(t *testing.T) (e *testEnv, ended int64)
	}{
		{"sign-in: the client leaves while waiting for the verify gate", func(t *testing.T) (*testEnv, int64) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			ended := fix11SeedEndedUserLock(t, e)
			fix8MFillVerifyGate(t, e)
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			if rec := fix8LPost(t, e, ctx, "not-the-password"); rec.Body.Len() != 0 {
				t.Fatalf("premise: the request ends with its client, got %q", rec.Body.String())
			}
			return e, ended
		}},
		{"sign-in: the 2FA code's use can't be recorded", func(t *testing.T) (*testEnv, int64) {
			secret := fix9LSecret(t)
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, secret)
			fix9LBreak2FAWrite(t, e, secret)
			ended := fix11SeedEndedUserLock(t, e)
			if sess, code, body := fix9LLogin(t, e, testPassword, fix9LCode(t, secret)); sess != nil || code != http.StatusServiceUnavailable {
				t.Fatalf("premise: refused as unavailable, got %d:\n%.300s", code, body)
			}
			return e, ended
		}},
		{"re-auth: the server is too busy to check", func(t *testing.T) (*testEnv, int64) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			ended := fix11SeedEndedUserLock(t, e)
			fix8MFillVerifyGate(t, e)
			if got := e.srv.reauth(fix9LReauthRequest("not-the-password", ""), "app_delete", "shop", false); got != reauthBusy {
				t.Fatalf("premise: reauth = %v, want reauthBusy", got)
			}
			return e, ended
		}},
		{"re-auth: the 2FA code this session used", func(t *testing.T) (*testEnv, int64) {
			w := webSetup(t, webSetOpts{totp: true})
			owner := w.session(t, "operator")
			code := w.code(t)
			w.restartErr = errors.New("the service would not start")
			if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code)); resp.StatusCode != http.StatusConflict {
				t.Fatalf("premise: the restart is refused after the check, got %d", resp.StatusCode)
			}
			ended := fix11SeedEndedUserLock(t, w.testEnv)
			resp, body := w.post(t, "/settings/general", owner, webForm(0, "v.session.idle_timeout", "30m", "password", testPassword, "totp", code))
			if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, reauthCodeUsed) {
				t.Fatalf("premise: the same code again is refused as used, got %d", resp.StatusCode)
			}
			return w.testEnv, ended
		}},
		{"re-auth: the 2FA code's use can't be recorded", func(t *testing.T) (*testEnv, int64) {
			secret := fix9LSecret(t)
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, secret)
			fix9LBreak2FAWrite(t, e, secret)
			ended := fix11SeedEndedUserLock(t, e)
			if got := e.srv.reauth(fix9LReauthRequest(testPassword, fix9LCode(t, secret)), "app_delete", "shop", false); got != reauthUnavailable {
				t.Fatalf("premise: reauth = %v, want reauthUnavailable", got)
			}
			return e, ended
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, ended := c.run(t)
			fix11WantUserRow(t, e, "after the attempt", userMaxFailures, ended)
			fix11WantLockouts(t, e)
		})
	}
}

// --- a count is taken back only from its own window ---

// undoAttempt takes an attempt's count back only from the window it was counted in: once a newer window has begun
// (here: 10 counts), that window's counts stay. In its own window it takes back one count.
func TestFix11UndoOnlyInItsOwnWindow(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	a, over, err := e.srv.recordAttemptOver(ctx, fix8LPeer, "operator")
	if err != nil || over {
		t.Fatalf("recordAttemptOver = %v, %v", over, err)
	}
	fix8LWantCounts(t, e, "one attempt", 1)
	// A newer window began a second after the attempt's, and has 10 counts.
	fix8LExec(t, e, `UPDATE login_attempts SET failures = 10, first_failure = first_failure + 1`)
	e.srv.undoAttempt(ctx, a)
	fix8LWantCounts(t, e, "an attempt of the window before taken back", 10)

	b, _, err := e.srv.recordAttemptOver(ctx, fix8LPeer, "operator")
	if err != nil {
		t.Fatal(err)
	}
	fix8LWantCounts(t, e, "an attempt of the newer window", 11)
	e.srv.undoAttempt(ctx, b)
	fix8LWantCounts(t, e, "it taken back", 10)
	for i, k := range [][2]string{{"peer_user", fix8LPeer + "|operator"}, {"user", "operator"}} {
		if _, first, _ := fix11Row(t, e, k[0], k[1]); first != a.counts[i].first+1 || b.counts[i].first != first {
			t.Fatalf("%s: first_failure %d, the second attempt's %d; want %d", k[0], first, b.counts[i].first, a.counts[i].first+1)
		}
	}
}

// --- re-auth audit entries carry the User-Agent ---

// A re-auth's deny rows and the login_lockout events it writes (an arming, and a lock set again at its end) carry
// the request's User-Agent, as a sign-in's do.
func TestFix11ReauthAuditCarriesTheUserAgent(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	// One short of the address limit, and the username lock ended: this wrong re-auth arms the address lock and
	// keeps the username lock it set again.
	fix9LSeed(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures-1)
	fix11SeedEndedUserLock(t, e)
	req := func(password string) *http.Request {
		r := fix9LReauthRequest(password, "")
		r.Header.Set("User-Agent", fix11UA)
		return r
	}
	if got := e.srv.reauth(req("not-the-password"), "app_delete", "shop", false); got != reauthFailed {
		t.Fatalf("reauth = %v, want reauthFailed", got)
	}
	if got := e.srv.reauth(req(testPassword), "app_delete", "shop", false); got != reauthLocked {
		t.Fatalf("reauth = %v, want reauthLocked", got)
	}
	rows := gapEvents(t, e.srv.db, "app_delete")
	if len(rows) != 2 || rows[0].Detail != "re-auth failed" || rows[1].Detail != "locked out" {
		t.Fatalf("app_delete audit rows %+v, want %q then %q", rows, "re-auth failed", "locked out")
	}
	fix11WantLockouts(t, e, "peer_user", "user")
	for _, r := range append(rows, gapEvents(t, e.srv.db, "login_lockout")...) {
		if r.UA != fix11UA {
			t.Errorf("%s %q: User-Agent %q, want %q", r.Action, r.Detail, r.UA, fix11UA)
		}
	}
}

// A wrong attempt at a lock's end keeps the lock it set again for lockFor from now (30 minutes for the username),
// also when the ended lock ended long before: here 20 minutes ago, armed 5 minutes after its window began, 55
// minutes ago; the 1-hour window still runs.
func TestFix11AClaimedLockRunsLockForFromNow(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix9MSeedRow(t, e, "user", "operator", userMaxFailures, 55*60, -20*60)
	before := time.Now().Unix()
	if sess, _, body := fix9LLogin(t, e, "not-the-password", ""); sess != nil || !strings.Contains(body, "Invalid credentials.") {
		t.Fatalf("premise: the wrong password at the lock's end is checked:\n%.300s", body)
	}
	after := time.Now().Unix()
	_, _, until := fix11Row(t, e, "user", "operator")
	lo, hi := before+int64(userLockFor/time.Second), after+int64(userLockFor/time.Second)
	if until < lo || until > hi {
		t.Fatalf("the username lock after a wrong attempt at its end runs until %d (%+ds from now); want %d..%d (30 minutes from now)",
			until, until-time.Now().Unix(), lo, hi)
	}
}
