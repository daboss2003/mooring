package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/session"
	"github.com/daboss2003/mooring/internal/siem/parse"
)

// fix8MFillVerifyGate holds every slot of the password-verify gate until the test ends: a password check that runs
// then waits for the gate (2 s) and fails.
func fix8MFillVerifyGate(t *testing.T, e *testEnv) {
	t.Helper()
	for range cap(e.srv.verifySem) {
		e.srv.verifySem <- struct{}{}
	}
	t.Cleanup(func() {
		for range cap(e.srv.verifySem) {
			<-e.srv.verifySem
		}
	})
}

// A sign-in whose attempt can't be counted is refused BEFORE its password is checked: with the verify gate full, a
// check would answer "server busy" after waiting for the gate; refused first, the answer is the lockout's 503 at once.
func TestFix8UncountedSignInNeverReachesTheCheck(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix8LBreakWrites(t, e)
	fix8MFillVerifyGate(t, e)
	began := time.Now()
	rec := fix8LPost(t, e, context.Background(), testPassword)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), fix8LLoginUnavailable) {
		t.Fatalf("login: %d %q, want the lockout's 503", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("the refusal took %s: the password check ran (and waited for the verify gate) first", took)
	}
}

// The same for a re-authentication: refused as unavailable without waiting for the verify gate.
func TestFix8UncountedReauthNeverReachesTheCheck(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix8LBreakWrites(t, e)
	fix8MFillVerifyGate(t, e)
	form := url.Values{"password": {testPassword}}
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/delete", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(withClientIP(withSession(context.Background(), &session.Session{Username: "operator"}), netip.MustParseAddr(fix8LPeer)))
	began := time.Now()
	got := e.srv.reauth(r, "app_delete", "shop", false)
	if got != reauthUnavailable {
		t.Fatalf("reauth = %v, want reauthUnavailable", got)
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("the refusal took %s: the password check ran (and waited for the verify gate) first", took)
	}
}

// A success clears the counters even when its request has ended: the attempt was counted before its check, so a
// clear that ended with the request would leave the success counted toward the lockout.
func TestFix8ClearFailuresOutlivesTheRequest(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if err := e.srv.recordAttempt(context.Background(), fix8LPeer, "operator"); err != nil {
		t.Fatal(err)
	}
	fix8LWantCounts(t, e, "premise: after one counted attempt", 1)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	e.srv.clearFailures(gone, fix8LPeer, "operator")
	if p, u := fix8LCounts(t, e, fix8LPeer); p != -1 || u != -1 {
		t.Errorf("after a success whose request had ended: %d from the address, %d for the user are still counted", p, u)
	}
}

// fix9MSeedRow sets a counter's row: failures, its window's start and its lock's end, as seconds from now.
func fix9MSeedRow(t *testing.T, e *testEnv, scope, key string, failures int, firstAgo, lockedUntilFromNow int64) {
	t.Helper()
	now := time.Now().Unix()
	if _, err := e.srv.db.Exec(`INSERT INTO login_attempts(scope, key, failures, first_failure, locked_until) VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(scope, key) DO UPDATE SET failures = excluded.failures, first_failure = excluded.first_failure, locked_until = excluded.locked_until`,
		scope, key, failures, now-firstAgo, now+lockedUntilFromNow); err != nil {
		t.Fatal(err)
	}
}

// The refusal past the limit is for attempts before the lock: once a lock armed in the current window has ended,
// attempts are checked again as before v0.40.0. The right password signs in (the 30-minute username lock is not
// stretched to its 1-hour window), and a wrong one arms the lock again.
func TestFix9AfterTheLockEndsAttemptsAreCheckedAgain(t *testing.T) {
	// The username lock: 50 failures 40 minutes ago, armed then, ended a second ago; its 1-hour window still runs.
	seed := func(t *testing.T, e *testEnv) {
		fix9MSeedRow(t, e, "user", "operator", userMaxFailures, 40*60, -1)
	}
	t.Run("right password", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		seed(t, e)
		if sess, code, body := fix9LLogin(t, e, testPassword, ""); sess == nil {
			t.Fatalf("the right password after the lock ended: %d %.200q, want a session", code, body)
		}
	})
	t.Run("wrong password", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		seed(t, e)
		_, _, _ = fix9LLogin(t, e, "not-the-password", "")
		var lockedUntil int64
		if err := e.srv.db.QueryRow(`SELECT locked_until FROM login_attempts WHERE scope = 'user' AND key = 'operator'`).Scan(&lockedUntil); err != nil {
			t.Fatal(err)
		}
		if lockedUntil <= time.Now().Unix() {
			t.Errorf("a wrong password after the lock ended did not arm it again (locked_until %d)", lockedUntil)
		}
	})
}

// A count past the limit whose only lock belongs to an earlier window (it ended before this window began) is a burst
// before this window's lock: refused unchecked.
func TestFix9OverTheLimitWithAnEarlierWindowsLockIsRefused(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	// This window began a minute ago with 5 failures; the lock on the row ended two hours ago.
	fix9MSeedRow(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures, 60, -2*3600)
	fix9MSeedRow(t, e, "user", "operator", peerMaxFailures, 60, -2*3600)
	fix8MFillVerifyGate(t, e)
	if sess, code, body := fix9LLogin(t, e, testPassword, ""); sess != nil || !strings.Contains(body, "Too many attempts") {
		t.Fatalf("past the limit with an earlier window's lock: %d %.200q, want the Too-many-attempts page and no session", code, body)
	}
}

// An attempt counted while this window's lock runs (it passed the lockout check just before another attempt armed
// the lock) is past the limit: refused unchecked, as before the lock.
func TestFix9CountedWhileTheLockRunsIsOverTheLimit(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	// This window began a minute ago; its locks were armed then and still run.
	fix9MSeedRow(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures, 60, int64(peerLockFor/time.Second)-60)
	fix9MSeedRow(t, e, "user", "operator", peerMaxFailures, 60, int64(userLockFor/time.Second)-60)
	_, over, err := e.srv.recordAttemptOver(context.Background(), fix8LPeer, "operator")
	if err != nil || !over {
		t.Fatalf("recordAttemptOver while the lock runs = %v, %v; want past the limit", over, err)
	}
}

// The detail of a refusal made because the lockout records could not be used is the one the security log's sign-in
// rules leave out (siem/parse marks it f.unavailable): the two must stay the same text.
func TestFix9LockoutUnavailableDetailMatchesTheSecurityLog(t *testing.T) {
	if lockoutUnavailable != parse.LockoutUnavailable {
		t.Fatalf("lockoutUnavailable %q, siem/parse.LockoutUnavailable %q", lockoutUnavailable, parse.LockoutUnavailable)
	}
}

// A wrong attempt arms the lock even when its request has ended: the attempt was counted before its check, and once
// this window's lock has ended the arming is what refuses the next attempts (recordAttemptOver checks them again),
// so an arming that ended with the request would let a client that leaves during each check guess on.
func TestFix9ArmingOutlivesTheRequest(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	// Counted past the username limit; this window's lock ended a second ago.
	fix9MSeedRow(t, e, "user", "operator", userMaxFailures+1, 40*60, -1)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	e.srv.armFailure(gone, fix8LPeer, "operator", attempt{})
	var lockedUntil int64
	if err := e.srv.db.QueryRow(`SELECT locked_until FROM login_attempts WHERE scope = 'user' AND key = 'operator'`).Scan(&lockedUntil); err != nil {
		t.Fatal(err)
	}
	if lockedUntil <= time.Now().Unix() {
		t.Errorf("a wrong attempt whose request had ended left the username lock unarmed (locked_until %d)", lockedUntil)
	}
	var events int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM events WHERE action = 'login_lockout' AND target = 'user'`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Errorf("login_lockout events for the username lock: %d, want 1", events)
	}
}

// The sign-in path end to end: after this window's username lock has ended, a client that leaves while its password
// is checked still arms the lock again, so the next attempt, from another address, is refused.
func TestFix9AClientLeavingDuringTheCheckStillArmsTheLock(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32", "198.51.100.0/24"}, false, nil, "")
	fix9MSeedRow(t, e, "user", "operator", userMaxFailures, 40*60, -1)
	post := func(peer string, leave bool) string {
		ctx, cancel := context.WithCancel(withClientIP(context.Background(), netip.MustParseAddr(peer)))
		defer cancel()
		form := url.Values{"username": {"operator"}, "password": {"not-the-password"}}
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode())).WithContext(ctx)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		left := make(chan struct{})
		go func() {
			defer close(left)
			if !leave {
				return
			}
			// The client leaves once its password check holds the verify gate.
			for deadline := time.Now().Add(5 * time.Second); len(e.srv.verifySem) == 0 && time.Now().Before(deadline); {
				runtime.Gosched()
			}
			cancel()
		}()
		rec := httptest.NewRecorder()
		e.srv.handleLoginPost(rec, r)
		<-left
		return rec.Body.String()
	}
	post("198.51.100.10", true)
	if body := post("198.51.100.11", false); !strings.Contains(body, "Too many attempts") {
		t.Fatalf("after a wrong attempt whose client left during the check: %.200q, want the Too-many-attempts page", body)
	}
}

// A lock armed in an earlier window is not this window's, even when it ends inside this window (a count that landed
// while it ran began this window): past the limit, an attempt is refused until this window's own lock.
func TestFix9AnEarlierWindowsLockEndingInThisWindowIsNotThisWindows(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	// This window began 20 minutes ago and has 50 failures. The lock on the row ended a second ago: armed 30 minutes
	// before that, in the window before this one. (20 minutes, not less than 15: an address lock's length, 15 minutes,
	// would put that arming inside this window.)
	fix9MSeedRow(t, e, "user", "operator", userMaxFailures, 1200, -1)
	_, over, err := e.srv.recordAttemptOver(context.Background(), fix8LPeer, "operator")
	if err != nil || !over {
		t.Fatalf("recordAttemptOver past the limit with an earlier window's lock = %v, %v; want past the limit", over, err)
	}
}

// The address lock armed in this window and ended is this window's too: an attempt past the address limit is then
// checked again. The address window and lock are both 15 minutes, so this happens only in the window's last second,
// for a lock armed in its first; a try whose second changed is run again.
func TestFix9AfterTheAddressLockEndsInItsWindowAttemptsAreCheckedAgain(t *testing.T) {
	for try := 0; ; try++ {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		start := time.Now().Unix()
		fix9MSeedRow(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures, int64(peerLockWindow/time.Second), 0)
		_, over, err := e.srv.recordAttemptOver(context.Background(), fix8LPeer, "operator")
		if time.Now().Unix() != start {
			if try < 5 {
				continue
			}
			t.Skip("the clock's second changed during every try")
		}
		if err != nil || over {
			t.Fatalf("recordAttemptOver after this window's address lock ended = %v, %v; want not past the limit", over, err)
		}
		return
	}
}

// A sign-in whose client left before the lockout answered writes no audit entry: nothing was checked and no database
// failed (owner 2026-12-25). A database failure while the client is gone is still audited (TestFix10SignInRefusals…).
func TestFix12SignInWhoseClientLeftBeforeTheLockoutIsNotAudited(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	fix8LPost(t, e, gone, "not-the-password")
	if d := fix11Details(t, e, "login"); len(d) != 0 {
		t.Fatalf("login audit rows by detail %v, want none", d)
	}
}

// The check that a re-sent 2FA code is the one this session used last reads on a context of its own: a client that
// leaves at that moment does not turn its own re-sent code into a wrong attempt.
func TestFix12SameSessionCodeIsReadAfterTheClientLeft(t *testing.T) {
	secret := fix9LSecret(t)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, secret)
	raw, err := e.srv.sessions.Create(context.Background(), "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/settings", nil)
	r.AddCookie(&http.Cookie{Name: e.srv.cookieName(), Value: raw})
	code := fix9LCode(t, secret)
	e.srv.reauthRemember(context.Background(), r, "operator", code)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if !e.srv.reauthSameSession(gone, r, "operator", code) {
		t.Fatal("the session's own last code, read after its client left, is not recognised")
	}
}
