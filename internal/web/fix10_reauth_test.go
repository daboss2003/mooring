package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/session"
)

// A password check the server was too busy to run (the verify gate full for 2 s, or the client gone while it waited
// for the gate) answers busy and is not counted toward the sign-in lockout, and the audit entry of a refused sign-in
// or password check is written also when the client has left.

const (
	fix10DeleteBusy  = "server busy — app not deleted; try again"
	fix10SaveBusy    = "The server is busy. Try again in a moment. Nothing was saved."
	fix10RestartBusy = "The server is busy. Try again in a moment. Mooring was not restarted."
	fix10Peer        = "198.51.100.10"
	fix10UA          = "fix10-agent/1.0"
)

// fix10BusyAnswer is each page behind reauth's answer to reauthBusy; within the page when page.
var fix10BusyAnswer = map[string]struct {
	answer string
	page   bool
}{
	"app delete":         {fix10DeleteBusy, false},
	"provisioned delete": {fix10DeleteBusy, false},
	"settings save":      {fix10SaveBusy, true},
	"settings restart":   {fix10RestartBusy, true},
}

// fix10ReauthCtx is the context of a re-auth request of "operator" from fix8LPeer.
func fix10ReauthCtx() context.Context {
	return withClientIP(withSession(context.Background(), &session.Session{Username: "operator"}), netip.MustParseAddr(fix8LPeer))
}

// fix10ReauthRequest is a re-auth form with password (no 2FA code), its request ending with ctx.
func fix10ReauthRequest(ctx context.Context, password string) *http.Request {
	form := url.Values{"password": {password}}
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/delete", strings.NewReader(form.Encode())).WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// fix10LeaveDuringTheCheck runs call with a context derived from base that ends once a password check holds the
// verify gate (the client leaves during the check), and fails the test unless it ended while the check still held
// the gate.
func fix10LeaveDuringTheCheck(t *testing.T, e *testEnv, base context.Context, call func(ctx context.Context)) {
	t.Helper()
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	during := make(chan bool, 1)
	go func() {
		for deadline := time.Now().Add(5 * time.Second); len(e.srv.verifySem) == 0 && time.Now().Before(deadline); {
			runtime.Gosched()
		}
		cancel()
		during <- len(e.srv.verifySem) > 0
	}()
	call(ctx)
	if !<-during {
		t.Fatal("premise: the client must leave while its password check holds the verify gate")
	}
}

// fix10OneDeny fails the test unless rows (one action's audit rows) are exactly one deny/security entry of
// "operator" from peer with detail.
func fix10OneDeny(t *testing.T, rows []secAuditRow, peer, detail string) {
	t.Helper()
	if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Level != string(audit.Security) ||
		rows[0].Detail != detail || rows[0].Actor != "operator" || rows[0].IP != peer {
		t.Fatalf("audit rows %+v, want one deny/security %q of operator from %s", rows, detail, peer)
	}
}

// fix10Said is what an answer says: a page's error message (settings.html's alert), else the body.
func fix10Said(body string) string {
	if _, rest, ok := strings.Cut(body, `role="alert"`); ok {
		if _, msg, ok := strings.Cut(rest, ">"); ok {
			msg, _, _ = strings.Cut(msg, "<")
			return msg
		}
	}
	return body
}

// --- a busy password check ---

// With the verify gate full for 2 s, every page behind reauth answers 503 and its own "server busy", the right
// password included: nothing is checked, deleted, saved or restarted, the attempt is not counted (an attempt whose
// count reaches the threshold arms no lock), and the refusal is audited as "server busy".
func TestFix10BusyReauthAnswersBusyAndIsNotCounted(t *testing.T) {
	for _, c := range fix8LCallers {
		want := fix10BusyAnswer[c.name]
		for _, s := range []struct {
			name  string
			seed  func(t *testing.T, e *testEnv)
			count int64
		}{
			{"one wrong attempt counted", func(t *testing.T, e *testEnv) {
				e.srv.recordFailure(context.Background(), fix8LPeer, "operator")
			}, 1},
			{"the attempt would reach the threshold", func(t *testing.T, e *testEnv) {
				fix9LSeed(t, e, "peer_user", fix8LPeer+"|operator", peerMaxFailures-1)
				fix9LSeed(t, e, "user", "operator", peerMaxFailures-1)
			}, peerMaxFailures - 1},
		} {
			t.Run(c.name+": "+s.name, func(t *testing.T) {
				tg := c.setup(t)
				s.seed(t, tg.e)
				fix8LWantCounts(t, tg.e, "premise", s.count)
				before := len(secAuditRows(t, tg.e, c.action))
				fix8MFillVerifyGate(t, tg.e)
				code, body := tg.post(t, testPassword)
				ok := body == want.answer
				if want.page {
					ok = strings.Contains(body, want.answer)
				}
				if code != http.StatusServiceUnavailable || !ok {
					t.Fatalf("%d %q, want 503 %q", code, fix10Said(body), want.answer)
				}
				tg.unchanged(t)
				fix8LWantCounts(t, tg.e, "after the busy refusal", s.count)
				fix9LNotArmed(t, tg.e)
				fix10OneDeny(t, secAuditRows(t, tg.e, c.action)[before:], fix8LPeer, "server busy")
			})
		}
	}
}

// A re-auth whose client leaves while it waits for the verify gate is busy, as one the gate kept waiting: not counted,
// and audited as "server busy" although its request has ended.
func TestFix10ReauthClientGoneWhileWaitingIsBusy(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.recordFailure(context.Background(), fix8LPeer, "operator")
	fix8MFillVerifyGate(t, e)
	ctx, cancel := context.WithTimeout(fix10ReauthCtx(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	got := e.srv.reauth(fix10ReauthRequest(ctx, testPassword), "app_delete", "shop", false)
	if took := time.Since(began); took > 1500*time.Millisecond {
		t.Fatalf("premise: the wait for the gate must end with its client, it took %s", took)
	}
	if got != reauthBusy {
		t.Fatalf("reauth = %v, want reauthBusy", got)
	}
	fix8LWantCounts(t, e, "after a client gone while waiting", 1)
	fix9LNotArmed(t, e)
	fix10OneDeny(t, secAuditRows(t, e, "app_delete"), fix8LPeer, "server busy")
}

// verifyOperatorPassword tells a password it did not check from a wrong one: an empty password and an unknown user
// are checked, wrong ones, at once and without the gate; with the gate full for 2 s, or ctx gone while waiting for it,
// the password is not checked.
func TestFix10VerifyOperatorPasswordTellsUncheckedFromWrong(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	for _, c := range []struct {
		name, user, password string
		ok                   bool
	}{
		{"the right password", "operator", testPassword, true},
		{"a wrong password", "operator", "not-the-password", false},
	} {
		if ok, checked := e.srv.verifyOperatorPassword(ctx, c.user, c.password); ok != c.ok || !checked {
			t.Fatalf("%s: ok %v, checked %v; want %v, true", c.name, ok, checked, c.ok)
		}
	}
	fix8MFillVerifyGate(t, e)
	began := time.Now()
	for _, c := range []struct{ name, user, password string }{
		{"an empty password", "operator", ""},
		{"an unknown user", "nobody", testPassword},
	} {
		if ok, checked := e.srv.verifyOperatorPassword(ctx, c.user, c.password); ok || !checked {
			t.Fatalf("%s with the gate full: ok %v, checked %v; want false, true", c.name, ok, checked)
		}
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("an empty password and an unknown user took %s: they waited for the gate", took)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if ok, checked := e.srv.verifyOperatorPassword(gone, "operator", testPassword); ok || checked {
		t.Fatalf("ctx gone while waiting for the gate: ok %v, checked %v; want false, false", ok, checked)
	}
	if ok, checked := e.srv.verifyOperatorPassword(ctx, "operator", testPassword); ok || checked {
		t.Fatalf("the gate full for 2 s: ok %v, checked %v; want false, false", ok, checked)
	}
}

// --- audit entries outlive the request ---

// A wrong sign-in whose client leaves while its password is checked leaves its "invalid password" entry, with the
// client's User-Agent.
func TestFix10SignInFailureIsAuditedWhenTheClientLeaves(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix10LeaveDuringTheCheck(t, e, withClientIP(context.Background(), netip.MustParseAddr(fix10Peer)), func(ctx context.Context) {
		form := url.Values{"username": {"operator"}, "password": {"not-the-password"}}
		r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode())).WithContext(ctx)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("User-Agent", fix10UA)
		e.srv.handleLoginPost(httptest.NewRecorder(), r)
	})
	rows := gapEvents(t, e.srv.db, "login")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Level != string(audit.Security) || rows[0].Detail != "invalid password" ||
		rows[0].Actor != "operator" || rows[0].IP != fix10Peer || rows[0].UA != fix10UA {
		t.Fatalf("login audit rows %+v, want one deny/security %q with the User-Agent", rows, "invalid password")
	}
}

// A sign-in refused by the lockout (locked, or its records unavailable) is audited also when its request has ended.
func TestFix10SignInRefusalsAreAuditedWhenTheClientHasLeft(t *testing.T) {
	for _, c := range []struct {
		name, detail string
		refuse       func(s *Server, ctx context.Context, w http.ResponseWriter, r *http.Request)
	}{
		{"locked out", "locked out", func(s *Server, ctx context.Context, w http.ResponseWriter, r *http.Request) {
			s.loginLocked(ctx, w, r, fix10Peer, "operator")
		}},
		{"lockout unavailable", lockoutUnavailable, func(s *Server, ctx context.Context, w http.ResponseWriter, r *http.Request) {
			s.loginUnavailable(ctx, w, r, fix10Peer, "operator", loginUnavailableLog, errors.New("fix10 database refused"))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			gone, cancel := context.WithCancel(context.Background())
			cancel()
			ctx := audit.WithUserAgent(gone, fix10UA)
			r := httptest.NewRequest(http.MethodPost, "/login", nil).WithContext(ctx)
			r.Header.Set("User-Agent", fix10UA)
			c.refuse(e.srv, ctx, httptest.NewRecorder(), r)
			rows := gapEvents(t, e.srv.db, "login")
			if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Level != string(audit.Security) || rows[0].Detail != c.detail ||
				rows[0].Actor != "operator" || rows[0].IP != fix10Peer || rows[0].UA != fix10UA {
				t.Fatalf("login audit rows %+v, want one deny/security %q with the User-Agent", rows, c.detail)
			}
		})
	}
}

// A re-auth whose request ended before the lockout answered writes no audit entry: nothing was checked and no database
// failed (owner 2026-12-25; it was audited as "lockout unavailable" before). Its caller's answer goes nowhere.
func TestFix12ReauthWhoseClientLeftBeforeTheLockoutIsNotAudited(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	gone, cancel := context.WithCancel(fix10ReauthCtx())
	cancel()
	if got := e.srv.reauth(fix10ReauthRequest(gone, testPassword), "app_delete", "shop", false); got != reauthUnavailable {
		t.Fatalf("reauth = %v, want reauthUnavailable", got)
	}
	if rows := secAuditRows(t, e, "app_delete"); len(rows) != 0 {
		t.Fatalf("app_delete audit rows %+v, want none", rows)
	}
}

// A wrong re-auth whose client leaves while its password is checked leaves its "re-auth failed" entry, and stays
// counted.
func TestFix10ReauthFailureIsAuditedWhenTheClientLeaves(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	var got reauthResult
	fix10LeaveDuringTheCheck(t, e, fix10ReauthCtx(), func(ctx context.Context) {
		got = e.srv.reauth(fix10ReauthRequest(ctx, "not-the-password"), "app_delete", "shop", false)
	})
	if got != reauthFailed {
		t.Fatalf("reauth = %v, want reauthFailed", got)
	}
	fix8LWantCounts(t, e, "a wrong password", 1)
	fix10OneDeny(t, secAuditRows(t, e, "app_delete"), fix8LPeer, "re-auth failed")
}
