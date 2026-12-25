package web

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// The sign-in lockout fails closed: when its records can't be read, or an attempt can't be counted, sign-in and
// every password check (both deletes, a security settings save, Restart Mooring) refuse with "try again" and check
// nothing. An attempt is counted before its password is checked.

const (
	fix8LLoginUnavailable   = "Sign-in is unavailable right now. Try again in a moment."
	fix8LDeleteUnavailable  = "Mooring's database could not be read or written — app not deleted; try again"
	fix8LSaveUnavailable    = "Mooring could not check the sign-in lockout. Try again in a moment. Nothing was saved."
	fix8LRestartUnavailable = "Mooring could not check the sign-in lockout. Try again in a moment. Mooring was not restarted."
	fix8LPeer               = "127.0.0.1"
)

// recordFailure records one failed attempt as sign-in and re-auth do: counted (recordAttempt), then, its check
// failed, the lock armed when the count reached the threshold (armFailure). Tests seed the lockout with it.
func (s *Server) recordFailure(ctx context.Context, peer, user string) {
	if a, _, err := s.recordAttemptOver(ctx, peer, user); err == nil {
		s.armFailure(ctx, peer, user, a)
	}
}

// fix8LMode is a way the lockout's database fails: brk breaks it, raw is a piece of the database's error that must
// reach Mooring's log and never an answer or an audit row, restore undoes brk, after which both counters of
// "operator" from fix8LPeer are after (-1: no row) when nothing was counted meanwhile.
type fix8LMode struct {
	name    string
	raw     string
	brk     func(t *testing.T, e *testEnv)
	restore func(t *testing.T, e *testEnv)
	after   int64
}

var fix8LModes = []fix8LMode{
	{"the lockout can't be read", "locked_until", fix8LBreakReads, func(t *testing.T, e *testEnv) {
		fix8LExec(t, e, `ALTER TABLE login_attempts RENAME COLUMN locked_until_gone TO locked_until`)
	}, -1},
	{"the lockout's rows can't be read, an attempt could be counted", "invalid syntax", fix8LBreakRows, func(t *testing.T, e *testEnv) {
		fix8LExec(t, e, `UPDATE login_attempts SET locked_until = 0`)
	}, 0},
	{"the attempt can't be counted", "fix8 disk is full", fix8LBreakWrites, func(t *testing.T, e *testEnv) {
		fix8LExec(t, e, `DROP TRIGGER fix8_no_insert`)
		fix8LExec(t, e, `DROP TRIGGER fix8_no_update`)
	}, -1},
}

func fix8LExec(t *testing.T, e *testEnv, q string) {
	t.Helper()
	if _, err := e.srv.db.Exec(q); err != nil {
		t.Fatal(err)
	}
}

// fix8LBreakReads makes every read of the lockout fail at once with a database error (not a timeout): the column
// locked() reads is renamed. The other tables still work.
func fix8LBreakReads(t *testing.T, e *testEnv) {
	t.Helper()
	fix8LExec(t, e, `ALTER TABLE login_attempts RENAME COLUMN locked_until TO locked_until_gone`)
	if _, err := e.srv.locked(context.Background(), fix8LPeer, "operator"); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("premise: the lockout read must fail at once, got %v", err)
	}
}

// fix8LBreakRows gives both counters of "operator" from fix8LPeer a row whose locked_until can't be read as a
// number (no failures yet), so locked() fails on them while an attempt could still be counted.
func fix8LBreakRows(t *testing.T, e *testEnv) {
	t.Helper()
	for _, k := range [][2]string{{"peer_user", fix8LPeer + "|operator"}, {"user", "operator"}} {
		if _, err := e.srv.db.Exec(`INSERT INTO login_attempts(scope, key, failures, first_failure, locked_until) VALUES(?, ?, 0, 0, 'unreadable')`, k[0], k[1]); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if _, err := e.srv.locked(ctx, fix8LPeer, "operator"); err == nil {
		t.Fatal("premise: the lockout's rows must not be readable")
	}
	if err := e.srv.countAttempt(ctx, "peer_user", "198.51.100.200|operator", peerLockWindow); err != nil {
		t.Fatalf("premise: an attempt must still be countable, got %v", err)
	}
	fix8LExec(t, e, `DELETE FROM login_attempts WHERE key = '198.51.100.200|operator'`)
}

// fix8LBreakWrites makes every write of the lockout but its clearing fail (a trigger raising on INSERT and on
// UPDATE, as a full disk would) while its reads still work.
func fix8LBreakWrites(t *testing.T, e *testEnv) {
	t.Helper()
	fix8LExec(t, e, `CREATE TRIGGER fix8_no_insert BEFORE INSERT ON login_attempts BEGIN SELECT RAISE(ABORT, 'fix8 disk is full'); END`)
	fix8LExec(t, e, `CREATE TRIGGER fix8_no_update BEFORE UPDATE ON login_attempts BEGIN SELECT RAISE(ABORT, 'fix8 disk is full'); END`)
	ctx := context.Background()
	if locked, err := e.srv.locked(ctx, fix8LPeer, "operator"); locked || err != nil {
		t.Fatalf("premise: the lockout must still be readable, got %v %v", locked, err)
	}
	if err := e.srv.recordAttempt(ctx, fix8LPeer, "operator"); err == nil {
		t.Fatal("premise: an attempt must not be countable")
	}
}

// fix8LRow is the lockout row (scope, key): failures and first_failure, ok false when there is none.
func fix8LRow(t *testing.T, e *testEnv, scope, key string) (failures, first int64, ok bool) {
	t.Helper()
	err := e.srv.db.QueryRow(`SELECT failures, first_failure FROM login_attempts WHERE scope = ? AND key = ?`, scope, key).Scan(&failures, &first)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return failures, first, true
}

// fix8LCounts is the lockout's failures for "operator" from peer and from any address; -1 for a missing row.
func fix8LCounts(t *testing.T, e *testEnv, peer string) (byPeer, byUser int64) {
	t.Helper()
	byPeer, byUser = -1, -1
	if n, _, ok := fix8LRow(t, e, "peer_user", peer+"|operator"); ok {
		byPeer = n
	}
	if n, _, ok := fix8LRow(t, e, "user", "operator"); ok {
		byUser = n
	}
	return byPeer, byUser
}

// fix8LWantCounts fails the test unless both counters of "operator" from fix8LPeer are want (-1: no row).
func fix8LWantCounts(t *testing.T, e *testEnv, what string, want int64) {
	t.Helper()
	if p, u := fix8LCounts(t, e, fix8LPeer); p != want || u != want {
		t.Fatalf("%s: failures %d from the address, %d for the user; want %d and %d", what, p, u, want, want)
	}
}

// --- locked ---

// locked reports a read error instead of "not locked"; a missing row is not locked; a lock found in either scope
// holds whatever the other read returned.
func TestFix8LockedFailsClosed(t *testing.T) {
	future, past := time.Now().Add(time.Hour).Unix(), time.Now().Add(-time.Hour).Unix()
	for _, c := range []struct {
		name             string
		byPeer, byUser   any // nil: no row; int64: locked_until; a string: a locked_until that can't be read
		locked, wantFail bool
	}{
		{"no rows", nil, nil, false, false},
		{"expired locks", past, past, false, false},
		{"the address is locked", future, nil, true, false},
		{"the user is locked", nil, future, true, false},
		{"the address is locked, the user's row can't be read", future, "unreadable", true, false},
		{"the address's row can't be read, the user is locked", "unreadable", future, true, false},
		{"the address's row can't be read", "unreadable", nil, false, true},
		{"the user's row can't be read", past, "unreadable", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			for _, row := range []struct {
				scope, key string
				v          any
			}{{"peer_user", fix8LPeer + "|operator", c.byPeer}, {"user", "operator", c.byUser}} {
				if row.v == nil {
					continue
				}
				if _, err := e.srv.db.Exec(`INSERT INTO login_attempts(scope, key, failures, first_failure, locked_until) VALUES(?, ?, 9, ?, ?)`,
					row.scope, row.key, time.Now().Unix(), row.v); err != nil {
					t.Fatal(err)
				}
			}
			locked, err := e.srv.locked(context.Background(), fix8LPeer, "operator")
			if locked != c.locked || (err != nil) != c.wantFail {
				t.Fatalf("locked = %v, %v; want %v, error %v", locked, err, c.locked, c.wantFail)
			}
		})
	}
	t.Run("the table can't be read", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		fix8LBreakReads(t, e) // asserts the error
		if locked, _ := e.srv.locked(context.Background(), fix8LPeer, "operator"); locked {
			t.Fatal("locked = true on a read error")
		}
	})
}

// undoAttempt takes back one count and nothing else: never below 0, no row made, and a count taken back to 0 ends
// its window, so the next failure starts a new one as if the attempt had not been counted.
func TestFix8UndoTakesBackOneCount(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()

	e.srv.undoAttempt(ctx, attempt{})
	fix8LWantCounts(t, e, "an undo without a count", -1)

	a, _, err := e.srv.recordAttemptOver(ctx, fix8LPeer, "operator")
	if err != nil {
		t.Fatal(err)
	}
	fix8LWantCounts(t, e, "one attempt", 1)
	e.srv.undoAttempt(ctx, a)
	fix8LWantCounts(t, e, "one attempt taken back", 0)
	for _, k := range [][2]string{{"peer_user", fix8LPeer + "|operator"}, {"user", "operator"}} {
		if _, first, _ := fix8LRow(t, e, k[0], k[1]); first != 0 {
			t.Fatalf("%s: first_failure = %d after the only count was taken back, want 0 (no window)", k[0], first)
		}
	}
	e.srv.undoAttempt(ctx, a)
	fix8LWantCounts(t, e, "a second undo", 0)

	before := time.Now().Unix()
	e.srv.recordFailure(ctx, fix8LPeer, "operator")
	if n, first, _ := fix8LRow(t, e, "user", "operator"); n != 1 || first < before {
		t.Fatalf("the next failure: failures %d, first_failure %d; want 1 and a new window from %d", n, first, before)
	}

	// Within a window, a count taken back leaves the window as it was.
	start := time.Now().Unix() - 100 // within both windows
	fix8LExec(t, e, `UPDATE login_attempts SET failures = 3, first_failure = `+strconv.FormatInt(start, 10))
	a, _, err = e.srv.recordAttemptOver(ctx, fix8LPeer, "operator")
	if err != nil {
		t.Fatal(err)
	}
	fix8LWantCounts(t, e, "3 failures and an attempt", 4)
	e.srv.undoAttempt(ctx, a)
	fix8LWantCounts(t, e, "3 failures, an attempt taken back", 3)
	for _, k := range [][2]string{{"peer_user", fix8LPeer + "|operator"}, {"user", "operator"}} {
		if _, first, _ := fix8LRow(t, e, k[0], k[1]); first != start {
			t.Fatalf("%s: first_failure = %d, want %d", k[0], first, start)
		}
	}
	if rows := gapEvents(t, e.srv.db, "login_lockout"); len(rows) != 0 {
		t.Fatalf("lockout events %+v, want none", rows)
	}
}

// --- sign-in ---

// fix8LPost signs in as "operator" with password through the whole middleware chain, its request ending with ctx.
func fix8LPost(t *testing.T, e *testEnv, ctx context.Context, password string) *httptest.ResponseRecorder {
	t.Helper()
	get := e.req(t, "GET", "/login", secPeer, nil, nil, nil)
	csrf := cookieByName(get, e.srv.csrfCookieName())
	if csrf == nil {
		t.Fatal("no CSRF cookie on GET /login")
	}
	form := url.Values{"username": {"operator"}, "password": {password}, "csrf_token": {csrf.Value}}
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode())).WithContext(ctx)
	r.RemoteAddr = secPeer
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://example.com")
	r.AddCookie(csrf)
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, r)
	return rec
}

// While the lockout can't be read, or an attempt can't be counted, every sign-in is refused with 503 and the login
// page saying so, the right password included, however many are sent: nothing is checked, no session is made,
// each refusal is audited as "lockout unavailable" and the database's error is only in Mooring's log. Once the
// database works again, the right password signs in.
func TestFix8LoginRefusedWhileTheLockoutIsUnavailable(t *testing.T) {
	for _, m := range fix8LModes {
		t.Run(m.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			logs := fix4Logs(e, slog.LevelWarn)
			m.brk(t, e)
			passwords := []string{}
			for range peerMaxFailures + 5 {
				passwords = append(passwords, "not-the-password")
			}
			passwords = append(passwords, testPassword)
			for i, pw := range passwords {
				sess, post := e.login(t, secPeer, pw, "")
				body := readBody(post)
				if post.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, fix8LLoginUnavailable) {
					t.Fatalf("attempt %d: %d, want 503 with %q:\n%s", i+1, post.StatusCode, fix8LLoginUnavailable, body)
				}
				if sess != nil {
					t.Fatalf("attempt %d: a session was made", i+1)
				}
				if ct, cc := post.Header.Get("Content-Type"), post.Header.Get("Cache-Control"); !strings.HasPrefix(ct, "text/html") || cc != "no-store" {
					t.Fatalf("attempt %d: Content-Type %q, Cache-Control %q", i+1, ct, cc)
				}
				if !strings.Contains(body, `action="/login"`) || strings.Contains(body, m.raw) || strings.Contains(body, "Invalid credentials") {
					t.Fatalf("attempt %d: the page must be the login form without the database's error:\n%s", i+1, body)
				}
			}
			rows := gapEvents(t, e.srv.db, "login")
			if len(rows) != len(passwords) {
				t.Fatalf("login audit rows %+v, want %d", rows, len(passwords))
			}
			for _, r := range rows {
				if r.Outcome != string(audit.Deny) || r.Level != string(audit.Security) || r.Detail != "lockout unavailable" ||
					r.Actor != "operator" || r.IP != fix8LPeer || strings.Contains(r.Detail, m.raw) {
					t.Fatalf("login audit row %+v, want deny/security %q", r, "lockout unavailable")
				}
			}
			if !strings.Contains(logs.String(), m.raw) {
				t.Fatalf("Mooring's log does not have the database's error %q:\n%s", m.raw, logs.String())
			}
			m.restore(t, e)
			fix8LWantCounts(t, e, "nothing counted while the database refused", m.after)
			if sess, post := e.login(t, secPeer, testPassword, ""); sess == nil {
				t.Fatalf("once the database works again: %d, no session", post.StatusCode)
			}
		})
	}
}

// With the lockout working, sign-in counts as before: wrong passwords are counted, the right one clears the count
// and, even as the attempt that reaches the threshold, arms no lock; the threshold of wrong ones arms it once, and
// the right password is then refused with "Too many attempts", not counted.
func TestFix8LoginCountsAsBefore(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	wrong := func(i int) {
		t.Helper()
		sess, post := e.login(t, secPeer, "not-the-password", "")
		if body := readBody(post); sess != nil || post.StatusCode != http.StatusOK || !strings.Contains(body, "Invalid credentials.") {
			t.Fatalf("wrong password %d: %d, session %v:\n%s", i, post.StatusCode, sess != nil, body)
		}
	}
	for i := range peerMaxFailures - 1 {
		wrong(i + 1)
	}
	fix8LWantCounts(t, e, "threshold-1 wrong passwords", peerMaxFailures-1)
	if sess, post := e.login(t, secPeer, testPassword, ""); sess == nil {
		t.Fatalf("the right password as the threshold's attempt: %d, no session", post.StatusCode)
	}
	fix8LWantCounts(t, e, "after the right password", -1)
	if rows := gapEvents(t, e.srv.db, "login_lockout"); len(rows) != 0 {
		t.Fatalf("the right password armed a lock: %+v", rows)
	}

	for i := range peerMaxFailures {
		wrong(i + 1)
	}
	if rows := gapEvents(t, e.srv.db, "login_lockout"); len(rows) != 1 || rows[0].Target != "peer_user" {
		t.Fatalf("lockout events after the threshold of wrong passwords: %+v, want one for the address", rows)
	}
	sess, post := e.login(t, secPeer, testPassword, "")
	if body := readBody(post); sess != nil || !strings.Contains(body, "Too many attempts. Try again later.") {
		t.Fatalf("the right password once locked out: session %v:\n%s", sess != nil, body)
	}
	fix8LWantCounts(t, e, "a refusal of the lock", peerMaxFailures)
}

// A sign-in the server was too busy to check (the verify gate full: 503 "server busy"), or whose client left while
// it waited for the gate, is not counted.
func TestFix8LoginNotCheckedIsNotCounted(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.login(t, secPeer, "not-the-password", "")
	fix8LWantCounts(t, e, "one wrong password", 1)

	for range cap(e.srv.verifySem) {
		e.srv.verifySem <- struct{}{}
	}
	drained := false
	drain := func() {
		if !drained {
			drained = true
			for range cap(e.srv.verifySem) {
				<-e.srv.verifySem
			}
		}
	}
	t.Cleanup(drain)

	rec := fix8LPost(t, e, context.Background(), "not-the-password")
	if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != "server busy, try again" {
		t.Fatalf("busy: %d %q, want 503 %q", rec.Code, rec.Body.String(), "server busy, try again")
	}
	fix8LWantCounts(t, e, "a busy refusal", 1)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	rec = fix8LPost(t, e, ctx, "not-the-password")
	if took := time.Since(start); took > 1500*time.Millisecond || rec.Body.Len() != 0 {
		t.Fatalf("premise: the request must end with its client, after %s with %q", took, rec.Body.String())
	}
	fix8LWantCounts(t, e, "a client gone while waiting", 1)

	drain()
	if sess, post := e.login(t, secPeer, testPassword, ""); sess == nil {
		t.Fatalf("the right password: %d, no session", post.StatusCode)
	}
}

// --- re-authentication ---

// fix8LTarget is a page behind reauth: post sends the right or a wrong password (and a valid 2FA code when the
// page needs one) and returns the answer; unchanged fails the test unless the page did nothing.
type fix8LTarget struct {
	e         *testEnv
	post      func(t *testing.T, password string) (int, string)
	unchanged func(t *testing.T)
}

type fix8LCaller struct {
	name, action string
	answer       string // the answer's body; within the page when page
	page         bool
	setup        func(t *testing.T) fix8LTarget
}

var fix8LCallers = []fix8LCaller{
	{"app delete", "app_delete", fix8LDeleteUnavailable, false, fix8LAppDelete},
	{"provisioned delete", "provision_delete", fix8LDeleteUnavailable, false, fix8LProvDelete},
	{"settings save", settingsstore.AuditSave, fix8LSaveUnavailable, true, fix8LSettingsSave},
	{"settings restart", settingsstore.AuditRestart, fix8LRestartUnavailable, true, fix8LSettingsRestart},
}

func fix8LAppDelete(t *testing.T) fix8LTarget {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	sess, csrf := e.authed(t)
	return fix8LTarget{e: e,
		post: func(t *testing.T, password string) (int, string) {
			resp := e.req(t, "POST", "/apps/shop/delete", secPeer, map[string]string{"Origin": "https://example.com"},
				[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}, "password": {password}})
			return resp.StatusCode, strings.TrimSpace(readBody(resp))
		},
		unchanged: func(t *testing.T) {
			if _, ok, err := e.srv.gitStore.Get(context.Background(), "shop"); !ok || err != nil {
				t.Errorf("the app was deleted (%v, %v)", ok, err)
			}
		},
	}
}

func fix8LProvDelete(t *testing.T) fix8LTarget {
	f := newFix7PDEnv(t, "")
	return fix8LTarget{e: f.testEnv,
		post: func(t *testing.T, password string) (int, string) {
			resp, body := f.del(t, "shop", url.Values{"password": {password}})
			return resp.StatusCode, body
		},
		unchanged: func(t *testing.T) { f.intact(t, "shop") },
	}
}

func fix8LSettingsSave(t *testing.T) fix8LTarget {
	w := webSetup(t, webSetOpts{totp: true})
	owner := w.session(t, "operator")
	idle := w.srv.sessions.IdleTimeout()
	return fix8LTarget{e: w.testEnv,
		post: func(t *testing.T, password string) (int, string) {
			resp, body := w.post(t, "/settings/general", owner, webForm(0, "v.session.idle_timeout", "30m", "password", password, "totp", w.code(t)))
			return resp.StatusCode, body
		},
		unchanged: func(t *testing.T) {
			if n := w.versions(t); n != 0 || w.srv.sessions.IdleTimeout() != idle {
				t.Errorf("%d versions stored, idle timeout %v (was %v)", n, w.srv.sessions.IdleTimeout(), idle)
			}
		},
	}
}

func fix8LSettingsRestart(t *testing.T) fix8LTarget {
	w := webSetup(t, webSetOpts{totp: true})
	owner := w.session(t, "operator")
	return fix8LTarget{e: w.testEnv,
		post: func(t *testing.T, password string) (int, string) {
			resp, body := w.post(t, "/settings/restart", owner, webForm(0, "password", password, "totp", w.code(t)))
			return resp.StatusCode, body
		},
		unchanged: func(t *testing.T) {
			if len(w.restarts) != 0 {
				t.Errorf("restarted: %q", w.restarts)
			}
		},
	}
}

// While the lockout can't be read, or an attempt can't be counted, every page behind reauth refuses with 503 and
// its own message, the right password included, however many are sent: nothing is checked, deleted, saved or
// restarted, each refusal is audited as "lockout unavailable", and the database's error is only in Mooring's log.
func TestFix8ReauthRefusedWhileTheLockoutIsUnavailable(t *testing.T) {
	for _, c := range fix8LCallers {
		for _, m := range fix8LModes {
			t.Run(c.name+": "+m.name, func(t *testing.T) {
				tg := c.setup(t)
				logs := fix4Logs(tg.e, slog.LevelWarn)
				m.brk(t, tg.e)
				before := len(secAuditRows(t, tg.e, c.action))
				passwords := []string{}
				for range peerMaxFailures + 5 {
					passwords = append(passwords, "not-the-password")
				}
				passwords = append(passwords, testPassword)
				for i, pw := range passwords {
					code, body := tg.post(t, pw)
					ok := body == c.answer
					if c.page {
						ok = strings.Contains(body, c.answer)
					}
					if code != http.StatusServiceUnavailable || !ok || strings.Contains(body, m.raw) {
						t.Fatalf("attempt %d: %d %q, want 503 %q", i+1, code, body, c.answer)
					}
				}
				tg.unchanged(t)
				rows := secAuditRows(t, tg.e, c.action)[before:]
				if len(rows) != len(passwords) {
					t.Fatalf("%s audit rows %+v, want %d", c.action, rows, len(passwords))
				}
				for _, r := range rows {
					if r.Outcome != string(audit.Deny) || r.Level != string(audit.Security) || r.Detail != "lockout unavailable" ||
						r.Actor != "operator" || r.IP != fix8LPeer {
						t.Fatalf("%s audit row %+v, want deny/security %q", c.action, r, "lockout unavailable")
					}
				}
				if !strings.Contains(logs.String(), m.raw) {
					t.Fatalf("Mooring's log does not have the database's error %q:\n%s", m.raw, logs.String())
				}
				m.restore(t, tg.e)
				fix8LWantCounts(t, tg.e, "nothing counted while the database refused", m.after)
			})
		}
	}
}

// A 2FA code this session's last re-auth used, sent again with the right password, is still not counted: the
// count taken before the check is taken back, and earlier failures stay as they were.
func TestFix8ReauthReusedCodeIsNotCounted(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true})
	owner := w.session(t, "operator")
	code := w.code(t)
	w.restartErr = errors.New("the service would not start")
	if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code)); resp.StatusCode != http.StatusConflict {
		t.Fatalf("premise: the restart is refused after the check, got %d", resp.StatusCode)
	}
	if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", "not-the-password", "totp", code)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong password: %d, want 403", resp.StatusCode)
	}
	fix8LWantCounts(t, w.testEnv, "one wrong password", 1)
	resp, body := w.post(t, "/settings/general", owner, webForm(0, "v.session.idle_timeout", "30m", "password", testPassword, "totp", code))
	if want := reauthCodeUsed + " Nothing was saved."; resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, want) {
		t.Fatalf("the same code again: %d, want 422 with %q", resp.StatusCode, want)
	}
	fix8LWantCounts(t, w.testEnv, "a reused code", 1)
	if n := w.versions(t); n != 0 {
		t.Fatalf("%d versions stored", n)
	}
}

// --- the provisioned delete's protected refusal ---

// A protected project's provisioned delete is refused as an app delete's is: 403 "protected project", with a
// provision_delete deny entry; nothing deleted, nothing counted.
func TestFix8ProvisionDeleteAuditsAProtectedProject(t *testing.T) {
	f := newFix7PDEnv(t, "")
	f.srv.cfg.ProtectedProjects = []string{"shop"}
	resp, body := f.del(t, "shop", url.Values{"password": {testPassword}})
	if resp.StatusCode != http.StatusForbidden || body != "protected project" {
		t.Fatalf("answer %d %q, want 403 %q", resp.StatusCode, body, "protected project")
	}
	f.intact(t, "shop")
	rows := secAuditRows(t, f.testEnv, "provision_delete")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Level != string(audit.Security) || rows[0].Detail != "protected project" ||
		rows[0].Actor != "operator" || rows[0].IP != fix8LPeer || rows[0].Target != "shop" {
		t.Fatalf("audit rows %+v, want one deny/security %q", rows, "protected project")
	}
	fix8LWantCounts(t, f.testEnv, "a protected project's refusal", -1)
}
