package web

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/crypto"
)

// totpLastStepKey + ":" + username holds that user's last consumed TOTP time step, so a
// code cannot be replayed within its validity window (review #4).
const totpLastStepKey = "auth_totp_last_step"

// requireAuth gates protected routes (pipeline step 6). Unauthenticated GETs are
// redirected to /login; other methods get 401. It runs BEFORE requireCSRF where
// both wrap a state-changing handler.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if SessionFrom(r.Context()) == nil {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// requirePerm gates a handler behind BOTH a valid session (requireAuth) AND the acting user's
// ROLE having capability `perm` ("view" | "deploy" | "admin"). viewer→view only, deployer→
// view+deploy, owner→everything. Fail-closed: a user whose role can't be resolved is denied.
// GET pages stay on requireAuth (= view for any authenticated user); this wraps the mutating
// (and secret-exfil) routes. Denials are audited.
func (s *Server) requirePerm(perm string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		user := sessionUser(r)
		role, ok := s.security().role(user)
		if !ok || !role.Can(perm) {
			_ = s.audit.Log(r.Context(), audit.Event{
				Actor: user, IP: ClientIP(r.Context()).String(), Action: "rbac_deny",
				Target: r.Method + " " + r.URL.Path, Outcome: audit.Deny, Level: audit.Security,
				Detail: "role lacks '" + perm + "'", UA: r.UserAgent(),
			})
			http.Error(w, "forbidden — your role can't perform this action", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	if SessionFrom(r.Context()) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderLogin(w, r, "")
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	// The UA rides on ctx so the lockout event armFailure may write carries it too.
	ctx := audit.WithUserAgent(r.Context(), r.UserAgent())
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	username := r.PostFormValue("username")
	password := r.PostFormValue("password")
	totp := r.PostFormValue("totp")
	peer := ClientIP(ctx).String()
	sec := s.security()

	// Lockout check first (plan §5.2). A generic message — never reveal whether
	// the username exists or whether the lock is peer- or user-scoped.
	isLocked, err := s.locked(ctx, peer, username)
	if err != nil {
		s.loginUnavailable(ctx, w, r, peer, username, loginUnavailableLog, err)
		return
	}
	if isLocked {
		s.loginLocked(ctx, w, r, peer, username)
		return
	}
	// Counted before the password is checked, so an attempt the lockout can't count is never checked.
	att, over, err := s.recordAttemptOver(ctx, peer, username)
	if err != nil {
		s.loginUnavailable(ctx, w, r, peer, username, loginUnavailableLog, err)
		return
	}
	if over {
		// Intentional: refused as locked without its check, the right password included, and kept counted: it is
		// past a threshold that concurrent attempts reached before the lock was armed, or counted while the lock
		// runs (also while another attempt's check holds the lock it set again once this window's lock ended), so
		// checking it would be a guess beyond the limit.
		s.loginLocked(ctx, w, r, peer, username)
		return
	}

	// Resolve the submitted username to a user; argon2id verify ALWAYS runs (dummy hash on a
	// miss) so response timing never reveals whether the user exists.
	u, userMatch := sec.user(username)
	hashToCheck := sec.dummyHash
	if userMatch {
		hashToCheck = u.passwordHash
	}
	// Bounded-concurrency gate around the expensive argon2id verify so a burst of
	// concurrent logins can't OOM a tiny box (review #10). Acquire, verify,
	// release immediately.
	// Intentional: when the gate stays full, or the client leaves while waiting for it, the attempt's count is
	// taken back, and a lock it set again given back (undoAttempt): its password was not checked, so it was no guess.
	select {
	case s.verifySem <- struct{}{}:
	case <-time.After(2 * time.Second):
		s.undoAttempt(ctx, att)
		http.Error(w, "server busy, try again", http.StatusServiceUnavailable)
		return
	case <-ctx.Done():
		s.undoAttempt(ctx, att)
		return
	}
	pwOK, _ := crypto.VerifyPassword(hashToCheck, []byte(password))
	<-s.verifySem
	ok := userMatch && pwOK
	why := "invalid password"
	if !userMatch {
		why = "unknown user"
	}

	// TOTP, when configured. Only checked when the password already matched (&&
	// short-circuits), so an attacker without the password can't burn the watermark.
	if ok {
		res, terr := s.checkTOTPOnce(ctx, username, totp)
		switch res {
		case totpPassed:
		case totpReplayed:
			ok, why = false, "TOTP code already used"
		case totpCheckFailed:
			// Intentional: refused as unavailable, not as a failure, and its count taken back: the password and the
			// code were right, only their use could not be recorded (single-use watermark), so it was no guess.
			s.undoAttempt(ctx, att)
			s.loginUnavailable(ctx, w, r, peer, username, login2FAUnrecordedLog, terr)
			return
		default:
			ok, why = false, "invalid TOTP code"
		}
	}

	if !ok {
		s.armFailure(ctx, peer, username, att)
		// Intentional: the audit row says which check failed (so the SIEM can tell a guessed
		// password from a stolen one missing its second factor); the response is the same for
		// every reason, so it confirms neither a username nor a password.
		s.auditLoginDeny(ctx, r, peer, username, why)
		s.renderLogin(w, r, "Invalid credentials.")
		return
	}

	// Success: clear counters, mint a session for the RESOLVED acting user (not the owner).
	s.clearFailures(ctx, peer, username)
	rawID, err := s.sessions.Create(ctx, username, peer, r.UserAgent())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.setSessionCookie(w, rawID)
	_ = s.audit.Log(ctx, audit.Event{
		Actor: username, IP: peer, Action: "login", Outcome: audit.OK, Level: audit.Security,
		UA: r.UserAgent(),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// loginLocked refuses a sign-in held by the lockout: locked, or counted past a threshold. A generic message — never
// reveal whether the username exists or whether the lock is peer- or user-scoped.
func (s *Server) loginLocked(ctx context.Context, w http.ResponseWriter, r *http.Request, peer, username string) {
	s.auditLoginDeny(ctx, r, peer, username, "locked out")
	s.renderLogin(w, r, "Too many attempts. Try again later.")
}

// auditLoginDeny writes the audit entry of a refused sign-in on a context of its own (afterAction): a client that
// leaves during the password check still leaves the entry the security log's sign-in rules count.
func (s *Server) auditLoginDeny(ctx context.Context, r *http.Request, peer, username, detail string) {
	actx, cancel := afterAction(ctx)
	defer cancel()
	_ = s.audit.Log(actx, audit.Event{
		Actor: username, IP: peer, Action: "login", Outcome: audit.Deny,
		Level: audit.Security, Detail: detail, UA: r.UserAgent(),
	})
}

// loginUnavailableMsg is the login page's answer (503) when Mooring's database failed the sign-in: the lockout could
// not be read, the attempt counted, or the 2FA code's use recorded.
const loginUnavailableMsg = "Sign-in is unavailable right now. Try again in a moment."

// The log lines of loginUnavailable.
const (
	loginUnavailableLog   = "sign-in refused: the lockout could not be read or the attempt counted"
	login2FAUnrecordedLog = "sign-in refused: the 2FA code's use could not be recorded"
)

// loginUnavailable refuses a sign-in that Mooring's database failed, logging msg: the database's error goes to
// Mooring's log only, never to the page or the audit entry.
func (s *Server) loginUnavailable(ctx context.Context, w http.ResponseWriter, r *http.Request, peer, username, msg string, err error) {
	if clientGone(ctx, err) {
		// Intentional: no audit entry, no warning and no page: the client left before the lockout answered, so nothing
		// was checked and no database failed (owner 2026-12-25). A count already made stays.
		s.log.Debug("sign-in: the client left before the lockout answered", "err", err)
		return
	}
	s.log.Warn(msg, "err", err)
	s.auditLoginDeny(ctx, r, peer, username, lockoutUnavailable)
	s.renderLogin(&statusWriter{ResponseWriter: w, status: http.StatusServiceUnavailable}, r, loginUnavailableMsg)
}

// statusWriter answers status where the page written to it would answer 200: render sets no status. A status
// written explicitly (render's 500 on a template error) is kept.
type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(w.status)
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// totpResult is the outcome of checkTOTPOnce.
type totpResult int

const (
	totpPassed      totpResult = iota // the code was valid and unused, or the user has no 2FA
	totpWrong                         // unknown user, or a missing, malformed or wrong code
	totpReplayed                      // a valid code whose step (or a later one) was already used
	totpCheckFailed                   // a valid code whose use (the watermark write) could not be recorded
)

// verifyTOTPOnce validates a TOTP code against the configured secret and atomically
// advances the single-use watermark so the same code can't be replayed within its
// window — across login AND any other re-auth (e.g. the destructive app-delete). When
// 2FA is not configured it returns true (nothing to check). Not widened under clock
// skew (plan §5.9). Callers must gate this behind a prior password match (&&-short-
// circuit) so an attacker without the password can't burn the watermark.
func (s *Server) verifyTOTPOnce(ctx context.Context, username, code string) bool {
	res, _ := s.checkTOTPOnce(ctx, username, code)
	return res == totpPassed
}

// checkTOTPOnce is verifyTOTPOnce reporting why a code was refused; the error is the watermark write's, with
// totpCheckFailed only.
func (s *Server) checkTOTPOnce(ctx context.Context, username, code string) (totpResult, error) {
	sec := s.security()
	u, ok := sec.user(username)
	if !ok {
		return totpWrong, nil // unknown user — fail closed
	}
	if u.totpSecret == "" {
		return totpPassed, nil // 2FA not configured for this user
	}
	step, vok := crypto.ValidateTOTPStep(u.totpSecret, code, time.Now(), 1)
	if !vok {
		return totpWrong, nil
	}
	// The single-use watermark is PER USER (a code is one secret's; one user's login must not
	// burn another's watermark within the same 30s step).
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO settings(key, value) VALUES(@k, @s)
		 ON CONFLICT(key) DO UPDATE SET value = @s WHERE CAST(value AS INTEGER) < @s`,
		sql.Named("k", totpLastStepKey+":"+username), sql.Named("s", int64(step))) // #nosec G115 -- step is the TOTP counter of time.Now() within one step (Unix seconds / 30), far below 2^63
	if err != nil {
		return totpCheckFailed, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return totpReplayed, nil // n==0 → already consumed (replay)
	}
	return totpPassed, nil
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if c, err := r.Cookie(s.cookieName()); err == nil && c.Value != "" {
		_ = s.sessions.Delete(ctx, c.Value)
	}
	s.clearSessionCookie(w)
	if sess := SessionFrom(ctx); sess != nil {
		_ = s.audit.Log(ctx, audit.Event{
			Actor: sess.Username, IP: ClientIP(ctx).String(), Action: "logout", Outcome: audit.OK,
			UA: r.UserAgent(),
		})
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
