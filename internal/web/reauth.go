package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/crypto"
)

// reauthResult is the outcome of reauth.
type reauthResult int

const (
	reauthOK          reauthResult = iota
	reauthLocked                   // the login lockout holds for this address or user, or this attempt's count is past a threshold: nothing was checked
	reauthFailed                   // the password or the 2FA code was wrong: counted toward the lockout
	reauthNo2FA                    // need2FA and the user has no 2FA set up: nothing was checked
	reauthReused                   // the password was right and the 2FA code is the one this session's last successful re-auth used: refused, not counted
	reauthUnavailable              // the lockout could not be read, the attempt could not be counted toward it (nothing was checked), or its right 2FA code's use could not be recorded (not counted); also, with no audit entry, when the request ended before the lockout answered
	reauthBusy                     // the verify gate stayed full for 2 s, or the request ended while waiting for it: nothing was checked, not counted
)

// reauthCodeUsed starts the refusal of reauthReused; the caller adds what was not done.
const reauthCodeUsed = "This 2FA code was already used. Enter the next code."

// reauthLastKey + ":" + username holds the TOTP step and the session (reauthSession) of that user's
// last successful re-auth, so the same session sending that code again (a form resubmitted after a
// refusal that came after the check) is told apart from a wrong or stolen code.
const reauthLastKey = "auth_reauth_last"

// reauth re-authenticates the signed-in user for a sensitive action from the request's form fields
// "password" and "totp", behind the same lockout as login: an attempt counts toward it, counted before
// the password is checked, so no such endpoint can be used to guess the password; one whose lockout
// can't be read or counted is refused unchecked (reauthUnavailable), one counted past a threshold too
// (reauthLocked), and one the server was too busy to check is not counted (reauthBusy). A user with 2FA
// must give a code too; need2FA refuses a user without 2FA. Every refusal is audited as action on
// target (Level Security), with the request's User-Agent, on a context of its own (afterAction): also
// when the client has left.
func (s *Server) reauth(r *http.Request, action, target string, need2FA bool) reauthResult {
	// The UA rides on ctx so the deny entries and the lockout event armFailure may write carry it. A request through
	// the server's middleware has it there already; set here too, so it does not depend on the caller's ctx.
	ctx := audit.WithUserAgent(r.Context(), r.UserAgent())
	actor := sessionUser(r)
	peer := ClientIP(ctx).String()
	deny := func(detail string) {
		actx, cancel := afterAction(ctx)
		defer cancel()
		_ = s.audit.Log(actx, audit.Event{Actor: actor, IP: peer, Action: action, Target: target, Outcome: audit.Deny, Level: audit.Security, Detail: detail})
	}
	unavailable := func(msg string, err error) reauthResult {
		if clientGone(ctx, err) {
			// Intentional: no audit entry and no warning, as a sign-in's (loginUnavailable): the client left before the
			// lockout answered, so nothing was checked and no database failed. The caller's answer goes nowhere.
			s.log.Debug("re-auth: the client left before the sign-in lockout answered", "action", action, "target", target)
			return reauthUnavailable
		}
		s.log.Warn(msg, "action", action, "target", target, "err", err)
		deny(lockoutUnavailable)
		return reauthUnavailable
	}
	const lockoutLog = "re-auth refused: the sign-in lockout could not be read or the attempt counted"
	if need2FA && !s.security().totpEnabled(actor) {
		deny("2FA not set up")
		return reauthNo2FA
	}
	isLocked, err := s.locked(ctx, peer, actor)
	if err != nil {
		return unavailable(lockoutLog, err)
	}
	if isLocked {
		deny("locked out")
		return reauthLocked
	}
	att, over, err := s.recordAttemptOver(ctx, peer, actor)
	if err != nil {
		return unavailable(lockoutLog, err)
	}
	if over {
		// Intentional: refused as locked without its check and kept counted, as a sign-in is (handleLoginPost).
		deny("locked out")
		return reauthLocked
	}
	// Password first; TOTP only checked when the password matched (&&-short-circuit) so a
	// wrong password can't burn the single-use TOTP watermark.
	code := r.PostFormValue("totp")
	pwOK, checked := s.verifyOperatorPassword(ctx, actor, r.PostFormValue("password"))
	if !checked {
		// Intentional: not counted toward the lockout (its count, and a lock it set again, are taken back) and arms
		// nothing, as a sign-in the verify gate kept waiting (handleLoginPost): the password was not checked, so it was
		// no guess.
		s.undoAttempt(ctx, att)
		deny("server busy")
		return reauthBusy
	}
	if pwOK {
		res, terr := s.checkTOTPOnce(ctx, actor, code)
		switch res {
		case totpPassed:
			s.clearFailures(ctx, peer, actor)
			s.reauthRemember(ctx, r, actor, code)
			return reauthOK
		case totpReplayed:
			if s.reauthSameSession(ctx, r, actor, code) {
				// Intentional: not counted toward the lockout (its count is taken back): the password was
				// right and the code is the one this session itself used last (a resubmitted form). The
				// code stays refused.
				s.undoAttempt(ctx, att)
				deny("2FA code already used by this session")
				return reauthReused
			}
		case totpCheckFailed:
			// Intentional: not counted (its count is taken back), and answered as unavailable: the password and the
			// code were right, only their use could not be recorded, as a sign-in's (handleLoginPost).
			s.undoAttempt(ctx, att)
			return unavailable("re-auth refused: the 2FA code's use could not be recorded", terr)
		}
	}
	s.armFailure(ctx, peer, actor, att)
	deny("re-auth failed")
	return reauthFailed
}

// reauthSession identifies the request's session for reauthLastKey: a hash of the session cookie, so
// the raw session id is not kept in a second place. "" without the cookie.
func (s *Server) reauthSession(r *http.Request) string {
	c, err := r.Cookie(s.cookieName())
	if err != nil || c.Value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("reauth-session\x00" + c.Value))
	return hex.EncodeToString(sum[:])
}

// reauthStep is the TOTP step code matches now (within the validity window checkTOTPOnce allows).
func (s *Server) reauthStep(username, code string) (uint64, bool) {
	u, ok := s.security().user(username)
	if !ok || u.totpSecret == "" {
		return 0, false
	}
	return crypto.ValidateTOTPStep(u.totpSecret, code, time.Now(), 1)
}

// reauthRemember records the step of the code a successful re-auth used and the session that used it.
func (s *Server) reauthRemember(ctx context.Context, r *http.Request, username, code string) {
	sess := s.reauthSession(r)
	step, ok := s.reauthStep(username, code)
	if sess == "" || !ok {
		return
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO settings(key, value) VALUES(@k, @v) ON CONFLICT(key) DO UPDATE SET value = @v`,
		sql.Named("k", reauthLastKey+":"+username), sql.Named("v", strconv.FormatUint(step, 10)+" "+sess)); err != nil {
		// A resubmit of this code then counts as a failed sign-in, as before this record existed.
		s.log.Warn("re-auth: could not record the 2FA code's use", "err", err)
	}
}

// reauthSameSession reports whether code is the one this request's session used in username's last
// successful re-auth, and is still within its validity window.
func (s *Server) reauthSameSession(ctx context.Context, r *http.Request, username, code string) bool {
	sess := s.reauthSession(r)
	step, ok := s.reauthStep(username, code)
	if sess == "" || !ok {
		return false
	}
	// On a context of its own (afterAction): a client leaving at this moment must not turn the session's own re-sent
	// code into a wrong attempt.
	rctx, cancel := afterAction(ctx)
	defer cancel()
	var v string
	err := s.db.QueryRowContext(rctx, `SELECT value FROM settings WHERE key = ?`, reauthLastKey+":"+username).Scan(&v)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.log.Warn("re-auth: could not read the 2FA code's last use", "err", err)
		}
		return false
	}
	lastStep, lastSess, ok := strings.Cut(v, " ")
	return ok && lastStep == strconv.FormatUint(step, 10) && hmac.Equal([]byte(lastSess), []byte(sess))
}
