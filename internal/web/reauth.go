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
	reauthOK     reauthResult = iota
	reauthLocked              // the login lockout holds for this address or user: nothing was checked
	reauthFailed              // the password or the 2FA code was wrong: counted toward the lockout
	reauthNo2FA               // need2FA and the user has no 2FA set up: nothing was checked
	reauthReused              // the password was right and the 2FA code is the one this session's last successful re-auth used: refused, not counted
)

// reauthCodeUsed starts the refusal of reauthReused; the caller adds what was not done.
const reauthCodeUsed = "This 2FA code was already used. Enter the next code."

// reauthLastKey + ":" + username holds the TOTP step and the session (reauthSession) of that user's
// last successful re-auth, so the same session sending that code again (a form resubmitted after a
// refusal that came after the check) is told apart from a wrong or stolen code.
const reauthLastKey = "auth_reauth_last"

// reauth re-authenticates the signed-in user for a sensitive action from the request's form fields
// "password" and "totp", behind the same lockout as login: a failed attempt counts toward it, so no
// such endpoint can be used to guess the password. A user with 2FA must give a code too; need2FA
// refuses a user without 2FA. Every refusal is audited as action on target (Level Security).
func (s *Server) reauth(r *http.Request, action, target string, need2FA bool) reauthResult {
	ctx := r.Context()
	actor := sessionUser(r)
	peer := ClientIP(ctx).String()
	deny := func(detail string) {
		_ = s.audit.Log(ctx, audit.Event{Actor: actor, IP: peer, Action: action, Target: target, Outcome: audit.Deny, Level: audit.Security, Detail: detail})
	}
	if need2FA && !s.security().totpEnabled(actor) {
		deny("2FA not set up")
		return reauthNo2FA
	}
	if s.locked(ctx, peer, actor) {
		deny("locked out")
		return reauthLocked
	}
	// Password first; TOTP only checked when the password matched (&&-short-circuit) so a
	// wrong password can't burn the single-use TOTP watermark.
	code := r.PostFormValue("totp")
	if s.verifyOperatorPassword(ctx, actor, r.PostFormValue("password")) {
		switch s.checkTOTPOnce(ctx, actor, code) {
		case totpPassed:
			s.clearFailures(ctx, peer, actor)
			s.reauthRemember(ctx, r, actor, code)
			return reauthOK
		case totpReplayed:
			if s.reauthSameSession(ctx, r, actor, code) {
				// Intentional: not counted toward the lockout: the password was right and the code is
				// the one this session itself used last (a resubmitted form). The code stays refused.
				deny("2FA code already used by this session")
				return reauthReused
			}
		}
	}
	s.recordFailure(ctx, peer, actor)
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
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, reauthLastKey+":"+username).Scan(&v)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.log.Warn("re-auth: could not read the 2FA code's last use", "err", err)
		}
		return false
	}
	lastStep, lastSess, ok := strings.Cut(v, " ")
	return ok && lastStep == strconv.FormatUint(step, 10) && hmac.Equal([]byte(lastSess), []byte(sess))
}
