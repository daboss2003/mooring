package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
)

// Login lockout (plan §5.2): failures are keyed on BOTH (client address, username)
// and a global per-username counter, so an attacker rotating source addresses cannot
// out-run the per-username throttle. The address is ClientIP: the TCP peer, or — only
// when that peer is a trusted proxy (trusted_proxies, or the managed-edge listener,
// where Caddy overwrites X-Forwarded-For with its own TCP peer) — the single XFF value
// the proxy set. An XFF from any other peer is ignored, so it can't pick the key.
// Keying on the bare peer instead would put every edge-fronted client behind the
// edge's loopback address, letting one attacker lock the operator out.
//
// It fails closed: an attempt is counted (recordAttemptOver) before its password is checked, and
// one whose lockout can't be read (locked) or counted is refused without the check, as is one
// whose count went past a threshold (a burst that passed locked() before the lock was armed).
// Once the lock armed in a counter's window has ended, the first attempt counted past its
// threshold sets that lock again before its check (claims it), so one attempt at a time is
// checked. A failed check then arms the lock (armFailure; a claimed one is set already), a passed
// one clears the counters (clearFailures), and one not checked takes its count and its claim back
// (undoAttempt). The retention pass removes the records whose window and lock have ended
// (retention.LockoutRecordAge: keep it at least the longest window below).
const (
	peerMaxFailures = 5
	peerLockWindow  = 15 * time.Minute
	peerLockFor     = 15 * time.Minute

	userMaxFailures = 50
	userLockWindow  = 1 * time.Hour
	userLockFor     = 30 * time.Minute
)

// lockoutUnavailable is the detail of the audit entry of an attempt refused because Mooring's
// database failed: its lockout could not be read, the attempt counted, or its 2FA code's use
// recorded. The SIEM's sign-in rules skip entries with exactly this detail.
const lockoutUnavailable = "lockout unavailable"

// locked reports whether either the (peer,user) or the per-user counter is
// currently in a lockout window. A counter without a row is not locked; any other read
// error is returned (the caller refuses the attempt), unless the other counter is locked.
func (s *Server) locked(ctx context.Context, peer, user string) (bool, error) {
	now := time.Now().Unix()
	check := func(scope, key string) (bool, error) {
		var lockedUntil int64
		err := s.db.QueryRowContext(ctx,
			`SELECT locked_until FROM login_attempts WHERE scope = ? AND key = ?`,
			scope, key).Scan(&lockedUntil)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return false, nil
		case err != nil:
			return false, fmt.Errorf("read the %s lockout: %w", scope, err)
		}
		return lockedUntil > now, nil
	}
	byPeer, perr := check("peer_user", peer+"|"+user)
	if byPeer {
		return true, nil
	}
	byUser, uerr := check("user", user)
	if byUser {
		return true, nil
	}
	return false, errors.Join(perr, uerr)
}

// attempt is one counted attempt (recordAttemptOver): per counter, the window its count landed in and whether it
// claimed that window's ended lock, for undoAttempt and armFailure.
type attempt struct {
	counts [2]attemptCount // [0] peer_user, [1] user
}

type attemptCount struct {
	scope, key   string
	first        int64 // first_failure of the window the count landed in (RETURNING)
	claimed      bool  // this attempt set the window's ended lock again before its check
	prevUntil    int64 // locked_until before the claim (the ended lock), restored when the claim is given back
	claimedUntil int64 // locked_until the claim set (now + lockFor)
}

// counted is the row a count left (countAttemptIn): its failures, this attempt included, its window's first_failure
// and its locked_until.
type counted struct {
	failures, first, lockedUntil int64
}

// lockoutCounter is one of the two counters an attempt counts toward.
type lockoutCounter struct {
	scope, key      string
	maxFail         int64
	window, lockFor time.Duration
	armed           string // the detail of the login_lockout event of its lock
}

// lockoutCounters are the counters of user's attempts from peer, in attempt.counts' order.
func lockoutCounters(peer, user string) [2]lockoutCounter {
	return [2]lockoutCounter{
		{scope: "peer_user", key: peer + "|" + user, maxFail: peerMaxFailures, window: peerLockWindow, lockFor: peerLockFor,
			armed: fmt.Sprintf("%d failures for this user from this address within %s; locked for %s",
				peerMaxFailures, peerLockWindow, peerLockFor)},
		{scope: "user", key: user, maxFail: userMaxFailures, window: userLockWindow, lockFor: userLockFor,
			armed: fmt.Sprintf("%d failures for this user from any address within %s; locked for %s",
				userMaxFailures, userLockWindow, userLockFor)},
	}
}

// clientGone reports whether err came from the end of ctx because its client left (context.Canceled), not from a
// database failure. A detached ctx (afterAction) ends only by its deadline, never so.
func clientGone(ctx context.Context, err error) bool {
	return errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled)
}

// recordAttemptOver counts one attempt toward both counters, before its password is checked, and
// reports whether it is past a threshold: its count of a counter is past that counter's threshold
// (more than peerMaxFailures from this address, or userMaxFailures from any) and no lock armed in
// that counter's window has ended. The caller then refuses the attempt as locked without the check,
// and it stays counted. The attempt that reaches a threshold is not past it. Past a threshold whose
// window's lock has ended, the attempt sets that lock again before its check (claims it), unless
// another attempt did since this one's count: it is then past the threshold too. An error means the
// attempt could not be counted, or its claim not written: the caller refuses it without the check.
func (s *Server) recordAttemptOver(ctx context.Context, peer, user string) (a attempt, over bool, err error) {
	counters := lockoutCounters(peer, user)
	var got [2]counted
	var ended [2]bool
	for i, c := range counters {
		// Intentional: when the second count fails, the first stays: the attempt is refused either
		// way, and an extra count is the fail-closed direction.
		if got[i], ended[i], err = s.countAttemptIn(ctx, c.scope, c.key, c.window, c.lockFor); err != nil {
			return a, false, err
		}
		a.counts[i] = attemptCount{scope: c.scope, key: c.key, first: got[i].first}
	}
	for i, c := range counters {
		if got[i].failures > c.maxFail && !ended[i] {
			// Refused before any claim: a refused attempt sets no lock.
			return a, true, nil
		}
	}
	giveBack := func() {
		gctx, cancel := afterAction(ctx)
		defer cancel()
		s.giveBackClaims(gctx, &a)
	}
	// Intentional: past the threshold is no refusal once this window's lock has ended: the first attempt counted then
	// sets the lock again for its check (a wrong one keeps it), so a lock lasts lockFor, not until its window ends,
	// and one attempt at a time is checked. The refusal is for attempts before the lock, while it runs, and while an
	// attempt's check holds it.
	for i, c := range counters {
		if got[i].failures <= c.maxFail {
			continue
		}
		claimed, err := s.claimLock(ctx, &a.counts[i], got[i].lockedUntil, c.lockFor)
		if err != nil {
			giveBack()
			return a, false, err
		}
		if !claimed {
			giveBack()
			return a, true, nil
		}
	}
	return a, false, nil
}

// countAttemptIn counts one attempt toward the counter (scope, key) and returns the row its count
// left, and whether a lock armed in the counter's current window has ended. A lock's end
// is kept when a new window begins, so a lock armed (lockFor before its end) before that window's
// start is an earlier window's, even when it ends inside this one.
func (s *Server) countAttemptIn(ctx context.Context, scope, key string, window, lockFor time.Duration) (counted, bool, error) {
	// Single atomic UPSERT so concurrent failed logins cannot lose an increment
	// (review #16). The CASE expressions reset the window when it has elapsed and
	// increment otherwise — computed in SQL from the existing row, never
	// read-modify-write in Go. RETURNING gives the count this statement made, so
	// concurrent attempts each see their own.
	now := time.Now().Unix()
	var c counted
	if err := s.db.QueryRowContext(ctx,
		`INSERT INTO login_attempts(scope, key, failures, first_failure, locked_until)
		 VALUES(@scope, @key, 1, @now, 0)
		 ON CONFLICT(scope, key) DO UPDATE SET
		   failures = CASE WHEN @now - first_failure > @window THEN 1 ELSE failures + 1 END,
		   first_failure = CASE WHEN @now - first_failure > @window THEN @now ELSE first_failure END
		 RETURNING failures, first_failure, locked_until`,
		sql.Named("scope", scope), sql.Named("key", key), sql.Named("now", now),
		sql.Named("window", int64(window/time.Second))).Scan(&c.failures, &c.first, &c.lockedUntil); err != nil {
		return counted{}, false, fmt.Errorf("count the attempt toward the %s lockout: %w", scope, err)
	}
	return c, c.lockedUntil-int64(lockFor/time.Second) >= c.first && c.lockedUntil <= now, nil
}

// claimLock sets the ended lock of c's counter again, for lockFor from now, before the attempt's check (prev is the
// locked_until its count returned), and reports whether it did: not when that lock changed since (another attempt
// claimed it) or the counter's window did.
func (s *Server) claimLock(ctx context.Context, c *attemptCount, prev int64, lockFor time.Duration) (bool, error) {
	// A conditional UPDATE, so that of the attempts counted at the lock's end exactly one sets it.
	until := time.Now().Unix() + int64(lockFor/time.Second)
	res, err := s.db.ExecContext(ctx,
		`UPDATE login_attempts SET locked_until = @claimed
		 WHERE scope = @scope AND key = @key AND locked_until = @prev AND first_failure = @first`,
		sql.Named("claimed", until), sql.Named("scope", c.scope), sql.Named("key", c.key),
		sql.Named("prev", prev), sql.Named("first", c.first))
	if err != nil {
		return false, fmt.Errorf("set the %s lockout again: %w", c.scope, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, nil
	}
	c.claimed, c.prevUntil, c.claimedUntil = true, prev, until
	return true, nil
}

// giveBackClaims sets each lock a claimed back to the ended value it had, unless it changed since (a success cleared
// the counter), and forgets the claims.
func (s *Server) giveBackClaims(ctx context.Context, a *attempt) {
	for i := range a.counts {
		c := &a.counts[i]
		if !c.claimed {
			continue
		}
		// Intentional: an error is ignored: the lock then runs until claimedUntil, the fail-closed direction.
		_, _ = s.db.ExecContext(ctx,
			`UPDATE login_attempts SET locked_until = @prev
			 WHERE scope = @scope AND key = @key AND locked_until = @claimed`,
			sql.Named("prev", c.prevUntil), sql.Named("scope", c.scope), sql.Named("key", c.key),
			sql.Named("claimed", c.claimedUntil))
		c.claimed = false
	}
}

// armFailure arms the lock of each counter whose count (recordAttemptOver) reached its threshold,
// once the attempt's check failed; a lock the attempt claimed is set already. Each lock armed or
// claimed writes one login_lockout audit event (its UA comes from ctx, see audit.WithUserAgent). It
// runs on a context of its own (afterAction): a client leaving during the check must not leave the
// lock unarmed or its event unwritten.
func (s *Server) armFailure(ctx context.Context, peer, user string, a attempt) {
	ctx, cancel := afterAction(ctx)
	defer cancel()
	for i, c := range lockoutCounters(peer, user) {
		if a.counts[i].claimed || s.armLock(ctx, c.scope, c.key, c.maxFail, c.lockFor) {
			s.auditLockout(ctx, peer, user, c.scope, c.armed)
		}
	}
}

// armLock arms the lock of (scope, key) when its count reached maxFail, and reports whether this
// call armed it.
func (s *Server) armLock(ctx context.Context, scope, key string, maxFail int64, lockFor time.Duration) bool {
	// Arming is its own conditional UPDATE so exactly one caller sees it happen, even with
	// concurrent failures crossing the threshold together (only one flips locked_until).
	// Intentional: a failure landing while the lock is already armed (or set again) doesn't extend
	// it — the lock runs lockFor from when it was armed. Only an attempt that passed locked() just
	// before the arming can land then.
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`UPDATE login_attempts SET locked_until = @now + @lockfor
		 WHERE scope = @scope AND key = @key AND failures >= @maxfail AND locked_until <= @now`,
		sql.Named("scope", scope), sql.Named("key", key), sql.Named("now", now),
		sql.Named("maxfail", maxFail), sql.Named("lockfor", int64(lockFor/time.Second)))
	if err != nil {
		// The attempt stays counted: with no lock armed in its window, the attempts after it are past
		// the threshold and refused unchecked (recordAttemptOver) until that window ends; when a lock
		// armed in it has already ended, they are checked one at a time.
		s.log.Warn("sign-in lockout: could not arm the lock", "scope", scope, "err", err)
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// undoAttempt takes back what recordAttemptOver did for an attempt that ends up not counted (its
// password was not checked, its 2FA code's use could not be recorded, or reauth's reauthReused):
// its count of each counter, only in the window it was counted in (a newer window's counts stay),
// never below 0, a counter taken back to 0 also ending its window, so the next failure starts a new
// one, as if this attempt had not been counted; then each lock it claimed, back to its ended value.
// It runs on a context of its own (afterAction): the request's may have ended.
func (s *Server) undoAttempt(ctx context.Context, a attempt) {
	uctx, cancel := afterAction(ctx)
	defer cancel()
	for _, c := range a.counts {
		// Intentional: an error is ignored: the attempt then stays counted, the fail-closed direction.
		_, _ = s.db.ExecContext(uctx,
			`UPDATE login_attempts SET
			   failures = MAX(failures - 1, 0),
			   first_failure = CASE WHEN failures <= 1 THEN 0 ELSE first_failure END
			 WHERE scope = @scope AND key = @key AND first_failure = @first`,
			sql.Named("scope", c.scope), sql.Named("key", c.key), sql.Named("first", c.first))
	}
	s.giveBackClaims(uctx, &a)
}

// auditLockout records that a lock was armed (or claimed, see armFailure) for user (scope "peer_user" or "user").
func (s *Server) auditLockout(ctx context.Context, peer, user, scope, detail string) {
	_ = s.audit.Log(ctx, audit.Event{
		Actor: user, IP: peer, Action: "login_lockout", Target: scope,
		Outcome: audit.Deny, Level: audit.Security, Detail: detail,
	})
}

// clearFailures resets the counters on a successful login. It runs on a context of its own (afterAction): the
// success was counted before its check (recordAttemptOver), so a clear that ended with the request would leave it
// counted.
func (s *Server) clearFailures(ctx context.Context, peer, user string) {
	cctx, cancel := afterAction(ctx)
	defer cancel()
	_, _ = s.db.ExecContext(cctx, `DELETE FROM login_attempts WHERE scope = ? AND key = ?`, "peer_user", peer+"|"+user)
	_, _ = s.db.ExecContext(cctx, `DELETE FROM login_attempts WHERE scope = ? AND key = ?`, "user", user)
}
