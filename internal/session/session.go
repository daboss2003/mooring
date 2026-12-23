// Package session implements server-side opaque sessions (plan §5.3): a 256-bit
// random id handed to the browser, only its SHA-256 hash stored; rotated on
// login; idle + absolute timeouts that cannot be reopened by a backward wall
// clock step — even across a process restart (plan §5.9; review #1).
//
// Clock model: within a process, m.now() is monotonic-anchored to boot. Across
// restarts that anchor resets to the (possibly stepped-back) wall clock, so we
// additionally clamp to a persisted "high-water mark" of the greatest wall
// second ever observed. effectiveNow() = max(monotonic-anchored now, high-water)
// — it never regresses, so an expired session stays expired and GC still purges
// it after a backward step. Create and Load/GC all use the SAME effective clock.
package session

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/store"
)

// ErrNotFound means no live session matched (missing, expired, or revoked).
var ErrNotFound = errors.New("session: not found")

const (
	idBytes              = 32 // 256-bit opaque id
	highWaterKey         = "clock_high_water"
	highWaterPersistStep = 60 // persist the high-water mark at most ~once/min
)

// Session is a loaded, still-valid session.
type Session struct {
	Username   string
	CreatedAt  time.Time
	LastSeenAt time.Time
}

// Manager owns session lifecycle against the DB.
type Manager struct {
	db       *store.DB
	idle     atomic.Int64 // the idle timeout (a time.Duration); SetIdleTimeout changes it while requests run
	idleMu   sync.Mutex   // one SetIdleTimeout at a time
	absolute time.Duration
	bootWall time.Time                    // wall clock at process start
	bootMono time.Duration                // monotonic reading at process start
	cut      atomic.Pointer[revokeCutoff] // nil until RevokeAll; see revokeCutoff

	hwMu        sync.Mutex
	hw          int64 // greatest wall-second ever observed (in-memory, authoritative)
	hwPersisted int64 // last value written to the DB
}

// New returns a session Manager, seeding the clock high-water mark from the DB.
func New(db *store.DB, idle, absolute time.Duration) *Manager {
	m := &Manager{
		db:       db,
		absolute: absolute,
		bootWall: time.Now(),
		bootMono: monoNow(),
	}
	m.idle.Store(int64(idle))
	persisted := m.readHighWater()
	now := m.bootWall.Unix()
	m.hw = persisted
	if now > m.hw {
		m.hw = now
	}
	m.hwPersisted = persisted
	return m
}

// SetIdleTimeout changes the idle timeout of every session from the next request on: a session idle
// for d or longer is then gone. Raising it first deletes the sessions already idle for the old
// timeout or longer, so a session that had idled out stays gone; if that delete fails the timeout is
// left as it was and the error is returned. A d of zero or less is ignored. Safe for concurrent use;
// it runs a statement, so never call it while a query's rows are open.
func (m *Manager) SetIdleTimeout(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	m.idleMu.Lock()
	defer m.idleMu.Unlock()
	if old := time.Duration(m.idle.Load()); d > old {
		// The same expiry as lookup: gone once now - last_seen >= the timeout.
		cut := m.effectiveNow().Add(-old).Unix()
		if _, err := m.db.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen_at <= ?`, cut); err != nil {
			return err
		}
	}
	m.idle.Store(int64(d))
	return nil
}

// IdleTimeout returns the idle timeout in force.
func (m *Manager) IdleTimeout() time.Duration { return time.Duration(m.idle.Load()) }

func hashKey(raw string) [32]byte { return sha256.Sum256([]byte(raw)) }

func hashID(raw string) []byte {
	h := hashKey(raw)
	return h[:]
}

// Create mints a new session for username, returns the raw id for the cookie.
func (m *Manager) Create(ctx context.Context, username, peerIP, userAgent string) (rawID string, err error) {
	rawID = crypto.RandomToken(idBytes)
	// Read before the row is written: a RevokeAll that starts in between makes a new cutoff this
	// session is not recorded in, so it is refused (the login is asked for again), never kept.
	cut := m.cut.Load()
	now := m.effectiveNow()
	exp := now.Add(m.absolute).Unix()
	_, err = m.db.ExecContext(ctx,
		`INSERT INTO sessions(id_hash, username, created_at, last_seen_at, absolute_exp, created_mono, peer_ip, user_agent)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		hashID(rawID), username, now.Unix(), now.Unix(),
		exp, int64(monoNow()), peerIP, userAgent,
	)
	if err != nil {
		return "", err
	}
	if cut != nil {
		cut.add(hashKey(rawID), exp, now.Unix())
	}
	return rawID, nil
}

// Load returns the session for a raw cookie id, enforcing idle + absolute timeouts
// against the non-regressing effective clock, and ADVANCES last_seen — active use keeps
// the session alive (this runs on every authed request via the session middleware).
func (m *Manager) Load(ctx context.Context, rawID string) (*Session, error) {
	return m.lookup(ctx, rawID, true)
}

// Peek is Load WITHOUT advancing last_seen — a read-only liveness check enforcing the
// SAME idle + absolute expiry. It must not keep an idle session alive, so it's used by
// the dashboard's focus-loss watchdog status probe (an unfocused tab polling "am I still
// logged in?" must observe the idle-out, not postpone it).
func (m *Manager) Peek(ctx context.Context, rawID string) (*Session, error) {
	return m.lookup(ctx, rawID, false)
}

// lookup is the shared Load/Peek core. refresh advances last_seen on a hit.
func (m *Manager) lookup(ctx context.Context, rawID string, refresh bool) (*Session, error) {
	if rawID == "" {
		return nil, ErrNotFound
	}
	// Read before the row: a SetIdleTimeout raise deletes the idled-out rows before it stores the new
	// timeout, so a row read after that delete never meets the timeout from before it.
	idle := m.IdleTimeout()
	// Likewise read before the row: RevokeAll starts its cutoff before its delete, so a row that the
	// delete could not remove is never accepted after it.
	cut := m.cut.Load()
	var (
		username            string
		createdAt, lastSeen int64
		absoluteExp         int64
	)
	err := m.db.QueryRowContext(ctx,
		`SELECT username, created_at, last_seen_at, absolute_exp FROM sessions WHERE id_hash = ?`,
		hashID(rawID),
	).Scan(&username, &createdAt, &lastSeen, &absoluteExp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if cut != nil && !cut.has(hashKey(rawID)) {
		_ = m.deleteByHash(ctx, hashID(rawID)) // best effort: refused whether or not it goes
		return nil, ErrNotFound
	}

	now := m.effectiveNow()
	if now.Unix() >= absoluteExp {
		_ = m.deleteByHash(ctx, hashID(rawID))
		return nil, ErrNotFound
	}
	if now.Sub(time.Unix(lastSeen, 0)) >= idle {
		_ = m.deleteByHash(ctx, hashID(rawID))
		return nil, ErrNotFound
	}
	seen := time.Unix(lastSeen, 0)
	if refresh {
		_, _ = m.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?`, now.Unix(), hashID(rawID))
		seen = now
	}

	return &Session{
		Username:   username,
		CreatedAt:  time.Unix(createdAt, 0),
		LastSeenAt: seen,
	}, nil
}

// Delete revokes a session by its raw id (logout).
func (m *Manager) Delete(ctx context.Context, rawID string) error {
	return m.deleteByHash(ctx, hashID(rawID))
}

func (m *Manager) deleteByHash(ctx context.Context, h []byte) error {
	_, err := m.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, h)
	return err
}

// DeleteAllForUser revokes every session for a user (privilege change / forced
// logout). Returns rows affected.
func (m *Manager) DeleteAllForUser(ctx context.Context, username string) (int64, error) {
	res, err := m.db.ExecContext(ctx, `DELETE FROM sessions WHERE username = ?`, username)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ActivePeers returns the address each still-valid session signed in from, each once (the edge
// block list never blocks these). A stored value that isn't an address is skipped, and so is a
// session RevokeAll revoked.
func (m *Manager) ActivePeers(ctx context.Context) ([]netip.Addr, error) {
	cut := m.cut.Load()
	now := m.effectiveNow()
	// The same expiry as lookup: valid while now < absolute_exp and now - last_seen < idle.
	rows, err := m.db.QueryContext(ctx,
		`SELECT id_hash, peer_ip FROM sessions WHERE absolute_exp > ? AND last_seen_at > ?`,
		now.Unix(), now.Add(-m.IdleTimeout()).Unix())
	if err != nil {
		return nil, err
	}
	var raw []string
	for rows.Next() {
		var (
			h []byte
			s string
		)
		if err := rows.Scan(&h, &s); err != nil {
			_ = rows.Close() // best effort: the Scan error is the one returned
			return nil, err
		}
		if cut != nil && (len(h) != sha256.Size || !cut.has([sha256.Size]byte(h))) {
			continue
		}
		raw = append(raw, s)
	}
	err = rows.Err()
	_ = rows.Close() // Next and Err already reported the outcome
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Addr]bool, len(raw))
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			continue
		}
		if a = a.Unmap(); !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, nil
}

// DeleteAll revokes EVERY session (used when the auth config changes — password or
// TOTP — so no session predating the change survives, regardless of which username it
// was issued under). Returns rows affected.
func (m *Manager) DeleteAll(ctx context.Context) (int64, error) {
	res, err := m.db.ExecContext(ctx, `DELETE FROM sessions`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokeAll revokes every session that exists now, in this process even when the database can't
// delete them: it first starts a cutoff (from then on lookup and ActivePeers accept only the
// sessions Create makes after it), then deletes every row. Returns rows deleted; on a delete error
// the cutoff stays in force and the caller should retry the delete later (a new process has no
// cutoff). Sessions created after the call are not affected.
func (m *Manager) RevokeAll(ctx context.Context) (int64, error) {
	m.cut.Store(newRevokeCutoff())
	return m.DeleteAll(ctx)
}

// revokeCutoff is the state RevokeAll leaves: the sessions Create made after it, the only ones
// lookup and ActivePeers accept while it is in force.
// Intentional: a set of the sessions made after the cutoff, not a time. created_at has second
// resolution (a session made in the cutoff's second could be on either side of it) and created_mono
// is per process, so no stored time orders a session of an earlier process (or one stamped ahead
// after a backward clock step) against the cutoff. The set holds only sessions still within their
// absolute expiry, a handful of logins.
type revokeCutoff struct {
	mu     sync.Mutex
	minted map[[32]byte]int64 // id hash → absolute expiry (unix seconds)
}

func newRevokeCutoff() *revokeCutoff { return &revokeCutoff{minted: map[[32]byte]int64{}} }

// add records a session made after the cutoff, expiring at exp, and forgets those expired at now.
func (c *revokeCutoff) add(h [32]byte, exp, now int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.minted {
		if e <= now {
			delete(c.minted, k)
		}
	}
	c.minted[h] = exp
}

// has reports whether the session was made after the cutoff.
func (c *revokeCutoff) has(h [32]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.minted[h]
	return ok
}

// GC removes expired sessions; called opportunistically. Uses the same effective
// clock as Load so a backward step does not strand expired rows.
func (m *Manager) GC(ctx context.Context) error {
	_, err := m.db.ExecContext(ctx, `DELETE FROM sessions WHERE absolute_exp <= ?`, m.effectiveNow().Unix())
	return err
}

// now returns a wall-clock time that is monotonic-anchored within this process.
func (m *Manager) now() time.Time {
	elapsed := monoNow() - m.bootMono
	if elapsed < 0 {
		elapsed = 0
	}
	return m.bootWall.Add(elapsed)
}

// effectiveNow returns a clock that never regresses, even across a restart that
// follows a backward wall-clock step: it is max(monotonic-anchored now,
// persisted high-water). It advances and (throttled) persists the high-water.
func (m *Manager) effectiveNow() time.Time {
	cur := m.now().Unix()
	m.hwMu.Lock()
	if cur > m.hw {
		m.hw = cur
	}
	eff := m.hw
	needPersist := m.hw-m.hwPersisted >= highWaterPersistStep
	if needPersist {
		m.hwPersisted = m.hw
	}
	toPersist := m.hwPersisted
	m.hwMu.Unlock()

	if needPersist {
		m.writeHighWater(toPersist)
	}
	return time.Unix(eff, 0)
}

func (m *Manager) readHighWater() int64 {
	var s string
	err := m.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, highWaterKey).Scan(&s)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func (m *Manager) writeHighWater(v int64) {
	_, _ = m.db.Exec(
		`INSERT INTO settings(key, value) VALUES(?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value WHERE CAST(value AS INTEGER) < CAST(excluded.value AS INTEGER)`,
		highWaterKey, strconv.FormatInt(v, 10))
}
