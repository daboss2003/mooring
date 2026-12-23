package session

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// refuseDeletes makes every DELETE on sessions fail, as a database that can't take the write would.
func refuseDeletes(t *testing.T, m *Manager) func() {
	t.Helper()
	if _, err := m.db.Exec(`CREATE TRIGGER revoke_v038_keep BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'revoke_v038: delete refused'); END`); err != nil {
		t.Fatal(err)
	}
	return func() {
		if _, err := m.db.Exec(`DROP TRIGGER revoke_v038_keep`); err != nil {
			t.Fatal(err)
		}
	}
}

func peerStrings(t *testing.T, m *Manager) []string {
	t.Helper()
	got, err := m.ActivePeers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range got {
		out = append(out, a.String())
	}
	slices.Sort(out)
	return out
}

// RevokeAll whose DELETE fails still revokes every session that existed before it in this process: Load and
// Peek refuse it and ActivePeers leaves it out. A session created after it, in the same second, still loads:
// the cutoff is not a timestamp (created_at has second resolution, so a timestamp cutoff would refuse it or let
// the old ones through).
func TestRevokeAllDeleteFailureRefusesOlderSessions(t *testing.T) {
	ctx := context.Background()
	m := New(openDB(t), 30*time.Minute, 12*time.Hour)
	old, err := m.Create(ctx, "operator", "203.0.113.7", "test")
	if err != nil {
		t.Fatal(err)
	}
	refuseDeletes(t, m)
	if _, err := m.RevokeAll(ctx); err == nil {
		t.Fatal("RevokeAll reported success although the delete failed")
	}
	fresh, err := m.Create(ctx, "operator", "198.51.100.9", "test")
	if err != nil {
		t.Fatal(err)
	}
	var oldAt, freshAt int64
	if err := m.db.QueryRow(`SELECT created_at FROM sessions WHERE peer_ip = '203.0.113.7'`).Scan(&oldAt); err != nil {
		t.Fatal(err)
	}
	if err := m.db.QueryRow(`SELECT created_at FROM sessions WHERE peer_ip = '198.51.100.9'`).Scan(&freshAt); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the refused row can't be deleted either: still refused the second time
		if _, err := m.Load(ctx, old); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Load of a session from before RevokeAll = %v, want ErrNotFound", err)
		}
		if _, err := m.Peek(ctx, old); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Peek of a session from before RevokeAll = %v, want ErrNotFound", err)
		}
	}
	if s, err := m.Load(ctx, fresh); err != nil || s.Username != "operator" {
		t.Fatalf("a session created after RevokeAll (created_at %d, the old one %d) does not load: %v", freshAt, oldAt, err)
	}
	if got := peerStrings(t, m); !slices.Equal(got, []string{"198.51.100.9"}) {
		t.Errorf("ActivePeers = %v, want only the session created after RevokeAll", got)
	}
}

// A session another process created with a created_at ahead of this one's clock (the clock was stepped back
// across a restart) is refused as well: it was in the database before RevokeAll.
func TestRevokeAllRefusesASessionStampedAhead(t *testing.T) {
	ctx := context.Background()
	m := New(openDB(t), 30*time.Minute, 12*time.Hour)
	raw := "revoke-v038-ahead"
	now := time.Now()
	if _, err := m.db.Exec(
		`INSERT INTO sessions(id_hash, username, created_at, last_seen_at, absolute_exp, created_mono, peer_ip, user_agent)
		 VALUES(?, 'operator', ?, ?, ?, ?, '203.0.113.8', 'test')`,
		hashID(raw), now.Add(time.Minute).Unix(), now.Unix(), now.Add(time.Hour).Unix(), int64(1<<62)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Load(ctx, raw); err != nil {
		t.Fatalf("precondition: the session loads before RevokeAll: %v", err)
	}
	refuseDeletes(t, m)
	if _, err := m.RevokeAll(ctx); err == nil {
		t.Fatal("RevokeAll reported success although the delete failed")
	}
	if _, err := m.Load(ctx, raw); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a session stamped ahead of the clock survived RevokeAll: %v", err)
	}
	if got := peerStrings(t, m); len(got) != 0 {
		t.Errorf("ActivePeers = %v, want none", got)
	}
}

// RevokeAll deletes every row and says how many; sessions created after it work, and a later RevokeAll
// revokes those too.
func TestRevokeAllDeletesAndRevokesAgain(t *testing.T) {
	ctx := context.Background()
	m := New(openDB(t), 30*time.Minute, 12*time.Hour)
	for _, p := range []string{"203.0.113.7", "203.0.113.8"} {
		if _, err := m.Create(ctx, "operator", p, "test"); err != nil {
			t.Fatal(err)
		}
	}
	n, err := m.RevokeAll(ctx)
	if err != nil || n != 2 {
		t.Fatalf("RevokeAll = %d, %v; want 2, nil", n, err)
	}
	var left int
	if err := m.db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("rows left = %d (%v)", left, err)
	}
	second, err := m.Create(ctx, "operator", "198.51.100.9", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Load(ctx, second); err != nil {
		t.Fatalf("a session created after RevokeAll: %v", err)
	}
	restore := refuseDeletes(t, m)
	if _, err := m.RevokeAll(ctx); err == nil {
		t.Fatal("RevokeAll reported success although the delete failed")
	}
	if _, err := m.Load(ctx, second); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a session from before the second RevokeAll survived it: %v", err)
	}
	restore()
	third, err := m.Create(ctx, "operator", "198.51.100.10", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Load(ctx, third); err != nil {
		t.Fatalf("a session created after the second RevokeAll: %v", err)
	}
}

// The record of the sessions created after RevokeAll drops those past their absolute expiry, so it holds at
// most the sessions that can still be valid.
func TestRevokeCutoffForgetsExpiredSessions(t *testing.T) {
	c := newRevokeCutoff()
	c.add(hashKey("a"), 100, 50)
	c.add(hashKey("b"), 200, 50)
	if !c.has(hashKey("a")) || !c.has(hashKey("b")) {
		t.Fatal("both are valid at 50")
	}
	c.add(hashKey("c"), 300, 150) // at 150, a (expired at 100) goes
	if c.has(hashKey("a")) || !c.has(hashKey("b")) || !c.has(hashKey("c")) {
		t.Errorf("after an add at 150: a=%v b=%v c=%v, want false true true", c.has(hashKey("a")), c.has(hashKey("b")), c.has(hashKey("c")))
	}
}
