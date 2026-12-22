package session

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Raising the idle timeout never brings back a session that had already idled out under the old
// one (GC only removes absolute-expired rows, so such a row may still be in the table).
func TestSetIdleTimeoutRaisedKeepsIdledOutSessionsGone(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	m := New(db, 10*time.Minute, 12*time.Hour)
	stale, err := m.Create(ctx, "operator", "192.0.2.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := m.Create(ctx, "operator", "192.0.2.2", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?`, time.Now().Add(-45*time.Minute).Unix(), hashID(stale)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?`, time.Now().Add(-5*time.Minute).Unix(), hashID(fresh)); err != nil {
		t.Fatal(err)
	}
	_ = m.GC(ctx)
	if err := m.SetIdleTimeout(ctx, 7*24*time.Hour); err != nil {
		t.Fatalf("SetIdleTimeout: %v", err)
	}
	if got := m.IdleTimeout(); got != 7*24*time.Hour {
		t.Fatalf("IdleTimeout = %s, want 168h", got)
	}
	if peers, err := m.ActivePeers(ctx); err != nil || len(peers) != 1 || peers[0].String() != "192.0.2.2" {
		t.Errorf("ActivePeers after the raise = %v, %v; want only the session still in use", peers, err)
	}
	if _, err := m.Peek(ctx, stale); !errors.Is(err, ErrNotFound) {
		t.Errorf("idle 45m under a 10m timeout, then raised to 7d: Peek = %v, want ErrNotFound", err)
	}
	if _, err := m.Load(ctx, stale); !errors.Is(err, ErrNotFound) {
		t.Errorf("idle 45m under a 10m timeout, then raised to 7d: Load = %v, want ErrNotFound", err)
	}
	if _, err := m.Load(ctx, fresh); err != nil {
		t.Errorf("a session idle 5m is gone after the raise: %v", err)
	}
}

// A raise whose cleanup can't run keeps the old timeout and says why.
func TestSetIdleTimeoutRaiseFailsClosed(t *testing.T) {
	db := openDB(t)
	m := New(db, 10*time.Minute, 12*time.Hour)
	_ = db.Close()
	if err := m.SetIdleTimeout(context.Background(), time.Hour); err == nil {
		t.Error("SetIdleTimeout returned nil with the database closed")
	}
	if got := m.IdleTimeout(); got != 10*time.Minute {
		t.Errorf("IdleTimeout = %s after a failed raise, want the old 10m", got)
	}
	// Lowering needs no cleanup: it applies.
	if err := m.SetIdleTimeout(context.Background(), 5*time.Minute); err != nil || m.IdleTimeout() != 5*time.Minute {
		t.Errorf("lowering = %v, %s", err, m.IdleTimeout())
	}
}
