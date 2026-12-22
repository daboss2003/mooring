package session

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// SetIdleTimeout takes effect on the next lookup: a session idle for 10 minutes is live under a
// 30-minute timeout and gone once the timeout is lowered to 5 minutes. Zero and negative values are
// ignored.
func TestSetIdleTimeoutAppliesToTheNextLookup(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	m := New(db, 30*time.Minute, 12*time.Hour)
	raw, err := m.Create(ctx, "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	idleFor := func() {
		if _, err := db.Exec(`UPDATE sessions SET last_seen_at = ?`, time.Now().Add(-10*time.Minute).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	idleFor()
	if _, err := m.Peek(ctx, raw); err != nil {
		t.Fatalf("10 minutes idle under a 30m timeout: %v", err)
	}
	if err := m.SetIdleTimeout(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := m.SetIdleTimeout(ctx, -time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := m.IdleTimeout(); got != 30*time.Minute {
		t.Fatalf("IdleTimeout after ignored values = %s, want 30m", got)
	}
	peers, err := m.ActivePeers(ctx)
	if err != nil || len(peers) != 1 {
		t.Fatalf("ActivePeers under 30m = %v, %v; want the one peer", peers, err)
	}
	if err := m.SetIdleTimeout(ctx, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := m.IdleTimeout(); got != 5*time.Minute {
		t.Fatalf("IdleTimeout = %s, want 5m", got)
	}
	if peers, err := m.ActivePeers(ctx); err != nil || len(peers) != 0 {
		t.Fatalf("ActivePeers under 5m = %v, %v; want none", peers, err)
	}
	if _, err := m.Load(ctx, raw); !errors.Is(err, ErrNotFound) {
		t.Fatalf("10 minutes idle under a 5m timeout: Load = %v, want ErrNotFound", err)
	}
}

// SetIdleTimeout is safe while lookups run (run with -race).
func TestSetIdleTimeoutConcurrentWithLookups(t *testing.T) {
	ctx := context.Background()
	m := New(openDB(t), time.Hour, 12*time.Hour)
	raw, err := m.Create(ctx, "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 200 {
			if err := m.SetIdleTimeout(ctx, time.Duration(30+i%30)*time.Minute); err != nil {
				t.Errorf("SetIdleTimeout: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			if _, err := m.Peek(ctx, raw); err != nil {
				t.Errorf("Peek: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}
