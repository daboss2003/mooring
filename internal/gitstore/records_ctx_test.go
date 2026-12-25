package gitstore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// savedShop is a store holding the app shop with a token credential and auto-deploy on.
func savedShop(t *testing.T) *Store {
	t.Helper()
	s := newTestStore(t)
	tok := "ghp_exampletoken"
	if err := s.Save(context.Background(), SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main",
		BuildPolicy: "never", AutoDeploy: true, NewCred: &tok, CredKind: "token"}); err != nil {
		t.Fatal(err)
	}
	return s
}

// Every record setter returns the database's error: a write the database refuses (here a trigger raises, as a full
// disk would) is an error, and nothing is written. A write the database takes is nil.
func TestRecordSettersReturnTheirError(t *testing.T) {
	ctx := context.Background()
	sha := strings.Repeat("a", 40)
	setters := map[string]func(*Store) error{
		"SetFetchResult":    func(s *Store) error { return s.SetFetchResult(ctx, "shop", sha, 2, "update_available") },
		"SetFetchError":     func(s *Store) error { return s.SetFetchError(ctx, "shop", "repository or ref not found") },
		"SetDeployed":       func(s *Store) error { return s.SetDeployed(ctx, "shop", sha) },
		"SetDeployedBehind": func(s *Store) error { return s.SetDeployedBehind(ctx, "shop", sha, 1) },
		"SetAutoDeploy":     func(s *Store) error { return s.SetAutoDeploy(ctx, "shop", false) },
		"SetState":          func(s *Store) error { return s.SetState(ctx, "shop", "update_blocked") },
	}
	for name, set := range setters {
		t.Run(name, func(t *testing.T) {
			s := savedShop(t)
			before, _, err := s.Get(ctx, "shop")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`CREATE TRIGGER refuse BEFORE UPDATE ON app_git BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
				t.Fatal(err)
			}
			if err := set(s); err == nil || !strings.Contains(err.Error(), "database or disk is full") {
				t.Fatalf("%s on a refused write = %v, want the database's error", name, err)
			}
			if after, _, err := s.Get(ctx, "shop"); err != nil || after != before {
				t.Fatalf("%s wrote while refused: %+v → %+v (%v)", name, before, after, err)
			}
			if _, err := s.db.Exec(`DROP TRIGGER refuse`); err != nil {
				t.Fatal(err)
			}
			if err := set(s); err != nil {
				t.Fatalf("%s on a free database = %v", name, err)
			}
		})
	}
}

// SetState refuses a state the FSM doesn't have, and writes nothing.
func TestSetStateRefusesAnUnknownState(t *testing.T) {
	s := savedShop(t)
	ctx := context.Background()
	if err := s.SetState(ctx, "shop", "garbage"); !errors.Is(err, errUnknownState) {
		t.Fatalf("unknown state = %v", err)
	}
	if cfg, _, _ := s.Get(ctx, "shop"); cfg.UpdateState == "garbage" {
		t.Fatal("the unknown state was written")
	}
}

// Get, Creds and CountPreviews read on the caller's context: with the database's only connection held, a read
// whose context ends is an error once the context ends, never "no such app" and never a wait without end.
func TestReadsEndWithTheirContext(t *testing.T) {
	s := savedShop(t)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	reads := map[string]func(context.Context) error{
		"Get": func(ctx context.Context) error {
			_, ok, err := s.Get(ctx, "shop")
			if err == nil && !ok {
				return errors.New("read as not found")
			}
			return err
		},
		"Creds": func(ctx context.Context) error { _, err := s.Creds(ctx, "shop"); return err },
		"CountPreviews": func(ctx context.Context) error {
			_, err := s.CountPreviews(ctx, "shop")
			return err
		},
	}
	for name, read := range reads {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		done := make(chan error, 1)
		go func() { done <- read(ctx) }()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%s with the database held = %v, want its context's deadline", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s still waited for the database 5s after its context ended", name)
		}
		cancel()
	}
}
