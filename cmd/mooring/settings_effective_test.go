package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// effTestKey is cliHost's encryption_key (32 zero bytes), decoded.
func effTestKey(*testing.T) []byte { return make([]byte, 32) }

// effStore appends doc to dataDir's settings.
func effStore(t *testing.T, dataDir string, doc string) {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, effTestKey(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(context.Background(), []byte(doc), "root", settingsstore.SourceCLI, "", 0); err != nil {
		t.Fatal(err)
	}
}

func TestLoadEffectiveReadOnly(t *testing.T) {
	ctx := context.Background()
	const doc = "monitor:\n  poll_interval: 45s\n"

	t.Run("no database", func(t *testing.T) {
		cfgPath, _ := cliHost(t)
		cfg, src, st, _, err := loadEffectiveReadOnly(ctx, cfgPath)
		if err != nil || !st.NoDB || st.Version != nil {
			t.Fatalf("err %v, state %+v", err, st)
		}
		if src["monitor.poll_interval"].Kind != config.SourceDefault || cfg.Monitor.PollInterval.D() == 45*time.Second {
			t.Errorf("poll interval %s from %+v", cfg.Monitor.PollInterval.D(), src["monitor.poll_interval"])
		}
	})

	t.Run("a stored document applies", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		effStore(t, dataDir, doc)
		cfg, src, st, _, err := loadEffectiveReadOnly(ctx, cfgPath)
		if err != nil || st.Version == nil || st.Tampered || st.ReadErr != nil {
			t.Fatalf("err %v, state %+v", err, st)
		}
		if cfg.Monitor.PollInterval.D() != 45*time.Second || src["monitor.poll_interval"].Kind != config.SourceDashboard {
			t.Errorf("poll interval %s from %+v", cfg.Monitor.PollInterval.D(), src["monitor.poll_interval"])
		}
	})

	t.Run("a tampered document does not apply", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		effStore(t, dataDir, doc)
		db := openTestDB(t, dataDir)
		if _, err := db.Exec(`UPDATE settings_versions SET note = 'edited'`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		cfg, _, st, _, err := loadEffectiveReadOnly(ctx, cfgPath)
		if err != nil || !st.Tampered || st.doc() != nil {
			t.Fatalf("err %v, state %+v", err, st)
		}
		if cfg.Monitor.PollInterval.D() == 45*time.Second {
			t.Error("a tampered version's value was applied")
		}
	})

	t.Run("a database from before the settings table", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		raw, err := sql.Open("sqlite", "file:"+filepath.Join(dataDir, "mooring.db"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`CREATE TABLE schema_meta (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL DEFAULT 0); INSERT INTO schema_meta(version, name) VALUES (45, 'x')`); err != nil {
			t.Fatal(err)
		}
		raw.Close()
		_, _, st, _, err := loadEffectiveReadOnly(ctx, cfgPath)
		if err != nil || !st.NoTable || st.ReadErr != nil {
			t.Fatalf("err %v, state %+v", err, st)
		}
	})

	t.Run("reading leaves the database as it was", func(t *testing.T) {
		cfgPath, dataDir := cliHost(t)
		effStore(t, dataDir, doc)
		dbPath := filepath.Join(dataDir, "mooring.db")
		before, err := os.ReadFile(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := loadEffectiveReadOnly(ctx, cfgPath); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Error("the database changed")
		}
		for _, side := range []string{"-wal", "-shm"} {
			if _, err := os.Stat(dbPath + side); err == nil {
				t.Errorf("%s left beside the database", side)
			}
		}
	})
}

func TestLoadEffectiveWith(t *testing.T) {
	ctx := context.Background()
	cfgPath, dataDir := cliHost(t)
	effStore(t, dataDir, "monitor:\n  poll_interval: 45s\n")
	db := openTestDB(t, dataDir)
	defer db.Close()
	st, err := settingsstore.New(db, effTestKey(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg, src, state, _, err := loadEffectiveWith(ctx, cfgPath, st)
	if err != nil || state.Version == nil || cfg.Monitor.PollInterval.D() != 45*time.Second || src["monitor.poll_interval"].Kind != config.SourceDashboard {
		t.Fatalf("err %v, state %+v, poll %s", err, state, cfg.Monitor.PollInterval.D())
	}
}
