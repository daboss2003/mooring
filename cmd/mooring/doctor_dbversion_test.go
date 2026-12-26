package main

import (
	"database/sql"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/store"
)

// olderDB makes dataDir's database one an older Mooring left: every migration but the newest, whose
// columns the edge lines read (app_routes.guard_off, guard_allow). It returns the newest version.
func olderDB(t *testing.T, dataDir string) int {
	t.Helper()
	db := openTestDB(t, dataDir)
	defer db.Close()
	var v int
	if err := db.QueryRow(`SELECT MAX(version) FROM schema_meta`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE app_routes DROP COLUMN guard_off`, `ALTER TABLE app_routes DROP COLUMN guard_allow`,
		`DELETE FROM schema_meta WHERE version = (SELECT MAX(version) FROM schema_meta)`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return v
}

// A database the service hasn't upgraded yet (the package was installed, the service not started
// since) is one line that says so, not a read error and "run doctor with sudo"; a database that was
// never set up likewise. Doctor reads either without writing anything.
func TestDoctorEdgeDatabaseNotUpgraded(t *testing.T) {
	start := "start the service (" + restartCommand + "), then run doctor again"

	t.Run("older", func(t *testing.T) {
		cfg := edgeDoctorConfig(t)
		dbPath := filepath.Join(cfg.DataDir, "mooring.db")
		latest := olderDB(t, cfg.DataDir)
		before := docDirState(t, cfg.DataDir)
		got := doctorEdgeDatabase(cfg)
		want := result{"edge hosts", "skip", dbPath + " is from an older version of Mooring (schema version " + strconv.Itoa(latest-1) +
			"; this version's is " + strconv.Itoa(latest) + "): the service upgrades it when it starts, and these checks need it", start}
		if len(got) != 1 || got[0] != want {
			t.Fatalf("lines %+v\nwant %+v", got, want)
		}
		if after := docDirState(t, cfg.DataDir); !maps.Equal(before, after) {
			t.Errorf("doctor changed the data dir")
		}
		if v, err := store.Inspect(dbPath); err != nil || v != latest-1 {
			t.Errorf("schema version %d %v after doctor, want %d", v, err, latest-1)
		}
	})

	t.Run("never set up", func(t *testing.T) {
		cfg := edgeDoctorConfig(t)
		dbPath := filepath.Join(cfg.DataDir, "mooring.db")
		raw, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`CREATE TABLE other (x INTEGER)`); err != nil {
			t.Fatal(err)
		}
		raw.Close()
		got := doctorEdgeDatabase(cfg)
		want := result{"edge hosts", "skip", dbPath + ": " + settingsNotMigratedText, start}
		if len(got) != 1 || got[0] != want {
			t.Fatalf("lines %+v\nwant %+v", got, want)
		}
	})

	for name, db := range map[string]func(t *testing.T, dataDir string){
		"current":     func(t *testing.T, dataDir string) { openTestDB(t, dataDir).Close() },
		"no database": func(*testing.T, string) {},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := edgeDoctorConfig(t)
			db(t, cfg.DataDir)
			for _, x := range doctorEdgeDatabase(cfg) {
				if x.name == "edge hosts" || x.state != "ok" {
					t.Errorf("%+v", x)
				}
			}
		})
	}
	t.Run("no database is created", func(t *testing.T) {
		cfg := edgeDoctorConfig(t)
		doctorEdgeDatabase(cfg)
		if ents, err := os.ReadDir(cfg.DataDir); err != nil || len(ents) != 0 {
			t.Errorf("data dir %v %v, want it empty", ents, err)
		}
	})

	t.Run("unreadable", func(t *testing.T) {
		cfg := edgeDoctorConfig(t)
		olderDB(t, cfg.DataDir)
		docLockOut(t, cfg.DataDir)
		got := doctorEdgeDatabase(cfg)
		if len(got) != 1 || got[0].name != "edge hosts" || got[0].fix != "run doctor with sudo" || strings.Contains(got[0].detail, "older version") {
			t.Errorf("unreadable: %+v", got)
		}
	})

	t.Run("external", func(t *testing.T) {
		cfg := edgeDoctorConfig(t)
		olderDB(t, cfg.DataDir)
		cfg.Edge.Mode = config.EdgeExternal
		if got := doctorEdgeDatabase(cfg); len(got) != 0 {
			t.Errorf("edge.mode external: %+v", got)
		}
	})
}
