package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// checkEdgeMetricsSchema asserts the request-history tables as migration 0047 creates them.
func checkEdgeMetricsSchema(t *testing.T, db *sql.DB) {
	t.Helper()
	var ddl string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'edge_metrics'`).Scan(&ddl); err != nil {
		t.Fatalf("edge_metrics: %v", err)
	}
	if !strings.Contains(ddl, "WITHOUT ROWID") || !strings.Contains(ddl, "PRIMARY KEY (project, service, ts)") {
		t.Errorf("edge_metrics must be WITHOUT ROWID on (project, service, ts): %s", ddl)
	}
	var idx string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'edge_metrics_ts'`).Scan(&idx); err != nil || !strings.Contains(idx, "edge_metrics(ts)") {
		t.Errorf("index edge_metrics_ts on ts: %q %v", idx, err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'edge_metrics_minutes'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("edge_metrics_minutes missing: %d %v", n, err)
	}
	// One row per service and minute; the latency columns may be NULL; hist may not.
	if _, err := db.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, hist) VALUES('shop', 'api', 60, 3, x'01')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO edge_metrics(project, service, ts, requests, hist) VALUES('shop', 'api', 60, 1, x'01')`); err == nil {
		t.Error("a second row for the same service and minute was accepted")
	}
	if _, err := db.Exec(`INSERT INTO edge_metrics(project, service, ts, requests) VALUES('shop', 'api', 120, 1)`); err == nil {
		t.Error("a row without hist was accepted")
	}
	var s4, s5 int
	var p95 sql.NullFloat64
	if err := db.QueryRow(`SELECT status_4xx, status_5xx, p95_ms FROM edge_metrics WHERE ts = 60`).Scan(&s4, &s5, &p95); err != nil || s4 != 0 || s5 != 0 || p95.Valid {
		t.Errorf("defaults: 4xx %d 5xx %d p95 %v (%v)", s4, s5, p95, err)
	}
	if _, err := db.Exec(`INSERT INTO edge_metrics_minutes(ts) VALUES(60)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO edge_metrics_minutes(ts) VALUES(60)`); err == nil {
		t.Error("a measured minute was stored twice")
	}
}

func TestMigration0047EdgeMetrics(t *testing.T) {
	t.Run("fresh", func(t *testing.T) {
		db, err := Open(filepath.Join(t.TempDir(), "fresh.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		checkEdgeMetricsSchema(t, db.DB)
	})
	t.Run("from 46", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "old.db")
		openAtVersion(t, path, 46)
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var v int
		if err := db.QueryRow(`SELECT MAX(version) FROM schema_meta`).Scan(&v); err != nil || v < 47 {
			t.Fatalf("schema version %d (%v), want at least 47", v, err)
		}
		checkEdgeMetricsSchema(t, db.DB)
	})
}
