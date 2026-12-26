package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/edge"
)

// A target without a leading "/" (GET x:dump.sql: Go keeps it in URL.Opaque, Path empty) is shown as
// sent, not as "." (the clean of an empty path): the edge refuses every such target, and an app that
// answered one served the file it names.
func TestGuardScanCleanPathOpaqueTarget(t *testing.T) {
	cases := map[string]string{
		"x:dump.sql":      "dump.sql",
		"http:.env":       ".env",
		"x:.git/config":   ".git/config",
		"/a/../.env":      "/.env",
		"/static//x.sql/": "/static/x.sql/",
	}
	for raw, want := range cases {
		got, ok := guardScanCleanPath(raw)
		if !ok || got != want {
			t.Errorf("guardScanCleanPath(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
}

// A served target without a leading "/" reaches the alert as host, a space and the target, and the
// WARN line names the target as sent.
func TestGuardScanReportsAnOpaqueTarget(t *testing.T) {
	gsSetup(t)
	st, db := gsStore(t), gsDB(t)
	now := gsNow()
	gsPut(t, st, gsReq(now.Add(-time.Hour), "a.example.com", "x:dump.sql", 200))
	alerts := &fakeInfra{}
	log, buf := textLog()

	guardScan(context.Background(), st, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)

	if sum := gsFired(t, alerts); !strings.Contains(sum, "a.example.com dump.sql") || strings.Contains(sum, "a.example.comdump.sql") {
		t.Errorf("summary: %s", sum)
	}
	if !strings.Contains(buf.String(), "host=a.example.com path=dump.sql") {
		t.Errorf("log:\n%s", buf.String())
	}
}

// A path refused only by the dot-segment rule is named as sent: resolved, /x/../index.html would read as
// /index.html, which the guard does not refuse. A ".." spelling of a guarded file keeps its cleaned name.
func TestGuardScanNamesADotSegmentPathAsSent(t *testing.T) {
	gsSetup(t)
	guardScanRefuses = edge.GuardRefuses
	st, db := gsStore(t), gsDB(t)
	now := gsNow()
	gsPut(t, st, gsSized(now.Add(-2*time.Hour), "a.example.com", "/x/../index.html", 200, 5123))
	gsPut(t, st, gsSized(now.Add(-time.Hour), "a.example.com", "/y/../.env", 200, 77))
	alerts := &fakeInfra{}
	log, _ := textLog()

	guardScan(context.Background(), st, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)

	sum := gsFired(t, alerts)
	for _, want := range []string{"a.example.com/x/../index.html", "a.example.com/.env"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q: %s", want, sum)
		}
	}
	if strings.Contains(sum, "a.example.com/index.html") || strings.Contains(sum, "/y/../.env") {
		t.Errorf("summary: %s", sum)
	}
}
