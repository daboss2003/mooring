package web

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/edge"
)

// failingOpenEdgeAlerts makes openEdgeAlerts fail on its first n calls, then read the store; calls counts
// every call.
func failingOpenEdgeAlerts(t *testing.T, n int) *int {
	t.Helper()
	calls := new(int)
	old := openEdgeAlerts
	openEdgeAlerts = func(ctx context.Context, s *Server, kind string) (map[string]string, error) {
		*calls++
		if *calls <= n {
			return nil, errors.New("database is locked")
		}
		return old(ctx, s, kind)
	}
	t.Cleanup(func() { openEdgeAlerts = old })
	return calls
}

// edgeOutbox lists the edge alert rows of both kinds as "<kind> <transition> <dedupe key>".
func edgeOutbox(t *testing.T, s *Server) []string {
	t.Helper()
	rows, err := s.db.Query(`SELECT kind, transition, dedupe_key FROM alert_outbox WHERE kind IN ('edge_unroutable', ?) ORDER BY id`, edgeNotServedKind)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var kind, tr, key string
		if err := rows.Scan(&kind, &tr, &key); err != nil {
			t.Fatal(err)
		}
		out = append(out, kind+" "+tr+" "+key)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// When the outbox can't be read at the first check after a restart, nothing of either kind fires or resolves:
// the next check reads it again and, once it can, re-adopts the open alerts, so a host still refused (or a
// route still unroutable) doesn't fire a second alert and one no longer refused resolves. Once read, the
// outbox is never read again for the re-adoption.
func TestEdgeAlertReadoptionRetriesUntilRead(t *testing.T) {
	ctx := context.Background()
	s := notServedServer(t, nil)
	long := time.Now().Add(-2 * edgeUnroutableAlertAfter)
	es := &fakeEdgeServing{
		statuses: []edge.RouteStatus{
			{Hostname: "down.example.com", AppID: "shop", Upstream: "web:8080", State: edge.RouteUnroutable, Reason: "no running container", Since: long},
			{Hostname: "back.example.com", AppID: "shop", Upstream: "web:8080", State: edge.RouteUnroutable, Reason: "no running container", Since: long},
		},
		refused: []edge.Refused{
			{Hostname: "admin.example.com", AppID: "blog", Reason: dashReason},
			{Hostname: "app.example.com", AppID: "shop", Reason: caReason},
		},
	}
	useEdgeServing(t, es)
	s.CheckEdgeRouteAlerts(ctx)
	markSent(t, s)
	before := edgeOutbox(t, s)
	if len(before) != 4 {
		t.Fatalf("before the restart: want 4 firing rows, got:\n%s", strings.Join(before, "\n"))
	}

	// After the restart: down.example.com is still unroutable, back.example.com is served again;
	// app.example.com is still refused, admin.example.com no longer is.
	restarted := notServedServer(t, s.db)
	es.statuses[1].State, es.statuses[1].Reason = edge.RouteRoutable, ""
	es.refused = es.refused[1:]
	calls := failingOpenEdgeAlerts(t, 1)

	restarted.CheckEdgeRouteAlerts(ctx)
	if got := edgeOutbox(t, restarted); len(got) != len(before) {
		t.Fatalf("a check whose re-adoption failed raised or resolved alerts:\n%s", strings.Join(got[len(before):], "\n"))
	}

	restarted.CheckEdgeRouteAlerts(ctx)
	got := edgeOutbox(t, restarted)
	want := append(append([]string(nil), before...),
		"edge_unroutable resolved edge:back.example.com",
		edgeNotServedKind+" resolved edge-refused:admin.example.com")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("after the re-adoption:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Read once: later checks don't read the outbox to re-adopt again.
	n := *calls
	restarted.CheckEdgeRouteAlerts(ctx)
	restarted.CheckEdgeRouteAlerts(ctx)
	if *calls != n {
		t.Errorf("the outbox was read %d more times after the re-adoption", *calls-n)
	}
	if got := edgeOutbox(t, restarted); len(got) != len(want) {
		t.Errorf("later checks changed the alerts:\n%s", strings.Join(got[len(want):], "\n"))
	}
}

// A failure of the second kind's read is a failed re-adoption too: the first kind's alerts are not adopted
// alone, and nothing fires until both are read.
func TestEdgeAlertReadoptionNeedsEveryKind(t *testing.T) {
	ctx := context.Background()
	s := notServedServer(t, nil)
	long := time.Now().Add(-2 * edgeUnroutableAlertAfter)
	es := &fakeEdgeServing{
		statuses: []edge.RouteStatus{{Hostname: "down.example.com", AppID: "shop", Upstream: "web:8080", State: edge.RouteUnroutable, Reason: "no running container", Since: long}},
		refused:  []edge.Refused{{Hostname: "app.example.com", AppID: "shop", Reason: caReason}},
	}
	useEdgeServing(t, es)
	s.CheckEdgeRouteAlerts(ctx)
	markSent(t, s)
	before := edgeOutbox(t, s)

	restarted := notServedServer(t, s.db)
	old := openEdgeAlerts
	failed := false
	openEdgeAlerts = func(ctx context.Context, s *Server, kind string) (map[string]string, error) {
		if kind == edgeNotServedKind && !failed {
			failed = true
			return nil, errors.New("database is locked")
		}
		return old(ctx, s, kind)
	}
	t.Cleanup(func() { openEdgeAlerts = old })
	restarted.CheckEdgeRouteAlerts(ctx)
	restarted.CheckEdgeRouteAlerts(ctx)
	if !failed {
		t.Fatal("the not-served alerts were never read")
	}
	if got := edgeOutbox(t, restarted); strings.Join(got, "\n") != strings.Join(before, "\n") {
		t.Fatalf("alerts changed though both were open before the restart and still are:\n%s", strings.Join(got, "\n"))
	}
}
