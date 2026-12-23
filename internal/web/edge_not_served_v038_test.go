package web

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

const (
	caReason   = `uses CA "corp", which is not in config.yaml edge.cas`
	dashReason = "is the dashboard hostname"
)

// fakeEdgeServing stands in for the edge reconciler's report: the refusals are decided by the edge
// package (RefusedHosts), which these tests don't exercise.
type fakeEdgeServing struct {
	statuses []edge.RouteStatus
	refused  []edge.Refused
}

func (f *fakeEdgeServing) RouteStatuses() []edge.RouteStatus { return f.statuses }
func (f *fakeEdgeServing) Refused() []edge.Refused           { return f.refused }

// useEdgeServing makes every Server in the test read es as its edge reconciler's report.
func useEdgeServing(t *testing.T, es edgeServing) {
	t.Helper()
	old := edgeServingOf
	edgeServingOf = func(*Server) edgeServing { return es }
	t.Cleanup(func() { edgeServingOf = old })
}

// notServedServer is a Server with an alert store on db (a fresh one when db is nil).
func notServedServer(t *testing.T, db *store.DB) *Server {
	t.Helper()
	if db == nil {
		var err error
		db, err = store.Open(filepath.Join(t.TempDir(), "t.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
	}
	cipher, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{db: db, alertStore: alertstore.New(db, cipher), log: quietWebLog()}
}

// notServedOutbox lists the edge_route_not_served rows as "<transition> <target>: <summary>".
func notServedOutbox(t *testing.T, s *Server) []string {
	t.Helper()
	rows, err := s.db.Query(`SELECT transition, level, target, summary, dedupe_key FROM alert_outbox WHERE kind=? ORDER BY id`, edgeNotServedKind)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var transition, level, target, summary, key string
		if err := rows.Scan(&transition, &level, &target, &summary, &key); err != nil {
			t.Fatal(err)
		}
		if level != alert.LevelCritical || !strings.HasPrefix(key, "edge-refused:") {
			t.Errorf("alert row level=%q key=%q, want critical edge-refused:<host>", level, key)
		}
		out = append(out, transition+" "+target+": "+summary)
	}
	return out
}

func markSent(t *testing.T, s *Server) {
	t.Helper()
	// Now, not 1: a delivered row older than the outbox retention is pruned (a fresh store prunes at once).
	if _, err := s.db.Exec(`UPDATE alert_outbox SET sent_at=? WHERE sent_at=0`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

// A route or cert binding the edge leaves out raises one critical alert per hostname at once (no
// grace), naming the host, the reason and the fix, and resolves once the host is no longer refused:
// served again, or gone.
func TestEdgeRouteNotServedAlertFiresAndResolves(t *testing.T) {
	ctx := context.Background()
	s := notServedServer(t, nil)
	es := &fakeEdgeServing{refused: []edge.Refused{
		{Hostname: "admin.example.com", AppID: "blog", Reason: dashReason},
		{Hostname: "app.example.com", AppID: "shop", Reason: caReason},
		{Hostname: "certs.example.com", AppID: "shop", CertOnly: true, Reason: caReason},
		{Hostname: "orphan.example.com", CertOnly: true, Reason: caReason},
	}}
	useEdgeServing(t, es)

	s.CheckEdgeRouteAlerts(ctx)
	markSent(t, s) // delivered: only the open-alert memory keeps the next check from firing again
	s.CheckEdgeRouteAlerts(ctx)
	rows := notServedOutbox(t, s)
	want := []string{
		"firing blog: admin.example.com is not served: it is the dashboard hostname. Fix: pick another hostname for the route and deploy, or move the dashboard hostname back.",
		"firing shop: app.example.com is not served: it " + caReason + ". Fix: add the CA back to config.yaml edge.cas and restart Mooring, or change the route's `ca` and deploy.",
		"firing shop: the cert binding for certs.example.com gets no certificate: it " + caReason + ". Fix: add the CA back to config.yaml edge.cas and restart Mooring, or change the cert binding's `ca` and deploy.",
		"firing orphan.example.com: the cert binding for orphan.example.com gets no certificate: it " + caReason + ". Fix: add the CA back to config.yaml edge.cas and restart Mooring, or change the cert binding's `ca` and deploy.",
	}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Fatalf("firing rows:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}

	// app.example.com is served again (the CA is back); admin.example.com's route was removed.
	es.refused = []edge.Refused{es.refused[2], es.refused[3]}
	es.statuses = []edge.RouteStatus{{Hostname: "app.example.com", AppID: "shop", Upstream: "web:8080", State: edge.RouteRoutable, Since: time.Now()}}
	s.CheckEdgeRouteAlerts(ctx)
	s.CheckEdgeRouteAlerts(ctx)
	rows = notServedOutbox(t, s)
	if len(rows) != 6 ||
		rows[4] != "resolved blog: admin.example.com is no longer left out of the edge (served again, or removed)" ||
		rows[5] != "resolved shop: app.example.com is served again" {
		t.Fatalf("want two resolved rows after the firing ones, got:\n%s", strings.Join(rows, "\n"))
	}
}

// The alerts raised before a restart are re-adopted at the first check: a host still refused doesn't
// fire again, and one no longer refused resolves.
func TestEdgeRouteNotServedAlertReadoptedAfterRestart(t *testing.T) {
	ctx := context.Background()
	s := notServedServer(t, nil)
	es := &fakeEdgeServing{refused: []edge.Refused{
		{Hostname: "admin.example.com", AppID: "blog", Reason: dashReason},
		{Hostname: "app.example.com", AppID: "shop", Reason: caReason},
	}}
	useEdgeServing(t, es)
	s.CheckEdgeRouteAlerts(ctx)
	markSent(t, s)

	restarted := notServedServer(t, s.db)
	es.refused = es.refused[1:]
	restarted.CheckEdgeRouteAlerts(ctx)
	rows := notServedOutbox(t, restarted)
	if len(rows) != 3 || rows[2] != "resolved blog: admin.example.com is no longer left out of the edge (served again, or removed)" {
		t.Fatalf("after a restart: want the still-refused host kept and the other resolved, got:\n%s", strings.Join(rows, "\n"))
	}
	// The re-adopted unroutable alerts are untouched by the not-served ones, and the other way round.
	if n := countRows(t, restarted, "edge_unroutable"); n != 0 {
		t.Fatalf("no edge_unroutable rows expected, got %d", n)
	}
}

func countRows(t *testing.T, s *Server, kind string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM alert_outbox WHERE kind=?`, kind).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A route whose unroutable alert is open and that the edge then leaves out resolves that alert with
// what happened (the not-served alert takes over), never "served again"; the not-served route itself
// never raises an unroutable alert.
func TestEdgeUnroutableResolvesWhenRouteRefused(t *testing.T) {
	ctx := context.Background()
	s := notServedServer(t, nil)
	long := time.Now().Add(-2 * edgeUnroutableAlertAfter)
	es := &fakeEdgeServing{statuses: []edge.RouteStatus{
		{Hostname: "app.example.com", AppID: "shop", Upstream: "web:8080", State: edge.RouteUnroutable, Reason: "no running container", Since: long},
	}}
	useEdgeServing(t, es)
	s.CheckEdgeRouteAlerts(ctx)
	markSent(t, s)

	es.statuses[0].State, es.statuses[0].Reason = edge.RouteRefused, caReason
	es.refused = []edge.Refused{{Hostname: "app.example.com", AppID: "shop", Reason: caReason}}
	s.CheckEdgeRouteAlerts(ctx)
	s.CheckEdgeRouteAlerts(ctx)
	rows, err := s.db.Query(`SELECT transition, summary FROM alert_outbox WHERE kind='edge_unroutable' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var tr, sum string
		if err := rows.Scan(&tr, &sum); err != nil {
			t.Fatal(err)
		}
		got = append(got, tr+": "+sum)
	}
	if len(got) != 2 || got[1] != "resolved: app.example.com no longer answers 503: the edge leaves it out ("+caReason+")" {
		t.Fatalf("unroutable rows = %v", got)
	}
	if n := countRows(t, s, edgeNotServedKind); n != 1 {
		t.Fatalf("want one not-served alert, got %d", n)
	}
}

// The Edge page lists every host the edge leaves out with its app, reason and fix (escaped), and shows
// no such table when there is none.
func TestEdgePageListsNotServedHosts(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	sess, _ := e.authed(t)
	es := &fakeEdgeServing{}
	useEdgeServing(t, es)
	if page := readBody(e.req(t, "GET", "/edge", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil)); strings.Contains(page, "Not served") {
		t.Fatal("no refusals: the Not served table must be hidden")
	}

	es.refused = []edge.Refused{
		{Hostname: "admin.example.com", AppID: "blog", Reason: dashReason},
		{Hostname: "certs.example.com", CertOnly: true, Reason: `uses CA "<corp>", which is not in config.yaml edge.cas`},
	}
	resp := e.req(t, "GET", "/edge", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /edge = %d", resp.StatusCode)
	}
	page := readBody(resp)
	for _, want := range []string{
		"<h2>Not served</h2>",
		`<td class="mono">admin.example.com</td>`,
		`<td class="mono">blog</td>`,
		"<td>is the dashboard hostname</td>",
		"<td>Pick another hostname for the route and deploy, or move the dashboard hostname back.</td>",
		`<td class="mono">certs.example.com <span class="muted">(cert binding)</span></td>`,
		`<td class="mono">—</td>`,
		"<td>uses CA &#34;&lt;corp&gt;&#34;, which is not in config.yaml edge.cas</td>",
		"<td>Add the CA back to config.yaml <code>edge.cas</code> and restart Mooring, or change the cert binding's <code>ca</code> and deploy.</td>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("edge page missing %q", want)
		}
	}
	if strings.Contains(page, "<corp>") {
		t.Error("the reason must be escaped")
	}
}

// refusingServing is the real reconciler's report with the given hosts refused: marked RouteRefused in
// RouteStatuses (mark) or left out of it.
type refusingServing struct {
	*edge.Reconciler
	refused []edge.Refused
	mark    bool
}

func (f refusingServing) Refused() []edge.Refused { return f.refused }

func (f refusingServing) RouteStatuses() []edge.RouteStatus {
	var out []edge.RouteStatus
statuses:
	for _, st := range f.Reconciler.RouteStatuses() {
		for _, rf := range f.refused {
			if strings.EqualFold(rf.Hostname, st.Hostname) {
				if !f.mark {
					continue statuses
				}
				st.State, st.Reason, st.Dials = edge.RouteRefused, rf.Reason, nil
			}
		}
		out = append(out, st)
	}
	return out
}

// Deploy verification names the reason of a route the edge leaves out, whether the edge reports it as
// a refused route or leaves it out of the route statuses.
func TestVerifyEdgeTargetsReportsRefusedRoute(t *testing.T) {
	for _, mark := range []bool{true, false} {
		s, rec := verifyEnv(t, shopWeb())
		useEdgeServing(t, refusingServing{Reconciler: rec, mark: mark,
			refused: []edge.Refused{{Hostname: "app.example.com", AppID: "shop", Reason: caReason}}})
		var lines []string
		err := s.verifyEdgeTargets(context.Background(), "shop", 0, writeIDsOf("1", "2"), func(l string) { lines = append(lines, l) })
		want := "app.example.com: not served: " + caReason
		if err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Fatalf("mark=%v: verification = %v, want it to end with %q", mark, err, want)
		}
		if len(lines) != 1 || lines[0] != "✗ "+want {
			t.Fatalf("mark=%v: lines = %v", mark, lines)
		}
	}
}

// With the real reconciler: a route whose CA is not in edge.cas is left out of the edge, the deploy
// verification names the reason, the alert fires once with the fix, and an open unroutable alert for
// that route resolves without "served again". Once the route changes (no ca), the alert resolves.
func TestEdgeRouteNotServedWithRealReconciler(t *testing.T) {
	ctx := context.Background()
	corp := edge.Route{AppID: "shop", Hostname: "app.example.com", Upstream: "web:8080", UpstreamScheme: "http", Enabled: true, CA: "corp"}
	s, rec := verifyEnv(t, corp)
	n := notServedServer(t, nil)
	s.db, s.alertStore = n.db, n.alertStore
	// An unroutable alert raised while the route answered 503 (before the CA was removed).
	if err := s.alertStore.EnqueueInfra(ctx, alert.Outbox{Target: "shop", Kind: "edge_unroutable", Level: alert.LevelWarning,
		Transition: "firing", Summary: "app.example.com answers 503: no running container", DedupeKey: "edge:app.example.com"}); err != nil {
		t.Fatal(err)
	}
	markSent(t, s)

	err := s.verifyEdgeTargets(ctx, "shop", 0, writeIDsOf("1", "2"), func(string) {})
	if want := "app.example.com: not served: " + caReason; err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("verification = %v, want it to end with %q", err, want)
	}
	s.CheckEdgeRouteAlerts(ctx)
	markSent(t, s)
	s.CheckEdgeRouteAlerts(ctx)
	rows := notServedOutbox(t, s)
	if len(rows) != 1 || !strings.HasPrefix(rows[0], "firing shop: app.example.com is not served: it "+caReason+". Fix: add the CA back") {
		t.Fatalf("not-served rows = %v", rows)
	}
	var unroutable string
	if err := s.db.QueryRow(`SELECT transition || ': ' || summary FROM alert_outbox WHERE kind='edge_unroutable' ORDER BY id DESC LIMIT 1`).Scan(&unroutable); err != nil {
		t.Fatal(err)
	}
	if unroutable != "resolved: app.example.com no longer answers 503: the edge leaves it out ("+caReason+")" {
		t.Fatalf("unroutable alert = %q", unroutable)
	}

	corp.CA = ""
	if err := s.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{corp}); err != nil {
		t.Fatal(err)
	}
	if err := rec.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	s.CheckEdgeRouteAlerts(ctx)
	if rows := notServedOutbox(t, s); len(rows) != 2 || rows[1] != "resolved shop: app.example.com is served again" {
		t.Fatalf("after the route changed: %v", rows)
	}
}
