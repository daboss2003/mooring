package web

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/edgemetrics"
	"github.com/daboss2003/mooring/internal/monitor"
)

// trendsBody is the metrics.json response as the page's script reads it (nulls kept as nil).
type trendsBody struct {
	Range     string `json:"range"`
	RefreshMs int    `json:"refreshMs"`
	Resources struct {
		Step   int64 `json:"step"`
		Points []struct {
			T        int64    `json:"t"`
			CPU      *float64 `json:"cpu"`
			MemBytes *float64 `json:"memBytes"`
			MemLimit *int64   `json:"memLimit"`
		} `json:"points"`
	} `json:"resources"`
	Edge struct {
		State   string `json:"state"`
		Message string `json:"message"`
		Step    int64  `json:"step"`
		Points  []struct {
			T         int64    `json:"t"`
			Requests  uint64   `json:"requests"`
			Streams   uint64   `json:"streams"`
			RPS       *float64 `json:"rps"`
			P95       *float64 `json:"p95"`
			Max       *float64 `json:"max"`
			Err4xx    uint64   `json:"err4xx"`
			Err5xx    uint64   `json:"err5xx"`
			ErrPerMin *float64 `json:"errPerMin"`
		} `json:"points"`
	} `json:"edge"`
}

// trendsEnv is a logged-in server whose snapshot runs shop/web (two copies), so the service is known.
func trendsEnv(t *testing.T) (*testEnv, []*http.Cookie) {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{
			{Service: "web", ContainerID: "aaaaaaaaaaaa", Name: "shop-web-1", State: "running"},
			{Service: "web", ContainerID: "bbbbbbbbbbbb", Name: "shop-web-2", State: "running"},
		}}}}
	}
	sess, csrf := e.authed(t)
	return e, []*http.Cookie{sess, csrf}
}

func getTrends(t *testing.T, e *testEnv, cookies []*http.Cookie, path string) (*http.Response, trendsBody) {
	t.Helper()
	resp := e.req(t, "GET", path, "127.0.0.1:1", nil, cookies, nil)
	var b trendsBody
	if resp.StatusCode == http.StatusOK {
		body := readBody(resp)
		if err := json.Unmarshal([]byte(body), &b); err != nil {
			t.Fatalf("GET %s: %v\n%s", path, err, body)
		}
	}
	return resp, b
}

// resourceRow is one container_metrics sample the test writes and then averages itself.
type resourceRow struct {
	ts               int64
	container, state string
	cpu              float64
	mem, limit       int64
}

// fp prints a nullable number.
func fp(v *float64) string {
	if v == nil {
		return "null"
	}
	return strconv.FormatFloat(*v, 'g', -1, 64)
}

func seedResources(t *testing.T, e *testEnv, rows []resourceRow) {
	t.Helper()
	ctx := context.Background()
	tx, err := e.srv.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := tx.PrepareContext(ctx, `INSERT INTO container_metrics(ts, project, service, container_id, state, health, cpu_pct, mem_bytes, mem_limit, restart_count)
		VALUES(?, 'shop', 'web', ?, ?, 'none', ?, ?, ?, 0)`)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if _, err := st.ExecContext(ctx, r.ts, r.container, r.state, r.cpu, r.mem, r.limit); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// The CPU/memory series: a fixed grid per range (180/240/240 points), each point the average of the
// running copies' samples in it (exited rows never count), a bucket without a running sample null.
func TestServiceMetricsRangesAndDownsampling(t *testing.T) {
	e, cookies := trendsEnv(t)
	now := time.Now().Unix()
	start := now - 8*86400
	start -= start % 10
	inHole := func(ts int64) bool {
		return (ts >= now-4*3600 && ts < now-2*3600) || (ts >= now-1800 && ts < now-1740)
	}
	var rows []resourceRow
	for ts := start; ts <= now; ts += 10 {
		if !inHole(ts) {
			rows = append(rows,
				resourceRow{ts, "aaaaaaaaaaaa", "running", float64(ts/10%7) + 0.25, 100<<20 + ts%1000, 512 << 20},
				resourceRow{ts, "bbbbbbbbbbbb", "running", 50 + float64(ts/10%3), 200 << 20, 1 << 30})
		}
		if inHole(ts) || ts%60 == 0 {
			rows = append(rows, resourceRow{ts, "cccccccccccc", "exited", 999, 999 << 30, 999 << 30})
		}
	}
	seedResources(t, e, rows)

	for _, c := range []struct {
		rng  string
		n    int
		step int64
	}{{"", 180, 20}, {"1h", 180, 20}, {"24h", 240, 360}, {"7d", 240, 2520}} {
		before := time.Now().Unix()
		resp, b := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range="+c.rng)
		after := time.Now().Unix()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("range %q: status %d", c.rng, resp.StatusCode)
		}
		wantName := c.rng
		if wantName == "" {
			wantName = "1h"
		}
		if b.Range != wantName || b.Resources.Step != c.step || len(b.Resources.Points) != c.n {
			t.Fatalf("range %q: range=%q step=%d points=%d, want %q %d %d", c.rng, b.Range, b.Resources.Step, len(b.Resources.Points), wantName, c.step, c.n)
		}
		pts := b.Resources.Points
		for i, p := range pts {
			if p.T%c.step != 0 || (i > 0 && p.T != pts[i-1].T+c.step) {
				t.Fatalf("range %q: point %d at %d is off the %d s grid", c.rng, i, p.T, c.step)
			}
		}
		if last := pts[len(pts)-1].T; last > after || last+c.step <= before {
			t.Fatalf("range %q: the last bucket [%d, %d) must contain now (%d..%d)", c.rng, last, last+c.step, before, after)
		}

		// The expected average of every bucket, from the rows written.
		type acc struct {
			cpu, mem float64
			n        int
			limit    int64
		}
		want := map[int64]*acc{}
		for _, r := range rows {
			if r.state != "running" {
				continue
			}
			bk := r.ts - r.ts%c.step
			a := want[bk]
			if a == nil {
				a = &acc{}
				want[bk] = a
			}
			a.cpu += r.cpu
			a.mem += float64(r.mem)
			a.n++
			a.limit = max(a.limit, r.limit)
		}
		nulls := 0
		for _, p := range pts {
			a := want[p.T]
			if a == nil {
				if p.CPU != nil || p.MemBytes != nil || p.MemLimit != nil {
					t.Fatalf("range %q: bucket %d has no running sample but reads cpu=%s mem=%s (want null)", c.rng, p.T, fp(p.CPU), fp(p.MemBytes))
				}
				nulls++
				continue
			}
			if p.CPU == nil || p.MemBytes == nil || p.MemLimit == nil {
				t.Fatalf("range %q: bucket %d has %d running samples but reads null", c.rng, p.T, a.n)
			}
			if *p.CPU >= 999 || *p.MemBytes >= 999<<30 || *p.MemLimit >= 999<<30 {
				t.Fatalf("range %q: bucket %d counts an exited copy: cpu=%v mem=%v limit=%v", c.rng, p.T, *p.CPU, *p.MemBytes, *p.MemLimit)
			}
			if wc, wm := a.cpu/float64(a.n), a.mem/float64(a.n); math.Abs(*p.CPU-wc) > 1e-9*wc || math.Abs(*p.MemBytes-wm) > 1e-9*wm || *p.MemLimit != a.limit {
				t.Fatalf("range %q: bucket %d = cpu %v mem %v limit %v, want %v %v %v", c.rng, p.T, *p.CPU, *p.MemBytes, *p.MemLimit, wc, wm, a.limit)
			}
		}
		if nulls == 0 {
			t.Fatalf("range %q: the hole in the samples must read as a null bucket", c.rng)
		}
		// No request history without the managed edge (buildServer wires no store): the grid, nothing
		// measured.
		wantEdge := 60
		if wantName != "1h" {
			wantEdge = 240
		}
		if b.Edge.State != edgeStateNoEdge || len(b.Edge.Points) != wantEdge {
			t.Fatalf("range %q: edge = %q with %d points, want no_edge and %d", c.rng, b.Edge.State, len(b.Edge.Points), wantEdge)
		}
		for _, p := range b.Edge.Points {
			if p.RPS != nil || p.ErrPerMin != nil || p.Requests != 0 {
				t.Fatalf("range %q: no store, yet a point reads %d requests rps %s", c.rng, p.Requests, fp(p.RPS))
			}
		}
	}

	if resp := e.req(t, "GET", "/partials/service/shop/web/metrics.json?range=30d", "127.0.0.1:1", nil, cookies, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("an unknown range = %d, want 400", resp.StatusCode)
	}
	if resp := e.req(t, "GET", "/partials/service/shop/web/metrics.json?range=1h", "127.0.0.1:1", nil, nil, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("anonymous = %d, want a redirect to the login", resp.StatusCode)
	}
}

// A bucket split across two chunks of the resource query is averaged over all its samples, not as the
// average of the chunks' averages (the page's chunks are bucket-aligned; this pins the merge itself).
func TestServiceMetricsChunkMerge(t *testing.T) {
	e, _ := trendsEnv(t)
	const step, from = 60, 1_800_000_000 // from is a multiple of step
	// Bucket [from, from+60): 1 sample of 10 in the first chunk [from, from+30), 3 samples of 50 in the
	// second. The true average is 40; the average of the two chunk averages is 30.
	seedResources(t, e, []resourceRow{
		{from + 10, "aaaaaaaaaaaa", "running", 10, 100, 0},
		{from + 30, "aaaaaaaaaaaa", "running", 50, 100, 0},
		{from + 40, "aaaaaaaaaaaa", "running", 50, 100, 0},
		{from + 50, "aaaaaaaaaaaa", "running", 50, 100, 0},
	})
	pts, err := e.srv.resourceSeries(context.Background(), "shop", "web", from, 2, step, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 2 || pts[0].CPU == nil || *pts[0].CPU != 40 || pts[1].CPU != nil {
		t.Fatalf("cpu = %s, %s; want 40, null", fp(pts[0].CPU), fp(pts[1].CPU))
	}
	if pts[0].MemLimit != nil {
		t.Fatalf("a copy with no memory limit reads limit %v, want null", *pts[0].MemLimit)
	}
	if c := resourceChunk(2520); c%2520 != 0 || c < resourceChunkSecs {
		t.Fatalf("resourceChunk(2520) = %d: chunks must be whole buckets", c)
	}
}

// trendsCaddyLine is one access-log line in Caddy's shape, over TLS.
func trendsCaddyLine(t *testing.T, host, uri string, status int, durS float64) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"level": "info", "logger": "http.log.access.mooring_access", "msg": "handled request",
		"request": map[string]any{"remote_ip": "192.0.2.10", "client_ip": "192.0.2.10", "proto": "HTTP/1.1", "method": "GET",
			"host": host, "uri": uri, "tls": map[string]any{"resumed": false, "version": 772, "proto": "http/1.1", "server_name": host}},
		"duration": durS, "size": 12, "status": status, "resp_headers": map[string][]string{"Server": {"Caddy"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// withEdgeHistory gives the server a request history fed by rec, a route for shop/web and the access
// log on.
func withEdgeHistory(t *testing.T, e *testEnv, rec *edgemetrics.History) {
	t.Helper()
	e.srv.edgeHistory = edgemetrics.NewHistoryStore(e.srv.db, rec, 7*24*time.Hour, nil, nil)
	e.srv.accessLogOn = func() bool { return true }
	if err := e.srv.edgeRoutes.ReplaceProject(context.Background(), "shop", []edge.Route{
		{Hostname: "shop.example.com", Upstream: "web:8080", Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
}

// The whole recording chain: access-log lines → collector → history → writer → the page's request
// series. Requests count WebSockets; p95 is the timed requests'.
func TestServiceMetricsRecordsThroughCollector(t *testing.T) {
	e, cookies := trendsEnv(t)
	rec := edgemetrics.NewHistory()
	withEdgeHistory(t, e, rec)
	idx := edgemetrics.NewHostIndex()
	idx.Set([]edgemetrics.Route{{Host: "shop.example.com", Key: edgemetrics.Key{App: "shop", Service: "web"}}})
	coll := edgemetrics.NewCollector(edgemetrics.New(30*time.Second), idx).WithHistory(rec)
	for range 20 {
		coll.Ingest(trendsCaddyLine(t, "shop.example.com", "/api", 200, 0.040))
	}
	coll.Ingest(trendsCaddyLine(t, "shop.example.com", "/ws", 101, 300))
	coll.Ingest(trendsCaddyLine(t, "shop.example.com", "/missing", 404, 0.040))
	coll.Ingest(trendsCaddyLine(t, "shop.example.com", "/missing", 404, 0.040))
	coll.Ingest(trendsCaddyLine(t, "shop.example.com", "/fail", 503, 0.040))
	coll.Ingest(trendsCaddyLine(t, "other.example.com", "/", 200, 0.040)) // no route: not this service's
	if err := e.srv.edgeHistory.Flush(context.Background(), true); err != nil {
		t.Fatal(err)
	}

	// The minutes the writer stored rows for. The writer never marks the minute it started or stopped
	// in as measured (edgemetrics' own tests pin that); mark them here as it marks a minute the access
	// log was on for. A point's rate is then its requests over those seconds.
	var minutes []int64
	mrows, err := e.srv.db.Query(`SELECT DISTINCT ts FROM edge_metrics WHERE project = 'shop' AND service = 'web'`)
	if err != nil {
		t.Fatal(err)
	}
	for mrows.Next() {
		var ts int64
		if err := mrows.Scan(&ts); err != nil {
			t.Fatal(err)
		}
		minutes = append(minutes, ts)
	}
	_ = mrows.Close()
	if len(minutes) == 0 || len(minutes) > 2 {
		t.Fatalf("stored minutes %v, want the one or two the test ran in", minutes)
	}
	seedEdgeHistory(t, e, nil, minutes)

	for _, c := range []struct {
		rng  string
		step int64
		n    int
	}{{"1h", 60, 60}, {"24h", 360, 240}, {"7d", 2520, 240}} {
		resp, b := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range="+c.rng)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", c.rng, resp.StatusCode)
		}
		if b.Edge.State != edgeStateOK || b.Edge.Step != c.step || len(b.Edge.Points) != c.n {
			t.Fatalf("%s: edge = %q step %d with %d points, want ok, %d, %d", c.rng, b.Edge.State, b.Edge.Step, len(b.Edge.Points), c.step, c.n)
		}
		var requests, streams, e4, e5 uint64
		timed := 0
		for i, p := range b.Edge.Points {
			if p.T%c.step != 0 || (i > 0 && p.T != b.Edge.Points[i-1].T+c.step) {
				t.Fatalf("%s: edge point %d at %d is off the grid", c.rng, i, p.T)
			}
			requests += p.Requests
			streams += p.Streams
			e4 += p.Err4xx
			e5 += p.Err5xx
			covered := 0
			for _, m := range minutes {
				if m >= p.T && m < p.T+c.step {
					covered += 60
				}
			}
			switch {
			case covered == 0 && (p.RPS != nil || p.ErrPerMin != nil):
				t.Fatalf("%s: a point with no measured minute reads rps %s errors/min %s, want null", c.rng, fp(p.RPS), fp(p.ErrPerMin))
			case covered > 0 && (p.RPS == nil || math.Abs(*p.RPS-float64(p.Requests)/float64(covered)) > 1e-12):
				t.Fatalf("%s: rps %s for %d requests over %d measured seconds", c.rng, fp(p.RPS), p.Requests, covered)
			case covered > 0 && (p.ErrPerMin == nil || math.Abs(*p.ErrPerMin-float64(p.Err4xx+p.Err5xx)*60/float64(covered)) > 1e-12):
				t.Fatalf("%s: errors/min %s for %d errors over %d measured seconds", c.rng, fp(p.ErrPerMin), p.Err4xx+p.Err5xx, covered)
			}
			if p.P95 != nil {
				timed++
				if math.Abs(*p.P95-40) > 40*edgemetrics.HistMaxRelErr || p.Max == nil || *p.Max != 40 {
					t.Fatalf("%s: p95 = %v max = %s, want ≈40 and 40", c.rng, *p.P95, fp(p.Max))
				}
			} else if p.Max != nil {
				t.Fatalf("%s: max %v without a timed request", c.rng, *p.Max)
			}
		}
		if requests != 24 || streams != 1 || timed == 0 || e4 != 2 || e5 != 1 {
			t.Fatalf("%s: requests %d streams %d timed points %d 4xx %d 5xx %d, want 24, 1, >0, 2, 1", c.rng, requests, streams, timed, e4, e5)
		}
	}
}

// edgeRow is one stored edge_metrics minute of shop/web.
type edgeRow struct {
	ts       int64
	requests uint32
	s4, s5   uint32
}

// seedEdgeHistory writes rows for shop/web and marks the minutes measured, as the history writer does.
func seedEdgeHistory(t *testing.T, e *testEnv, rows []edgeRow, measured []int64) {
	t.Helper()
	ctx := context.Background()
	var h edgemetrics.Histogram
	blob, _ := h.MarshalBinary() // no timed request: the counts are what these tests read
	for _, r := range rows {
		if _, err := e.srv.db.ExecContext(ctx, `INSERT INTO edge_metrics(project, service, ts, requests, status_4xx, status_5xx, hist)
			VALUES('shop', 'web', ?, ?, ?, ?, ?)`, r.ts, r.requests, r.s4, r.s5, blob); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range measured {
		if _, err := e.srv.db.ExecContext(ctx, `INSERT INTO edge_metrics_minutes(ts) VALUES(?) ON CONFLICT(ts) DO NOTHING`, m); err != nil {
			t.Fatal(err)
		}
	}
}

// Edge errors are a rate: 4xx + 5xx per measured minute of the point, counted as requests/s counts
// requests, so a point whose minutes are only partly measured (the filling newest one, a restart) reads
// the same as a whole one. A point with no measured minute is null; the counts stay.
func TestServiceMetricsErrorsPerMinute(t *testing.T) {
	e, cookies := trendsEnv(t)
	withEdgeHistory(t, e, edgemetrics.NewHistory())
	now := time.Now().Unix()
	b := now - now%2520 - 2*2520 // two 7d points back: whole 1h, 24h and 7d points, well clear of now
	minute := func(i int64) int64 { return b + 60*i }
	rows := []edgeRow{
		{minute(0), 30, 3, 1}, {minute(1), 30, 1, 5}, // 24h point [b, b+6m): 2 of 6 minutes measured, 10 errors
		{minute(6), 30, 0, 0},   // [b+6m, b+12m): all measured, no error
		{minute(12), 13, 0, 13}, // [b+12m, b+18m): nothing measured
		{minute(18), 20, 9, 0},  // [b+18m, b+24m): all measured, 18 errors
		{minute(19), 20, 0, 9},
	}
	measured := []int64{minute(0), minute(1)}
	for i := int64(6); i < 12; i++ {
		measured = append(measured, minute(i))
	}
	for i := int64(18); i < 24; i++ {
		measured = append(measured, minute(i))
	}
	seedEdgeHistory(t, e, rows, measured)

	type want struct {
		e4, e5 uint64
		perMin *float64
	}
	f := func(v float64) *float64 { return &v }
	_, day := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range=24h")
	got := map[int64]want{}
	for _, p := range day.Edge.Points {
		got[p.T] = want{p.Err4xx, p.Err5xx, p.ErrPerMin}
	}
	for _, c := range []struct {
		t int64
		w want
	}{
		{b, want{4, 6, f(5)}}, {b + 360, want{0, 0, f(0)}}, {b + 720, want{0, 13, nil}}, {b + 1080, want{9, 9, f(3)}},
	} {
		g := got[c.t]
		if g.e4 != c.w.e4 || g.e5 != c.w.e5 || fp(g.perMin) != fp(c.w.perMin) {
			t.Errorf("24h point b%+d: 4xx %d 5xx %d errors/min %s, want %d %d %s", c.t-b, g.e4, g.e5, fp(g.perMin), c.w.e4, c.w.e5, fp(c.w.perMin))
		}
	}
	// 7d: the four points above are one 42-minute point: 28 errors in its 14 measured minutes. The 13 of
	// the minute that wasn't measured are in the counts only, as its requests are left out of requests/s.
	_, week := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range=7d")
	found := false
	for _, p := range week.Edge.Points {
		if p.T == b {
			found = true
			if fp(p.ErrPerMin) != "2" || p.Err4xx+p.Err5xx != 41 {
				t.Errorf("7d point: errors/min %s for %d errors, want 2 for 41", fp(p.ErrPerMin), p.Err4xx+p.Err5xx)
			}
		}
	}
	if !found {
		t.Error("7d: the seeded point is not in the grid")
	}
}

// The request-history state, checked in order: no managed edge, no enabled route, access log off, ok.
// Every state returns the stored history: the message says why it may be incomplete.
func TestServiceMetricsEdgeStates(t *testing.T) {
	e, cookies := trendsEnv(t)
	reason := "external edge mode — Mooring does not own the edge"
	e.srv.edgeReason = reason
	ctx := context.Background()
	// One minute recorded 10 minutes ago, from before the service lost its route / the edge.
	now := time.Now().Unix()
	m := now - now%60 - 600
	seedEdgeHistory(t, e, []edgeRow{{m, 120, 6, 0}}, []int64{m})
	routesFor := func(rs []edge.Route) {
		t.Helper()
		for _, app := range []string{"shop", "other"} {
			if err := e.srv.edgeRoutes.ReplaceProject(ctx, app, nil); err != nil {
				t.Fatal(err)
			}
		}
		for _, r := range rs {
			if err := e.srv.edgeRoutes.Save(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	notThisService := []edge.Route{
		{AppID: "shop", Hostname: "api.example.com", Upstream: "api:8080", Enabled: true},
		{AppID: "shop", Hostname: "off.example.com", Upstream: "web:8080", Enabled: false},
		{AppID: "other", Hostname: "other.example.com", Upstream: "web:8080", Enabled: true},
	}
	routed := append([]edge.Route{{AppID: "shop", Hostname: "shop.example.com", Upstream: "web:8080", Enabled: true}}, notThisService...)
	cases := []struct {
		name      string
		recording bool
		routes    []edge.Route
		logOn     bool
		state     string
		msg       string
		points    int
	}{
		{"no edge, no route, log off", false, nil, false, edgeStateNoEdge, "Request history needs Mooring's managed edge: " + reason, 60},
		{"no edge, routed", false, routed, true, edgeStateNoEdge, "Request history needs Mooring's managed edge: " + reason, 60},
		{"no route for this service, log off", true, notThisService, false, edgeStateNotRouted, "This service has no enabled HTTP route on the edge. Traffic through an L4 port is not logged.", 60},
		{"routed, log off", true, routed, false, edgeStateAccessLogOff, "The edge access log is off, so requests are not recorded. It is on while route_error_log_enabled is true (the default), security logs are collecting, or a scaling policy uses source: edge.", 60},
		{"routed, log on", true, routed, true, edgeStateOK, "", 60},
	}
	for _, c := range cases {
		var rec *edgemetrics.History
		if c.recording {
			rec = edgemetrics.NewHistory()
		}
		e.srv.edgeHistory = edgemetrics.NewHistoryStore(e.srv.db, rec, 7*24*time.Hour, nil, nil)
		logOn := c.logOn
		e.srv.accessLogOn = func() bool { return logOn }
		routesFor(c.routes)
		e.srv.svcMetrics = newServiceMetricsCache()
		resp, b := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range=1h")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", c.name, resp.StatusCode)
		}
		if b.Edge.State != c.state || b.Edge.Message != c.msg || len(b.Edge.Points) != c.points || b.Edge.Points == nil {
			t.Fatalf("%s: edge = %q %q with %d points (nil %v), want %q %q with %d", c.name, b.Edge.State, b.Edge.Message,
				len(b.Edge.Points), b.Edge.Points == nil, c.state, c.msg, c.points)
		}
		stored := 0
		for _, p := range b.Edge.Points {
			if p.T == m {
				stored++
				if p.Requests != 120 || fp(p.RPS) != "2" || fp(p.ErrPerMin) != "6" {
					t.Fatalf("%s: the stored minute reads %d requests rps %s errors/min %s, want 120, 2, 6", c.name, p.Requests, fp(p.RPS), fp(p.ErrPerMin))
				}
			} else if p.RPS != nil || p.Requests != 0 {
				t.Fatalf("%s: nothing was measured at %d, yet it reads %d requests rps %s", c.name, p.T, p.Requests, fp(p.RPS))
			}
		}
		if stored != 1 {
			t.Fatalf("%s: the stored minute is not in the grid", c.name)
		}
	}
	// Without a recorded reason the message still reads as a sentence. Without a store (only a test
	// server has none) the grid is there with nothing measured.
	e.srv.edgeReason = ""
	e.srv.edgeHistory = nil
	e.srv.svcMetrics = newServiceMetricsCache()
	_, b := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json")
	if b.Edge.State != edgeStateNoEdge || b.Edge.Message != "Request history needs Mooring's managed edge." || len(b.Edge.Points) != 60 {
		t.Fatalf("no reason: %q %q with %d points", b.Edge.State, b.Edge.Message, len(b.Edge.Points))
	}
	for _, p := range b.Edge.Points {
		if p.RPS != nil || p.Requests != 0 {
			t.Fatalf("no store: a point reads %d requests rps %s", p.Requests, fp(p.RPS))
		}
	}
}

// A catch-all route fronts its service only while its namespace consents (dns01 and catch_all as the
// service started, not turned off since): the edge drops any other one (Reconciler.keepCatchAlls) and
// its requests are not attributed, so the page must not say "ok" for it.
func TestServiceMetricsCatchAllConsent(t *testing.T) {
	e, cookies := trendsEnv(t)
	withEdgeHistory(t, e, edgemetrics.NewHistory())
	ctx := context.Background()
	state := func(name string, want string) {
		t.Helper()
		e.srv.svcMetrics = newServiceMetricsCache()
		resp, b := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range=1h")
		if resp.StatusCode != http.StatusOK || b.Edge.State != want {
			t.Errorf("%s: status %d state %q, want %q", name, resp.StatusCode, b.Edge.State, want)
		}
	}
	catchAll := edge.Route{Hostname: "*.shop.example.com", Upstream: "web:8080", Enabled: true, CatchAll: true}
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{catchAll}); err != nil {
		t.Fatal(err)
	}
	state("no namespace for the apex", edgeStateNotRouted)

	ns := catchAllNamespace()
	ns.DNS01 = nil
	e.srv.cfg.Edge.BaseDomains = []config.EdgeBaseDomain{ns}
	state("namespace without dns01", edgeStateNotRouted)

	ns = catchAllNamespace()
	ns.CatchAll = false
	e.srv.cfg.Edge.BaseDomains = []config.EdgeBaseDomain{ns}
	state("namespace without consent", edgeStateNotRouted)

	e.srv.cfg.Edge.BaseDomains = []config.EdgeBaseDomain{catchAllNamespace()}
	state("consented namespace", edgeStateOK)

	// Consent turned off in the live settings: the edge drops the route at its next reconcile.
	live := *e.srv.cfg
	ns = catchAllNamespace()
	ns.CatchAll = false
	live.Edge.BaseDomains = []config.EdgeBaseDomain{ns}
	e.srv.live.Store(&live)
	state("consent revoked live", edgeStateNotRouted)

	// An exact route of the service still counts next to a dropped catch-all.
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{catchAll,
		{Hostname: "www.example.com", Upstream: "web:8080", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	state("exact route beside a revoked catch-all", edgeStateOK)
}

// A route on a host the edge refuses (the dashboard hostname, a CA not in edge.cas) is served for no
// app and its requests are credited to none, so a service whose only route is refused is not routed.
func TestServiceMetricsRefusedHostIsNotRouted(t *testing.T) {
	e, cookies := trendsEnv(t)
	withEdgeHistory(t, e, edgemetrics.NewHistory())
	state := func(name string, want string) {
		t.Helper()
		e.srv.svcMetrics = newServiceMetricsCache()
		resp, b := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range=1h")
		if resp.StatusCode != http.StatusOK || b.Edge.State != want {
			t.Errorf("%s: status %d state %q, want %q", name, resp.StatusCode, b.Edge.State, want)
		}
	}
	if err := e.srv.edgeRoutes.ReplaceProject(context.Background(), "shop", []edge.Route{
		{Hostname: "Corp.Example.com", Upstream: "web:8080", Enabled: true, CA: "corp"}}); err != nil {
		t.Fatal(err)
	}
	fake := &fakeEdgeServing{}
	useEdgeServing(t, fake)
	state("nothing refused", edgeStateOK)
	fake.refused = []edge.Refused{{Hostname: "corp.example.com", AppID: "shop", Reason: "uses CA \"corp\", which is not in config.yaml edge.cas"}}
	state("its only host refused", edgeStateNotRouted)
}

// Responses are cached per (app, service, range) for the range's TTL; builds run one at a time and a
// request that can't get the build slot in time is answered 503 with Retry-After.
func TestServiceMetricsCacheAndBusy(t *testing.T) {
	e, cookies := trendsEnv(t)
	now := time.Now().Unix()
	seedResources(t, e, []resourceRow{{now - 120, "aaaaaaaaaaaa", "running", 10, 100, 0}})
	countCPU := func(b trendsBody) int {
		n := 0
		for _, p := range b.Resources.Points {
			if p.CPU != nil {
				n++
			}
		}
		return n
	}
	_, first := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range=1h")
	if countCPU(first) != 1 {
		t.Fatalf("first build: %d points with data, want 1", countCPU(first))
	}
	// A new sample within the TTL: the cached body is served.
	seedResources(t, e, []resourceRow{{now - 600, "aaaaaaaaaaaa", "running", 10, 100, 0}})
	if _, again := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range=1h"); countCPU(again) != 1 {
		t.Fatalf("within the TTL the response must come from the cache: %d points with data", countCPU(again))
	}
	// Another range is its own entry.
	_, day := getTrends(t, e, cookies, "/partials/service/shop/web/metrics.json?range=24h")
	if day.Range != "24h" || len(day.Resources.Points) != 240 || countCPU(day) != 2 {
		t.Fatalf("24h: range %q, %d points, %d with data; want its own build", day.Range, len(day.Resources.Points), countCPU(day))
	}
	if n := len(e.srv.svcMetrics.entries); n != 2 {
		t.Fatalf("%d cache entries, want 2", n)
	}

	// The build slot held by someone else, past the wait: 503 + Retry-After, nothing cached.
	e.srv.svcMetrics.wait = 30 * time.Millisecond
	e.srv.svcMetrics.sem <- struct{}{}
	resp := e.req(t, "GET", "/partials/service/shop/web/metrics.json?range=7d", "127.0.0.1:1", nil, cookies, nil)
	<-e.srv.svcMetrics.sem
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "5" {
		t.Fatalf("busy = %d Retry-After %q, want 503 and 5", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	// A cached entry needs no slot.
	e.srv.svcMetrics.sem <- struct{}{}
	resp = e.req(t, "GET", "/partials/service/shop/web/metrics.json?range=24h", "127.0.0.1:1", nil, cookies, nil)
	<-e.srv.svcMetrics.sem
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a cached range while busy = %d, want 200", resp.StatusCode)
	}

	e.srv.svcMetrics.dropApp("shop")
	if n := len(e.srv.svcMetrics.entries); n != 0 {
		t.Fatalf("dropApp left %d entries", n)
	}
}

// The cache itself: freshness per TTL, the re-check after waiting for the slot, dropApp, eviction.
func TestServiceMetricsCacheUnit(t *testing.T) {
	c := newServiceMetricsCache()
	clock := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	c.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	advance := func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }
	var builds atomic.Int32
	build := func(body string) func(context.Context) ([]byte, error) {
		return func(context.Context) ([]byte, error) { builds.Add(1); return []byte(body), nil }
	}
	ctx := context.Background()
	k := svcMetricsKey{App: "shop", Service: "web", Range: "1h"}
	if b, _ := c.get(ctx, k, 5*time.Second, build("a")); string(b) != "a" {
		t.Fatal(string(b))
	}
	advance(4 * time.Second)
	if b, _ := c.get(ctx, k, 5*time.Second, build("b")); string(b) != "a" || builds.Load() != 1 {
		t.Fatalf("within the TTL: %q after %d builds", b, builds.Load())
	}
	advance(2 * time.Second)
	if b, _ := c.get(ctx, k, 5*time.Second, build("c")); string(b) != "c" || builds.Load() != 2 {
		t.Fatalf("past the TTL: %q after %d builds", b, builds.Load())
	}

	// Two requests for the same stale key: the second waits for the slot, then finds the first's result.
	k2 := svcMetricsKey{App: "shop", Service: "web", Range: "7d"}
	started, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	var second []byte
	go func() {
		defer wg.Done()
		_, _ = c.get(ctx, k2, time.Minute, func(context.Context) ([]byte, error) {
			builds.Add(1)
			close(started)
			<-release
			return []byte("slow"), nil
		})
	}()
	<-started
	go func() { defer wg.Done(); second, _ = c.get(ctx, k2, time.Minute, build("again")) }()
	time.Sleep(100 * time.Millisecond) // the second request is now waiting for the slot
	close(release)
	wg.Wait()
	if string(second) != "slow" || builds.Load() != 3 {
		t.Fatalf("the waiting request got %q after %d builds, want the first's result and no new build", second, builds.Load())
	}

	// A failed build caches nothing.
	if _, err := c.get(ctx, svcMetricsKey{App: "x", Service: "y", Range: "1h"}, time.Minute, func(context.Context) ([]byte, error) {
		return nil, context.Canceled
	}); err == nil {
		t.Fatal("a failed build must return its error")
	}
	if _, ok := c.entries[svcMetricsKey{App: "x", Service: "y", Range: "1h"}]; ok {
		t.Fatal("a failed build must cache nothing")
	}

	// A build that finishes after its app was dropped is not stored.
	k3 := svcMetricsKey{App: "gone", Service: "web", Range: "1h"}
	_, _ = c.get(ctx, k3, time.Minute, func(context.Context) ([]byte, error) { c.dropApp("gone"); return []byte("late"), nil })
	if _, ok := c.entries[k3]; ok {
		t.Fatal("a build racing its app's delete must not be cached")
	}

	// Eviction: never more than svcMetricsCacheMax entries, the oldest goes first.
	c.dropApp("shop")
	for i := range svcMetricsCacheMax + 1 {
		advance(time.Second)
		_, _ = c.get(ctx, svcMetricsKey{App: "app", Service: strings.Repeat("s", i+1), Range: "1h"}, time.Hour, build("x"))
	}
	if len(c.entries) != svcMetricsCacheMax {
		t.Fatalf("%d entries, want %d", len(c.entries), svcMetricsCacheMax)
	}
	if _, ok := c.entries[svcMetricsKey{App: "app", Service: "s", Range: "1h"}]; ok {
		t.Fatal("the oldest entry must be evicted")
	}
	var nilCache *serviceMetricsCache
	if b, err := nilCache.get(ctx, k, time.Minute, build("direct")); err != nil || string(b) != "direct" {
		t.Fatalf("nil cache: %q %v", b, err)
	}
	nilCache.dropApp("shop")
}

// An unknown service is a 404, decided before the cache, so a made-up name takes no entry.
func TestServiceMetricsUnknownService404(t *testing.T) {
	e, cookies := trendsEnv(t)
	for _, p := range []string{"/partials/service/shop/ghost/metrics.json", "/partials/service/nope/web/metrics.json?range=7d"} {
		if resp := e.req(t, "GET", p, "127.0.0.1:1", nil, cookies, nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", p, resp.StatusCode)
		}
	}
	if n := len(e.srv.svcMetrics.entries); n != 0 {
		t.Fatalf("an unknown service took %d cache entries", n)
	}
	// A service with a container in the snapshot is known (the service page's own rule).
	if resp := e.req(t, "GET", "/partials/service/shop/web/metrics.json", "127.0.0.1:1", nil, cookies, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("a running service = %d, want 200", resp.StatusCode)
	}
}

func TestMetricsGridAndRanges(t *testing.T) {
	for _, c := range []struct {
		now, span, step, from int64
		n                     int
	}{
		{1_800_000_005, 3600, 20, 1_800_000_020 - 3600, 180},
		{1_800_000_000, 3600, 60, 1_800_000_060 - 3600, 60},
		{1_800_000_005, 7 * 86400, 2520, 1_799_395_920, 240}, // 1_800_000_005 % 2520 = 1805
		{1_800_000_005, 3600, 2520, 1_799_995_680, 2},
	} {
		from, n := metricsGrid(c.now, c.span, c.step)
		if from != c.from || n != c.n {
			t.Errorf("metricsGrid(%d, %d, %d) = %d, %d; want %d, %d", c.now, c.span, c.step, from, n, c.from, c.n)
		}
		if end := from + int64(n)*c.step; c.now < end-c.step || c.now >= end {
			t.Errorf("metricsGrid(%d, %d, %d): the last bucket doesn't hold now", c.now, c.span, c.step)
		}
	}
	for _, v := range []string{"", "1h", "24h", "7d"} {
		if _, ok := parseMetricsRange(v); !ok {
			t.Errorf("range %q refused", v)
		}
	}
	for _, v := range []string{"30d", "1H", " 1h", "7d ", "0"} {
		if _, ok := parseMetricsRange(v); ok {
			t.Errorf("range %q accepted", v)
		}
	}
	for _, r := range serviceMetricsRanges {
		if r.EdgeStep%60 != 0 || r.Span/r.EdgeStep > 240 || r.Span/r.ResStep > 240 {
			t.Errorf("range %s: edge step %d, %d/%d points", r.Name, r.EdgeStep, r.Span/r.ResStep, r.Span/r.EdgeStep)
		}
	}
	// The poll interval floors the CPU/memory step: a sample every 30 s → points every 60 s.
	e, _ := trendsEnv(t)
	e.srv.cfg.Monitor.PollInterval = config.Duration(30 * time.Second)
	if s := e.srv.resourceStep(serviceMetricsRanges[0]); s != 60 {
		t.Errorf("1h resource step with a 30 s poll = %d, want 60", s)
	}
	if s := e.srv.resourceStep(serviceMetricsRanges[1]); s != 360 {
		t.Errorf("24h resource step with a 30 s poll = %d, want 360", s)
	}
}
