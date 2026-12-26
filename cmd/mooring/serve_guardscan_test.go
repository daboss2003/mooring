package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/siem"
	"github.com/daboss2003/mooring/internal/siem/query"
	siemstore "github.com/daboss2003/mooring/internal/siem/store"
	"github.com/daboss2003/mooring/internal/store"
)

// gsSetup makes the scan quick and swaps in gsRefuses for the edge's predicate (each test that needs
// the real one says so).
func gsSetup(t *testing.T) {
	t.Helper()
	prevRefuses, prevDelay, prevPause := guardScanRefuses, guardScanDelay, guardScanBusyPause
	prevMax, prevTimeout := guardScanMaxEvents, guardScanTimeout
	t.Cleanup(func() {
		guardScanRefuses, guardScanDelay, guardScanBusyPause = prevRefuses, prevDelay, prevPause
		guardScanMaxEvents, guardScanTimeout = prevMax, prevTimeout
	})
	guardScanRefuses, guardScanDelay, guardScanBusyPause = gsRefuses, 0, 0
}

// gsRefuses stands in for edge.GuardRefuses: a path ending in .sql or holding a hidden segment
// (but not /.well-known/), on a route whose guard is on and whose allow list doesn't name it.
func gsRefuses(r edge.Route, p string) bool {
	if r.GuardOff || slices.Contains(r.GuardAllow, p) || strings.HasPrefix(p, "/.well-known/") {
		return false
	}
	return strings.HasSuffix(p, ".sql") || strings.Contains(p, "/.")
}

func gsNow() time.Time { return time.Now().UTC().Truncate(time.Second) }

// gsStore is a real security-log store in a temp dir.
func gsStore(t *testing.T) *siemstore.Store {
	t.Helper()
	st, err := siemstore.Open(siemstore.Options{Dir: filepath.Join(t.TempDir(), "security-logs"), Box: "test", Log: serveQuietLog()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// gsReq is a stored edge request as the edge parser makes it.
func gsReq(at time.Time, host, path string, status float64) siem.Event {
	return siem.Event{V: siem.SchemaVersion, TS: at, Src: siem.SrcEdge, Kind: siem.KindHTTPRequest, Lvl: siem.LvlInfo,
		F: map[string]any{"method": "GET", "host": host, "path": path, "status": status}, Msg: "GET " + host + path}
}

func gsPut(t *testing.T, st *siemstore.Store, evs ...siem.Event) {
	t.Helper()
	if err := st.Append(evs); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
}

func gsDB(t *testing.T) *store.DB {
	t.Helper()
	db := openTestDB(t, t.TempDir())
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func gsRow(t *testing.T, db *store.DB) (string, bool) {
	t.Helper()
	var v string
	err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, guardScanSetting).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return v, true
}

// gsCheckRow fails unless the row is "<now as RFC 3339> <outcome>".
func gsCheckRow(t *testing.T, db *store.DB, now time.Time, outcome string) {
	t.Helper()
	v, ok := gsRow(t, db)
	if want := now.UTC().Format(time.RFC3339) + " " + outcome; !ok || v != want {
		t.Errorf("guard_scan row = %q (present %v), want %q", v, ok, want)
	}
}

func gsRoute(host, prefix string) edge.Route {
	return edge.Route{AppID: "web", Hostname: host, PathPrefix: prefix, Upstream: "web:80", Enabled: true}
}

func gsRoutes(rs ...edge.Route) guardScanEdge {
	return guardScanEdge{routes: func() ([]edge.Route, error) { return rs, nil }}
}

// gsFired is the one firing edge_guard_served alert's summary ("" when none fired); more than one fails.
func gsFired(t *testing.T, a *fakeInfra) string {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	var got []alert.Outbox
	for _, o := range a.rows {
		if o.Kind == kindEdgeGuardServed {
			got = append(got, o)
		}
	}
	switch len(got) {
	case 0:
		return ""
	case 1:
	default:
		t.Fatalf("%d edge_guard_served rows, want at most 1: %+v", len(got), got)
	}
	o := got[0]
	if o.Transition != "firing" || o.Level != alert.LevelWarning || o.Target != "edge" || o.DedupeKey != "edge:guard-served" {
		t.Errorf("alert = %+v, want a warning firing for target edge under edge:guard-served", o)
	}
	return o.Summary
}

// gsFake is a security-log source with the store's errors on demand: call i of Export streams the
// events of q's range in the order given, at most maxEvents (as the store does, ≤ 0 means 1,000,000),
// and returns errs[i] when it is set, after the first partial events (none when partial is 0).
type gsFake struct {
	mu      sync.Mutex
	calls   int
	qs      []query.Query
	errs    []error
	partial int
	evs     []siem.Event
	block   bool // wait for the context to end
}

func (f *gsFake) Export(ctx context.Context, q query.Query, w io.Writer, maxEvents int) (int, error) {
	f.mu.Lock()
	i := f.calls
	f.calls++
	f.qs = append(f.qs, q)
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	var fail error
	if i < len(f.errs) && f.errs[i] != nil {
		fail = f.errs[i]
		if maxEvents <= 0 || maxEvents > f.partial {
			maxEvents = f.partial
		}
		if maxEvents == 0 {
			return 0, fail
		}
	}
	if maxEvents <= 0 {
		maxEvents = 1_000_000
	}
	n := 0
	for j := range f.evs {
		if n >= maxEvents {
			break
		}
		if !q.Match(&f.evs[j]) {
			continue
		}
		b, _ := json.Marshal(&f.evs[j])
		if _, err := w.Write(append(b, '\n')); err != nil {
			return n, err
		}
		n++
	}
	return n, fail
}

// gsFailAlerts is an alert store whose outbox refuses every row.
type gsFailAlerts struct{ fakeInfra }

func (f *gsFailAlerts) EnqueueInfra(ctx context.Context, o alert.Outbox) error {
	return errors.New("outbox: disk I/O error")
}

// A served guarded path is named in WARN lines and in one alert; what the edge refused or didn't
// guard, what the app didn't serve (only a 2xx counts, not a 204, not to a HEAD) and what lies outside
// the 14 days are not; the row says what it found.
func TestGuardScanFindsServedGuardedPaths(t *testing.T) {
	gsSetup(t)
	st, db := gsStore(t), gsDB(t)
	now := gsNow()
	a, b := gsRoute("a.example.com", ""), gsRoute("b.example.com", "/")
	b.GuardAllow = []string{"/dump.sql"}
	gsPut(t, st,
		gsReq(now.Add(-time.Hour), "a.example.com", "/backup.sql", 200),
		gsReq(now.Add(-2*time.Hour), "a.example.com", "/backup.sql", 200),
		gsReq(now.Add(-3*24*time.Hour), "a.example.com", "/.nojekyll", 200),
		gsReq(now.Add(-time.Hour), "a.example.com", "/empty.sql", 204), // no page
		gsReq(now.Add(-13*24*time.Hour), "a.example.com", "/q.sql?x=1", 206),
		gsReq(now.Add(-time.Hour), "a.example.com", "/index.html", 200),
		gsReq(now.Add(-time.Hour), "a.example.com", "/x.sql", 404),
		gsReq(now.Add(-time.Hour), "a.example.com", "/y.sql", 403),
		gsReq(now.Add(-time.Hour), "a.example.com", "/z.sql", 500),
		gsReq(now.Add(-time.Hour), "a.example.com", "/zero.sql", 0),
		gsReq(now.Add(-time.Hour), "a.example.com", "/early.sql", 101),
		gsReq(now.Add(-time.Hour), "a.example.com", "/.env", 308),        // the edge's own http→https redirect
		gsReq(now.Add(-time.Hour), "a.example.com", "/login.sql", 302),   // an app's login redirect
		gsReq(now.Add(-time.Hour), "a.example.com", "/cached.sql", 304),  // no answer of its own
		gsReq(now.Add(-time.Hour), "a.example.com", "/edge299.sql", 299), // still 2xx
		gsReq(now.Add(-time.Hour), "a.example.com", "/edge300.sql", 300), // not
		gsReq(now.Add(-time.Hour), "a.example.com", "/edge199.sql", 199), // not
		gsReq(now.Add(-time.Hour), "b.example.com", "/dump.sql", 200),
		gsReq(now.Add(-time.Hour), "unknown.example.net", "/u.sql", 200),
		gsReq(now.Add(-15*24*time.Hour), "a.example.com", "/old.sql", 200),
	)
	head := gsReq(now.Add(-time.Hour), "a.example.com", "/head.sql", 200) // no page
	head.F["method"] = "HEAD"
	gsPut(t, st, head)
	// Not an edge request: never examined, whatever it holds.
	app := gsReq(now.Add(-time.Hour), "a.example.com", "/app.sql", 200)
	app.Src, app.App = siem.SrcApp, "web"
	gsPut(t, st, app)
	alerts := &fakeInfra{}
	log, buf := textLog()

	guardScan(context.Background(), st, db, gsRoutes(a, b), alerts, log, now)

	sum := gsFired(t, alerts)
	for _, want := range []string{"a.example.com/backup.sql", "a.example.com/.nojekyll", "a.example.com/q.sql", "a.example.com/edge299.sql", "path_guard_allow", "mooring.yaml", "14 days"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q: %s", want, sum)
		}
	}
	for _, not := range []string{"index.html", "x.sql", "y.sql", "z.sql", "zero.sql", "early.sql", ".env", "login.sql", "cached.sql", "edge300.sql", "empty.sql", "head.sql",
		"edge199.sql", "dump.sql", "u.sql", "old.sql", "app.sql", "q.sql?", "more", "stopped", "other host"} {
		if strings.Contains(sum, not) {
			t.Errorf("summary names %q: %s", not, sum)
		}
	}
	warns := logLines(buf.String(), "WARN")
	if len(warns) != 4 {
		t.Fatalf("WARN lines = %d, want one per pair:\n%s", len(warns), buf.String())
	}
	want := []string{"host=a.example.com path=/.nojekyll app=web requests=1 other_hosts=0", "host=a.example.com path=/backup.sql app=web requests=2",
		"host=a.example.com path=/edge299.sql app=web requests=1", "host=a.example.com path=/q.sql app=web requests=1"}
	for i, w := range want {
		if !strings.Contains(warns[i], w) || !strings.Contains(warns[i], "path_guard_allow") {
			t.Errorf("WARN %d = %s, want %q", i, warns[i], w)
		}
	}
	gsCheckRow(t, db, now, "found 4")
}

// Nothing served: no alert, one INFO line, and the row records the scan.
func TestGuardScanFindsNothing(t *testing.T) {
	gsSetup(t)
	st, db := gsStore(t), gsDB(t)
	now := gsNow()
	r := gsRoute("a.example.com", "")
	r.GuardAllow = []string{"/export.sql"}
	gsPut(t, st,
		gsReq(now.Add(-time.Hour), "a.example.com", "/.env", 404),
		gsReq(now.Add(-time.Hour), "a.example.com", "/export.sql", 200),
		gsReq(now.Add(-time.Hour), "a.example.com", "/.well-known/security.txt", 200),
	)
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), st, db, gsRoutes(r), alerts, log, now)
	if s := gsFired(t, alerts); s != "" {
		t.Errorf("alert raised for nothing: %s", s)
	}
	if w := logLines(buf.String(), "WARN"); len(w) != 0 {
		t.Errorf("WARN lines: %q", w)
	}
	if info := logLines(buf.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], "requests_examined=3") {
		t.Errorf("INFO lines = %q, want one with the count examined", info)
	}
	gsCheckRow(t, db, now, "found 0")
}

// Once the row exists the scan doesn't read the security logs again, whatever they hold.
func TestGuardScanRunsOnce(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	const before = "2026-01-02T03:04:05Z found 0"
	if _, err := db.Exec(upsertSetting, guardScanSetting, before); err != nil {
		t.Fatal(err)
	}
	src := &gsFake{evs: []siem.Event{gsReq(now.Add(-time.Hour), "a.example.com", "/backup.sql", 200)}}
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	if src.calls != 0 {
		t.Errorf("%d exports after the scan ran", src.calls)
	}
	if s := gsFired(t, alerts); s != "" || buf.Len() != 0 {
		t.Errorf("alert %q, log %q", s, buf.String())
	}
	if v, _ := gsRow(t, db); v != before {
		t.Errorf("row = %q, want it untouched", v)
	}
}

// A scan that doesn't finish writes no row (the next start runs it again) and logs one WARN line;
// so does one whose alert can't be recorded.
func TestGuardScanFailureWritesNoRow(t *testing.T) {
	served := []siem.Event{gsReq(gsNow().Add(-time.Hour), "a.example.com", "/backup.sql", 200)}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		src    *gsFake
		routes *guardScanEdge
		alerts infraAlerts
		warns  int    // WARN lines
		last   string // the last one holds
		calls  int    // exports, -1: not checked
	}{
		{name: "busy", src: &gsFake{errs: slices.Repeat([]error{siemstore.ErrBusy}, 10)}, warns: 1, last: "too many searches", calls: guardScanBusyTries},
		{name: "store error", src: &gsFake{errs: []error{errors.New("read segment: input/output error")}}, warns: 1, last: "input/output error", calls: 1},
		{name: "store error after some events", src: &gsFake{errs: []error{errors.New("read segment: input/output error")}, partial: 1, evs: served},
			warns: 1, last: "input/output error", calls: 1},
		{name: "stopped", ctx: cancelled, src: &gsFake{evs: served}, warns: 1, last: "context canceled", calls: -1},
		{name: "routes unreadable", src: &gsFake{evs: served},
			routes: &guardScanEdge{routes: func() ([]edge.Route, error) { return nil, errors.New("database is locked") }}, warns: 1, last: "database is locked", calls: 0},
		{name: "alert not recorded", src: &gsFake{evs: served}, alerts: &gsFailAlerts{}, warns: 2, last: "could not record the alert", calls: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gsSetup(t)
			db := gsDB(t)
			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			routes := gsRoutes(gsRoute("a.example.com", ""))
			if tc.routes != nil {
				routes = *tc.routes
			}
			alerts := tc.alerts
			if alerts == nil {
				alerts = &fakeInfra{}
			}
			log, buf := textLog()
			guardScan(ctx, tc.src, db, routes, alerts, log, gsNow())
			if v, ok := gsRow(t, db); ok {
				t.Errorf("row written: %q", v)
			}
			w := logLines(buf.String(), "WARN")
			if len(w) != tc.warns || !strings.Contains(w[len(w)-1], tc.last) {
				t.Errorf("WARN lines = %q, want %d, the last with %q", w, tc.warns, tc.last)
			}
			if tc.calls >= 0 && tc.src.calls != tc.calls {
				t.Errorf("exports = %d, want %d", tc.src.calls, tc.calls)
			}
		})
	}
}

// A store that is busy for a while is waited for: the scan finishes.
func TestGuardScanWaitsForABusyStore(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{errs: []error{siemstore.ErrBusy, siemstore.ErrBusy}, evs: []siem.Event{gsReq(now.Add(-time.Hour), "a.example.com", "/backup.sql", 200)}}
	alerts := &fakeInfra{}
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, serveQuietLog(), now)
	if s := gsFired(t, alerts); !strings.Contains(s, "a.example.com/backup.sql") {
		t.Errorf("summary = %q", s)
	}
	gsCheckRow(t, db, now, "found 1")
}

// The scan stops at its bounds (requests examined, time, the store's budget for one export, files
// removed under it), finishes, and says which bound stopped it and what it read in a WARN line and the
// alert, and the row says capped; when it read nothing at all, the log says that, not that no app
// served one.
func TestGuardScanCapped(t *testing.T) {
	now := gsNow()
	var oldest, recent []siem.Event
	for i := range 8 { // all in the oldest range
		oldest = append(oldest, gsReq(now.Add(-guardScanSpan+time.Duration(i+1)*time.Hour), "a.example.com", "/d"+strconv.Itoa(i)+".sql", 200))
	}
	// Three in the newest hour, two in the 2 hours before, two in the 16 hours before the newest 15.
	for i, ago := range []time.Duration{10 * time.Minute, 20 * time.Minute, 30 * time.Minute, 90 * time.Minute, 100 * time.Minute, 20 * time.Hour, 21 * time.Hour} {
		recent = append(recent, gsReq(now.Add(-ago), "a.example.com", "/n"+strconv.Itoa(i)+".sql", 200))
	}
	before := len(guardScanRanges) - 1 // exports before the oldest range's
	const (
		inOldest = "the newest 255 hours in full and part of the 81 hours before"
		budget   = "one read of the security logs stops at 4 GiB"
		removed  = "security-log files were removed while it read them"
	)
	for _, tc := range []struct {
		name  string
		src   *gsFake
		max   int
		found string
		why   string // the bound named
		read  string // what it read; "" when nothing
	}{
		{name: "requests", src: &gsFake{evs: oldest}, max: 3, found: "found 3, capped", why: "it examines at most 3 requests", read: inOldest},
		{name: "every request", src: &gsFake{evs: oldest}, max: 8, found: "found 8, capped", why: "it examines at most 8 requests", read: inOldest},
		{name: "budget", src: &gsFake{errs: append(make([]error, before), siemstore.ErrBudget), partial: 6, evs: oldest}, found: "found 6, capped", why: budget, read: inOldest},
		// Read again once from after the newest request examined: none is counted twice.
		{name: "segment removed twice", src: &gsFake{errs: append(make([]error, before), siemstore.ErrSegmentRemoved, siemstore.ErrSegmentRemoved), partial: 5, evs: oldest},
			found: "found 8, capped", why: removed, read: inOldest},
		// Removed in a later range, after the newest hour's requests were examined: a bound, not a
		// scan to run again.
		{name: "segment removed in a later range", src: &gsFake{errs: []error{nil, siemstore.ErrSegmentRemoved, siemstore.ErrSegmentRemoved}, evs: recent},
			found: "found 3, capped", why: removed, read: "the newest hour in full and part of the 2 hours before"},
		{name: "in the newest hour", src: &gsFake{errs: []error{siemstore.ErrBudget}, partial: 2, evs: recent}, found: "found 2, capped", why: budget,
			read: "part of the newest hour"},
		{name: "in the 2 hours before", src: &gsFake{errs: []error{nil, siemstore.ErrBudget}, partial: 1, evs: recent}, found: "found 4, capped", why: budget,
			read: "the newest hour in full and part of the 2 hours before"},
		{name: "in the 4 hours before", src: &gsFake{errs: []error{nil, nil, siemstore.ErrBudget}, evs: recent}, found: "found 5, capped", why: budget,
			read: "the newest 3 hours in full and part of the 4 hours before"},
		{name: "requests in the 16 hours before", src: &gsFake{evs: recent}, max: 6, found: "found 6, capped", why: "it examines at most 6 requests",
			read: "the newest 15 hours in full and part of the 16 hours before"},
		{name: "requests in the newest hour", src: &gsFake{evs: recent}, max: 2, found: "found 2, capped", why: "it examines at most 2 requests",
			read: "part of the newest hour"},
		{name: "over budget before any request", src: &gsFake{errs: []error{siemstore.ErrBudget}, evs: oldest}, found: "found 0, capped", why: budget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gsSetup(t)
			if tc.max > 0 {
				guardScanMaxEvents = tc.max
			}
			db := gsDB(t)
			alerts := &fakeInfra{}
			log, buf := textLog()
			guardScan(context.Background(), tc.src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
			gsCheckRow(t, db, now, tc.found)
			sum := gsFired(t, alerts)
			w := logLines(buf.String(), "WARN")
			if strings.Contains(buf.String(), "no app served") {
				t.Errorf("a capped scan says no app served a path:\n%s", buf.String())
			}
			if tc.read == "" {
				if sum != "" {
					t.Errorf("alert for nothing found: %s", sum)
				}
				if len(w) != 1 || !strings.Contains(w[0], "before it could read any request") || !strings.Contains(w[0], `why="`+tc.why+`"`) {
					t.Errorf("log = %q, want one WARN that nothing could be read, why %q", buf.String(), tc.why)
				}
				return
			}
			if want := "The scan stopped early (" + tc.why + ") after it read " + tc.read + ", so there may be more"; !strings.Contains(sum, want) {
				t.Errorf("summary lacks %q: %s", want, sum)
			}
			last := w[len(w)-1]
			if !strings.Contains(last, guardScanCappedMsg) || !strings.Contains(last, `why="`+tc.why+`"`) || !strings.Contains(last, `read="`+tc.read+`"`) {
				t.Errorf("last WARN = %s, want the stop with why %q and read %q", last, tc.why, tc.read)
			}
		})
	}
}

// A scan that stopped early with nothing to report still says it stopped early, what stopped it and
// what it read (a WARN line), never that no app served a path.
func TestGuardScanCappedFindingNothing(t *testing.T) {
	gsSetup(t)
	guardScanMaxEvents = 2
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{}
	for i := range 3 {
		src.evs = append(src.evs, gsReq(now.Add(-time.Duration(i+1)*time.Hour), "a.example.com", "/index"+strconv.Itoa(i)+".html", 200))
	}
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	if s := gsFired(t, alerts); s != "" {
		t.Errorf("alert for nothing found: %s", s)
	}
	w := logLines(buf.String(), "WARN")
	if len(w) != 1 || !strings.Contains(w[0], guardScanCappedMsg) ||
		!strings.Contains(w[0], `why="it examines at most 2 requests" read="the newest hour in full and part of the 2 hours before" requests_examined=2`) {
		t.Errorf("WARN = %q, want the stop", w)
	}
	if strings.Contains(buf.String(), "no app served") || strings.Contains(buf.String(), "before it could read") || len(logLines(buf.String(), "INFO")) != 0 {
		t.Errorf("log = %s", buf.String())
	}
	gsCheckRow(t, db, now, "found 0, capped")
}

// The newest requests are read first: on a host with more requests than the scan examines, a file
// served in the last day is found, though the oldest days hold more requests than the bound.
func TestGuardScanNewestFirstUnderTheBound(t *testing.T) {
	gsSetup(t)
	guardScanMaxEvents = 3
	st, db := gsStore(t), gsDB(t)
	now := gsNow()
	var evs []siem.Event
	for i := range 3 {
		evs = append(evs, gsReq(now.Add(-13*24*time.Hour+time.Duration(i)*time.Minute), "a.example.com", "/index"+strconv.Itoa(i)+".html", 200))
	}
	evs = append(evs, gsReq(now.Add(-time.Hour), "a.example.com", "/export.sql", 200))
	gsPut(t, st, evs...)
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), st, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	sum := gsFired(t, alerts)
	if !strings.Contains(sum, ": a.example.com/export.sql. ") ||
		!strings.Contains(sum, "stopped early (it examines at most 3 requests) after it read the newest 255 hours in full and part of the 81 hours before") {
		t.Errorf("summary = %q", sum)
	}
	if !strings.Contains(buf.String(), "requests_examined=3") {
		t.Errorf("log = %s", buf.String())
	}
	gsCheckRow(t, db, now, "found 1, capped")
}

// One export streams its range oldest first, so the ranges double from the newest hour: on a host
// with more requests in a day than the scan examines, a file served an hour ago is found, though the
// requests of 23 hours ago alone meet the bound.
func TestGuardScanNewestHoursUnderTheBound(t *testing.T) {
	gsSetup(t)
	guardScanMaxEvents = 3
	st, db := gsStore(t), gsDB(t)
	now := gsNow()
	var evs []siem.Event
	for i := range 3 {
		evs = append(evs, gsReq(now.Add(-23*time.Hour+time.Duration(i)*time.Minute), "a.example.com", "/index"+strconv.Itoa(i)+".html", 200))
	}
	evs = append(evs, gsReq(now.Add(-time.Hour), "a.example.com", "/export.sql", 200))
	gsPut(t, st, evs...)
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), st, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	sum := gsFired(t, alerts)
	if !strings.Contains(sum, ": a.example.com/export.sql. ") ||
		!strings.Contains(sum, "stopped early (it examines at most 3 requests) after it read the newest 15 hours in full and part of the 16 hours before, so there may be more") {
		t.Errorf("summary = %q", sum)
	}
	if w := logLines(buf.String(), "WARN"); len(w) != 2 ||
		!strings.Contains(w[1], `read="the newest 15 hours in full and part of the 16 hours before" requests_examined=3`) {
		t.Errorf("WARN = %q", w)
	}
	gsCheckRow(t, db, now, "found 1, capped")
}

// The ranges meet: a request at a range's oldest instant is read once, in that range; one at the
// scan's start (now) and one before the 14 days are not read.
func TestGuardScanRangesMeet(t *testing.T) {
	gsSetup(t)
	st, db := gsStore(t), gsDB(t)
	now := gsNow().Add(123456789 * time.Nanosecond)
	var evs []siem.Event
	var back time.Duration
	for _, d := range guardScanRanges {
		back += d
		for _, off := range []time.Duration{0, time.Nanosecond, -time.Nanosecond} {
			evs = append(evs, gsReq(now.Add(-back+off), "a.example.com", "/same.sql", 200))
		}
	}
	evs = append(evs, gsReq(now, "a.example.com", "/now.sql", 200))
	gsPut(t, st, evs...)
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), st, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	want := "path=/same.sql app=web requests=" + strconv.Itoa(3*len(guardScanRanges)-1) + " " // all but the one before the 14 days
	if w := logLines(buf.String(), "WARN"); len(w) != 1 || !strings.Contains(w[0], want) {
		t.Errorf("WARN = %q, want one with %q", w, want)
	}
	if sum := gsFired(t, alerts); strings.Contains(sum, "now.sql") {
		t.Errorf("summary = %q", sum)
	}
	gsCheckRow(t, db, now, "found 1")
}

// Security-log files removed under the scan before it read a request is no bound: no row is written
// and the scan runs again at the next start (one WARN says so).
func TestGuardScanRemovedBeforeAnyRequestRunsAgain(t *testing.T) {
	now := gsNow()
	for name, src := range map[string]*gsFake{
		"in the newest hour": {errs: []error{siemstore.ErrSegmentRemoved, siemstore.ErrSegmentRemoved},
			evs: []siem.Event{gsReq(now.Add(-30*time.Minute), "a.example.com", "/backup.sql", 200)}},
		"after an empty hour": {errs: []error{nil, siemstore.ErrSegmentRemoved, siemstore.ErrSegmentRemoved},
			evs: []siem.Event{gsReq(now.Add(-2*time.Hour), "a.example.com", "/backup.sql", 200)}},
	} {
		t.Run(name, func(t *testing.T) {
			gsSetup(t)
			db := gsDB(t)
			alerts := &fakeInfra{}
			log, buf := textLog()
			guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
			if v, ok := gsRow(t, db); ok {
				t.Errorf("row written: %q", v)
			}
			w := logLines(buf.String(), "WARN")
			if len(w) != 1 || !strings.Contains(w[0], guardScanFailedMsg) || !strings.Contains(w[0], "segment was removed") {
				t.Errorf("WARN = %q", w)
			}
			if s := gsFired(t, alerts); s != "" {
				t.Errorf("alert: %s", s)
			}
		})
	}
}

// The export that runs again after a removed segment starts after the newest request examined, and
// takes only what is left of the bound: no request is counted twice, none past the bound.
func TestGuardScanRetryCountsOnce(t *testing.T) {
	now := gsNow()
	var evs []siem.Event
	for i := range 5 { // in the newest hour, oldest first
		evs = append(evs, gsReq(now.Add(-time.Duration(5-i)*10*time.Minute), "a.example.com", "/backup.sql", 200))
	}
	t.Run("whole", func(t *testing.T) {
		gsSetup(t)
		db := gsDB(t)
		src := &gsFake{errs: []error{siemstore.ErrSegmentRemoved}, partial: 2, evs: evs}
		log, buf := textLog()
		guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log, now)
		if w := logLines(buf.String(), "WARN"); len(w) != 1 || !strings.Contains(w[0], "requests=5 ") {
			t.Errorf("WARN = %q, want the 5 requests counted once", w)
		}
		if want := evs[1].TS.Add(time.Nanosecond); len(src.qs) < 2 || !src.qs[1].From.Equal(want) || !src.qs[1].To.Equal(now) {
			t.Errorf("queries = %+v, want the second from %v", src.qs, want)
		}
		gsCheckRow(t, db, now, "found 1")
	})
	t.Run("in an older range", func(t *testing.T) {
		gsSetup(t)
		db := gsDB(t)
		older := []siem.Event{gsReq(now.Add(-time.Hour), "a.example.com", "/new.sql", 200)}
		for i := range 3 { // in the 6th range, [now−63h, now−31h)
			older = append(older, gsReq(now.Add(-2*24*time.Hour+time.Duration(i)*time.Hour), "a.example.com", "/old.sql", 200))
		}
		src := &gsFake{errs: append(make([]error, 5), siemstore.ErrSegmentRemoved), partial: 1, evs: older}
		log, buf := textLog()
		guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log, now)
		if w := logLines(buf.String(), "WARN"); len(w) != 2 || !strings.Contains(w[1], "path=/old.sql app=web requests=3 ") {
			t.Errorf("WARN = %q, want /old.sql's 3 requests", w)
		}
		if want := older[1].TS.Add(time.Nanosecond); len(src.qs) < 7 || !src.qs[6].From.Equal(want) || !src.qs[6].To.Equal(src.qs[5].To) {
			t.Errorf("queries = %+v, want the 7th from %v", src.qs, want)
		}
		gsCheckRow(t, db, now, "found 2")
	})
	// Removed before the export examined any request: it runs again over the whole range, not from
	// the start of time, so no request of an older range is counted twice.
	t.Run("before any request", func(t *testing.T) {
		gsSetup(t)
		db := gsDB(t)
		src := &gsFake{errs: []error{siemstore.ErrSegmentRemoved}, evs: []siem.Event{
			gsReq(now.Add(-30*time.Minute), "a.example.com", "/new.sql", 200),
			gsReq(now.Add(-2*24*time.Hour), "a.example.com", "/old.sql", 200),
		}}
		log, buf := textLog()
		guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log, now)
		if w := logLines(buf.String(), "WARN"); len(w) != 2 || !strings.Contains(w[0], "path=/new.sql app=web requests=1 ") ||
			!strings.Contains(w[1], "path=/old.sql app=web requests=1 ") {
			t.Errorf("WARN = %q, want each request counted once", w)
		}
		if len(src.qs) < 2 || !src.qs[1].From.Equal(src.qs[0].From) || !src.qs[1].To.Equal(now) {
			t.Errorf("queries = %+v, want the second over the first's range", src.qs)
		}
		gsCheckRow(t, db, now, "found 2")
	})
	// The newest request examined is the newest of every answer, not only of the served ones: the
	// export that runs again doesn't read a 404 twice.
	t.Run("answers not served", func(t *testing.T) {
		gsSetup(t)
		db := gsDB(t)
		var refused []siem.Event
		for i := range 3 {
			refused = append(refused, gsReq(now.Add(-time.Duration(3-i)*10*time.Minute), "a.example.com", "/r"+strconv.Itoa(i)+".sql", 404))
		}
		src := &gsFake{errs: []error{siemstore.ErrSegmentRemoved}, partial: 2, evs: refused}
		log, buf := textLog()
		guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log, now)
		if info := logLines(buf.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], guardScanNoneMsg) || !strings.Contains(info[0], "requests_examined=3") {
			t.Errorf("INFO = %q, want 3 requests examined", info)
		}
		gsCheckRow(t, db, now, "found 0")
	})
	// The export that met the bound also met a removed segment: it isn't run again (asked for no
	// more events, the store would write up to its default of 1,000,000).
	t.Run("removed at the bound", func(t *testing.T) {
		gsSetup(t)
		guardScanMaxEvents = 3
		db := gsDB(t)
		src := &gsFake{errs: []error{siemstore.ErrSegmentRemoved}, partial: 3, evs: evs}
		log, buf := textLog()
		guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log, now)
		w := logLines(buf.String(), "WARN")
		if len(w) != 2 || !strings.Contains(w[0], "requests=3 ") || !strings.Contains(w[1], "requests_examined=3") {
			t.Errorf("WARN = %q, want 3 requests examined", w)
		}
		if src.calls != 1 {
			t.Errorf("exports = %d, want 1", src.calls)
		}
		gsCheckRow(t, db, now, "found 1, capped")
	})
	t.Run("bound", func(t *testing.T) {
		gsSetup(t)
		guardScanMaxEvents = 3
		db := gsDB(t)
		src := &gsFake{errs: []error{siemstore.ErrSegmentRemoved}, partial: 2, evs: evs}
		log, buf := textLog()
		guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log, now)
		w := logLines(buf.String(), "WARN")
		if len(w) != 2 || !strings.Contains(w[0], "requests=3 ") || !strings.Contains(w[1], "requests_examined=3") {
			t.Errorf("WARN = %q, want 3 requests examined", w)
		}
		gsCheckRow(t, db, now, "found 1, capped")
	})
}

// A removed segment is read around once: the export of that range runs again.
func TestGuardScanRetriesARemovedSegmentOnce(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{errs: []error{siemstore.ErrSegmentRemoved}, evs: []siem.Event{gsReq(now.Add(-time.Hour), "a.example.com", "/backup.sql", 200)}}
	alerts := &fakeInfra{}
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, serveQuietLog(), now)
	gsCheckRow(t, db, now, "found 1")
	if s := gsFired(t, alerts); strings.Contains(s, "stopped early") || !strings.Contains(s, "backup.sql") {
		t.Errorf("summary = %s", s)
	}
}

// The time bound ends the scan as capped, and it is recorded; serve stopping ends it unrecorded.
func TestGuardScanTimeBound(t *testing.T) {
	gsSetup(t)
	guardScanTimeout = 50 * time.Millisecond
	db := gsDB(t)
	now := gsNow()
	log, buf := textLog()
	guardScan(context.Background(), &gsFake{block: true}, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log, now)
	gsCheckRow(t, db, now, "found 0, capped")
	if !strings.Contains(buf.String(), "before it could read any request") || !strings.Contains(buf.String(), `why="it runs for at most 50ms" requests_examined=0`) {
		t.Errorf("log = %s", buf.String())
	}

	db2 := gsDB(t)
	guardScanTimeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond) // serve stopping
	defer cancel()
	guardScan(ctx, &gsFake{block: true}, db2, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, serveQuietLog(), now)
	if v, ok := gsRow(t, db2); ok {
		t.Errorf("row written when serve stopped the scan: %q", v)
	}
}

// The route a request is checked against is the one the edge would use: the host's own (case and
// port ignored), else a catch-all for one label under its apex; the longest path prefix that holds
// the cleaned path. A host with a route of its own never falls to the catch-all.
func TestGuardScanRouteChoice(t *testing.T) {
	off := func(r edge.Route) edge.Route { r.GuardOff = true; return r }
	catch := gsRoute("*.apps.example.com", "")
	catch.CatchAll = true
	disabled := gsRoute("dark.apps.example.com", "")
	disabled.Enabled = false
	darkCatch := gsRoute("*.dark.example.com", "")
	darkCatch.CatchAll, darkCatch.Enabled = true, false
	for _, tc := range []struct {
		name      string
		routes    []edge.Route
		certHosts []string
		dashboard string
		reqs      [][2]string // host, path, all answered 200
		want      []string
		not       []string
	}{
		{name: "exact host", routes: []edge.Route{gsRoute("a.example.com", "")},
			reqs: [][2]string{{"A.Example.COM:443", "/x.sql"}, {"other.example.net", "/y.sql"}, {"a.example.com.", "/z.sql"}},
			want: []string{"a.example.com/x.sql"}, not: []string{"y.sql", "z.sql"}},
		{name: "longest prefix wins over root", routes: []edge.Route{gsRoute("a.example.com", "/"), off(gsRoute("a.example.com", "/files"))},
			reqs: [][2]string{{"a.example.com", "/files/x.sql"}, {"a.example.com", "/FILES/y.sql"}, {"a.example.com", "/files"}, {"a.example.com", "/files2/z.sql"}, {"a.example.com", "/w.sql"}},
			want: []string{"a.example.com/files2/z.sql", "a.example.com/w.sql"}, not: []string{"/x.sql", "/y.sql"}},
		{name: "root after the longer prefix", routes: []edge.Route{off(gsRoute("a.example.com", "")), gsRoute("a.example.com", "/api/")},
			reqs: [][2]string{{"a.example.com", "/api/x.sql"}, {"a.example.com", "/api%2fv.sql"}, {"a.example.com", "/y.sql"}, {"a.example.com", "/api/../w.sql"}, {"a.example.com", "/apiv2/u.sql"}},
			want: []string{"a.example.com/api/x.sql", "a.example.com/api/v.sql"}, not: []string{"y.sql", "w.sql", "u.sql", "%2f"}},
		{name: "host with prefix routes only", routes: []edge.Route{gsRoute("a.example.com", "/api")},
			reqs: [][2]string{{"a.example.com", "/x.sql"}, {"a.example.com", "/api/y.sql"}},
			want: []string{"a.example.com/api/y.sql"}, not: []string{"/x.sql"}},
		{name: "catch-all", routes: []edge.Route{catch},
			reqs: [][2]string{{"shop.apps.example.com", "/d.sql"}, {"a.b.apps.example.com", "/e.sql"}, {"apps.example.com", "/f.sql"}, {"shop.apps.example.net", "/g.sql"}},
			want: []string{"shop.apps.example.com/d.sql"}, not: []string{"e.sql", "f.sql", "g.sql"}},
		{name: "claimed host under a catch-all", routes: []edge.Route{catch, gsRoute("own.apps.example.com", "/api"), disabled},
			reqs: [][2]string{{"own.apps.example.com", "/g.sql"}, {"own.apps.example.com", "/api/h.sql"}, {"dark.apps.example.com", "/i.sql"}, {"free.apps.example.com", "/j.sql"}},
			want: []string{"own.apps.example.com/api/h.sql", "free.apps.example.com/j.sql"}, not: []string{"g.sql", "i.sql"}},
		{name: "disabled catch-all", routes: []edge.Route{darkCatch},
			reqs: [][2]string{{"x.dark.example.com", "/k.sql"}}, not: []string{"k.sql"}},
		// The renderer claims cert-only hosts and the dashboard hostname too: neither falls to the
		// catch-all, and the dashboard's requests are no app's, a route on its name included.
		{name: "cert-only and dashboard hosts under a catch-all", routes: []edge.Route{catch, gsRoute("mooring.apps.example.com", "")},
			certHosts: []string{" Mail.Apps.Example.COM "}, dashboard: "Mooring.Apps.Example.com",
			reqs: [][2]string{{"mail.apps.example.com", "/l.sql"}, {"mooring.apps.example.com", "/m.sql"}, {"mooring.apps.example.com:443", "/.env"}, {"shop.apps.example.com", "/n.sql"}},
			want: []string{"shop.apps.example.com/n.sql"}, not: []string{"l.sql", "m.sql", ".env"}},
		{name: "a dashboard hostname that isn't exposed claims nothing", routes: []edge.Route{catch},
			reqs: [][2]string{{"mooring.apps.example.com", "/o.sql"}}, want: []string{"mooring.apps.example.com/o.sql"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gsSetup(t)
			now := gsNow()
			src := &gsFake{}
			for i, r := range tc.reqs {
				src.evs = append(src.evs, gsReq(now.Add(-time.Duration(i+1)*time.Minute), r[0], r[1], 200))
			}
			alerts := &fakeInfra{}
			ed := gsRoutes(tc.routes...)
			ed.certHosts, ed.dashboard = func() []string { return tc.certHosts }, tc.dashboard
			guardScan(context.Background(), src, gsDB(t), ed, alerts, serveQuietLog(), now)
			sum := gsFired(t, alerts)
			for _, w := range tc.want {
				if !strings.Contains(sum, w) {
					t.Errorf("summary lacks %q: %s", w, sum)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(sum, n) {
					t.Errorf("summary names %q: %s", n, sum)
				}
			}
			if len(tc.want) == 0 && sum != "" {
				t.Errorf("alert for no pair: %s", sum)
			}
		})
	}
}

// More pairs than the report names: the alert names a few and counts the rest, the log has one line
// per pair up to 20 and one with the rest, the row counts them all.
func TestGuardScanPairCaps(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{}
	// Found in the order /d159.sql … /d100.sql; named in path order.
	for i := range 60 {
		src.evs = append(src.evs, gsReq(now.Add(-time.Duration(i+1)*time.Second), "a.example.com", "/d"+strconv.Itoa(159-i)+".sql", 200))
	}
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	sum := gsFired(t, alerts)
	if n := strings.Count(sum, "a.example.com/d1"); n != guardScanAlertPairs || !strings.Contains(sum, "(and 50 more)") || !strings.Contains(sum, ": a.example.com/d100.sql, ") {
		t.Errorf("summary names %d pairs, want %d from /d100.sql on and the other 50 counted: %s", n, guardScanAlertPairs, sum)
	}
	warns := logLines(buf.String(), "WARN")
	if len(warns) != guardScanLogPairs+1 || !strings.Contains(warns[0], "path=/d100.sql") || !strings.Contains(warns[guardScanLogPairs], "count=40 at_least=false") {
		t.Errorf("WARN lines = %q, want %d pairs from /d100.sql on and one line counting 40", warns, guardScanLogPairs)
	}
	gsCheckRow(t, db, now, "found 60")
}

// Pairs are counted up to a bound, and past it the alert, the log and the row say "over"; the text
// of only the first guardScanCandidates is kept for the report.
func TestGuardScanCountsPairsUpToABound(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{}
	total := guardScanCountPairs + 30
	for i := range total {
		p := "/d" + strconv.Itoa(i) + ".sql"
		src.evs = append(src.evs, gsReq(now.Add(-time.Minute), "a.example.com", p, 200))
		if i%1000 == 0 { // a pair seen again isn't counted twice
			src.evs = append(src.evs, gsReq(now.Add(-time.Minute), "a.example.com", p, 200))
		}
	}
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	counted := guardScanCountPairs
	sum := gsFired(t, alerts)
	if want := "(and over " + strconv.Itoa(counted-guardScanAlertPairs) + " more)"; !strings.Contains(sum, want) {
		t.Errorf("summary lacks %q: %s", want, sum)
	}
	// In path order /d1000.sql would come right after /d100.sql, but it was found after the first
	// guardScanCandidates, so it has no text to name.
	if !strings.Contains(sum, "/d100.sql, a.example.com/d101.sql") {
		t.Errorf("summary names a pair found past the candidates: %s", sum)
	}
	if want := "count=" + strconv.Itoa(counted-guardScanLogPairs) + " at_least=true"; !strings.Contains(buf.String(), want) {
		t.Errorf("log lacks %q", want)
	}
	gsCheckRow(t, db, now, "found over "+strconv.Itoa(counted))
}

// gsSized is gsReq with the answer's size (f.size).
func gsSized(at time.Time, host, path string, status, size float64) siem.Event {
	e := gsReq(at, host, path, status)
	e.F["size"] = size
	return e
}

// Paths whose answer had the same size as the answers to 3 or more other guarded paths on their route
// (one page answering every path) are left out of the report and its counts; one INFO line, and a
// sentence in the alert, say how many.
func TestGuardScanLeavesOutOnePageAnswers(t *testing.T) {
	const spa = 1234
	probes := func(host string, n int, size float64) []siem.Event {
		var out []siem.Event
		for i := range n {
			out = append(out, gsSized(time.Time{}, host, "/p"+strconv.Itoa(i)+"/.env", 200, size))
		}
		return out
	}
	file := func(host, path string, size float64) siem.Event { return gsSized(time.Time{}, host, path, 200, size) }
	catch := gsRoute("*.apps.example.com", "")
	catch.CatchAll = true
	a := gsRoute("a.example.com", "")
	api := gsRoute("a.example.com", "/api")
	// manySizes: /z.sql answered with 5 sizes, each a start-page size.
	manySizes := func() []siem.Event {
		var out []siem.Event
		for s := range guardScanPairSizes + 1 {
			for j := range 3 + s/guardScanPairSizes { // the size not kept: 4 other paths of their own
				out = append(out, file("a.example.com", "/q"+strconv.Itoa(s)+"-"+strconv.Itoa(j)+"/.env", float64(2000+s)))
			}
			out = append(out, file("a.example.com", "/z.sql", float64(2000+s)))
		}
		return out
	}
	var twelve []siem.Event
	for i := range 12 {
		twelve = append(twelve, gsReq(time.Time{}, "a.example.com", "/r"+strconv.Itoa(10+i)+".sql", 200))
	}
	for _, tc := range []struct {
		name    string
		routes  []edge.Route
		evs     []siem.Event
		want    []string // in the alert
		not     []string // not in the alert
		row     string
		leftOut string // the INFO line's counts, "" for no such line
	}{
		{name: "one page answers every probe", routes: []edge.Route{a}, evs: probes("a.example.com", 30, spa),
			row: "found 0, left out 30", leftOut: "count=30 routes=1"},
		{name: "a real file next to them", routes: []edge.Route{a}, evs: append(probes("a.example.com", 30, spa), file("a.example.com", "/backup.sql", 98765)),
			want: []string{": a.example.com/backup.sql. ", " 30 other paths are left out: every answer to them had the same size as the answers to 3 or more " +
				"other guarded paths on their route (an app answering every path with one page)."}, not: []string{"/.env", "more)"},
			row: "found 1, left out 30", leftOut: "count=30 routes=1"},
		// Three paths answered with the start page's size and one of their own, one with only the start
		// page's: one path left out, said in the singular.
		{name: "one path left out", routes: []edge.Route{a},
			evs: []siem.Event{file("a.example.com", "/a.sql", spa), file("a.example.com", "/a.sql", 11), file("a.example.com", "/b.sql", spa),
				file("a.example.com", "/b.sql", 12), file("a.example.com", "/c.sql", spa), file("a.example.com", "/c.sql", 13), file("a.example.com", "/d.sql", spa)},
			want: []string{": a.example.com/a.sql, a.example.com/b.sql, a.example.com/c.sql. ", " 1 other path is left out: every answer to it had the same size as " +
				"the answers to 3 or more other guarded paths on its route (an app answering every path with one page)."},
			not: []string{"/d.sql", "paths are left out", "to them"}, row: "found 3, left out 1", leftOut: "count=1 routes=1"},
		{name: "three of one size are reported", routes: []edge.Route{a}, evs: probes("a.example.com", 3, spa),
			want: []string{"/p0/.env", "/p1/.env", "/p2/.env"}, not: []string{"left out"}, row: "found 3"},
		{name: "four of one size are not", routes: []edge.Route{a}, evs: probes("a.example.com", 4, spa),
			row: "found 0, left out 4", leftOut: "count=4 routes=1"},
		{name: "no size is never left out", routes: []edge.Route{a}, evs: probes("a.example.com", 10, -1),
			want: []string{"/p0/.env", "/p9/.env"}, not: []string{"left out", "more)"}, row: "found 10"},
		// DEVIATION (see serve_guardscan.go): an empty answer (304, HEAD) says nothing about the page.
		{name: "size 0 is never left out", routes: []edge.Route{a}, evs: probes("a.example.com", 5, 0),
			want: []string{"/p0/.env", "/p4/.env"}, not: []string{"left out"}, row: "found 5"},
		// Every size of a path counts: /x.sql's start-page answer makes four of that size, and its other
		// size keeps it in the report.
		{name: "every size counts", routes: []edge.Route{a},
			evs:  append(probes("a.example.com", 3, spa), file("a.example.com", "/x.sql", 0), file("a.example.com", "/x.sql", 555), file("a.example.com", "/x.sql", spa)),
			want: []string{": a.example.com/x.sql. ", "3 other paths are left out"}, not: []string{"/p0/.env"}, row: "found 1, left out 3", leftOut: "count=3 routes=1"},
		{name: "a size after an empty answer counts", routes: []edge.Route{a},
			evs: append(probes("a.example.com", 3, spa), file("a.example.com", "/y.sql", 0), file("a.example.com", "/y.sql", spa)),
			row: "found 0, left out 4", leftOut: "count=4 routes=1"},
		// A start page answered /export.sql (with the other probes) before the file existed, or on
		// another tenant of a catch-all: the file's own size keeps it in the report, named by the host
		// that served it; the other tenant counts as another host.
		{name: "a real file after the start page", routes: []edge.Route{a},
			evs:  append(append(probes("a.example.com", 3, 5000), file("a.example.com", "/export.sql", 5000)), file("a.example.com", "/export.sql", 123456)),
			want: []string{": a.example.com/export.sql. ", "3 other paths are left out"}, row: "found 1, left out 3", leftOut: "count=3 routes=1"},
		{name: "a real file on another tenant", routes: []edge.Route{catch},
			evs: append(append(probes("b.apps.example.com", 3, 5000), file("b.apps.example.com", "/export.sql", 5000)),
				file("a.apps.example.com", "/export.sql", 123456), file("a.apps.example.com", "/export.sql", 123456)),
			want: []string{": a.apps.example.com/export.sql (and 1 other host). "}, not: []string{"b.apps"}, row: "found 1, left out 3", leftOut: "count=3 routes=1"},
		// A candidate made after its pair's first request (a size the start page didn't have) lets its
		// text go when that size turns into a start-page size too.
		{name: "a new size that turns into a start-page size", routes: []edge.Route{a},
			evs: append(append(probes("a.example.com", 4, spa), file("a.example.com", "/x.sql", spa), file("a.example.com", "/x.sql", 777)),
				file("a.example.com", "/q1.sql", 777), file("a.example.com", "/q2.sql", 777), file("a.example.com", "/q3.sql", 777)),
			row: "found 0, left out 8", leftOut: "count=8 routes=1"},
		{name: "two sizes that both turn into start-page sizes", routes: []edge.Route{a},
			evs: []siem.Event{file("a.example.com", "/x.sql", 777), file("a.example.com", "/x.sql", 888),
				file("a.example.com", "/q1.sql", 777), file("a.example.com", "/q2.sql", 777), file("a.example.com", "/q3.sql", 777),
				file("a.example.com", "/r1.sql", 888), file("a.example.com", "/r2.sql", 888), file("a.example.com", "/r3.sql", 888),
				file("a.example.com", "/real.sql", 98765)},
			want: []string{": a.example.com/real.sql. ", "7 other paths are left out"}, not: []string{"x.sql"}, row: "found 1, left out 7", leftOut: "count=7 routes=1"},
		// A file answered with its own size, then (once) by the start page, stays in the report when
		// that size turns into a start-page size.
		{name: "a file answered before the start page", routes: []edge.Route{a},
			evs:  append([]siem.Event{file("a.example.com", "/x.sql", 98765), file("a.example.com", "/x.sql", spa)}, probes("a.example.com", 3, spa)...),
			want: []string{": a.example.com/x.sql. ", "3 other paths are left out"}, row: "found 1, left out 3", leftOut: "count=3 routes=1"},
		// A path answered with more sizes than are kept is never left out.
		{name: "many sizes are never left out", routes: []edge.Route{a}, evs: manySizes(),
			want: []string{": a.example.com/z.sql. ", "16 other paths are left out"}, row: "found 1, left out 16", leftOut: "count=16 routes=1"},
		// A catch-all's hosts share its route: four distinct paths over two hosts are left out, two paths
		// asked for on both hosts are two pairs, each named once.
		{name: "a catch-all groups its hosts", routes: []edge.Route{catch},
			evs: append(probes("x.apps.example.com", 2, spa), file("y.apps.example.com", "/p2/.env", spa), file("y.apps.example.com", "/p3/.env", spa)),
			row: "found 0, left out 4", leftOut: "count=4 routes=1"},
		{name: "one path on several hosts is one pair", routes: []edge.Route{catch},
			evs:  append(probes("x.apps.example.com", 2, spa), probes("y.apps.example.com", 2, spa)...),
			want: []string{"x.apps.example.com/p0/.env (and 1 other host)", "x.apps.example.com/p1/.env (and 1 other host)"}, not: []string{"y.apps", "left out"},
			row: "found 2"},
		// One real file served on four tenants of a catch-all is one path, not four answers of one size.
		{name: "one file on four tenants", routes: []edge.Route{catch},
			evs: []siem.Event{file("a.apps.example.com", "/.app-config.json", 777), file("b.apps.example.com", "/.app-config.json", 777),
				file("c.apps.example.com", "/.app-config.json", 777), file("d.apps.example.com", "/.APP-config.json", 777)},
			want: []string{": a.apps.example.com/.app-config.json (and 3 other hosts). "}, not: []string{"left out"}, row: "found 1"},
		// Spellings of one path as the edge cleans it: one pair, named as cleaned.
		{name: "spellings of one file", routes: []edge.Route{a},
			evs: []siem.Event{file("a.example.com", "//.config.json", 777), file("a.example.com", "/./.config.json", 777),
				file("a.example.com", "/x/../.config.json", 777), file("a.example.com", "/.Config.json", 777)},
			want: []string{": a.example.com/.config.json. "}, not: []string{"%2e", "//", "/./", "left out", "other host"}, row: "found 1"},
		// The edge's cleaning keeps a trailing slash: another path.
		{name: "a trailing slash is another path", routes: []edge.Route{a},
			evs:  []siem.Event{file("a.example.com", "/.git/", 10), file("a.example.com", "/.git", 10), file("a.example.com", "/.git//", 10)},
			want: []string{"a.example.com/.git, a.example.com/.git/. "}, not: []string{"left out"}, row: "found 2"},
		{name: "spellings don't hide noise", routes: []edge.Route{a},
			evs: append(probes("a.example.com", 4, spa), file("a.example.com", "//p0/.env", spa), file("a.example.com", "/p1/./.env", spa)),
			row: "found 0, left out 4", leftOut: "count=4 routes=1"},
		{name: "two routes of one host are not grouped", routes: []edge.Route{a, api},
			evs:  []siem.Event{file("a.example.com", "/a.sql", spa), file("a.example.com", "/b.sql", spa), file("a.example.com", "/api/c.sql", spa), file("a.example.com", "/api/d.sql", spa)},
			want: []string{"/a.sql", "/b.sql", "/api/c.sql", "/api/d.sql"}, not: []string{"left out"}, row: "found 4"},
		{name: "two hosts with the same size are not grouped", routes: []edge.Route{a, gsRoute("b.example.com", "")},
			evs: append(probes("a.example.com", 2, spa), probes("b.example.com", 2, spa)...), want: []string{"a.example.com/p1/.env", "b.example.com/p1/.env"}, row: "found 4"},
		{name: "the counts leave them out", routes: []edge.Route{a}, evs: append(probes("a.example.com", 30, spa), twelve...),
			want: []string{"(and 2 more)", "30 other paths are left out"}, not: []string{"/.env"}, row: "found 12, left out 30", leftOut: "count=30 routes=1"},
		{name: "noise before the real file", routes: []edge.Route{a},
			evs:  append(probes("a.example.com", guardScanCandidates+100, spa), file("a.example.com", "/backup.sql", 98765)),
			want: []string{": a.example.com/backup.sql. "}, not: []string{"/.env"},
			row: "found 1, left out " + strconv.Itoa(guardScanCandidates+100), leftOut: "count=" + strconv.Itoa(guardScanCandidates+100) + " routes=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gsSetup(t)
			db := gsDB(t)
			now := gsNow()
			src := &gsFake{}
			for i, e := range tc.evs {
				e.TS = now.Add(-time.Hour + time.Duration(i)*time.Millisecond) // one range, in the order given
				if e.F["size"] == -1.0 {
					delete(e.F, "size")
				}
				src.evs = append(src.evs, e)
			}
			alerts := &fakeInfra{}
			log, buf := textLog()
			guardScan(context.Background(), src, db, gsRoutes(tc.routes...), alerts, log, now)
			gsCheckRow(t, db, now, tc.row)
			sum := gsFired(t, alerts)
			if len(tc.want) == 0 && sum != "" {
				t.Errorf("alert when every pair is left out: %s", sum)
			}
			for _, w := range tc.want {
				if !strings.Contains(sum, w) {
					t.Errorf("summary lacks %q: %s", w, sum)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(sum, n) {
					t.Errorf("summary has %q: %s", n, sum)
				}
			}
			var left []string
			for _, l := range logLines(buf.String(), "INFO") {
				if strings.Contains(l, "left out") {
					left = append(left, l)
				}
			}
			switch {
			case tc.leftOut == "" && len(left) != 0:
				t.Errorf("left-out lines with nothing left out: %q", left)
			case tc.leftOut != "" && (len(left) != 1 || !strings.Contains(left[0], tc.leftOut)):
				t.Errorf("left-out lines = %q, want one with %q", left, tc.leftOut)
			}
			if info := logLines(buf.String(), "INFO"); len(tc.want) == 0 && len(info) != 1 {
				t.Errorf("INFO lines when every pair is left out = %q, want one", info)
			}
			if w := logLines(buf.String(), "WARN"); tc.leftOut != "" && slices.ContainsFunc(w, func(l string) bool { return strings.Contains(l, "/.env") }) {
				t.Errorf("a left-out path is logged: %q", w)
			}
		})
	}
}

// A catch-all's hosts that asked for a path before it was named (while its every answer had the start
// page's size) count as other hosts, as those that ask after do: each once, up to 20; the host that
// names it never does.
func TestGuardScanCountsHostsBeforeTheName(t *testing.T) {
	var many []string
	for i := range guardScanOtherHosts + 5 {
		many = append(many, "h"+strconv.Itoa(i))
	}
	for _, tc := range []struct {
		name          string
		before, after []string // hosts (under t.example.com) asking for /export.sql, answered with the start page, before and after a's own answer
		want          string   // in the alert
		other         string   // the WARN line's other_hosts
	}{
		{name: "before", before: []string{"b"}, want: ": a.t.example.com/export.sql (and 1 other host). ", other: "1"},
		{name: "before and after", before: []string{"b"}, after: []string{"b"}, want: ": a.t.example.com/export.sql (and 1 other host). ", other: "1"},
		{name: "after", after: []string{"b", "c"}, want: "a.t.example.com/export.sql (and 2 other hosts). ", other: "2"},
		{name: "before and others after", before: []string{"b", "c"}, after: []string{"c", "d"}, want: ": a.t.example.com/export.sql (and 3 other hosts). ", other: "3"},
		{name: "the naming host before", before: []string{"a", "a"}, want: ": a.t.example.com/export.sql. ", other: "0"},
		{name: "the naming host before and after", before: []string{"a", "b"}, after: []string{"a"}, want: ": a.t.example.com/export.sql (and 1 other host). ", other: "1"},
		{name: "the naming host in capitals", before: []string{"A"}, after: []string{"A"}, want: ": a.t.example.com/export.sql. ", other: "0"},
		{name: "more than are counted", before: many, want: ": a.t.example.com/export.sql (and 20 or more other hosts). ", other: "20"},
		{name: "more than are counted, the naming host among them", before: append([]string{"a"}, many...),
			want: ": a.t.example.com/export.sql (and 20 or more other hosts). ", other: "20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gsSetup(t)
			db := gsDB(t)
			now := gsNow()
			catch := gsRoute("*.t.example.com", "")
			catch.CatchAll = true
			src := &gsFake{}
			add := func(host, p string, size float64) {
				src.evs = append(src.evs, gsSized(now.Add(-time.Hour+time.Duration(len(src.evs))*time.Millisecond), host+".t.example.com", p, 200, size))
			}
			for i := range 3 { // the start page's size, answering probes on z
				add("z", "/p"+strconv.Itoa(i)+"/.env", 5000)
			}
			for _, h := range tc.before {
				add(h, "/export.sql", 5000)
			}
			add("a", "/export.sql", 123456)
			for _, h := range tc.after {
				add(h, "/export.sql", 5000)
			}
			alerts := &fakeInfra{}
			log, buf := textLog()
			guardScan(context.Background(), src, db, gsRoutes(catch), alerts, log, now)
			if sum := gsFired(t, alerts); !strings.Contains(sum, tc.want) {
				t.Errorf("summary = %q, want %q", sum, tc.want)
			}
			w := logLines(buf.String(), "WARN")
			if len(w) != 1 || !strings.Contains(w[0], "host=a.t.example.com path=/export.sql app=web requests="+strconv.Itoa(len(tc.before)+1+len(tc.after))+" other_hosts="+tc.other) {
				t.Errorf("WARN = %q, want other_hosts=%s", w, tc.other)
			}
		})
	}
}

// Candidates whose group is left out later let their text go: a real pair that found every slot
// taken by noise still in the making is counted, and the alert says how many it couldn't name.
func TestGuardScanNamesNoneWhenNoTextWasKept(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{}
	add := func(path string, size float64) {
		e := gsSized(now.Add(-time.Hour+time.Duration(len(src.evs))*time.Millisecond), "a.example.com", path, 200, size)
		if size < 0 {
			delete(e.F, "size")
		}
		src.evs = append(src.evs, e)
	}
	sizes := guardScanCandidates/3 + 1
	for s := range sizes { // three answers of each size take every slot
		for j := range 3 {
			add("/n"+strconv.Itoa(s)+"-"+strconv.Itoa(j)+"/.env", float64(1000+s))
		}
	}
	add("/backup.sql", -1) // no slot left
	for s := range sizes { // the fourth of each size: every group is left out
		add("/n"+strconv.Itoa(s)+"-3/.env", float64(1000+s))
	}
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	sum := gsFired(t, alerts)
	if !strings.Contains(sum, "the edge answers 404 for 1 path that apps served in the last 14 days") || strings.Contains(sum, "/.env") {
		t.Errorf("summary = %s", sum)
	}
	if w := logLines(buf.String(), "WARN"); len(w) != 1 || !strings.Contains(w[0], "count=1") {
		t.Errorf("WARN = %q, want only the line counting the one unnamed path", w)
	}
	gsCheckRow(t, db, now, "found 1, left out "+strconv.Itoa(4*sizes))
}

// Hosts and paths come from requests: they can't break a log line or an alert into more, notify a
// chat channel, turn text around, or make the alert longer than channels take.
func TestGuardScanTextIsSafe(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	catch := gsRoute("*.apps.example.com", "")
	catch.CatchAll = true
	src := &gsFake{evs: []siem.Event{
		gsReq(now.Add(-time.Minute), "@everyone.apps.example.com", "/a.sql", 200),
		gsReq(now.Add(-2*time.Minute), "shop.apps.example.com", "/.b level=ERROR msg=forged <!channel> `x` \u202eevil\u2028z", 200),
		gsReq(now.Add(-3*time.Minute), "shop.apps.example.com", "/"+strings.Repeat("long/", 400)+".c", 200),
		gsReq(now.Add(-4*time.Minute), "shop.apps.example.com", "/.d\r\x00\xff", 200),
		gsReq(now.Add(-5*time.Minute), "shop.apps.example.com", "/a.sql", 200),
	}}
	for i := range 12 {
		src.evs = append(src.evs, gsReq(now.Add(-time.Duration(10+i)*time.Minute), "shop.apps.example.com", "/"+strings.Repeat("x", 300)+strconv.Itoa(i)+".sql", 200))
		for h := range 30 { // the other hosts' count doesn't make an entry longer
			src.evs = append(src.evs, gsReq(now.Add(-time.Duration(10+i)*time.Minute), "h"+strconv.Itoa(h)+".apps.example.com", "/"+strings.Repeat("x", 300)+strconv.Itoa(i)+".sql", 200))
		}
	}
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(catch), alerts, log, now)
	sum := gsFired(t, alerts)
	if strings.ContainsAny(sum, "\n\r\x00@<>`\u202e\u2028\ufffd") {
		t.Errorf("summary holds a control or chat character: %q", sum)
	}
	if !strings.Contains(sum, "?everyone.apps.example.com/a.sql (and 1 other host)") || !strings.Contains(sum, " (and 20 or more other hosts)") {
		t.Errorf("summary = %q", sum)
	}
	// A target Go's server refuses (raw control characters) never reached an app.
	if strings.Contains(sum, "/.d") || strings.Contains(buf.String(), "/.d") {
		t.Errorf("an unparsable target is reported: %q", sum)
	}
	if len(sum) > 1500 {
		t.Errorf("summary is %d bytes", len(sum))
	}
	for _, l := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		if !strings.HasPrefix(l, "time=") || strings.ContainsAny(l, "\u202e\u2028\r\x00") {
			t.Errorf("log line forged or unsafe: %q", l)
		}
	}
	if !strings.Contains(buf.String(), `path="/.b level=ERROR msg=forged ?!channel? ?x? ?evil?z"`) {
		t.Errorf("the forged path isn't one quoted value:\n%s", buf.String())
	}
}

// A target Go's server refuses (a raw control character) never reached an app, so the scan doesn't
// report it; the text it does report is made safe on its own too.
func TestGuardScanSafe(t *testing.T) {
	for in, want := range map[string]string{
		"/.b\nlevel=ERROR":   "/.b?level=ERROR",
		"/.d\r\x00\xff":      "/.d???",
		"/<!channel>@here`":  "/?!channel??here?",
		"/\u202eevil\u2028z": "/?evil?z",
		"/ok path":           "/ok path",
	} {
		if got := guardScanSafe(in, 200); got != want {
			t.Errorf("guardScanSafe(%q) = %q, want %q", in, got, want)
		}
	}
	if got := guardScanSafe(strings.Repeat("a", 300), 100); len(got) > 100 {
		t.Errorf("cut to %d bytes, want at most 100", len(got))
	}
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{evs: []siem.Event{gsReq(now.Add(-time.Minute), "shop.apps.example.com", "/.b\nlevel=ERROR", 200)}}
	alerts := &fakeInfra{}
	log, _ := textLog()
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("shop.apps.example.com", "")), alerts, log, now)
	if len(alerts.rows) != 0 {
		t.Errorf("a target with a raw newline was reported: %+v", alerts.rows)
	}
}

// Security logs off: the scan is recorded as skipped at once, with no alert; the next start says nothing.
func TestServeGuardScanSecurityLogsOff(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	alerts := &fakeInfra{}
	log, buf := textLog()
	before := time.Now().Add(-time.Second)
	serveGuardScan(nil, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log)
	v, ok := gsRow(t, db)
	at, outcome, _ := strings.Cut(v, " ")
	ts, err := time.Parse(time.RFC3339, at)
	if !ok || err != nil || ts.Before(before.Truncate(time.Second)) || outcome != "skipped: security logs off" {
		t.Errorf("row = %q (present %v)", v, ok)
	}
	if info := logLines(buf.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], "security logs are off") {
		t.Errorf("INFO = %q", info)
	}
	if s := gsFired(t, alerts); s != "" {
		t.Errorf("alert: %s", s)
	}
	buf.Reset()
	serveGuardScan(nil, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log)
	if buf.Len() != 0 {
		t.Errorf("second start logged %q", buf.String())
	}
}

// Security logs on but not started: no row (the next start scans), one INFO line.
func TestServeGuardScanSecurityLogsNotStarted(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	log, buf := textLog()
	serveGuardScan(&securityLogs{failed: "store: closed"}, db, gsRoutes(), &fakeInfra{}, log)
	if v, ok := gsRow(t, db); ok {
		t.Errorf("row = %q", v)
	}
	if info := logLines(buf.String(), "INFO"); len(info) != 1 || !strings.Contains(info[0], "next start") {
		t.Errorf("INFO = %q", info)
	}
}

// serve's call end to end: a real security-log store and alert store, the scan in the background on
// the security logs' workers; the second start doesn't scan or alert again.
func TestServeGuardScanWiring(t *testing.T) {
	gsSetup(t)
	st, db := gsStore(t), gsDB(t)
	gsPut(t, st, gsReq(gsNow().Add(-time.Hour), "a.example.com", "/backup.sql", 200))
	alerts := alertstore.New(db, nil)
	routes := gsRoutes(gsRoute("a.example.com", ""))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &securityLogs{store: st, workerCtx: ctx, stopWorkers: cancel}
	log, buf := textLog()
	serveGuardScan(s, db, routes, infraAlertsOf(alerts), log)
	s.workers.Wait()

	rows := func() []string {
		t.Helper()
		rs, err := db.Query(`SELECT transition || ' ' || level || ' ' || target || ' ' || dedupe_key || ': ' || summary FROM alert_outbox WHERE kind = ?`, kindEdgeGuardServed)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		var out []string
		for rs.Next() {
			var s string
			if err := rs.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	got := rows()
	if len(got) != 1 || !strings.HasPrefix(got[0], "firing warning edge edge:guard-served: ") || !strings.Contains(got[0], "a.example.com/backup.sql") {
		t.Fatalf("alert rows = %q", got)
	}
	v, ok := gsRow(t, db)
	if !ok || !strings.HasSuffix(v, " found 1") {
		t.Errorf("row = %q", v)
	}
	if w := logLines(buf.String(), "WARN"); len(w) != 1 {
		t.Errorf("WARN = %q", w)
	}

	buf.Reset()
	serveGuardScan(s, db, routes, infraAlertsOf(alerts), log)
	s.workers.Wait()
	if got := rows(); len(got) != 1 || buf.Len() != 0 {
		t.Errorf("second start: alert rows %q, log %q", got, buf.String())
	}
	if v2, _ := gsRow(t, db); v2 != v {
		t.Errorf("row changed: %q → %q", v, v2)
	}
}

// The start never waits for the scan, and serve stopping before it ran leaves no row.
func TestServeGuardScanStopsWithServe(t *testing.T) {
	gsSetup(t)
	guardScanDelay = time.Hour
	st, db := gsStore(t), gsDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	s := &securityLogs{store: st, workerCtx: ctx, stopWorkers: cancel}
	start := time.Now()
	serveGuardScan(s, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, serveQuietLog())
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the start waited %v", d)
	}
	cancel()
	done := make(chan struct{})
	go func() { s.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the scan didn't stop with serve")
	}
	if v, ok := gsRow(t, db); ok {
		t.Errorf("row = %q", v)
	}
}

// A panic in the background scan is logged; serve goes on and the next start scans again.
func TestServeGuardScanSurvivesAPanic(t *testing.T) {
	gsSetup(t)
	guardScanRefuses = func(edge.Route, string) bool { panic("matcher: index out of range") }
	st, db := gsStore(t), gsDB(t)
	gsPut(t, st, gsReq(gsNow().Add(-time.Hour), "a.example.com", "/backup.sql", 200))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &securityLogs{store: st, workerCtx: ctx, stopWorkers: cancel}
	log, buf := textLog()
	serveGuardScan(s, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log)
	s.workers.Wait()
	if e := logLines(buf.String(), "ERROR"); len(e) != 1 || !strings.Contains(e[0], "index out of range") {
		t.Errorf("ERROR lines = %q", e)
	}
	if v, ok := gsRow(t, db); ok {
		t.Errorf("row = %q", v)
	}
}

// With the edge's own predicate (once internal/edge has it): what the guard answers 404 for and the
// app served is found; /.well-known/, ordinary files, allowed paths and unguarded routes are not.
func TestGuardScanWithTheEdgeGuard(t *testing.T) {
	if !edge.GuardRefuses(edge.Route{Hostname: "a.example.com", Enabled: true}, "/.env") {
		t.Skip("edge.GuardRefuses is still the stub")
	}
	gsSetup(t)
	guardScanRefuses = edge.GuardRefuses
	st, db := gsStore(t), gsDB(t)
	now := gsNow()
	a, b, c := gsRoute("a.example.com", ""), gsRoute("b.example.com", "/"), gsRoute("c.example.com", "")
	b.GuardAllow = []string{"/export.sql"}
	c.GuardOff = true
	at := now.Add(-time.Hour)
	gsPut(t, st,
		gsReq(at, "a.example.com", "/.env", 200),
		gsReq(at, "a.example.com", "/%2egit/config", 200),
		gsReq(at, "a.example.com", "/.well-known/security.txt", 200),
		gsReq(at, "a.example.com", "/index.html", 200),
		gsReq(at, "b.example.com", "/export.sql", 200),
		gsReq(at, "b.example.com", "/db.sql", 200),
		gsReq(at, "c.example.com", "/.git/config", 200),
	)
	alerts := &fakeInfra{}
	guardScan(context.Background(), st, db, gsRoutes(a, b, c), alerts, serveQuietLog(), now)
	sum := gsFired(t, alerts)
	for _, w := range []string{"a.example.com/.env", "a.example.com/.git/config", "b.example.com/db.sql"} {
		if !strings.Contains(sum, w) {
			t.Errorf("summary lacks %q: %s", w, sum)
		}
	}
	for _, n := range []string{"security.txt", "index.html", "export.sql", "c.example.com"} {
		if strings.Contains(sum, n) {
			t.Errorf("summary names %q: %s", n, sum)
		}
	}
	gsCheckRow(t, db, now, "found 3")
}

// With the edge's own predicate: the spellings the guard refuses as one path (percent-encoded dots
// included) are one pair, and four of them are not taken for one page answering four paths.
func TestGuardScanSpellingsWithTheEdgeGuard(t *testing.T) {
	gsSetup(t)
	guardScanRefuses = edge.GuardRefuses
	db := gsDB(t)
	now := gsNow()
	r := gsRoute("a.example.com", "")
	src := &gsFake{}
	for i, p := range []string{"/.config.json", "//.config.json", "/./.config.json", "/%2econfig.json", "/%2Ec%6Fnfig.json"} {
		if !edge.GuardRefuses(r, p) {
			t.Fatalf("the guard doesn't refuse %q", p)
		}
		src.evs = append(src.evs, gsSized(now.Add(-time.Hour+time.Duration(i)*time.Second), "a.example.com", p, 200, 777))
	}
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(r), alerts, log, now)
	if sum := gsFired(t, alerts); !strings.Contains(sum, ": a.example.com/.config.json. ") {
		t.Errorf("summary = %q", sum)
	}
	if w := logLines(buf.String(), "WARN"); len(w) != 1 || !strings.Contains(w[0], "path=/.config.json app=web requests=5") {
		t.Errorf("WARN = %q", w)
	}
	gsCheckRow(t, db, now, "found 1")
}

// gsCounting counts the exports of the source it wraps.
type gsCounting struct {
	guardScanSource
	n int
}

func (c *gsCounting) Export(ctx context.Context, q query.Query, w io.Writer, maxEvents int) (int, error) {
	c.n++
	return c.guardScanSource.Export(ctx, q, w, maxEvents)
}

// The 14 days are read newest first in nine exports, back to back, each twice as long as the one
// before from the newest hour (1 hour, the 2 hours before, then 4, 8, 16, 32, 64 and 128 hours, then
// the 81 hours left): a segment spanning them is read nine times, not once per hour.
func TestGuardScanReadsNewestFirst(t *testing.T) {
	gsSetup(t)
	var sum time.Duration
	for _, d := range guardScanRanges {
		sum += d
	}
	if sum != guardScanSpan {
		t.Fatalf("the ranges cover %v, want %v", sum, guardScanSpan)
	}
	now := gsNow()
	fake := &gsFake{evs: []siem.Event{gsReq(now.Add(-time.Hour), "a.example.com", "/backup.sql", 200)}}
	guardScan(context.Background(), fake, gsDB(t), gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, serveQuietLog(), now)
	day, h := 24*time.Hour, time.Hour
	want := [][2]time.Duration{{h, 0}, {3 * h, h}, {7 * h, 3 * h}, {15 * h, 7 * h}, {31 * h, 15 * h}, {63 * h, 31 * h}, {127 * h, 63 * h},
		{255 * h, 127 * h}, {14 * day, 255 * h}}
	if len(fake.qs) != len(want) {
		t.Fatalf("exports = %d, want %d", len(fake.qs), len(want))
	}
	for i, w := range want {
		if q := fake.qs[i]; !q.From.Equal(now.Add(-w[0])) || !q.To.Equal(now.Add(-w[1])) {
			t.Errorf("export %d over [%v, %v), want [now-%v, now-%v)", i, q.From, q.To, w[0], w[1])
		}
	}

	st, db := gsStore(t), gsDB(t)
	var evs []siem.Event
	for i := range 14 {
		evs = append(evs, gsReq(now.Add(-time.Duration(i)*day-time.Minute), "a.example.com", "/d"+strconv.Itoa(10+i)+".sql", 200))
	}
	gsPut(t, st, evs...)
	src := &gsCounting{guardScanSource: st}
	alerts := &fakeInfra{}
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, serveQuietLog(), now)
	if src.n != len(guardScanRanges) {
		t.Errorf("exports of the store = %d, want %d", src.n, len(guardScanRanges))
	}
	gsCheckRow(t, db, now, "found 14")
}

// HEAD probes and 204 answers carry no page: a thousand of them, answered 200 or 204 with no size by
// an app's catch-all page, neither fill the report nor push a real download out of it.
func TestGuardScanSkipsHeadAndNoContent(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{}
	for i := range guardScanCandidates + 100 {
		e := gsSized(now.Add(-2*time.Hour+time.Duration(i)*time.Millisecond), "a.example.com", "/.probe"+strconv.Itoa(i), 200, 0)
		if i%2 == 0 {
			e.F["method"] = "HEAD"
		} else {
			e.F["status"] = 204.0
		}
		src.evs = append(src.evs, e)
	}
	src.evs = append(src.evs, gsSized(now.Add(-time.Hour), "a.example.com", "/export.sql", 200, 123456))
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("a.example.com", "")), alerts, log, now)
	if sum := gsFired(t, alerts); !strings.Contains(sum, ": a.example.com/export.sql. ") || strings.Contains(sum, ".probe") {
		t.Errorf("summary = %q", sum)
	}
	if w := logLines(buf.String(), "WARN"); len(w) != 1 || !strings.Contains(w[0], "path=/export.sql") {
		t.Errorf("WARN = %q", w)
	}
	gsCheckRow(t, db, now, "found 1")
}

// The edge's own http→https redirects (size 0, before v0.42.0 every plain-HTTP probe got one) are not
// served paths: a thousand of them neither fill the report nor push a real download out of it.
func TestGuardScanEdgeRedirectsDontHideAFile(t *testing.T) {
	gsSetup(t)
	db := gsDB(t)
	now := gsNow()
	src := &gsFake{}
	for i := range guardScanCandidates + 100 {
		src.evs = append(src.evs, gsSized(now.Add(-time.Hour+time.Duration(i)*time.Millisecond), "shop.example.com", "/.env"+strconv.Itoa(i), 308, 0))
	}
	src.evs = append(src.evs, gsSized(now.Add(-72*time.Hour), "shop.example.com", "/export.sql", 200, 98765))
	alerts := &fakeInfra{}
	log, buf := textLog()
	guardScan(context.Background(), src, db, gsRoutes(gsRoute("shop.example.com", "")), alerts, log, now)
	if sum := gsFired(t, alerts); !strings.Contains(sum, ": shop.example.com/export.sql. ") || strings.Contains(sum, ".env") {
		t.Errorf("summary = %q", sum)
	}
	if w := logLines(buf.String(), "WARN"); len(w) != 1 || !strings.Contains(w[0], "path=/export.sql") {
		t.Errorf("WARN = %q", w)
	}
	gsCheckRow(t, db, now, "found 1")
}

// Only Mooring's own edge guards these paths: with edge.mode external the scan doesn't run (no row, no
// line); managed, it does.
func TestServeGuardScanOnlyForTheManagedEdge(t *testing.T) {
	gsSetup(t)
	external, managed := &config.Config{}, &config.Config{}
	external.Edge.Mode, managed.Edge.Mode = config.EdgeExternal, config.EdgeManaged
	db := gsDB(t)
	log, buf := textLog()
	serveGuardScanFor(external, nil, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log)
	if v, ok := gsRow(t, db); ok || buf.Len() != 0 {
		t.Fatalf("external edge: row %q (%v), log %q", v, ok, buf.String())
	}
	serveGuardScanFor(managed, nil, db, gsRoutes(gsRoute("a.example.com", "")), &fakeInfra{}, log)
	if v, ok := gsRow(t, db); !ok || !strings.HasSuffix(v, " skipped: security logs off") {
		t.Fatalf("managed edge: row %q (%v)", v, ok)
	}
}

// serve calls the scan once, through serveGuardScanFor, with the routes, the cert-only hosts and the
// dashboard hostname the renderer claims.
func TestServeGuardScanCallWiring(t *testing.T) {
	src, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	if msg := checkGuardScanCall(string(src)); msg != "" {
		t.Fatal(msg)
	}
	s := string(src)
	call := s[strings.Index(s, "serveGuardScanFor(cfg, secLogs, db, guardScanEdge{"):]
	call = call[:strings.Index(call, "}, infraAlertsOf(alertStore), log)")+len("}, infraAlertsOf(alertStore), log)")]
	for name, m := range map[string]string{
		"no call":        strings.Replace(s, call, "", 1),
		"managed bypass": strings.Replace(s, call, strings.Replace(call, "serveGuardScanFor(cfg, ", "serveGuardScan(", 1), 1),
		"no cert hosts":  strings.Replace(s, "hs = append(hs, h.Hostname)", "", 1),
		"no dashboard":   strings.Replace(s, "dashboard: cfg.AdminHostnameResolved(),", "", 1),
		"other routes":   strings.Replace(s, "routes: edgeRoutes.List,", "routes: func() ([]edge.Route, error) { return nil, nil },", 1),
		"called twice":   strings.Replace(s, call, call+"\n\t"+call, 1),
	} {
		if m == s {
			t.Fatalf("%s: mutant equals the source", name)
		}
		if checkGuardScanCall(m) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// checkGuardScanCall returns what is wrong with src (cmd_serve.go)'s call of the scan, "" when nothing.
func checkGuardScanCall(src string) string {
	const start, end = "serveGuardScanFor(cfg, secLogs, db, guardScanEdge{", "}, infraAlertsOf(alertStore), log)"
	if strings.Count(src, start) != 1 || strings.Count(src, "serveGuardScan") != 1 {
		return "cmd_serve.go doesn't call serveGuardScanFor exactly once (and nothing else of the scan)"
	}
	call := src[strings.Index(src, start):]
	i := strings.Index(call, end)
	if i < 0 {
		return "cmd_serve.go's serveGuardScanFor call isn't the expected shape"
	}
	call = call[:i]
	for _, want := range []string{"routes: edgeRoutes.List,", "range cfgStore.AllCertHosts()", "hs = append(hs, h.Hostname)", "dashboard: cfg.AdminHostnameResolved(),"} {
		if !strings.Contains(call, want) {
			return "the scan isn't given " + want
		}
	}
	return ""
}
