package edgeerr

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/edgemetrics"
)

// fakeAlerter is thread-safe: the collector enqueues alerts from a goroutine (off the log-drain path).
type fakeAlerter struct {
	mu    sync.Mutex
	fired int
	last  alert.Outbox
}

func (f *fakeAlerter) EnqueueInfra(_ context.Context, o alert.Outbox) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fired++
	f.last = o
	return nil
}

func (f *fakeAlerter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fired
}

// waitFired polls until the async alert has landed (or times out).
func (f *fakeAlerter) waitFired(t *testing.T, want int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f.count() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected %d alert(s), got %d", want, f.count())
}

func TestCollectorRecordsAttributesAndAlerts(t *testing.T) {
	var clk int64 = 1000
	store := newWithClock(filepath.Join(t.TempDir(), "e.jsonl"), func() time.Time { return time.Unix(clk, 0) })
	idx := edgemetrics.NewHostIndex()
	idx.Set([]edgemetrics.Route{{Host: "api.example.com", PathPrefix: "/v1", Key: edgemetrics.Key{App: "shop", Service: "api"}}})
	al := &fakeAlerter{}
	c := NewCollector(store, idx, al)
	c.now = func() int64 { return clk }

	line := func(status int, host string) []byte {
		return []byte(fmt.Sprintf(`{"status":%d,"request":{"host":%q,"uri":"/v1/x?a=1","method":"GET","remote_ip":"1.2.3.4"}}`, status, host))
	}
	c.Ingest(line(200, "api.example.com")) // success — ignored
	c.Ingest(line(404, "api.example.com")) // client error — recorded, no alert
	if got := store.Errors("shop", "api.example.com", "/v1", "", 10); len(got) != 1 || got[0].Status != 404 || got[0].Path != "/v1/x" {
		t.Fatalf("only the 404 recorded (query stripped): %+v", got)
	}
	if al.count() != 0 {
		t.Errorf("a single 4xx must not alert, got %d", al.count())
	}

	// A 5xx spike raises exactly one alert (cooldown suppresses the rest).
	for i := 0; i < err5xxAlert+3; i++ {
		c.Ingest(line(500, "api.example.com"))
	}
	al.waitFired(t, 1)
	if al.last.Kind != "route_error_rate" || al.last.DedupeKey == "" {
		t.Errorf("wrong alert: %+v", al.last)
	}

	// Host header case is normalized: a case-variant Host is the SAME route (not a new one, no split).
	c.Ingest(line(500, "API.Example.com"))
	if routes := store.Routes(); len(routes) != 1 {
		t.Errorf("case-variant Host must be one route, got %d", len(routes))
	}

	// A request to an UNATTRIBUTED host is dropped (never recorded against a service).
	before := len(store.Errors("shop", "api.example.com", "/v1", "", 1000))
	c.Ingest(line(500, "bogus.example.com"))
	if after := len(store.Errors("shop", "api.example.com", "/v1", "", 1000)); after != before {
		t.Errorf("unattributed host must be dropped: before=%d after=%d", before, after)
	}
}

// Errors through a catch-all route (*.apex) are one route on the Errors page, under the route's own
// *.apex name, not one route per tenant name; an exact route under the apex keeps its own group, and a
// host the catch-all doesn't serve (claimed, or two labels deep) is not recorded.
func TestCollectorGroupsCatchAllUnderItsRoute(t *testing.T) {
	var clk int64 = 1000
	store := newWithClock(filepath.Join(t.TempDir(), "e.jsonl"), func() time.Time { return time.Unix(clk, 0) })
	idx := edgemetrics.NewHostIndex()
	idx.SetClaimed([]edgemetrics.Route{
		{Host: "*.tenants.example.com", Key: edgemetrics.Key{App: "shop", Service: "web"}},
		{Host: "api.tenants.example.com", Key: edgemetrics.Key{App: "shop", Service: "api"}},
	}, []string{"dash.tenants.example.com"})
	al := &fakeAlerter{}
	c := NewCollector(store, idx, al)
	c.now = func() int64 { return clk }

	line := func(status int, host, uri string) []byte {
		return []byte(fmt.Sprintf(`{"status":%d,"request":{"host":%q,"uri":%q,"method":"GET","remote_ip":"192.0.2.9"}}`, status, host, uri))
	}
	c.Ingest(line(502, "acme.tenants.example.com", "/a"))
	c.Ingest(line(404, "Globex.Tenants.example.com", "/b"))
	c.Ingest(line(500, "initech.tenants.example.com", "/webhook/TOKENtokenTOKENtoken0123"))
	c.Ingest(line(503, "api.tenants.example.com", "/c"))
	c.Ingest(line(500, "dash.tenants.example.com", "/login"))
	c.Ingest(line(404, "a.b.tenants.example.com", "/"))

	routes := store.Routes()
	byHost := map[string]int{}
	for _, r := range routes {
		byHost[r.Host] = r.Count24h
		if r.Host == "*.tenants.example.com" && (r.App != "shop" || r.Service != "web" || r.Prefix != "" || r.Count5xx != 2) {
			t.Errorf("catch-all group: %+v", r)
		}
	}
	if len(routes) != 2 || byHost["*.tenants.example.com"] != 3 || byHost["api.tenants.example.com"] != 1 {
		t.Fatalf("routes = %+v, want the catch-all (3 errors) and api (1)", routes)
	}
	var paths []string
	for _, e := range store.Errors("shop", "*.tenants.example.com", "", "", 10) {
		paths = append(paths, e.Path)
	}
	if want := []string{"/webhook/…", "/b", "/a"}; fmt.Sprint(paths) != fmt.Sprint(want) {
		t.Errorf("catch-all entries = %q, want %q (newest first, the webhook token redacted)", paths, want)
	}

	// The erroring-route alert counts the catch-all as one route too.
	for i := 0; i < err5xxAlert; i++ {
		c.Ingest(line(500, fmt.Sprintf("t%d.tenants.example.com", i), "/"))
	}
	al.waitFired(t, 1)
	if al.last.DedupeKey != "edgeerr:"+RouteKey("shop", "*.tenants.example.com", "") || al.last.Target != "shop/web" {
		t.Errorf("alert %+v", al.last)
	}
}
