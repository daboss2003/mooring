package edgeerr

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/edgemetrics"
)

// A guard answer (the edge's own 404 for a guarded path, marked by the top-level access-log field
// mooring_guard: "1") is no error of the app's and stays out of the route error log; the security
// logs keep it. The same 404 without the marker, or with a header of that name, is recorded.
func TestCollectorSkipsGuardAnswers(t *testing.T) {
	var clk int64 = 1000
	store := newWithClock(filepath.Join(t.TempDir(), "e.jsonl"), func() time.Time { return time.Unix(clk, 0) })
	idx := edgemetrics.NewHostIndex()
	idx.Set([]edgemetrics.Route{{Host: "api.example.com", PathPrefix: "/v1", Key: edgemetrics.Key{App: "shop", Service: "api"}}})
	c := NewCollector(store, idx, &fakeAlerter{})
	c.now = func() int64 { return clk }

	line := func(path, top, respHeaders string) []byte {
		return []byte(fmt.Sprintf(`{"logger":"http.log.access.mooring_access","request":{"host":"api.example.com","uri":%q,"method":"GET",`+
			`"remote_ip":"203.0.113.9","headers":{"Mooring_guard":["1"]}},"duration":0.00002,"status":404,`+
			`"resp_headers":{"Server":["Caddy"]%s}%s}`, path, respHeaders, top))
	}
	marker := `,"` + edge.GuardLogField + `":"` + edge.GuardLogValue + `"`
	for _, p := range []string{"/v1/.env", "/v1/.git/config", "/v1/db.sql"} {
		c.Ingest(line(p, marker, ""))
	}
	if got := store.Errors("shop", "api.example.com", "/v1", "", 10); len(got) != 0 {
		t.Fatalf("guard answers recorded: %+v", got)
	}

	c.Ingest(line("/v1/missing", "", ""))                                 // the app's own 404
	c.Ingest(line("/v1/x.bak", `,"mooring_guard":1`, ""))                 // not the marker
	c.Ingest(line("/v1/y.bak", "", `,"Mooring-Guard":["1"],`+marker[1:])) // an app's response headers
	got := store.Errors("shop", "api.example.com", "/v1", "", 10)
	if len(got) != 3 {
		t.Fatalf("the app's 404s: %+v, want 3", got)
	}
	for _, e := range got {
		if e.Status != 404 || e.Path == "/v1/.env" {
			t.Errorf("entry %+v", e)
		}
	}
}
