package web

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/edgemetrics"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// Deleting an app removes its request history (stored rows, the minutes not yet written, and requests
// still attributed to it for a moment after) and its cached chart responses. Other apps keep theirs.
func TestAppDeleteRemovesEdgeHistory(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	sess, csrf := e.authed(t)
	ctx := context.Background()
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	rec := edgemetrics.NewHistory()
	e.srv.edgeHistory = edgemetrics.NewHistoryStore(e.srv.db, rec, 7*24*time.Hour, nil, nil)
	shop, other := edgemetrics.Key{App: "shop", Service: "web"}, edgemetrics.Key{App: "other", Service: "web"}
	rec.Record(shop, 200, 12, false)
	rec.Record(other, 200, 12, false)
	if err := e.srv.edgeHistory.Flush(ctx, true); err != nil {
		t.Fatal(err)
	}
	rec.Record(shop, 503, 900, false) // recorded, not written yet
	stored := func(app string) int {
		t.Helper()
		var n int
		if err := e.srv.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM edge_metrics WHERE project = ?`, app).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if stored("shop") != 1 || stored("other") != 1 {
		t.Fatalf("seed: shop %d other %d rows", stored("shop"), stored("other"))
	}
	build := func(context.Context) ([]byte, error) { return []byte("{}"), nil }
	for _, k := range []svcMetricsKey{{"shop", "web", "1h"}, {"shop", "web", "7d"}, {"other", "web", "1h"}} {
		if _, err := e.srv.svcMetrics.get(ctx, k, time.Hour, build); err != nil {
			t.Fatal(err)
		}
	}

	resp := e.req(t, "POST", "/apps/shop/delete", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete = %d, want 303", resp.StatusCode)
	}
	if stored("shop") != 0 || stored("other") != 1 {
		t.Fatalf("after the delete: shop %d rows (want 0), other %d (want 1)", stored("shop"), stored("other"))
	}
	if len(e.srv.svcMetrics.entries) != 1 {
		t.Fatalf("cache entries after the delete = %v, want only other's", e.srv.svcMetrics.entries)
	}
	if _, ok := e.srv.svcMetrics.entries[svcMetricsKey{"other", "web", "1h"}]; !ok {
		t.Fatal("another app's cached response must stay")
	}
	// A request still attributed to the deleted app (the host index refreshes on its own cadence) and
	// the minute recorded before the delete are not written.
	rec.Record(shop, 200, 12, false)
	if err := e.srv.edgeHistory.Flush(ctx, true); err != nil {
		t.Fatal(err)
	}
	if stored("shop") != 0 {
		t.Fatalf("%d rows written for the deleted app after its delete", stored("shop"))
	}
}
