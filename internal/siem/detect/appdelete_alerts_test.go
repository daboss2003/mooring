package detect

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/siem"
	"github.com/daboss2003/mooring/internal/store"
)

// The alerts the engine raises for an app's /ops detections, app-level and per service, go when the app is
// deleted (alertstore.DeleteApp). The alert of a rule's detection, raised under "security-logs", stays, also
// when an app named "security-logs" is deleted; that app's own /ops alert goes.
func TestAppDeleteRemovesOnlyTheAppsDetectionAlerts(t *testing.T) {
	h := newHarness(t, false)
	for _, d := range []siem.Detection{
		{RuleID: "ops:shop/-/queue", Key: "app", App: "shop"},
		{RuleID: "ops:shop/web/latency", Key: "web", App: "shop", Service: "web"},
		{RuleID: "ops:security-logs/-/queue", Key: "app", App: "security-logs"},
		{RuleID: "ops:shop-api/-/queue", Key: "app", App: "shop-api"},
	} {
		d.RuleName, d.Severity, d.Summary, d.Last = "queue", siem.SevCritical, "stuck", t0
		h.e.report(d)
	}
	signIns(h, time.Minute, "203.0.113.70", operator, repeat("invalid password", 10)...)
	raised := h.alerts()

	db, err := store.Open(filepath.Join(t.TempDir(), "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cipher, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	as := alertstore.New(db, cipher)
	ctx := context.Background()
	for _, o := range raised {
		if err := as.EnqueueInfra(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	left := func() []string {
		rows, err := as.PendingOutbox(100)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.Target+" "+strings.SplitN(r.DedupeKey, ":", 3)[1])
		}
		slices.Sort(out)
		return out
	}
	if got := left(); !slices.Equal(got, []string{"security-logs mooring.login_bruteforce", "security-logs ops",
		"shop ops", "shop-api ops", "shop/web ops"}) {
		t.Fatalf("raised %v", got)
	}
	if err := as.DeleteApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	if got := left(); !slices.Equal(got, []string{"security-logs mooring.login_bruteforce", "security-logs ops", "shop-api ops"}) {
		t.Fatalf("after deleting shop: %v", got)
	}
	if err := as.DeleteApp(ctx, "security-logs"); err != nil {
		t.Fatal(err)
	}
	if got := left(); !slices.Equal(got, []string{"security-logs mooring.login_bruteforce", "shop-api ops"}) {
		t.Fatalf("after deleting security-logs: %v", got)
	}
}
