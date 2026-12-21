package selfheal

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/startgate"
)

// leasedActioner answers every remediation as the server does when the app took the expected_down lease
// after the tick read it (a deploy's stop step): nothing ran.
type leasedActioner struct{ *fakeActioner }

func (r leasedActioner) Remediate(ctx context.Context, app monitor.App, service string, rung Rung, t Target) error {
	_ = r.fakeActioner.Remediate(ctx, app, service, rung, t)
	return fmt.Errorf("%s/%s: not run: the app is being deployed or restarted (%w)", app.Project, service, ErrLeased)
}

// A remediation refused because the app holds the expected_down lease uses no attempt, records no start
// with the start gate and is logged at Info, not as a failure: the deploy is not the service's crash loop,
// and burning the attempts on it would open the circuit with nothing tried.
func TestLeasedRemediationCostsNoAttempt(t *testing.T) {
	var snap *monitor.Snapshot
	var clock int64
	act := &fakeActioner{}
	w := newTestWatcher(t, &snap, &clock, leasedActioner{act})
	logs := &logBuffer{}
	w.cfg.Log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	gate := startgate.New(startgate.DefaultConfig(2))
	w.cfg.Gate = gate
	snap = snapOf(downSvc(), 2<<30, 1<<30)
	base := time.Now()
	for i := 0; i < 12; i++ {
		clock = int64(i)*100 + 1000
		snap.At = base.Add(time.Duration(i) * time.Second)
		w.Tick(context.Background())
	}
	if act.count() <= 2 {
		t.Fatalf("each tick may try again while nothing ran; got %d calls %v", act.count(), act.calls)
	}
	if f := w.fsms[Key{App: "shop", Service: "web"}]; f.Attempts != 0 || f.Phase == CircuitOpen {
		t.Fatalf("a remediation refused under the lease must not use an attempt: %+v", f)
	}
	if d := gate.Admit(time.Now(), startgate.AdmitOpts{}); !d.OK {
		t.Fatalf("nothing started, so no start may hold other starts back: %+v", d)
	}
	out := logs.String()
	if strings.Contains(out, "remediation failed") {
		t.Fatalf("a lease skip is not a failed remediation; log:\n%s", out)
	}
	if !strings.Contains(out, `level=INFO msg="selfheal: remediation not run (the app is being deployed or restarted)"`) {
		t.Fatalf("want the skip logged at Info; log:\n%s", out)
	}
}
