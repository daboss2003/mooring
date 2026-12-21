package web

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// Self-heal and the autoscaler decide before they take the docker slot, and a deploy's stop step takes the
// app's expected_down lease with the slot held. Read again inside the slot, the lease keeps a decision taken
// before the stop from starting what the deploy just stopped: nothing runs while it is held.
func TestSelfHealAndScaleRecheckTheLeaseInsideTheSlot(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	copies := []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "exited"}}
	e.srv.snapFn = lcSnapshots(calls, wd, copies)
	app := monitor.App{Project: "shop", Services: copies}
	ctx := context.Background()
	actions := map[string]func() error{
		"restart": func() error { return e.srv.Remediate(ctx, app, "api", selfheal.RungRestart, selfheal.Target{}) },
		"copy restart": func() error {
			return e.srv.Remediate(ctx, app, "api", selfheal.RungRestart, selfheal.Target{CopyID: lcAPI1})
		},
		"recreate": func() error { return e.srv.Remediate(ctx, app, "api", selfheal.RungRecreate, selfheal.Target{}) },
		"scale":    func() error { return e.srv.Scale(ctx, "shop", "api", 2) },
	}
	release := e.srv.leaseExpectedDown(ctx, "shop")
	for name, run := range actions {
		// ErrLeased: the self-heal watcher counts the skip as no attempt (nothing ran).
		if err := run(); err == nil || !strings.Contains(err.Error(), "not run: the app is being deployed or restarted") || !errors.Is(err, selfheal.ErrLeased) {
			t.Errorf("%s under the lease: %v", name, err)
		}
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("nothing may run while the app holds the lease: %q", got)
	}
	release()
	for name, run := range actions {
		if err := run(); err != nil {
			t.Errorf("%s once the lease is given up: %v", name, err)
		}
	}
	if got := calls(); len(got) != len(actions) {
		t.Fatalf("each action runs once the lease is gone: %q", got)
	}
}
