package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// The autoscaler's removal of copies reads the app's lease again with the docker slot held, as Scale does:
// nothing runs while a deploy or lifecycle action holds it.
func TestRemoveReplicaRechecksTheLeaseInsideTheSlot(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	copies := []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "exited"}, {Service: "api", ContainerID: lcAPI2, State: "running"}}
	e.srv.snapFn = lcSnapshots(calls, wd, copies)
	ctx := context.Background()
	release := e.srv.leaseExpectedDown(ctx, "shop")
	err := e.srv.RemoveReplica(ctx, "shop", "api", []string{lcAPI1})
	if err == nil || !strings.Contains(err.Error(), "not run: the app is being deployed or restarted") || !errors.Is(err, selfheal.ErrLeased) {
		t.Fatalf("under the lease: %v", err)
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("ran under the lease: %q", got)
	}
	release()
	if err := e.srv.RemoveReplica(ctx, "shop", "api", []string{lcAPI1}); err != nil {
		t.Fatal(err)
	}
	if got := calls(); len(got) != 1 || got[0] != "rm -f -- "+lcAPI1 {
		t.Fatalf("calls %q", got)
	}
}

// Only containers of the named service of the app are removed, and never in a protected project.
func TestRemoveReplicaRemovesOnlyCopiesOfTheService(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	copies := []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}, {Service: "worker", ContainerID: lcWorker, State: "running"}}
	e.srv.snapFn = lcSnapshots(calls, wd, copies)
	ctx := context.Background()
	for name, ids := range map[string][]string{
		"another service's container": {lcWorker},
		"one of them isn't a copy":    {lcAPI1, lcWorker},
		"unknown container":           {lcID('f')},
		"not an id":                   {"api"},
	} {
		if err := e.srv.RemoveReplica(ctx, "shop", "api", ids); err == nil {
			t.Errorf("%s: removed", name)
		}
	}
	if err := e.srv.RemoveReplica(ctx, "other", "api", []string{lcAPI1}); err == nil {
		t.Error("another app's name: removed")
	}
	e.srv.cfg.ProtectedProjects = append(e.srv.cfg.ProtectedProjects, "shop")
	if err := e.srv.RemoveReplica(ctx, "shop", "api", []string{lcAPI1}); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Errorf("protected project: %v", err)
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("docker ran: %q", got)
	}
}

// +1 replica is refused while self-healing has given up on the service (the scaler would drop it); −1 is
// still passed on.
func TestReplicaUpRefusedWhileCircuitOpen(t *testing.T) {
	e, _ := lcEnv(t, false)
	e.srv.scaling = scale.NewStore(e.srv.db)
	k := scale.Key{App: "shop", Service: "api"}
	if err := e.srv.scaling.SavePolicy(context.Background(), k, scale.PolicyRow{
		Policy:  scale.Policy{Min: 1, Max: 5, UpCPUPct: 80, DownCPUPct: 40, UpMemPct: 80, DownMemPct: 40, BreachForSecs: 60, CooldownUpSecs: 60, CooldownDownSecs: 300},
		Enabled: true, PerReplicaMem: 256 << 20, PerReplicaCPU: 100,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.selfHeal.Save(context.Background(), selfheal.Key{App: "shop", Service: "api"}, selfheal.FSM{Phase: selfheal.CircuitOpen, Open: true}, 1); err != nil {
		t.Fatal(err)
	}
	var got []int
	e.srv.SetReplicaNudger(func(_, _ string, d int) { got = append(got, d) })
	nudge := func(dir string) int {
		r := httptest.NewRequest(http.MethodPost, "/apps/shop/services/api/replicas/"+dir, nil)
		r.SetPathValue("project", "shop")
		r.SetPathValue("service", "api")
		r.SetPathValue("dir", dir)
		w := httptest.NewRecorder()
		e.srv.handleReplicaNudge(w, r)
		return w.Code
	}
	if code := nudge("up"); code != http.StatusConflict {
		t.Errorf("+1 while the circuit is open: %d", code)
	}
	if code := nudge("down"); code != http.StatusSeeOther {
		t.Errorf("−1 while the circuit is open: %d", code)
	}
	if len(got) != 1 || got[0] != -1 {
		t.Fatalf("nudges passed on: %v", got)
	}
}

// +1 replica is refused with 503 while self-healing's state can't be read (the scaler skips every tick then);
// −1 is still passed on, and the pages that show the state get an empty one, as before.
func TestReplicaUpRefusedWhileSelfHealStateCantBeRead(t *testing.T) {
	e, _ := lcEnv(t, false)
	e.srv.scaling = scale.NewStore(e.srv.db)
	if err := e.srv.scaling.SavePolicy(context.Background(), scale.Key{App: "shop", Service: "api"}, scale.PolicyRow{
		Policy:  scale.Policy{Min: 1, Max: 5, UpCPUPct: 80, DownCPUPct: 40, UpMemPct: 80, DownMemPct: 40, BreachForSecs: 60, CooldownUpSecs: 60, CooldownDownSecs: 300},
		Enabled: true, PerReplicaMem: 256 << 20, PerReplicaCPU: 100,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.db.Exec(`DROP TABLE supervisor_state`); err != nil {
		t.Fatal(err)
	}
	var got []int
	e.srv.SetReplicaNudger(func(_, _ string, d int) { got = append(got, d) })
	nudge := func(dir string) int {
		r := httptest.NewRequest(http.MethodPost, "/apps/shop/services/api/replicas/"+dir, nil)
		r.SetPathValue("project", "shop")
		r.SetPathValue("service", "api")
		r.SetPathValue("dir", dir)
		w := httptest.NewRecorder()
		e.srv.handleReplicaNudge(w, r)
		return w.Code
	}
	if code := nudge("up"); code != http.StatusServiceUnavailable {
		t.Errorf("+1 while the state can't be read: %d", code)
	}
	if code := nudge("down"); code != http.StatusSeeOther {
		t.Errorf("−1 while the state can't be read: %d", code)
	}
	if len(got) != 1 || got[0] != -1 {
		t.Fatalf("nudges passed on: %v", got)
	}
	if st := e.srv.supervisorStates("shop"); st == nil || len(st) != 0 {
		t.Errorf("supervisorStates on a read error: %#v, want an empty map", st)
	}
}
