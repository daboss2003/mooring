package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// fix2Nudge posts a +1 (dir "up") or −1 (dir "down") for shop/service and returns the answer.
func fix2Nudge(e *testEnv, service, dir string) (int, string) {
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/services/"+service+"/replicas/"+dir, nil)
	r.SetPathValue("project", "shop")
	r.SetPathValue("service", service)
	r.SetPathValue("dir", dir)
	w := httptest.NewRecorder()
	e.srv.handleReplicaNudge(w, r)
	return w.Code, w.Body.String()
}

// With the database unreadable, +1 and −1 answer 503 (try again) and queue nothing; a service with no policy, or a
// disabled one, still gets 400.
func TestReplicaNudgeAnswers503WhileThePolicyCantBeRead(t *testing.T) {
	e, _ := lcEnv(t, false)
	e.srv.scaling = scale.NewStore(e.srv.db)
	var got []int
	e.srv.SetReplicaNudger(func(_, _ string, d int) { got = append(got, d) })
	pr := scale.PolicyRow{
		Policy:  scale.Policy{Min: 1, Max: 5, UpCPUPct: 80, DownCPUPct: 40, UpMemPct: 80, DownMemPct: 40, BreachForSecs: 60, CooldownUpSecs: 60, CooldownDownSecs: 300},
		Enabled: false, PerReplicaMem: 256 << 20, PerReplicaCPU: 100,
	}
	if err := e.srv.scaling.SavePolicy(context.Background(), scale.Key{App: "shop", Service: "worker"}, pr); err != nil {
		t.Fatal(err)
	}
	pr.Enabled = true
	if err := e.srv.scaling.SavePolicy(context.Background(), scale.Key{App: "shop", Service: "api"}, pr); err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"store", "worker"} { // no policy; a disabled one
		if code, body := fix2Nudge(e, service, "down"); code != http.StatusBadRequest || !strings.Contains(body, "auto-scaling is not enabled") {
			t.Errorf("%s: %d %q, want 400", service, code, body)
		}
	}
	if err := e.srv.db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"up", "down"} {
		if code, body := fix2Nudge(e, "api", dir); code != http.StatusServiceUnavailable || !strings.Contains(body, "can't be read; try again later") {
			t.Errorf("%s with the database unreadable: %d %q, want 503", dir, code, body)
		}
	}
	if len(got) != 0 {
		t.Fatalf("nudges queued on an unreadable policy: %v", got)
	}
}

// A lease that can't be read with the docker slot held counts as held: self-heal, a scale call and a removal of
// copies all return selfheal.ErrLeased (the self-heal watcher uses no attempt, the scaler defers and keeps a
// pending "Stop this copy" or −1), and nothing runs.
func TestLeaseThatCantBeReadCountsAsLeased(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	copies := []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "exited"}, {Service: "api", ContainerID: lcAPI2, State: "running"}}
	e.srv.snapFn = lcSnapshots(calls, wd, copies)
	app := monitor.App{Project: "shop", Services: copies}
	ctx := context.Background()
	if _, err := e.srv.db.Exec(`ALTER TABLE expected_down RENAME TO expected_down_gone`); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"restart": func() error { return e.srv.Remediate(ctx, app, "api", selfheal.RungRestart, selfheal.Target{}) },
		"copy restart": func() error {
			return e.srv.Remediate(ctx, app, "api", selfheal.RungRestart, selfheal.Target{CopyID: lcAPI1})
		},
		"scale":  func() error { return e.srv.Scale(ctx, "shop", "api", 2) },
		"remove": func() error { return e.srv.RemoveReplica(ctx, "shop", "api", []string{lcAPI1}) },
	} {
		err := run()
		if err == nil || !strings.Contains(err.Error(), "expected_down lease can't be read") || !errors.Is(err, selfheal.ErrLeased) {
			t.Errorf("%s with the lease unreadable: %v, want an ErrLeased that says the lease can't be read", name, err)
		}
	}
	if got := calls(); len(got) != 0 {
		t.Fatalf("ran while the lease can't be read: %q", got)
	}
}

// noted records the services SetRemovalNoter was told of.
type noted struct {
	mu  sync.Mutex
	got []string
}

func (n *noted) note(app, service string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.got = append(n.got, app+"/"+service)
}

func (n *noted) list() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.got)
}

// Self-healing's removals of copies by id are told to the scaler (SetRemovalNoter), so it plans no removal on a view
// taken before them: the sick copies of an autoscaled service, and the replacement of a fixed count. A removal
// that failed is told too (docker rm -f may have removed some of the copies). A restart, or a removal refused
// before docker ran, is not.
func TestRemediateTellsTheScalerOfItsRemovals(t *testing.T) {
	ctx := context.Background()
	t.Run("sick copies of an autoscaled service", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, _ := lcEnv(t, false)
		var n noted
		e.srv.SetRemovalNoter(n.note)
		e.srv.scaling = scale.NewStore(e.srv.db)
		if err := e.srv.scaling.SavePolicy(ctx, scale.Key{App: "shop", Service: "web"}, enabledTestPolicy()); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.Remediate(ctx, scaledApp(), "web", selfheal.RungRestart, selfheal.Target{CopyID: copyB}); err != nil {
			t.Fatal(err)
		}
		if got := n.list(); len(got) != 0 {
			t.Fatalf("a restart told the scaler of a removal: %v", got)
		}
		if err := e.srv.Remediate(ctx, scaledApp(), "web", selfheal.RungRecreate, selfheal.Target{Remove: []string{copyB}}); err != nil {
			t.Fatal(err)
		}
		if got := n.list(); !slices.Equal(got, []string{"shop/web"}) || len(calls()) != 2 {
			t.Fatalf("told %v after calls %v, want shop/web once", got, calls())
		}
	})
	t.Run("removal refused: nothing would replace the copies", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, _ := lcEnv(t, false)
		var n noted
		e.srv.SetRemovalNoter(n.note)
		e.srv.scaling = scale.NewStore(e.srv.db)
		if err := e.srv.Remediate(ctx, scaledApp(), "web", selfheal.RungRecreate, selfheal.Target{Remove: []string{copyB}}); !errors.Is(err, selfheal.ErrNoReplacement) {
			t.Fatalf("want ErrNoReplacement, got %v", err)
		}
		if got := n.list(); len(got) != 0 || len(calls()) != 0 {
			t.Fatalf("told %v, calls %v: nothing ran", got, calls())
		}
	})
	t.Run("failed removal", func(t *testing.T) {
		calls := lcDocker(t, lcFailOn("rm -f"))
		e, _ := lcEnv(t, false)
		var n noted
		e.srv.SetRemovalNoter(n.note)
		e.srv.scaling = scale.NewStore(e.srv.db)
		if err := e.srv.scaling.SavePolicy(ctx, scale.Key{App: "shop", Service: "web"}, enabledTestPolicy()); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.Remediate(ctx, scaledApp(), "web", selfheal.RungRecreate, selfheal.Target{Remove: []string{copyB}}); err == nil {
			t.Fatal("a failed docker rm reported success")
		}
		if got := n.list(); !slices.Equal(got, []string{"shop/web"}) || len(calls()) != 1 {
			t.Fatalf("told %v after calls %v, want shop/web once", got, calls())
		}
	})
	t.Run("replacement of a fixed count", func(t *testing.T) {
		calls := lcDocker(t, "")
		e, wd := fixedEnv(t)
		var n noted
		e.srv.SetRemovalNoter(n.note)
		app := monitor.App{Project: "shop", WorkingDir: wd, ConfigFiles: []string{lcComposeFile(wd)}, Services: []monitor.ServiceStatus{
			{Service: "api", ContainerID: lcAPI1, State: "running", Health: "healthy"},
			{Service: "api", ContainerID: lcAPI2, State: "exited", ExitCode: 1},
		}}
		if err := e.srv.Remediate(ctx, app, "api", selfheal.RungRecreate, selfheal.Target{Remove: []string{lcAPI2}, Restore: true}); err != nil {
			t.Fatal(err)
		}
		if got := n.list(); !slices.Equal(got, []string{"shop/api"}) || len(calls()) != 2 {
			t.Fatalf("told %v after calls %v, want shop/api once", got, calls())
		}
	})
	t.Run("no noter set", func(t *testing.T) {
		lcDocker(t, "")
		e, _ := lcEnv(t, false)
		var n noted
		e.srv.SetRemovalNoter(n.note)
		e.srv.SetRemovalNoter(nil)
		defer func() {
			if got := n.list(); len(got) != 0 {
				t.Errorf("an unset noter was told %v", got)
			}
		}()
		e.srv.scaling = scale.NewStore(e.srv.db)
		if err := e.srv.scaling.SavePolicy(ctx, scale.Key{App: "shop", Service: "web"}, enabledTestPolicy()); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.Remediate(ctx, scaledApp(), "web", selfheal.RungRecreate, selfheal.Target{Remove: []string{copyB}}); err != nil {
			t.Fatal(err)
		}
	})
}
