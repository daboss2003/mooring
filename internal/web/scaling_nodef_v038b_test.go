package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provision"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/scale"
)

// noDefScalingServer is a test server where shop/web runs nginx and shop has no stored definition.
func noDefScalingServer(t *testing.T) *testEnv {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.defStore, e.srv.scaling = definition.NewStore(e.srv.db, make([]byte, 32)), scale.NewStore(e.srv.db)
	e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", Image: "nginx:1.27"}}}}}
	}
	return e
}

func scalingForm(max string, enabled bool) url.Values {
	f := url.Values{"service": {"web"}, "attest": {"on"}, "min": {"1"}, "max": {max},
		"per_replica_mem_mib": {"256"}, "per_replica_cpu_milli": {"500"}}
	if enabled {
		f.Set("enabled", "on")
	}
	return f
}

func policyStored(t *testing.T, e *testEnv) (scale.PolicyRow, bool) {
	t.Helper()
	pr, ok, err := e.srv.scaling.PolicyFor(scale.Key{App: "shop", Service: "web"})
	if err != nil {
		t.Fatal(err)
	}
	return pr, ok
}

// Item 5: an app with neither a stored mooring.yaml nor a provisioned spec gives the copies check nothing
// to read: a policy that could run more than one copy is refused. One that can't (disabled, or one copy at
// most) is saved: it adds no copy, and the check passes it without reading the service either.
func TestScalingSaveWithoutDefinitionRefusesCopies(t *testing.T) {
	e := noDefScalingServer(t)
	const want = `scaling policy rejected: app "shop" has no stored mooring.yaml yet — deploy it once, then set scaling` + "\n"
	for _, f := range []url.Values{scalingForm("3", true), func() url.Values { f := scalingForm("0", true); f.Set("min", "2"); return f }()} {
		if code, body := postScaling(t, e, f); code != http.StatusUnprocessableEntity || body != want {
			t.Fatalf("got %d %q, want 422 %q", code, body, want)
		}
		if _, ok := policyStored(t, e); ok {
			t.Fatal("a refused save stored a policy")
		}
	}
	if code, body := postScaling(t, e, scalingForm("1", true)); code != http.StatusSeeOther {
		t.Fatalf("one copy at most: %d %q", code, body)
	}
	if code, body := postScaling(t, e, scalingForm("3", false)); code != http.StatusSeeOther {
		t.Fatalf("disabled: %d %q", code, body)
	}
	if pr, ok := policyStored(t, e); !ok || pr.Enabled {
		t.Fatalf("the disabled policy must be stored, got %+v %v", pr, ok)
	}
}

// A stored definition that can't be read (a key change, an edited row) is refused the same way, naming why.
func TestScalingSaveUnreadableDefinitionRefusesCopies(t *testing.T) {
	e := noDefScalingServer(t)
	saveOpsDef(t, definition.NewStore(e.srv.db, []byte(strings.Repeat("k", 32))), "  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n")
	const want = `scaling policy rejected: app "shop"'s stored mooring.yaml can't be read — deploy it again, then set scaling` + "\n"
	if code, body := postScaling(t, e, scalingForm("3", true)); code != http.StatusUnprocessableEntity || body != want {
		t.Fatalf("got %d %q, want 422 %q", code, body, want)
	}
	if _, ok := policyStored(t, e); ok {
		t.Fatal("a refused save stored a policy")
	}
	if code, body := postScaling(t, e, scalingForm("3", false)); code != http.StatusSeeOther {
		t.Fatalf("disabled: %d %q", code, body)
	}
}

// A legacy provisioned app (no mooring.yaml, scalable today) is checked against its stored spec, as
// CheckScalingCopies checks a definition: a writable volume, a published port or a stateful image is
// refused with the same words; a service whose copies can share everything is saved.
func TestScalingSaveProvisionedAppChecksSpec(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		svc  provision.Service
		want string // "" = accepted
	}{
		{"writable volume", provision.Service{Name: "web", Image: "nginx:1.27", Volumes: []provision.Volume{{Source: "data", Target: "/data"}}},
			`scaling policy rejected: service "web" scaling max 3: volume "/data" is writable — copies can't share it (mount it read_only or run one copy)`},
		{"published port", provision.Service{Name: "web", Image: "nginx:1.27", Ports: []provision.Port{{Internal: 8080, Publish: true}}},
			`scaling policy rejected: service "web" scaling max 3: port 8080 is published on the host — copies would collide (route it through the edge or run one copy)`},
		{"stateful image", provision.Service{Name: "web", Image: "postgres:16"},
			`scaling policy rejected: service "web" scaling max 3: "postgres:16" is a stateful image (database, broker or store) — run one copy`},
		{"service not in the spec", provision.Service{Name: "other", Image: "nginx:1.27"},
			`scaling policy rejected: service "web" is not in app "shop"'s stored spec`},
		{"shareable", provision.Service{Name: "web", Image: "nginx:1.27", Volumes: []provision.Volume{{Source: "conf", Target: "/conf", ReadOnly: true}}, Ports: []provision.Port{{Internal: 8080}}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := noDefScalingServer(t)
			spec, err := json.Marshal(provision.Spec{Slug: "shop", Services: []provision.Service{tc.svc}})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.srv.provStore.Save(ctx, provstore.App{Slug: "shop", Source: "generated", SpecJSON: string(spec)}); err != nil {
				t.Fatal(err)
			}
			code, body := postScaling(t, e, scalingForm("3", true))
			if tc.want == "" {
				if code != http.StatusSeeOther {
					t.Fatalf("got %d %q, want it saved", code, body)
				}
				if pr, ok := policyStored(t, e); !ok || !pr.Enabled || pr.Max != 3 {
					t.Fatalf("policy = %+v %v", pr, ok)
				}
				return
			}
			if code != http.StatusUnprocessableEntity || body != tc.want+"\n" {
				t.Fatalf("got %d %q, want 422 %q", code, body, tc.want)
			}
			if _, ok := policyStored(t, e); ok {
				t.Fatal("a refused save stored a policy")
			}
		})
	}
	// A spec that can't be read is refused.
	e := noDefScalingServer(t)
	if err := e.srv.provStore.Save(ctx, provstore.App{Slug: "shop", Source: "generated", SpecJSON: "{not json"}); err != nil {
		t.Fatal(err)
	}
	const want = `scaling policy rejected: app "shop"'s stored spec can't be read` + "\n"
	if code, body := postScaling(t, e, scalingForm("3", true)); code != http.StatusUnprocessableEntity || body != want {
		t.Fatalf("unreadable spec: got %d %q, want 422 %q", code, body, want)
	}
}
