package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/session"
)

// postScaling runs one dashboard scaling save for shop/web.
func postScaling(t *testing.T, e *testEnv, form url.Values) (int, string) {
	t.Helper()
	r := httptest.NewRequest("POST", "/apps/shop/scaling", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("project", "shop")
	r = r.WithContext(withSession(context.Background(), &session.Session{Username: "operator"}))
	rec := httptest.NewRecorder()
	e.srv.handleScalingSave(rec, r)
	body, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(body)
}

// Autoscaling a service with a writable volume is refused on the dashboard like `replicas` is: the
// copies couldn't share the volume. The app's definition stays as it was. Disabling scaling, or one
// copy at most, is accepted.
func TestScalingSaveRefusesWritableVolume(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ds := definition.NewStore(e.srv.db, make([]byte, 32))
	e.srv.defStore, e.srv.scaling = ds, scale.NewStore(e.srv.db)
	e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", Image: "nginx:1.27"}}}}}
	}
	saveOpsDef(t, ds, "  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n        volumes: [{source: data, target: /data}]\n")
	before, _ := ds.List("shop")

	form := url.Values{"service": {"web"}, "enabled": {"on"}, "attest": {"on"}, "min": {"1"}, "max": {"3"},
		"per_replica_mem_mib": {"256"}, "per_replica_cpu_milli": {"500"}}
	code, body := postScaling(t, e, form)
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, `volume "/data" is writable`) {
		t.Fatalf("got %d %q, want 422 naming the writable volume", code, body)
	}
	if after, _ := ds.List("shop"); len(after) != len(before) {
		t.Fatal("a refused save wrote a definition version")
	}
	if cur, _ := ds.Current("shop"); cur == nil || len(cur.Spec.Scaling) != 0 {
		t.Fatalf("the canonical must stay without scaling, got %+v", cur)
	}
	if _, ok, _ := e.srv.scaling.PolicyFor(scale.Key{App: "shop", Service: "web"}); ok {
		t.Fatal("a refused save stored a policy")
	}

	form.Set("max", "1")
	if code, body := postScaling(t, e, form); code != http.StatusSeeOther {
		t.Fatalf("one copy at most must be accepted, got %d %q", code, body)
	}
	form.Set("max", "3")
	form.Del("enabled")
	if code, body := postScaling(t, e, form); code != http.StatusSeeOther {
		t.Fatalf("a disabled entry must be accepted, got %d %q", code, body)
	}
}
