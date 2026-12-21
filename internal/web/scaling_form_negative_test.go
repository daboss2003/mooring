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
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/session"
)

// The scaling form's min= is only the browser's. A request with a negative reservation gets the refusal
// mooring.yaml gets, and nothing is written: before, it became the app's current definition and every
// later dashboard edit of the app failed.
func TestScalingSaveRefusesNegativeReservations(t *testing.T) {
	for _, key := range []string{"per_replica_mem_mib", "per_replica_cpu_milli"} {
		for _, enabled := range []bool{false, true} {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			ds := definition.NewStore(e.srv.db, make([]byte, 32))
			e.srv.defStore, e.srv.scaling = ds, scale.NewStore(e.srv.db)
			saveOpsDef(t, ds, "  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n")
			before, _ := ds.List("shop")

			form := url.Values{"service": {"web"}, "min": {"1"}, "max": {"3"}, "per_replica_mem_mib": {"256"}, "per_replica_cpu_milli": {"500"}, "attest": {"on"}}
			form.Set(key, "-5")
			if enabled {
				form.Set("enabled", "on")
			}
			r := httptest.NewRequest("POST", "/apps/shop/scaling", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetPathValue("project", "shop")
			r = r.WithContext(withSession(context.Background(), &session.Session{Username: "operator"}))
			rec := httptest.NewRecorder()
			e.srv.handleScalingSave(rec, r)
			body, _ := io.ReadAll(rec.Result().Body)

			want := `scaling "web": ` + key + ` must be >= 0`
			if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(string(body), want) {
				t.Errorf("%s enabled=%v: got %d %q, want 422 with %q", key, enabled, rec.Code, body, want)
			}
			if after, _ := ds.List("shop"); len(after) != len(before) {
				t.Errorf("%s enabled=%v: a refused save wrote a definition version", key, enabled)
			}
		}
	}
}
