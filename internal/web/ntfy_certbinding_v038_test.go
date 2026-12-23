package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/session"
)

// The Mooring-hosted ntfy stores its route without applyRoutes, so it runs the cert-binding owner
// check itself: a hostname another app has a cert binding for is refused, in any case.
func TestManagedNtfyRefusesAnotherAppsCertBinding(t *testing.T) {
	// Intentional: no docker on PATH (see TestManagedNtfyRefusesDashboardHostname).
	t.Setenv("PATH", t.TempDir())
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	if e.srv.cfgStore == nil {
		t.Fatal("test server has no cert store")
	}
	if err := e.srv.cfgStore.SaveCertBinding(context.Background(), "iot", cfgstore.CertBinding{
		BindingName: "broker", Hostname: "mqtt.example.com", SyncDirRel: "certs/broker", Required: true,
	}); err != nil {
		t.Fatal(err)
	}
	existing := []byte(`{"url":"http://127.0.0.1:2586","topic":"alerts","token":"test-token"}`)
	if err := e.srv.alertStore.SaveChannel(context.Background(), "Existing ntfy", "ntfy_managed", existing); err != nil {
		t.Fatal(err)
	}
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(admin.Close)
	e.srv.edgeRecon = edge.NewReconciler(e.srv.edgeRoutes, edge.NewAdmin(admin.Listener.Addr().String()), edge.BaseConfig{
		AdminListen: "127.0.0.1:2019", ACMEEmail: "ops@example.com", ACMECA: "https://acme.example/directory",
	}, quietWebLog())

	provision := func(host string) string {
		form := url.Values{"ntfy_hostname": {host}, "ntfy_topic": {"alerts"}}
		r := httptest.NewRequest("POST", "/alerts/channels", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r = r.WithContext(withSession(context.Background(), &session.Session{Username: "operator"}))
		rec := httptest.NewRecorder()
		e.srv.provisionManagedNtfy(rec, r, "Mooring ntfy")
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: status %d", host, rec.Code)
		}
		u, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return u.Query().Get("err")
	}
	if msg := provision("MQTT.example.com"); !strings.Contains(msg, `is a cert binding of app "iot"`) {
		t.Fatalf("ntfy on another app's cert binding: err=%q", msg)
	}
	// Another hostname gets past the check, to the one-instance refusal.
	if msg := provision("ntfy.example.com"); !strings.Contains(msg, "A Mooring-hosted ntfy is already configured") {
		t.Fatalf("ntfy on another hostname: err=%q", msg)
	}
	if got := storedHosts(t, e.srv); len(got) != 0 {
		t.Fatalf("no ntfy route may be stored: %v", got)
	}
}
