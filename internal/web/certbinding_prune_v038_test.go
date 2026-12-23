package web

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/store"
)

// recordCertHosts gives e a real edge reconciler (a fake Caddy admin) whose cert-only hostnames come
// from the cert store, and returns the hostnames the latest reconcile was given.
func recordCertHosts(t *testing.T, e *testEnv) func() []string {
	t.Helper()
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(admin.Close)
	rec := edge.NewReconciler(e.srv.edgeRoutes, edge.NewAdmin(admin.Listener.Addr().String()), edge.BaseConfig{
		AdminListen: "127.0.0.1:2019", ACMEEmail: "ops@example.com", ACMECA: "https://acme.example/directory",
	}, quietWebLog())
	var mu sync.Mutex
	var last []string
	rec.SetCertHosts(func() []edge.CertHost {
		var hosts []string
		var out []edge.CertHost
		for _, h := range e.srv.cfgStore.AllCertHosts() {
			hosts = append(hosts, h.Hostname)
			out = append(out, edge.CertHost{Hostname: h.Hostname, CA: h.CA, AppID: h.Project})
		}
		mu.Lock()
		last = hosts
		mu.Unlock()
		return out
	})
	e.srv.edgeRecon = rec
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
}

func sortedHosts(t *testing.T, e *testEnv, project string) []string {
	t.Helper()
	got := storedCertHosts(t, e, project)
	slices.Sort(got)
	return got
}

// A cert binding dropped from mooring.yaml is removed from the cert store by the next deploy's
// registration, before the edge is reconciled (so the edge stops issuing it), also when no binding is
// left; another app can then bind that hostname.
func TestRegisterCertBindingsPrunesDroppedBinding(t *testing.T) {
	e := certOwnersServer(t)
	lastReconcile := recordCertHosts(t, e)
	ctx := context.Background()
	reg := func(project string, hosts ...string) error {
		return e.srv.registerCertBindings(ctx, project, certBindingDef(t, hosts...), func(string) {})
	}
	if err := reg("shop", "own.example.com", "api.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := reg("cafe", "api.example.com"); err == nil || !strings.Contains(err.Error(), `is used by app "shop"`) {
		t.Fatalf("while shop binds it, another app is refused: %v", err)
	}

	if err := reg("shop", "own.example.com"); err != nil {
		t.Fatal(err)
	}
	if got := sortedHosts(t, e, "shop"); !reflect.DeepEqual(got, []string{"own.example.com"}) {
		t.Fatalf("shop's cert bindings = %v, want only own.example.com", got)
	}
	if got := lastReconcile(); !reflect.DeepEqual(got, []string{"mqtt.example.com", "own.example.com"}) {
		t.Fatalf("the edge was last reconciled with %v: the dropped binding must be gone before it", got)
	}

	if err := reg("shop"); err != nil {
		t.Fatal(err)
	}
	if got := storedCertHosts(t, e, "shop"); len(got) != 0 {
		t.Fatalf("shop's cert bindings = %v, want none", got)
	}
	if got := lastReconcile(); !reflect.DeepEqual(got, []string{"mqtt.example.com"}) {
		t.Fatalf("the edge must be reconciled when the last binding is dropped, last saw %v", got)
	}

	if err := reg("cafe", "api.example.com"); err != nil {
		t.Fatalf("once shop dropped it, another app may bind it: %v", err)
	}
	if got := storedCertHosts(t, e, "cafe"); !reflect.DeepEqual(got, []string{"api.example.com"}) {
		t.Fatalf("cafe's cert bindings = %v", got)
	}
}

// Only rows a mooring.yaml registration made are pruned (its binding name and Mooring's cert folder
// for the same service and hostname): bindings saved through the legacy form stay.
func TestRegisterCertBindingsKeepsLegacyRows(t *testing.T) {
	e := certOwnersServer(t)
	ctx := context.Background()
	for _, cb := range []cfgstore.CertBinding{
		{BindingName: "web_cert", Hostname: "legacy.example.com", SyncDirRel: "certs", Required: true},
		// A name like a mooring.yaml one, in a folder of its own.
		{BindingName: certBindingKey("web", "legacy2.example.com"), Hostname: "legacy2.example.com", SyncDirRel: "certs/legacy2"},
		// Mooring's folder, a name of its own.
		{BindingName: "mine", Hostname: "legacy3.example.com", SyncDirRel: definition.ManagedCertDir("web", "legacy3.example.com")},
		// Dropped from mooring.yaml: the binding, and a whole service.
		{BindingName: certBindingKey("web", "old.example.com"), Hostname: "old.example.com", SyncDirRel: definition.ManagedCertDir("web", "old.example.com"), Required: true},
		{BindingName: certBindingKey("worker", "old2.example.com"), Hostname: "old2.example.com", SyncDirRel: definition.ManagedCertDir("worker", "old2.example.com"), Required: true},
	} {
		if err := e.srv.cfgStore.SaveCertBinding(ctx, "shop", cb); err != nil {
			t.Fatal(err)
		}
	}
	var lines []string
	if err := e.srv.registerCertBindings(ctx, "shop", certBindingDef(t, "own.example.com"), func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"legacy.example.com", "legacy2.example.com", "legacy3.example.com", "own.example.com"}
	if got := sortedHosts(t, e, "shop"); !reflect.DeepEqual(got, want) {
		t.Fatalf("shop's cert bindings = %v, want %v", got, want)
	}
	if got := sortedHosts(t, e, "blog"); !reflect.DeepEqual(got, []string{"mqtt.example.com"}) {
		t.Fatalf("another app's bindings must stay: %v", got)
	}
	wantLines := []string{
		"removed the cert binding for old.example.com (no longer in mooring.yaml)",
		"removed the cert binding for old2.example.com (no longer in mooring.yaml)",
	}
	if !reflect.DeepEqual(lines, wantLines) {
		t.Fatalf("deploy lines = %q, want %q", lines, wantLines)
	}
}

// End to end: a git deploy whose mooring.yaml no longer names a cert binding removes it; a binding
// saved through the legacy form stays; another app can then bind the dropped hostname.
func TestDeployPrunesDroppedCertBinding(t *testing.T) {
	e := certOwnersServer(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "own.example.com", "api.example.com")
	ctx := context.Background()
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "shop", cfgstore.CertBinding{BindingName: "web_cert", Hostname: "legacy.example.com", SyncDirRel: "certs", Required: true}); err != nil {
		t.Fatal(err)
	}
	deploy := func(bindings string) {
		t.Helper()
		if err := os.RemoveAll(e.srv.gitObjectDir("shop")); err != nil {
			t.Fatal(err)
		}
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML+"        cert_bindings: ["+bindings+"]\n")
		cfg := configureRepo(t, e, "shop", sha)
		_, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(string) {})
		if err == nil || strings.Contains(err.Error(), "cert_binding") {
			t.Fatalf("want the deploy to get past the cert bindings (the disabled write plane fails later), got %v", err)
		}
	}
	deploy("{hostname: own.example.com, mount: /etc/certs/own}, {hostname: api.example.com, mount: /etc/certs/api}")
	if got := sortedHosts(t, e, "shop"); !reflect.DeepEqual(got, []string{"api.example.com", "legacy.example.com", "own.example.com"}) {
		t.Fatalf("after the first deploy: %v", got)
	}
	deploy("{hostname: own.example.com, mount: /etc/certs/own}")
	if got := sortedHosts(t, e, "shop"); !reflect.DeepEqual(got, []string{"legacy.example.com", "own.example.com"}) {
		t.Fatalf("after the second deploy: %v, want api.example.com gone and the legacy binding kept", got)
	}
	if err := e.srv.certBindingConflict(ctx, "cafe", "api.example.com"); err != nil {
		t.Fatalf("another app may bind the dropped hostname: %v", err)
	}
}

// writeCertCopy is what an earlier deploy copied for service's binding on host: tls.crt and tls.key
// ("OLD"), and a file of the app's own next to them.
func writeCertCopy(t *testing.T, rd, service, host string) string {
	t.Helper()
	dir := filepath.Join(rd, filepath.FromSlash(definition.ManagedCertDir(service, host)))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"tls.crt": "OLD crt", "tls.key": "OLD key", "notes.txt": "keep"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fileText(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

func gone(path string) bool {
	_, err := os.Lstat(path)
	return os.IsNotExist(err)
}

// A refused binding loses the certificate and key an earlier deploy copied (only those two files);
// the other bindings' files are untouched, and the sync fails as before.
func TestSyncCertBindingsRemovesRefusedCopy(t *testing.T) {
	for _, tc := range certRefusals {
		t.Run(tc.host, func(t *testing.T) {
			e := certOwnersServer(t)
			e.srv.caddyCertRoot = fakeCaddyLeaves(t, "own.example.com", tc.host)
			rd := t.TempDir()
			refused := writeCertCopy(t, rd, "web", tc.host)
			own := writeCertCopy(t, rd, "web", "own.example.com")
			err := e.srv.syncCertBindings(rd, certBindingDef(t, "own.example.com", tc.host))
			if err == nil || err.Error() != tc.want {
				t.Fatalf("syncCertBindings = %v, want %q", err, tc.want)
			}
			if !gone(filepath.Join(refused, "tls.key")) || !gone(filepath.Join(refused, "tls.crt")) {
				t.Fatal("the refused binding's copied certificate and key must be removed")
			}
			if got := fileText(filepath.Join(refused, "notes.txt")); got != "keep" {
				t.Fatalf("only tls.crt and tls.key may be removed: notes.txt = %q", got)
			}
			for name, want := range map[string]string{"tls.crt": "OLD crt", "tls.key": "OLD key", "notes.txt": "keep"} {
				if got := fileText(filepath.Join(own, name)); got != want {
					t.Errorf("the other binding's %s = %q, want it untouched", name, got)
				}
			}
		})
	}
	t.Run("every refused binding", func(t *testing.T) {
		e := certOwnersServer(t)
		hosts := []string{"own.example.com"}
		for _, tc := range certRefusals {
			hosts = append(hosts, tc.host)
		}
		e.srv.caddyCertRoot = fakeCaddyLeaves(t, hosts...)
		rd := t.TempDir()
		for _, h := range hosts {
			writeCertCopy(t, rd, "web", h)
		}
		if err := e.srv.syncCertBindings(rd, certBindingDef(t, hosts...)); err == nil || err.Error() != certRefusals[0].want {
			t.Fatalf("syncCertBindings = %v, want the first refusal %q", err, certRefusals[0].want)
		}
		for _, tc := range certRefusals {
			if key := filepath.Join(rd, filepath.FromSlash(definition.ManagedCertDir("web", tc.host)), "tls.key"); !gone(key) {
				t.Errorf("%s: the copied key must be removed", tc.host)
			}
		}
	})
}

// The removal never follows a link: neither a link in place of the binding's folder nor one in place
// of the key reaches the file it points at. The sync still fails with the refusal and says the copy
// could not be removed.
func TestSyncCertBindingsRemovalNeverFollowsLinks(t *testing.T) {
	const want = `cert_binding "mqtt.example.com"` + otherAppsMsg
	outside := t.TempDir()
	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.WriteFile(filepath.Join(outside, name), []byte("OUTSIDE"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(t *testing.T, rd string) {
		t.Helper()
		e := certOwnersServer(t)
		e.srv.caddyCertRoot = fakeCaddyLeaves(t, "mqtt.example.com")
		err := e.srv.syncCertBindings(rd, certBindingDef(t, "mqtt.example.com"))
		if err == nil || !strings.HasPrefix(err.Error(), want) || !strings.Contains(err.Error(), "could not be removed") {
			t.Fatalf("syncCertBindings = %v, want the refusal and that the copy could not be removed", err)
		}
		for _, name := range []string{"tls.crt", "tls.key"} {
			if got := fileText(filepath.Join(outside, name)); got != "OUTSIDE" {
				t.Fatalf("a file outside the app directory was touched: %s = %q", name, got)
			}
		}
	}
	t.Run("folder", func(t *testing.T) {
		rd := t.TempDir()
		parent := filepath.Join(rd, ".mooring", "certs", "web")
		if err := os.MkdirAll(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(parent, "mqtt.example.com")); err != nil {
			t.Fatal(err)
		}
		check(t, rd)
	})
	t.Run("key", func(t *testing.T) {
		rd := t.TempDir()
		dir := writeCertCopy(t, rd, "web", "mqtt.example.com")
		if err := os.Remove(filepath.Join(dir, "tls.key")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "tls.key"), filepath.Join(dir, "tls.key")); err != nil {
			t.Fatal(err)
		}
		check(t, rd)
		if !gone(filepath.Join(dir, "tls.crt")) {
			t.Fatal("the regular tls.crt next to the link must still be removed")
		}
	})
}

// A check that could not be made (the route store can't be read) fails closed without removing
// anything: only a refusal removes the copy.
func TestSyncCertBindingsKeepsCopyWhenTheCheckFails(t *testing.T) {
	e := certOwnersServer(t)
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "mqtt.example.com")
	db, err := store.Open(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	e.srv.edgeRoutes = edge.NewRouteStore(db)
	rd := t.TempDir()
	dir := writeCertCopy(t, rd, "web", "mqtt.example.com")
	err = e.srv.syncCertBindings(rd, certBindingDef(t, "mqtt.example.com"))
	if err == nil || !strings.Contains(err.Error(), "could not check the edge routes") {
		t.Fatalf("syncCertBindings = %v, want the failed check", err)
	}
	if got := fileText(filepath.Join(dir, "tls.key")); got != "OLD key" {
		t.Fatalf("a failed check must not remove the copy: tls.key = %q", got)
	}
}

// certCopyRows lists the cert_binding_not_copied rows as "<transition> <level> <target> <key>: <summary>".
func certCopyRows(t *testing.T, s *Server) []string {
	t.Helper()
	rows, err := s.db.Query(`SELECT transition, level, target, dedupe_key, summary FROM alert_outbox WHERE kind='cert_binding_not_copied' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var transition, level, target, key, summary string
		if err := rows.Scan(&transition, &level, &target, &key, &summary); err != nil {
			t.Fatal(err)
		}
		out = append(out, transition+" "+level+" "+target+" "+key+": "+summary)
	}
	return out
}

const renewYAML = `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      broker:
        image: emqx/emqx:5.8.3
        cert_bindings: [{hostname: mqtt.example.com, mount: /etc/certs}]
      resolver:
        image: coredns/coredns:1.11.1
        cert_bindings: [{hostname: dns.example.com, mount: /etc/certs}]
`

const relayService = `      relay:
        image: nginx:1.27
        cert_bindings: [{hostname: relay.example.com, mount: /etc/certs}]
`

// A renewal copies every binding it can: one refused binding (another app binds its hostname) loses its
// copy and one whose certificate isn't there keeps its copy, each with a warning in the log and an alert
// raised once (critical for the removed copy), and neither service is recreated; the other service gets
// its renewed certificate and is recreated. The alerts resolve once the binding is copied again or is
// gone from mooring.yaml.
func TestCertRenewCopiesTheOtherBindingsAndAlerts(t *testing.T) {
	calls := lcDocker(t, "")
	e, _ := lcEnv(t, false)
	ctx := context.Background()
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if err := e.srv.cfgStore.SaveCertBinding(ctx, "blog", cfgstore.CertBinding{BindingName: "emqx-mqtt", Hostname: "mqtt.example.com", SyncDirRel: ".mooring/certs/emqx/mqtt.example.com", Required: true}); err != nil {
		t.Fatal(err)
	}
	// The definition and copies of a deploy made before the check existed.
	save := func(yaml string) *definition.Definition {
		t.Helper()
		def, err := definition.Parse([]byte(yaml))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.defStore.SaveCanonical(ctx, def, "deploy", ""); err != nil {
			t.Fatal(err)
		}
		return def
	}
	def := save(renewYAML + relayService)
	seedBindingRows(t, e, "shop", def) // as that deploy left them
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), renewYAML+relayService)
	configureRepo(t, e, "shop", sha)
	e.srv.gitStore.SetDeployed(ctx, "shop", sha)
	rd := e.srv.appRunDir("shop")
	broker := writeCertCopy(t, rd, "broker", "mqtt.example.com")
	resolver := writeCertCopy(t, rd, "resolver", "dns.example.com")
	relay := writeCertCopy(t, rd, "relay", "relay.example.com")
	before := e.srv.managedDigests(rd, def)
	if err := e.srv.writeDigestState(rd, before); err != nil {
		t.Fatal(err)
	}
	// The edge holds renewed leaves for mqtt and dns; relay's is not there.
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "mqtt.example.com", "dns.example.com")
	lcCertSnapshots(e, calls, rd)

	e.srv.certRenewTick(ctx)
	if got, want := calls(), []string{lcCompose(rd, "up -d --no-build --force-recreate -- resolver")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("docker calls = %q, want only the resolver recreated", got)
	}
	if got := fileText(filepath.Join(resolver, "tls.key")); got != "PEM.key" {
		t.Fatalf("the resolver's renewed key must be copied, got %q", got)
	}
	if !gone(filepath.Join(broker, "tls.key")) || !gone(filepath.Join(broker, "tls.crt")) {
		t.Fatal("the refused binding's copy must be removed")
	}
	if got := fileText(filepath.Join(relay, "tls.key")); got != "OLD key" {
		t.Fatalf("a binding whose certificate isn't there keeps its copy, got %q", got)
	}
	digests := readDigestState(rd)
	if digests["broker"] != before["broker"] || digests["relay"] != before["relay"] || digests["resolver"] == before["resolver"] {
		t.Fatalf("digests = %v (before %v): broker and relay must keep theirs, the resolver's must be recorded", digests, before)
	}
	for _, want := range []string{
		`level=WARN msg="cert-renew: a cert binding was not copied" app=shop service=broker hostname=mqtt.example.com`,
		`level=WARN msg="cert-renew: a cert binding was not copied" app=shop service=relay hostname=relay.example.com`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}
	brokerFiring := "firing " + alert.LevelCritical + " shop cert-copy:shop/broker/mqtt.example.com: app shop, service broker: cert_binding \"mqtt.example.com\"" + otherAppsMsg +
		". Mooring removed the certificate and key it had copied into the app; fix the cert binding in mooring.yaml and deploy."
	relayFiring := "firing " + alert.LevelWarning + " shop cert-copy:shop/relay/relay.example.com: app shop, service relay: the certificate for relay.example.com could not be copied into the app: " +
		`service "relay": the edge has not issued the TLS cert for relay.example.com yet — re-deploy once it is issued` +
		". The service keeps the copy it has; Mooring tries again every hour."
	if got, want := certCopyRows(t, e.srv), []string{brokerFiring, relayFiring}; !reflect.DeepEqual(got, want) {
		t.Fatalf("alerts =\n%q\nwant\n%q", got, want)
	}

	// Once while it lasts: the next tick (the first alerts delivered) raises nothing and recreates nothing.
	markSent(t, e.srv)
	e.srv.certRenewTick(ctx)
	if got := certCopyRows(t, e.srv); len(got) != 2 {
		t.Fatalf("a lasting problem must not be alerted again: %q", got)
	}
	if got := calls(); len(got) != 1 {
		t.Fatalf("nothing changed, nothing to recreate: %q", got)
	}

	// blog drops its binding, and relay is gone from mooring.yaml: the broker's certificate is copied and
	// the broker recreated; both alerts resolve.
	if err := e.srv.cfgStore.DeleteCertBinding(ctx, "blog", "emqx-mqtt"); err != nil {
		t.Fatal(err)
	}
	save(renewYAML)
	e.srv.certRenewTick(ctx)
	if got := calls(); len(got) != 2 || got[1] != lcCompose(rd, "up -d --no-build --force-recreate -- broker") {
		t.Fatalf("docker calls = %q, want the broker recreated", got)
	}
	if got := fileText(filepath.Join(broker, "tls.key")); got != "PEM.key" {
		t.Fatalf("the broker's key must be copied again, got %q", got)
	}
	rows := certCopyRows(t, e.srv)
	want := []string{
		"resolved " + alert.LevelCritical + " shop cert-copy:shop/broker/mqtt.example.com: the certificate for mqtt.example.com is copied into app shop (service broker) again",
		"resolved " + alert.LevelWarning + " shop cert-copy:shop/relay/relay.example.com: relay.example.com is no longer a cert binding of app shop (service relay)",
	}
	if len(rows) != 4 || !reflect.DeepEqual(rows[2:], want) {
		t.Fatalf("alerts =\n%q\nwant the two resolutions\n%q", rows, want)
	}
}

// A refused binding whose copy could not be removed doesn't claim it was: the error names what was
// left. An alert of an app whose definition could not be read stays open; once the app has no such
// binding, it resolves at the level it was raised at.
func TestCertCopyAlertTexts(t *testing.T) {
	ctx := context.Background()
	s := notServedServer(t, nil)
	key := certCopyKey("shop", "broker", "mqtt.example.com")
	refusal := fmt.Errorf("%w; the copy already in the app directory could not be removed: tls.key is a link",
		&certBindingRefusal{`cert_binding "mqtt.example.com"` + otherAppsMsg})
	tick := newCertCopyTick()
	tick.failing[key] = certCopyFailure{App: "shop", certCopyProblem: certCopyProblem{Service: "broker", Host: "mqtt.example.com", Refused: true, Err: refusal}}
	s.alertCertCopies(ctx, tick)
	firing := "firing " + alert.LevelCritical + " shop " + key + ": app shop, service broker: " + refusal.Error() + ". Fix the cert binding in mooring.yaml and deploy."
	if got := certCopyRows(t, s); !reflect.DeepEqual(got, []string{firing}) {
		t.Fatalf("alerts = %q, want %q", got, firing)
	}
	unsure := newCertCopyTick()
	unsure.unsure["shop"] = true
	s.alertCertCopies(ctx, unsure)
	if got := certCopyRows(t, s); len(got) != 1 {
		t.Fatalf("an app whose definition could not be read keeps its alert open: %q", got)
	}
	s.alertCertCopies(ctx, newCertCopyTick())
	resolved := "resolved " + alert.LevelCritical + " shop " + key + ": mqtt.example.com is no longer a cert binding of app shop (service broker)"
	if got := certCopyRows(t, s); len(got) != 2 || got[1] != resolved {
		t.Fatalf("alerts = %q, want the resolution %q", got, resolved)
	}
}
