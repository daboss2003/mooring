package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/session"
)

// copyOf is a file of service's copy for host in the run dir rd.
func copyOf(rd, service, host, file string) string {
	return filepath.Join(rd, filepath.FromSlash(definition.ManagedCertDir(service, host)), file)
}

// blogCopyEnv is app blog deployed with blogBindingsYAML: its rows, the copies a deploy made in its run dir
// (writeCertCopy: tls.crt, tls.key and a notes.txt of the app's own), and its stored definition. It returns
// the run dir.
func blogCopyEnv(t *testing.T) (*testEnv, string) {
	t.Helper()
	e := redirectEnv(t)
	ctx := context.Background()
	d := parseDef(t, blogBindingsYAML)
	if err := e.srv.registerCertBindings(ctx, "blog", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	rd := e.srv.appRunDir("blog")
	for _, b := range [][2]string{{"web", "mqtt.example.com"}, {"web", "keep.example.com"}, {"api", "mqtt.example.com"}} {
		writeCertCopy(t, rd, b[0], b[1])
	}
	if err := e.srv.applyDefinition(ctx, "blog", d, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	return e, rd
}

// Item 1: a dashboard delete of a cert binding removes the certificate and key copied for it, with its row
// (only those two files, only that service's). While another service of the app still binds the hostname,
// its copy and row stay and other apps' routes on it are still refused; once that one is deleted too, they
// are accepted.
func TestDashboardCertBindingDeleteRemovesKeyCopy(t *testing.T) {
	e, rd := blogCopyEnv(t)
	ctx := context.Background()
	shopRoute := func() error {
		return e.srv.applyRoutes(ctx, "shop", routeDef(definition.Route{Hostname: "mqtt.example.com", Service: "web", Port: 8080}))
	}
	if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}}); code != http.StatusSeeOther {
		t.Fatalf("delete: %d %q", code, body)
	}
	for _, f := range []string{"tls.crt", "tls.key"} {
		if !gone(copyOf(rd, "web", "mqtt.example.com", f)) {
			t.Errorf("web's %s for mqtt.example.com must be removed", f)
		}
		if gone(copyOf(rd, "api", "mqtt.example.com", f)) || gone(copyOf(rd, "web", "keep.example.com", f)) {
			t.Errorf("the other bindings' %s must stay", f)
		}
	}
	if got := fileText(copyOf(rd, "web", "mqtt.example.com", "notes.txt")); got != "keep" {
		t.Errorf("only the certificate and key go: notes.txt = %q", got)
	}
	if got, want := bindingRows(t, e, "blog"), []string{rowOf("api", "mqtt.example.com"), rowOf("web", "keep.example.com")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rows = %q, want %q", got, want)
	}
	if err := shopRoute(); err == nil {
		t.Fatal("api still binds mqtt.example.com: shop's new route on it must be refused")
	}
	if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {"api"}, "hostname": {"mqtt.example.com"}}); code != http.StatusSeeOther {
		t.Fatalf("delete api's: %d %q", code, body)
	}
	if !gone(copyOf(rd, "api", "mqtt.example.com", "tls.key")) || !gone(copyOf(rd, "api", "mqtt.example.com", "tls.crt")) {
		t.Error("api's copy must be removed with its row")
	}
	if err := shopRoute(); err != nil {
		t.Fatalf("no app holds mqtt.example.com's key any more: %v", err)
	}
}

// outsideCopy is a folder outside every run dir holding a tls.crt and tls.key.
func outsideCopy(t *testing.T) string {
	t.Helper()
	outside := t.TempDir()
	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.WriteFile(filepath.Join(outside, name), []byte("OUTSIDE"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return outside
}

func outsideUntouched(t *testing.T, outside string) {
	t.Helper()
	for _, name := range []string{"tls.crt", "tls.key"} {
		if got := fileText(filepath.Join(outside, name)); got != "OUTSIDE" {
			t.Fatalf("a file outside the app directory was touched: %s = %q", name, got)
		}
	}
}

// Abuse: the dashboard delete's removal never follows a link, in place of the key or of the binding's
// folder. The row and the definition change stand, and the answer says the copy could not be removed.
func TestDashboardCertBindingDeleteCopyRemovalNeverFollowsLinks(t *testing.T) {
	for _, where := range []string{"key", "folder"} {
		t.Run(where, func(t *testing.T) {
			e, rd := blogCopyEnv(t)
			outside := outsideCopy(t)
			dir := filepath.Dir(copyOf(rd, "web", "mqtt.example.com", "tls.key"))
			link, target := filepath.Join(dir, "tls.key"), filepath.Join(outside, "tls.key")
			if where == "folder" {
				link, target = dir, outside
				if err := os.RemoveAll(dir); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}})
			if code != http.StatusInternalServerError || body != dashboardCertCopyNotRemoved+"\n" {
				t.Fatalf("delete: %d %q", code, body)
			}
			outsideUntouched(t, outside)
			if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("the link must be left in place: %v %v", fi, err)
			}
			if got, want := bindingRows(t, e, "blog"), []string{rowOf("api", "mqtt.example.com"), rowOf("web", "keep.example.com")}; !reflect.DeepEqual(got, want) {
				t.Fatalf("rows = %q, want %q", got, want)
			}
			if cur, _ := e.srv.defStore.Current("blog"); cur == nil || serviceBindsHost(cur.Spec.Compose.Services["web"], "mqtt.example.com") {
				t.Fatal("the definition change stays saved")
			}
		})
	}
}

// Item 4: a dashboard add or delete whose request is cancelled (the browser closed) still writes the
// definition, the row and (delete) removes the copy: none of them is left half done.
func TestDashboardCertBindingWritesSurviveCancelledRequest(t *testing.T) {
	e := redirectEnv(t)
	plain := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n")
	if err := e.srv.applyDefinition(context.Background(), "blog", plain, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(withSession(context.Background(), &session.Session{Username: "operator"}))
	cancel()
	call := func(handler func(http.ResponseWriter, *http.Request, *definition.Definition, string), form url.Values) (int, string) {
		t.Helper()
		def, err := e.srv.configDef("blog")
		if err != nil || def == nil {
			t.Fatalf("configDef: %v %v", def, err)
		}
		r := httptest.NewRequest("POST", "/apps/blog/cert-bindings", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("project", "blog")
		r = r.WithContext(ctx)
		rec := httptest.NewRecorder()
		handler(rec, r, def, "blog")
		return rec.Code, rec.Body.String()
	}
	if code, body := call(e.srv.saveCanonicalCertBinding, url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}, "mount": {"/etc/certs/mqtt"}}); code != http.StatusSeeOther {
		t.Fatalf("add: %d %q", code, body)
	}
	if got, want := bindingRows(t, e, "blog"), []string{rowOf("web", "mqtt.example.com")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rows after the add = %q, want %q", got, want)
	}
	if cur, _ := e.srv.defStore.Current("blog"); cur == nil || !serviceBindsHost(cur.Spec.Compose.Services["web"], "mqtt.example.com") {
		t.Fatal("the add must be saved")
	}
	rd := e.srv.appRunDir("blog")
	writeCertCopy(t, rd, "web", "mqtt.example.com")
	if code, body := call(e.srv.deleteCanonicalCertBinding, url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}}); code != http.StatusSeeOther {
		t.Fatalf("delete: %d %q", code, body)
	}
	if got := bindingRows(t, e, "blog"); len(got) != 0 {
		t.Fatalf("rows after the delete = %q", got)
	}
	if !gone(copyOf(rd, "web", "mqtt.example.com", "tls.key")) {
		t.Fatal("the copy must be removed")
	}
	if cur, _ := e.srv.defStore.Current("blog"); cur == nil || serviceBindsHost(cur.Spec.Compose.Services["web"], "mqtt.example.com") {
		t.Fatal("the delete must be saved")
	}
}

// Item 1: a deploy that drops a cert binding from mooring.yaml removes the copy it made with its row. A row
// an older release wrote for a binding still there is renamed, and its copy stays; a row the legacy form
// saved, and its folder, are not a deploy's and are left.
func TestDeployPruneRemovesDroppedBindingsKeyCopy(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.registerCertBindings(ctx, "shop", certBindingDef(t, "mqtt.example.com", "keep.example.com"), func(string) {}); err != nil {
		t.Fatal(err)
	}
	rd := e.srv.appRunDir("shop")
	writeCertCopy(t, rd, "web", "mqtt.example.com")
	writeCertCopy(t, rd, "web", "keep.example.com")
	for _, cb := range []cfgstore.CertBinding{
		{BindingName: legacyCertBindingKey("web", "keep.example.com"), Hostname: "keep.example.com", SyncDirRel: definition.ManagedCertDir("web", "keep.example.com"), Required: true},
		{BindingName: "broker", Hostname: "legacy.example.com", SyncDirRel: "certs/broker"},
	} {
		if err := e.srv.cfgStore.SaveCertBinding(ctx, "shop", cb); err != nil {
			t.Fatal(err)
		}
	}
	legacyKey := filepath.Join(rd, "certs", "broker", "tls.key")
	if err := os.MkdirAll(filepath.Dir(legacyKey), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyKey, []byte("LEGACY"), 0o644); err != nil {
		t.Fatal(err)
	}
	var lines []string
	if err := e.srv.registerCertBindings(ctx, "shop", certBindingDef(t, "keep.example.com"), func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tls.crt", "tls.key"} {
		if !gone(copyOf(rd, "web", "mqtt.example.com", f)) {
			t.Errorf("the dropped binding's %s must be removed", f)
		}
	}
	if got := fileText(copyOf(rd, "web", "mqtt.example.com", "notes.txt")); got != "keep" {
		t.Errorf("only the certificate and key go: notes.txt = %q", got)
	}
	if got := fileText(copyOf(rd, "web", "keep.example.com", "tls.key")); got != "OLD key" {
		t.Errorf("the renamed binding's copy must stay: tls.key = %q", got)
	}
	if got := fileText(legacyKey); got != "LEGACY" {
		t.Errorf("the legacy form's folder must be left: %q", got)
	}
	if want := []string{"removed the cert binding for mqtt.example.com (no longer in mooring.yaml)"}; !reflect.DeepEqual(lines, want) {
		t.Errorf("deploy lines = %q, want %q", lines, want)
	}
	if got, want := bindingNamesOf(t, e, "shop"), []string{"broker", certBindingKey("web", "keep.example.com")}; !reflect.DeepEqual(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

// Abuse: the deploy's removal never follows a link. The deploy goes on (its new containers no longer mount
// the binding) and says the copy could not be removed.
func TestDeployPruneCopyRemovalNeverFollowsLinks(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.registerCertBindings(ctx, "shop", certBindingDef(t, "mqtt.example.com"), func(string) {}); err != nil {
		t.Fatal(err)
	}
	rd := e.srv.appRunDir("shop")
	dir := writeCertCopy(t, rd, "web", "mqtt.example.com")
	outside := outsideCopy(t)
	if err := os.Remove(filepath.Join(dir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "tls.key"), filepath.Join(dir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	var lines []string
	if err := e.srv.registerCertBindings(ctx, "shop", certBindingDef(t, "keep.example.com"), func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatalf("registerCertBindings = %v; a copy it can't remove must not fail the deploy", err)
	}
	outsideUntouched(t, outside)
	if !gone(filepath.Join(dir, "tls.crt")) {
		t.Error("the certificate must still be removed")
	}
	const warn = "warning: the cert binding for mqtt.example.com was removed, but the copy already in the app directory could not be removed: "
	if len(lines) != 2 || lines[0] != "removed the cert binding for mqtt.example.com (no longer in mooring.yaml)" || !strings.HasPrefix(lines[1], warn) {
		t.Fatalf("deploy lines = %q, want the removal and %q…", lines, warn)
	}
}

// Item 1: a deploy that drops a cert binding and then fails later (here the start: the write plane is off)
// has removed the copy already: the old containers, still running, no longer hold the key.
func TestDeployDroppingBindingRemovesCopyBeforeLaterFailure(t *testing.T) {
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	ctx := context.Background()
	slug := "shop"
	if err := e.srv.registerCertBindings(ctx, slug, certBindingDef(t, "mqtt.example.com"), func(string) {}); err != nil {
		t.Fatal(err)
	}
	dir := writeCertCopy(t, e.srv.appRunDir(slug), "web", "mqtt.example.com")
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir(slug), repoMooringYAML)
	cfg := configureRepo(t, e, slug, sha)
	_, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(string) {})
	if err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
		t.Fatalf("deploy = %v, want it to fail at the start", err)
	}
	for _, f := range []string{"tls.crt", "tls.key"} {
		if !gone(filepath.Join(dir, f)) {
			t.Errorf("the dropped binding's %s must be removed", f)
		}
	}
	if got := bindingNamesOf(t, e, slug); len(got) != 0 {
		t.Errorf("rows = %q", got)
	}
}

// shopXYAML is app shop with a cert binding on x.example.com; shopXRoute adds its own route there.
const (
	shopXYAML = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      web:\n        image: nginx:1.27\n        ports:\n          - internal: 8080\n        cert_bindings:\n          - {hostname: x.example.com, mount: /etc/certs/x}\n"
	shopXRoute = "  edge:\n    routes:\n      - {hostname: x.example.com, service: web, port: 8080}\n"
)

// Item 2: under another app's catch-all, the deploy's checks (pre-build, the row, the copy) judge "the app
// routes the name itself" from the mooring.yaml it deploys; the dashboard form and renewal from the
// routes stored. Another app's exact route on the name refuses it either way.
func TestDeployJudgesOwnRouteFromDeployedDefinition(t *testing.T) {
	e := catchAllServer(t) // blog owns *.example.com
	ctx := context.Background()
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "x.example.com")
	want := `cert_binding "x.example.com"` + catchAllMsg

	// Shop's last deploy routed x.example.com; this one drops the route and keeps the binding.
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", []edge.Route{{Hostname: "x.example.com", Upstream: "web:8080", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	bindingOnly := parseDef(t, shopXYAML)
	if err := e.srv.defCertBindingConflict(ctx, "shop", bindingOnly); errString(err) != want {
		t.Errorf("pre-build check = %v, want %q", err, want)
	}
	if err := e.srv.registerCertBindings(ctx, "shop", bindingOnly, func(string) {}); errString(err) != want {
		t.Errorf("registerCertBindings = %v, want %q", err, want)
	}
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
		t.Errorf("rows = %q", got)
	}
	rd := t.TempDir()
	dir := writeCertCopy(t, rd, "web", "x.example.com")
	if err := e.srv.syncCertBindings(rd, bindingOnly); errString(err) != want {
		t.Errorf("syncCertBindings = %v, want %q", err, want)
	}
	if !gone(filepath.Join(dir, "tls.key")) {
		t.Error("the refused copy must be removed")
	}
	// The dashboard form and renewal go by the stored routes, which hold x.example.com (the renewal of a
	// binding that has its row, as the last deploy left it).
	if err := e.srv.certBindingConflict(ctx, "shop", "x.example.com"); err != nil {
		t.Errorf("dashboard check: %v", err)
	}
	seedBindingRows(t, e, "shop", bindingOnly)
	if p := e.srv.renewCertBindings(ctx, "shop", rd, bindingOnly); len(p) != 0 {
		t.Errorf("renewCertBindings = %+v, want it copied", p)
	}
	if got := fileText(filepath.Join(dir, "tls.key")); got != "PEM.key" {
		t.Errorf("renewal copy: tls.key = %q", got)
	}

	// The other way: nothing stored yet, the deploy adds the route and the binding together.
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "shop", nil); err != nil {
		t.Fatal(err)
	}
	both := parseDef(t, shopXYAML+shopXRoute)
	if err := e.srv.defCertBindingConflict(ctx, "shop", both); err != nil {
		t.Errorf("pre-build check: %v", err)
	}
	if err := e.srv.registerCertBindings(ctx, "shop", both, func(string) {}); err != nil {
		t.Errorf("registerCertBindings: %v", err)
	}
	if got, want := bindingNamesOf(t, e, "shop"), []string{certBindingKey("web", "x.example.com")}; !reflect.DeepEqual(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
	rd2 := t.TempDir()
	if err := e.srv.syncCertBindings(rd2, both); err != nil {
		t.Errorf("syncCertBindings: %v", err)
	}
	if got := fileText(copyOf(rd2, "web", "x.example.com", "tls.key")); got != "PEM.key" {
		t.Errorf("deploy copy: tls.key = %q", got)
	}
	// Judged on the stored routes, which don't hold it: refused, and renewal removes the copy.
	if err := e.srv.certBindingConflict(ctx, "shop", "x.example.com"); errString(err) != want {
		t.Errorf("dashboard check = %v, want %q", err, want)
	}
	if p := e.srv.renewCertBindings(ctx, "shop", rd2, both); len(p) != 1 || !p[0].Refused || !p[0].Removed {
		t.Errorf("renewCertBindings = %+v, want refused and removed", p)
	}

	// Another app's exact route refuses it whatever the definition routes.
	if err := e.srv.edgeRoutes.ReplaceProject(ctx, "cafe", []edge.Route{{Hostname: "x.example.com", Upstream: "web:80", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	const usedByCafe = `cert_binding "x.example.com" is used by app "cafe" — a cert binding can only name this app's own hostnames or one no other app uses`
	if err := e.srv.defCertBindingConflict(ctx, "shop", both); errString(err) != usedByCafe {
		t.Errorf("pre-build check = %v, want %q", err, usedByCafe)
	}
	if err := e.srv.syncCertBindings(t.TempDir(), both); errString(err) != usedByCafe {
		t.Errorf("syncCertBindings = %v, want %q", err, usedByCafe)
	}
}

// Item 2, end to end: the git deploy refuses a binding whose own route it drops under another app's
// catch-all before anything is written, and accepts one it adds together with its route (that deploy gets
// as far as the start, which fails here: the write plane is off). The failed deploy then keeps neither
// that binding's row nor its key copy (round 5: the mooring.yaml it never stored doesn't name it).
func TestDeployCatchAllOwnRouteEndToEnd(t *testing.T) {
	deploy := func(t *testing.T, e *testEnv, yaml string) error {
		t.Helper()
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
		e.srv.caddyCertRoot = fakeCaddyLeaves(t, "x.example.com")
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), yaml)
		cfg := configureRepo(t, e, "shop", sha)
		_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
		return err
	}
	t.Run("route dropped, binding kept", func(t *testing.T) {
		e := catchAllServer(t)
		if err := e.srv.edgeRoutes.ReplaceProject(context.Background(), "shop", []edge.Route{{Hostname: "x.example.com", Upstream: "web:8080", Enabled: true}}); err != nil {
			t.Fatal(err)
		}
		if err := deploy(t, e, shopXYAML); errString(err) != `cert_binding "x.example.com"`+catchAllMsg {
			t.Fatalf("deploy = %v", err)
		}
		if got, _, _ := e.srv.gitStore.Get(context.Background(), "shop"); got.UpdateState != "update_blocked" {
			t.Errorf("state = %q, want update_blocked", got.UpdateState)
		}
		if _, serr := os.Stat(e.srv.appRunDir("shop")); serr == nil {
			t.Fatal("the refusal must come before the app's directory is written")
		}
	})
	t.Run("route and binding together", func(t *testing.T) {
		e := catchAllServer(t)
		if err := deploy(t, e, shopXYAML+shopXRoute); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
			t.Fatalf("deploy = %v, want it to pass every check and fail at the start", err)
		}
		if key := copyOf(e.srv.appRunDir("shop"), "web", "x.example.com", "tls.key"); !gone(key) {
			t.Errorf("the failed deploy's copy must be removed: tls.key = %q", fileText(key))
		}
		if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
			t.Errorf("rows = %q", got)
		}
	})
}

// Item 3: a scaling or ops_interface entry applyDefinition would refuse after the rollout fails the deploy
// before anything is built or written, with applyDefinition's text, and leaves it blocked.
func TestDeployRefusesScalingAndOpsBeforeBuild(t *testing.T) {
	const app = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      web:\n        image: nginx:1.27\n        ports:\n          - internal: 8080\n"
	for name, tc := range map[string]struct {
		yaml, want string
		setup      func(t *testing.T, e *testEnv)
	}{
		"scaling": {
			yaml: app + "  scaling:\n    - {service: web, enabled: true, min: 1, max: 2}\n",
			want: `apply scaling for "web": scaling requires non-zero per-replica memory and cpu reservations`,
			setup: func(t *testing.T, e *testEnv) {
				e.srv.scaling = scale.NewStore(e.srv.db)
			},
		},
		"ops": {
			yaml: app + opsSecrets + "  ops_interface:\n    enabled: true\n    base_url: http://web:8080\n    secret: OPS_SECRET\n",
			want: "apply ops_interface: shared secret must be at least 16 characters",
			setup: func(t *testing.T, e *testEnv) {
				cipher, err := secret.NewCipher(make([]byte, 32), nil)
				if err != nil {
					t.Fatal(err)
				}
				e.srv.opsStore = ops.NewConfigStore(e.srv.db, cipher)
				if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "OPS_SECRET", Value: secret.New("too-short")}}, "operator"); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := redirectEnv(t)
			e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
			tc.setup(t, e)
			if err := definition.ValidateForSubmit(parseDef(t, tc.yaml)); err != nil {
				t.Fatalf("the schema must accept it: %v", err)
			}
			sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), tc.yaml)
			cfg := configureRepo(t, e, "shop", sha)
			_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
			if errString(err) != tc.want {
				t.Fatalf("deploy = %v, want %q", err, tc.want)
			}
			if got, _, _ := e.srv.gitStore.Get(context.Background(), "shop"); got.UpdateState != "update_blocked" {
				t.Errorf("state = %q, want update_blocked", got.UpdateState)
			}
			if _, serr := os.Stat(e.srv.appRunDir("shop")); serr == nil {
				t.Error("the refusal must come before the app's directory is written")
			}
			var n int
			if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM deploys WHERE project = ?`, "shop").Scan(&n); err != nil || n != 0 {
				t.Errorf("deploy records = %d (%v), want none", n, err)
			}
		})
	}
}
