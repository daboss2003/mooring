package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/l4"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// notRegisteredMsg is the renewal's refusal of a binding with no row.
func notRegisteredMsg(host string) string {
	return `cert_binding "` + host + `" is not registered for this app (a deploy that removed it from mooring.yaml failed, or it could not be registered)`
}

// shopRowsYAML is app shop: web binds mqtt.example.com, keep.example.com and old.example.com; api binds
// mqtt.example.com.
const shopRowsYAML = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
	"      web:\n        image: nginx:1.27\n        cert_bindings:\n" +
	"          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n          - {hostname: keep.example.com, mount: /etc/certs/keep}\n" +
	"          - {hostname: old.example.com, mount: /etc/certs/old}\n" +
	"      api:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n"

// saveRow writes cb as one of shop's rows.
func saveRow(t *testing.T, e *testEnv, project string, cb cfgstore.CertBinding) {
	t.Helper()
	if err := e.srv.cfgStore.SaveCertBinding(context.Background(), project, cb); err != nil {
		t.Fatal(err)
	}
}

// shopRowsEnv is app shop with shopRowsYAML stored, a copy of each binding ("OLD") in its run dir and a
// renewed leaf for each host at the edge; web's binding on mqtt.example.com has no row. The other rows: web
// on keep.example.com (current name), web on old.example.com (the name an older release gave it), api on
// mqtt.example.com, and a row the legacy form saved on mqtt.example.com.
func shopRowsEnv(t *testing.T) (*testEnv, string, *definition.Definition) {
	t.Helper()
	e := redirectEnv(t)
	ctx := context.Background()
	d := parseDef(t, shopRowsYAML)
	if err := e.srv.applyDefinition(ctx, "shop", d, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "mqtt.example.com", "keep.example.com", "old.example.com")
	for _, cb := range []cfgstore.CertBinding{
		{BindingName: certBindingKey("web", "keep.example.com"), Hostname: "keep.example.com", SyncDirRel: definition.ManagedCertDir("web", "keep.example.com"), Required: true},
		{BindingName: legacyCertBindingKey("web", "old.example.com"), Hostname: "old.example.com", SyncDirRel: definition.ManagedCertDir("web", "old.example.com"), Required: true},
		{BindingName: certBindingKey("api", "mqtt.example.com"), Hostname: "mqtt.example.com", SyncDirRel: definition.ManagedCertDir("api", "mqtt.example.com"), Required: true},
		{BindingName: "broker", Hostname: "mqtt.example.com", SyncDirRel: "certs/broker"},
	} {
		saveRow(t, e, "shop", cb)
	}
	rd := e.srv.appRunDir("shop")
	for _, b := range [][2]string{{"web", "mqtt.example.com"}, {"web", "keep.example.com"}, {"web", "old.example.com"}, {"api", "mqtt.example.com"}} {
		writeCertCopy(t, rd, b[0], b[1])
	}
	return e, rd, d
}

// Item 1: a renewal copies a binding's key only while the binding has its row (under its current name, or
// the name an older release gave it); with none, the binding is refused and the copy an earlier deploy made
// is removed (only tls.crt and tls.key). Another service's row on the hostname, or a row the legacy form
// saved, is not the binding's row.
func TestRenewalCopiesOnlyWhileTheRowExists(t *testing.T) {
	e, rd, d := shopRowsEnv(t)
	rowsBefore := bindingRows(t, e, "shop")
	p := e.srv.renewCertBindings(context.Background(), "shop", rd, d)
	if len(p) != 1 || p[0].Service != "web" || p[0].Host != "mqtt.example.com" || !p[0].Refused || !p[0].Removed || errString(p[0].Err) != notRegisteredMsg("mqtt.example.com") {
		t.Fatalf("problems = %+v, want web's mqtt.example.com refused (%q) and its copy removed", p, notRegisteredMsg("mqtt.example.com"))
	}
	for _, f := range []string{"tls.crt", "tls.key"} {
		if !gone(copyOf(rd, "web", "mqtt.example.com", f)) {
			t.Errorf("web's %s for mqtt.example.com must be removed", f)
		}
	}
	if got := fileText(copyOf(rd, "web", "mqtt.example.com", "notes.txt")); got != "keep" {
		t.Errorf("only the certificate and key go: notes.txt = %q", got)
	}
	for _, b := range [][2]string{{"web", "keep.example.com"}, {"web", "old.example.com"}, {"api", "mqtt.example.com"}} {
		if got := fileText(copyOf(rd, b[0], b[1], "tls.key")); got != "PEM.key" {
			t.Errorf("%s's %s has its row: tls.key = %q, want the renewed key", b[0], b[1], got)
		}
	}
	if got := bindingRows(t, e, "shop"); !reflect.DeepEqual(got, rowsBefore) {
		t.Errorf("a renewal writes no row: %q → %q", rowsBefore, got)
	}
}

// Abuse: the renewal's removal of a copy with no row never follows a link in place of the key; the
// binding is still refused and the problem says the copy could not be removed.
func TestRenewalNoRowRemovalNeverFollowsLinks(t *testing.T) {
	e, rd, d := shopRowsEnv(t)
	outside := outsideCopy(t)
	link := copyOf(rd, "web", "mqtt.example.com", "tls.key")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "tls.key"), link); err != nil {
		t.Fatal(err)
	}
	p := e.srv.renewCertBindings(context.Background(), "shop", rd, d)
	outsideUntouched(t, outside)
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link must be left in place: %v %v", fi, err)
	}
	if len(p) != 1 || !p[0].Refused || p[0].Removed || !errors.Is(p[0].Err, errCopyNotRemoved) || !strings.HasPrefix(errString(p[0].Err), notRegisteredMsg("mqtt.example.com")) {
		t.Fatalf("problems = %+v, want refused, not removed, saying why", p)
	}
}

// Item 1: when the rows can't be read, a renewal copies nothing and removes nothing: every binding is a
// problem that is not a refusal (its alert says the service keeps the copy it has).
func TestRenewalRowReadFailureRemovesNothing(t *testing.T) {
	e, rd, d := shopRowsEnv(t)
	if _, err := e.srv.db.Exec(`ALTER TABLE app_cert_bindings RENAME TO app_cert_bindings_gone`); err != nil {
		t.Fatal(err)
	}
	p := e.srv.renewCertBindings(context.Background(), "shop", rd, d)
	if len(p) != 4 {
		t.Fatalf("problems = %+v, want one per binding", p)
	}
	for _, pr := range p {
		if pr.Refused || pr.Removed || !strings.Contains(errString(pr.Err), "could not read the app's cert bindings") {
			t.Errorf("problem = %+v, want a failed check, not a refusal", pr)
		}
		if got := fileText(copyOf(rd, pr.Service, pr.Host, "tls.key")); got != "OLD key" {
			t.Errorf("%s's %s: tls.key = %q, want the copy left as it was", pr.Service, pr.Host, got)
		}
	}
}

// failedDropDeploy is app shop deployed with a binding on mqtt.example.com (its row, its stored definition, a
// copy in the run dir), then a deploy of a commit without it that fails at the start (the write plane is off).
func failedDropDeploy(t *testing.T) (*testEnv, string) {
	t.Helper()
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "mqtt.example.com")
	ctx := context.Background()
	d := certBindingDef(t, "mqtt.example.com")
	if err := e.srv.registerCertBindings(ctx, "shop", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", d, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	dir := writeCertCopy(t, e.srv.appRunDir("shop"), "web", "mqtt.example.com")
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), repoMooringYAML)
	cfg := configureRepo(t, e, "shop", sha)
	if _, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(string) {}); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
		t.Fatalf("deploy = %v, want it to fail at the start", err)
	}
	if !gone(filepath.Join(dir, "tls.key")) || len(bindingNamesOf(t, e, "shop")) != 0 {
		t.Fatal("precondition: the failed deploy removed the row and the copy")
	}
	if cur, _ := e.srv.defStore.Current("shop"); cur == nil || !serviceBindsHost(cur.Spec.Compose.Services["web"], "mqtt.example.com") {
		t.Fatal("precondition: the stored definition still binds mqtt.example.com")
	}
	e.srv.gitStore.SetDeployed(ctx, "shop", testDeploySHA)
	return e, dir
}

// Item 1: after a deploy that dropped a binding failed, the hourly renewal doesn't copy the key back (the
// stored mooring.yaml still names the binding, but its row is gone); it alerts, critical, that the binding is
// not registered and its copy was removed.
func TestRenewalAfterFailedDeployDoesNotRestoreDroppedKey(t *testing.T) {
	e, dir := failedDropDeploy(t)
	e.srv.certRenewTick(context.Background())
	if !gone(filepath.Join(dir, "tls.key")) || !gone(filepath.Join(dir, "tls.crt")) {
		t.Fatalf("the renewal copied the dropped binding back: tls.key = %q", fileText(filepath.Join(dir, "tls.key")))
	}
	want := "firing " + alert.LevelCritical + " shop cert-copy:shop/web/mqtt.example.com: app shop, service web: " + notRegisteredMsg("mqtt.example.com") +
		". Mooring removed the certificate and key it had copied into the app; fix the cert binding in mooring.yaml and deploy."
	if got := certCopyRows(t, e.srv); !reflect.DeepEqual(got, []string{want}) {
		t.Fatalf("alerts =\n%q\nwant\n%q", got, []string{want})
	}
	// A later deploy's prune has no row either; the copy is already gone and stays gone.
	if err := e.srv.registerCertBindings(context.Background(), "shop", certBindingDef(t), func(string) {}); err != nil {
		t.Fatal(err)
	}
	if !gone(filepath.Join(dir, "tls.key")) {
		t.Fatal("the copy came back")
	}
}

// Item 1: a renewal between a deploy's prune and the end of that deploy (its build and rollout) doesn't put
// the pruned binding's key back.
func TestRenewalDuringDeployDoesNotRestorePrunedCopy(t *testing.T) {
	e := redirectEnv(t)
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "mqtt.example.com")
	ctx := context.Background()
	d := certBindingDef(t, "mqtt.example.com")
	if err := e.srv.registerCertBindings(ctx, "shop", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", d, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	dir := writeCertCopy(t, e.srv.appRunDir("shop"), "web", "mqtt.example.com")
	if err := e.srv.registerCertBindings(ctx, "shop", certBindingDef(t), func(string) {}); err != nil { // the deploy's prune
		t.Fatal(err)
	}
	configureRepo(t, e, "shop", testDeploySHA)
	e.srv.gitStore.SetDeployed(ctx, "shop", testDeploySHA)
	e.srv.certRenewTick(ctx)
	if !gone(filepath.Join(dir, "tls.key")) {
		t.Fatalf("the renewal restored the pruned key: %q", fileText(filepath.Join(dir, "tls.key")))
	}
}

// Item 1: a dashboard delete of a binding the definition holds removes its copy even when the binding has no
// row (here: a deploy that dropped it failed). The folder is the definition entry's, never one built from the
// form: a hostname the definition doesn't bind removes nothing.
func TestDashboardDeleteRemovesDefinitionCopyWithoutRow(t *testing.T) {
	t.Run("no row", func(t *testing.T) {
		e, dir := failedDropDeploy(t)
		writeCertCopy(t, e.srv.appRunDir("shop"), "web", "mqtt.example.com") // as the renewal before this release left it
		if code, body := postForm(t, e.srv.handleCertBindingDelete, "shop", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}}); code != http.StatusSeeOther {
			t.Fatalf("delete: %d %q", code, body)
		}
		for _, f := range []string{"tls.crt", "tls.key"} {
			if !gone(filepath.Join(dir, f)) {
				t.Errorf("%s must be removed", f)
			}
		}
		if got := fileText(filepath.Join(dir, "notes.txt")); got != "keep" {
			t.Errorf("only the certificate and key go: notes.txt = %q", got)
		}
		if cur, _ := e.srv.defStore.Current("shop"); cur == nil || serviceBindsHost(cur.Spec.Compose.Services["web"], "mqtt.example.com") {
			t.Fatal("the delete must be saved")
		}
	})
	t.Run("row removal refused", func(t *testing.T) {
		e, rd, _ := shopRowsEnv(t)
		if _, err := e.srv.db.Exec(`CREATE TRIGGER keep_cert_rows BEFORE DELETE ON app_cert_bindings BEGIN SELECT RAISE(ABORT, 'refused for test'); END`); err != nil {
			t.Fatal(err)
		}
		code, body := postForm(t, e.srv.handleCertBindingDelete, "shop", url.Values{"service": {"web"}, "hostname": {"keep.example.com"}})
		if code != http.StatusInternalServerError || body != dashboardCertDeleteFailed+"\n" {
			t.Fatalf("delete: %d %q", code, body)
		}
		if !gone(copyOf(rd, "web", "keep.example.com", "tls.key")) {
			t.Fatal("the copy goes even when the row could not be removed")
		}
	})
	t.Run("a hostname the definition doesn't bind", func(t *testing.T) {
		e, rd, _ := shopRowsEnv(t)
		for _, h := range []string{"../api/mqtt.example.com", "other.example.com"} {
			if code, body := postForm(t, e.srv.handleCertBindingDelete, "shop", url.Values{"service": {"web"}, "hostname": {h}}); code != http.StatusSeeOther {
				t.Fatalf("delete %q: %d %q", h, code, body)
			}
		}
		for _, b := range [][2]string{{"web", "mqtt.example.com"}, {"web", "keep.example.com"}, {"web", "old.example.com"}, {"api", "mqtt.example.com"}} {
			if got := fileText(copyOf(rd, b[0], b[1], "tls.key")); got != "OLD key" {
				t.Errorf("%s's %s: tls.key = %q, want it left", b[0], b[1], got)
			}
		}
	})
}

// busyReleaser is a log handler that, the first time the renewal logs that a git operation is running, calls
// release (the git operation ends during the tick).
type busyReleaser struct {
	slog.Handler
	mu      sync.Mutex
	release func()
}

func (h *busyReleaser) Handle(ctx context.Context, r slog.Record) error {
	h.mu.Lock()
	if r.Message == certRenewBusyLog && h.release != nil {
		h.release()
		h.release = nil
	}
	h.mu.Unlock()
	return h.Handler.Handle(ctx, r)
}

// renewGateEnv is apps alpha (binding a.example.com) and shop (binding mqtt.example.com), each deployed with
// its row and an old copy, the edge holding a renewed leaf for each, and an open cert-copy alert for each.
func renewGateEnv(t *testing.T) (e *testEnv, logs *bytes.Buffer, alphaKey, shopKey string) {
	t.Helper()
	e = redirectEnv(t)
	ctx := context.Background()
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "a.example.com", "mqtt.example.com")
	for app, host := range map[string]string{"alpha": "a.example.com", "shop": "mqtt.example.com"} {
		d := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: "+app+"}\nspec:\n  compose:\n    source: generated\n    services:\n"+
			"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: "+host+", mount: /etc/certs/x}\n")
		if err := e.srv.registerCertBindings(ctx, app, d, func(string) {}); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.applyDefinition(ctx, app, d, "git deploy: 1", testDeploySHA); err != nil {
			t.Fatal(err)
		}
		writeCertCopy(t, e.srv.appRunDir(app), "web", host)
		configureRepo(t, e, app, testDeploySHA)
		e.srv.gitStore.SetDeployed(ctx, app, testDeploySHA)
	}
	for app, host := range map[string]string{"alpha": "a.example.com", "shop": "mqtt.example.com"} {
		if err := e.srv.alertStore.EnqueueInfra(ctx, alert.Outbox{
			Target: app, Kind: certNotCopiedKind, Level: alert.LevelWarning, Transition: "firing",
			Summary: "earlier", DedupeKey: certCopyKey(app, "web", host),
		}); err != nil {
			t.Fatal(err)
		}
	}
	logs = &bytes.Buffer{}
	return e, logs, copyOf(e.srv.appRunDir("alpha"), "web", "a.example.com", "tls.key"), copyOf(e.srv.appRunDir("shop"), "web", "mqtt.example.com", "tls.key")
}

func mustCanonical(t *testing.T, d *definition.Definition) []byte {
	t.Helper()
	b, err := definition.Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Item 2: while a git operation holds the deploy gate, a renewal tick copies (and removes) nothing for any
// app, keeps every app's cert-copy alerts as they are, and says so in the log. Once one is found running,
// the rest of the tick is skipped even if it ends meanwhile. With the gate free, the next tick renews, and
// leaves the gate free.
func TestCertRenewTickWaitsForGitOperations(t *testing.T) {
	t.Run("held for the whole tick", func(t *testing.T) {
		e, logs, alphaKey, shopKey := renewGateEnv(t)
		e.srv.log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
		if !e.srv.gitDeploy.TryAcquire() {
			t.Fatal("the gate must be free")
		}
		e.srv.certRenewTick(context.Background())
		if a, s := fileText(alphaKey), fileText(shopKey); a != "OLD key" || s != "OLD key" {
			t.Fatalf("copied while a git operation ran: alpha %q, shop %q", a, s)
		}
		if got := certCopyRows(t, e.srv); len(got) != 2 {
			t.Fatalf("alerts = %q, want the open alerts left as they are", got)
		}
		if !strings.Contains(logs.String(), `level=INFO msg="`+certRenewBusyLog+`" app=alpha`) {
			t.Errorf("log lacks the skip:\n%s", logs.String())
		}
		e.srv.gitDeploy.Release()

		e.srv.certRenewTick(context.Background())
		if a, s := fileText(alphaKey), fileText(shopKey); a != "PEM.key" || s != "PEM.key" {
			t.Fatalf("not renewed once the gate was free: alpha %q, shop %q", a, s)
		}
		if got := certCopyRows(t, e.srv); len(got) != 4 || !strings.HasPrefix(got[2], "resolved ") || !strings.HasPrefix(got[3], "resolved ") {
			t.Fatalf("alerts = %q, want both resolved", got)
		}
		if !e.srv.gitDeploy.TryAcquire() {
			t.Fatal("the renewal must leave the gate free")
		}
		e.srv.gitDeploy.Release()
	})
	t.Run("ends during the tick", func(t *testing.T) {
		e, logs, alphaKey, shopKey := renewGateEnv(t)
		if !e.srv.gitDeploy.TryAcquire() {
			t.Fatal("the gate must be free")
		}
		e.srv.log = slog.New(&busyReleaser{Handler: slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}), release: e.srv.gitDeploy.Release})
		e.srv.certRenewTick(context.Background())
		if a, s := fileText(alphaKey), fileText(shopKey); a != "OLD key" || s != "OLD key" {
			t.Fatalf("the tick went on after finding a git operation running: alpha %q, shop %q", a, s)
		}
		if got := certCopyRows(t, e.srv); len(got) != 2 {
			t.Fatalf("alerts = %q, want the open alerts left as they are", got)
		}
		if !e.srv.gitDeploy.TryAcquire() {
			t.Fatal("the gate must be free")
		}
		e.srv.gitDeploy.Release()
	})
}

// Item 3: a deploy that fails after registering its cert bindings removes the row and copy of each binding
// it added that the stored (last deployed) mooring.yaml doesn't have, and says so in its log; the bindings
// the stored one has, and the legacy form's rows and folders, stay. The deploy's own error is unchanged.
func TestFailedDeployRemovesTheBindingsItAdded(t *testing.T) {
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "keep.example.com", "new.example.com")
	ctx := context.Background()
	d := certBindingDef(t, "keep.example.com")
	if err := e.srv.registerCertBindings(ctx, "shop", d, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", d, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	rd := e.srv.appRunDir("shop")
	writeCertCopy(t, rd, "web", "keep.example.com")
	saveRow(t, e, "shop", cfgstore.CertBinding{BindingName: "broker", Hostname: "new.example.com", SyncDirRel: "certs/broker"})
	legacyKey := filepath.Join(rd, "certs", "broker", "tls.key")
	if err := os.MkdirAll(filepath.Dir(legacyKey), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyKey, []byte("LEGACY"), 0o644); err != nil {
		t.Fatal(err)
	}

	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), string(mustCanonical(t, certBindingDef(t, "keep.example.com", "new.example.com"))))
	cfg := configureRepo(t, e, "shop", sha)
	var lines []string
	_, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(l string) { lines = append(lines, l) })
	if err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
		t.Fatalf("deploy = %v, want its own failure", err)
	}
	for _, f := range []string{"tls.crt", "tls.key"} {
		if !gone(copyOf(rd, "web", "new.example.com", f)) {
			t.Errorf("the added binding's %s must be removed", f)
		}
	}
	if got := fileText(copyOf(rd, "web", "keep.example.com", "tls.key")); got != "PEM.key" {
		t.Errorf("the stored binding's copy stays: tls.key = %q", got)
	}
	if got := fileText(legacyKey); got != "LEGACY" {
		t.Errorf("the legacy form's folder must be left: %q", got)
	}
	if got, want := bindingNamesOf(t, e, "shop"), []string{"broker", certBindingKey("web", "keep.example.com")}; !reflect.DeepEqual(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
	if !slicesContains(lines, "removed the cert binding for new.example.com (the deploy failed, and the deployed mooring.yaml doesn't have it)") {
		t.Errorf("deploy lines lack the removal: %q", lines)
	}
	if slicesContains(lines, "removed the cert binding for keep.example.com (the deploy failed, and the deployed mooring.yaml doesn't have it)") {
		t.Errorf("the stored binding was reported removed: %q", lines)
	}
}

func slicesContains(lines []string, want string) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}

// Item 3: an app's first deploy (nothing stored) that fails keeps none of its cert bindings.
func TestFailedFirstDeployKeepsNoBindingRow(t *testing.T) {
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "new.example.com")
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), string(mustCanonical(t, certBindingDef(t, "new.example.com"))))
	cfg := configureRepo(t, e, "shop", sha)
	if _, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {}); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
		t.Fatalf("deploy = %v", err)
	}
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
		t.Errorf("rows = %q", got)
	}
	if !gone(copyOf(e.srv.appRunDir("shop"), "web", "new.example.com", "tls.key")) {
		t.Error("the copy must be removed")
	}
}

// Item 3: the clean-up runs on its own context (a cancelled request still cleans up), never follows a link
// in place of a key (the row still goes, the deploy log says what was left), and keeps everything when the
// stored mooring.yaml can't be read.
func TestFailedDeployCertCleanup(t *testing.T) {
	setup := func(t *testing.T) (*testEnv, string) {
		t.Helper()
		e := redirectEnv(t)
		if err := e.srv.registerCertBindings(context.Background(), "shop", certBindingDef(t, "new.example.com"), func(string) {}); err != nil {
			t.Fatal(err)
		}
		return e, writeCertCopy(t, e.srv.appRunDir("shop"), "web", "new.example.com")
	}
	t.Run("cancelled request", func(t *testing.T) {
		e, dir := setup(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.srv.dropFailedDeployCertBindings(ctx, "shop", nil, func(string) {})
		if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
			t.Errorf("rows = %q", got)
		}
		if !gone(filepath.Join(dir, "tls.key")) {
			t.Error("the copy must be removed")
		}
	})
	t.Run("link", func(t *testing.T) {
		e, dir := setup(t)
		outside := outsideCopy(t)
		if err := os.Remove(filepath.Join(dir, "tls.key")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "tls.key"), filepath.Join(dir, "tls.key")); err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
		var lines []string
		e.srv.dropFailedDeployCertBindings(context.Background(), "shop", nil, func(l string) { lines = append(lines, l) })
		outsideUntouched(t, outside)
		const warn = "warning: the cert binding for new.example.com was removed, but the copy already in the app directory could not be removed: "
		if len(lines) != 2 || lines[0] != "removed the cert binding for new.example.com (the deploy failed, and the deployed mooring.yaml doesn't have it)" || !strings.HasPrefix(lines[1], warn) {
			t.Fatalf("deploy lines = %q, want the removal and %q…", lines, warn)
		}
		if !strings.Contains(logs.String(), `msg="deploy: could not remove the key copy of a cert binding the failed deploy added" project=shop hostname=new.example.com`) {
			t.Errorf("log lacks the warning:\n%s", logs.String())
		}
		if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
			t.Errorf("rows = %q", got)
		}
	})
	t.Run("stored mooring.yaml unreadable", func(t *testing.T) {
		e, dir := setup(t)
		if err := e.srv.applyDefinition(context.Background(), "shop", certBindingDef(t), "git deploy: 1", testDeploySHA); err != nil {
			t.Fatal(err)
		}
		e.srv.defStore = definition.NewStore(e.srv.db, bytes.Repeat([]byte{1}, 32)) // another key: the stored version no longer verifies
		var lines []string
		e.srv.dropFailedDeployCertBindings(context.Background(), "shop", nil, func(l string) { lines = append(lines, l) })
		if got := bindingNamesOf(t, e, "shop"); len(got) != 1 || fileText(filepath.Join(dir, "tls.key")) != "OLD key" {
			t.Errorf("rows = %q, key = %q: nothing may be removed", got, fileText(filepath.Join(dir, "tls.key")))
		}
		if len(lines) != 1 || !strings.HasPrefix(lines[0], "warning: the stored mooring.yaml could not be read, so the cert bindings this deploy added were kept: ") {
			t.Errorf("deploy lines = %q", lines)
		}
	})
}

// Item 3 (the round-4 intent question): under another app's catch-all, a deploy that adds its route and its
// binding together and then fails keeps neither the row nor the key, and a renewal tick doesn't bring them
// back.
func TestFailedDeployKeepsNoCatchAllExemptKey(t *testing.T) {
	e := catchAllServer(t)
	ctx := context.Background()
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "x.example.com")
	plain := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n        ports:\n          - internal: 8080\n")
	if err := e.srv.applyDefinition(ctx, "shop", plain, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), shopXYAML+shopXRoute)
	cfg := configureRepo(t, e, "shop", sha)
	if _, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(string) {}); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
		t.Fatalf("deploy = %v", err)
	}
	key := copyOf(e.srv.appRunDir("shop"), "web", "x.example.com", "tls.key")
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 || !gone(key) {
		t.Fatalf("after the failed deploy: rows = %q, key = %q", got, fileText(key))
	}
	e.srv.gitStore.SetDeployed(ctx, "shop", testDeploySHA)
	e.srv.certRenewTick(ctx)
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 || !gone(key) {
		t.Fatalf("after a renewal tick: rows = %q, key = %q", got, fileText(key))
	}
}

// Item 4: when another save stores a new mooring.yaml between the ops write-back's read and its save, the
// write-back reads the newest version once more and stores the ops change on it: mooring.yaml ends with both
// changes.
func TestOpsWriteBackRetriesAfterAnotherSave(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cipher, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	ds := definition.NewStore(db, make([]byte, 32))
	opsStore := ops.NewConfigStore(db, cipher)
	var logs bytes.Buffer
	s := &Server{log: slog.New(slog.NewTextHandler(&logs, nil)), defStore: ds, opsStore: opsStore}
	ctx := context.Background()
	saveOpsDef(t, ds, "  compose:\n    source: generated\n    services:\n      api:\n        image: nginx:1.27\n        ports:\n          - internal: 8080\n")

	stale, err := ds.Current("shop") // the write-back's read
	if err != nil || stale == nil {
		t.Fatalf("Current: %v %v", stale, err)
	}
	other, err := ds.Current("shop") // another dashboard save lands first
	if err != nil {
		t.Fatal(err)
	}
	api := other.Spec.Compose.Services["api"]
	api.ConfigFiles = []definition.ConfigFile{{Template: "x = 1\n", Mount: "/etc/app/app.conf"}}
	other.Spec.Compose.Services["api"] = api
	if _, err := ds.SaveCanonical(ctx, other, "dashboard: config-file api /etc/app/app.conf", ""); err != nil {
		t.Fatal(err)
	}
	if err := opsStore.Set("shop", ops.SetInput{Enabled: true, BaseURL: "http://api:8080", SecretHeader: "X-Ops-Secret", OpsMode: "auto", BasePath: "/ops"}); err != nil {
		t.Fatal(err)
	}

	s.opsWriteBackFrom(ctx, "shop", stale)

	cur, err := ds.Current("shop")
	if err != nil || cur == nil {
		t.Fatalf("Current: %v %v", cur, err)
	}
	if oi := cur.Spec.OpsInterface; oi == nil || !oi.Enabled || oi.BaseURL != "http://api:8080" || oi.BasePath != "/ops" {
		t.Fatalf("mooring.yaml lacks the ops change: %+v", cur.Spec.OpsInterface)
	}
	if cf := cur.Spec.Compose.Services["api"].ConfigFiles; len(cf) != 1 || cf[0].Mount != "/etc/app/app.conf" {
		t.Fatalf("the other save's change was lost: %+v", cf)
	}
	if strings.Contains(logs.String(), "ops write-back") {
		t.Errorf("a retried write-back that worked logs nothing:\n%s", logs.String())
	}
}

// Item 5: a dashboard cert-binding add or delete writes or removes the row (and removes the copy) on a budget
// of its own: an edge or L4 reconcile that used up the budget of the definition's save doesn't leave the
// binding without its row.
func TestDashboardCertBindingRowWriteHasItsOwnBudget(t *testing.T) {
	old := dashboardCertWriteTimeout
	t.Cleanup(func() { dashboardCertWriteTimeout = old })
	dashboardCertWriteTimeout = 300 * time.Millisecond
	e := redirectEnv(t)
	ctx := context.Background()
	plain := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: blog}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n")
	if err := e.srv.applyDefinition(ctx, "blog", plain, "git deploy: x", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	e.srv.l4Routes = l4.NewRouteStore(e.srv.db)
	e.srv.l4Reconcile = func(c context.Context) error { // a reconcile that takes the whole budget
		<-c.Done()
		return c.Err()
	}
	if code, body := postForm(t, e.srv.handleCertBindingSave, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}, "mount": {"/etc/certs/mqtt"}}); code != http.StatusSeeOther {
		t.Fatalf("add: %d %q", code, body)
	}
	if got, want := bindingRows(t, e, "blog"), []string{rowOf("web", "mqtt.example.com")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rows after the add = %q, want %q", got, want)
	}
	dir := writeCertCopy(t, e.srv.appRunDir("blog"), "web", "mqtt.example.com")
	if code, body := postForm(t, e.srv.handleCertBindingDelete, "blog", url.Values{"service": {"web"}, "hostname": {"mqtt.example.com"}}); code != http.StatusSeeOther {
		t.Fatalf("delete: %d %q", code, body)
	}
	if got := bindingRows(t, e, "blog"); len(got) != 0 {
		t.Fatalf("rows after the delete = %q", got)
	}
	if !gone(filepath.Join(dir, "tls.key")) {
		t.Fatal("the copy must be removed")
	}
}

// storeRenewable stores d as app project's mooring.yaml with a row for each of its cert bindings (what a
// deploy leaves), for a renewal to follow.
func storeRenewable(t *testing.T, e *testEnv, project string, d *definition.Definition) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.srv.defStore.SaveCanonical(ctx, d, "deploy", ""); err != nil {
		t.Fatal(err)
	}
	seedBindingRows(t, e, project, d)
}

// seedBindingRows writes the row a deploy writes for each of d's cert bindings, without its checks.
func seedBindingRows(t *testing.T, e *testEnv, project string, d *definition.Definition) {
	t.Helper()
	for _, name := range sortedServiceNames(d) {
		for _, cb := range d.Spec.Compose.Services[name].CertBindings {
			if err := e.srv.saveDefinitionCertBinding(context.Background(), project, name, cb); err != nil {
				t.Fatal(err)
			}
		}
	}
}
