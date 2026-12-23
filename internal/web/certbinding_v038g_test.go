package web

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/monitor"
)

// ---- Item 1: a failed deploy that started nothing puts back the records it changed ----

// recordCertCAs makes e's edge a reconciler against a stand-in Caddy admin API and returns what its last
// reconcile issued: each certificate's hostname and CA ("host ca"), in the cert store's order (nil before any).
func recordCertCAs(t *testing.T, e *testEnv) func() []string {
	t.Helper()
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(admin.Close)
	rec := edge.NewReconciler(e.srv.edgeRoutes, edge.NewAdmin(admin.Listener.Addr().String()), edge.BaseConfig{
		AdminListen: "127.0.0.1:2019", ACMEEmail: "ops@example.com", ACMECA: "https://acme.example/directory",
		CAs: []edge.CA{{Name: "internal", DirectoryURL: "https://acme.example/internal"}},
	}, quietWebLog())
	var mu sync.Mutex
	var last []string
	rec.SetCertHosts(func() []edge.CertHost {
		var seen []string
		var out []edge.CertHost
		for _, h := range e.srv.cfgStore.AllCertHosts() {
			seen = append(seen, h.Hostname+" "+h.CA)
			out = append(out, edge.CertHost{Hostname: h.Hostname, CA: h.CA, AppID: h.Project})
		}
		mu.Lock()
		last = seen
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

// caBindingYAML is releaseNoJobYAML (two build services) with cache bound to keep.example.com, under ca when
// it is set.
func caBindingYAML(t *testing.T, ca string) string {
	t.Helper()
	b := "\n        cert_bindings:\n          - {hostname: keep.example.com, mount: /etc/certs/keep"
	if ca != "" {
		b += ", ca: " + ca
	}
	b += "}"
	y := strings.Replace(releaseNoJobYAML(t), "image: redis:7", "image: redis:7"+b, 1)
	if !strings.Contains(y, "keep.example.com") {
		t.Fatal("test setup: the binding must be added")
	}
	return y
}

// A deploy that only changes a binding's CA and fails in the build gives the record its CA back: the running
// version's binding keeps the certificate it uses, and the edge is told.
func TestFailedDeployPutsBackTheRecordsItChanged(t *testing.T) {
	p := newReleaseEnv(t, caBindingYAML(t, "internal"), releaseInitial())
	p.e.srv.cfg.Edge.CAs = []config.EdgeCA{{Name: "internal", DirectoryURL: "https://acme.example/internal"}}
	p.e.srv.caddyCertRoot = fakeCaddyLeaves(t, "keep.example.com")
	ctx := context.Background()
	stored := p.recordVersion(t, caBindingYAML(t, ""), strings.Repeat("c", 40))
	if err := p.e.srv.registerCertBindings(ctx, "shop", stored, func(string) {}); err != nil {
		t.Fatal(err)
	}
	before := fullRows(t, p.e, "shop")
	if len(before) != 1 || before[0].CA != "" {
		t.Fatalf("test setup: records = %+v", before)
	}
	issued := recordCertCAs(t, p.e)
	p.touch(t, "build-fail", "worker")
	if _, err := p.deploy(false); err == nil || !strings.Contains(err.Error(), "docker compose build failed") {
		t.Fatalf("deploy = %v, want the build to fail it\n%s", err, p.output())
	}
	if got := fullRows(t, p.e, "shop"); !reflect.DeepEqual(got, before) {
		t.Errorf("records = %+v, want them as before the deploy: %+v", got, before)
	}
	if got := issued(); !reflect.DeepEqual(got, []string{"keep.example.com "}) {
		t.Errorf("the edge last issued %q, want keep.example.com from the default CA again", got)
	}
	const line = "put back the cert binding for keep.example.com as it was before this deploy (the deploy failed)"
	if !strings.Contains(p.output(), line) {
		t.Errorf("deploy log lacks %q:\n%s", line, p.output())
	}
}

// The clean-up gives each record it keeps the values it had before the deploy: one the deploy rewrote under
// the same name, and one it wrote under the current name for a binding an older release had named
// differently (that record was pruned). A record with none before is the deploy's own: kept as it is when the
// stored mooring.yaml names its binding, removed when not. Rows the legacy form saved are left alone. It runs
// on a context of its own.
func TestFailedDeployCleanupRestoresKeptRecords(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	stored := certBindingDef(t, "keep.example.com", "renamed.example.com", "added.example.com")
	if err := e.srv.applyDefinition(ctx, "shop", stored, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	row := func(name, host, ca string) cfgstore.CertBinding {
		return cfgstore.CertBinding{BindingName: name, Hostname: host, SyncDirRel: definition.ManagedCertDir("web", host), Required: true, CA: ca}
	}
	legacyForm := cfgstore.CertBinding{BindingName: "broker", Hostname: "mqtt.example.com", SyncDirRel: "certs/broker"}
	prev := []cfgstore.CertBinding{
		row(certBindingKey("web", "keep.example.com"), "keep.example.com", ""),
		row(legacyCertBindingKey("web", "renamed.example.com"), "renamed.example.com", "other"),
		legacyForm,
	}
	// As the failed deploy left them: CAs changed, the old name replaced, two bindings added.
	for _, cb := range []cfgstore.CertBinding{
		row(certBindingKey("web", "keep.example.com"), "keep.example.com", "internal"),
		row(certBindingKey("web", "renamed.example.com"), "renamed.example.com", "internal"),
		row(certBindingKey("web", "added.example.com"), "added.example.com", "internal"),
		row(certBindingKey("web", "new.example.com"), "new.example.com", "internal"),
		{BindingName: "broker", Hostname: "mqtt.example.com", SyncDirRel: "certs/broker", CA: "internal"},
	} {
		saveRow(t, e, "shop", cb)
	}
	rd := e.srv.appRunDir("shop")
	writeCertCopy(t, rd, "web", "new.example.com")
	last := recordCertHosts(t, e)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	var lines []string
	e.srv.dropFailedDeployCertBindings(cancelled, "shop", prev, func(l string) { lines = append(lines, l) })
	want := []cfgstore.CertBinding{
		row(certBindingKey("web", "added.example.com"), "added.example.com", "internal"),
		row(certBindingKey("web", "keep.example.com"), "keep.example.com", ""),
		row(certBindingKey("web", "renamed.example.com"), "renamed.example.com", "other"),
		{BindingName: "broker", Hostname: "mqtt.example.com", SyncDirRel: "certs/broker", CA: "internal"},
	}
	got := fullRows(t, e, "shop")
	byName := map[string]cfgstore.CertBinding{}
	for _, r := range got {
		byName[r.BindingName] = r
	}
	if len(got) != len(want) {
		t.Errorf("records = %+v, want %+v", got, want)
	}
	for _, w := range want {
		if g, ok := byName[w.BindingName]; !ok || !sameCertBindingRecord(g, w) || g.BindingName != w.BindingName {
			t.Errorf("record %s = %+v (present %v), want %+v", w.BindingName, g, ok, w)
		}
	}
	if !gone(copyOf(rd, "web", "new.example.com", "tls.key")) {
		t.Error("the binding the deploy added and the stored mooring.yaml lacks loses its copy")
	}
	wantLines := []string{
		"removed the cert binding for new.example.com (the deploy failed, and the deployed mooring.yaml doesn't have it)",
		"put back the cert binding for keep.example.com as it was before this deploy (the deploy failed)",
		"put back the cert binding for renamed.example.com as it was before this deploy (the deploy failed)",
	}
	if !reflect.DeepEqual(lines, wantLines) {
		t.Errorf("lines = %q, want %q", lines, wantLines)
	}
	if got := last(); !reflect.DeepEqual(got, []string{"added.example.com", "keep.example.com", "mqtt.example.com", "renamed.example.com"}) {
		t.Errorf("the edge was last reconciled with %v", got)
	}
}

// The put-back doesn't need the stored mooring.yaml: when it can't be read nothing is removed, but a row that
// stays still gets its values from before the deploy.
func TestFailedDeployCleanupPutsBackWithoutTheStoredDefinition(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	other := definition.NewStore(e.srv.db, bytes.Repeat([]byte{7}, 32))
	if _, err := other.SaveCanonical(ctx, certBindingDef(t, "keep.example.com"), "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	prev := []cfgstore.CertBinding{{BindingName: certBindingKey("web", "keep.example.com"), Hostname: "keep.example.com",
		SyncDirRel: definition.ManagedCertDir("web", "keep.example.com"), Required: true}}
	changed := prev[0]
	changed.CA = "internal"
	saveRow(t, e, "shop", changed)
	saveBinding(t, e, "shop", "web", "added.example.com")
	var lines []string
	e.srv.dropFailedDeployCertBindings(ctx, "shop", prev, func(l string) { lines = append(lines, l) })
	if got := fullRows(t, e, "shop"); len(got) != 2 || got[1].Hostname != "keep.example.com" || got[1].CA != "" {
		t.Fatalf("records = %+v, want added.example.com's kept and keep.example.com's CA put back", got)
	}
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "warning: the stored mooring.yaml could not be read, so the cert bindings this deploy added were kept: ") ||
		lines[1] != "put back the cert binding for keep.example.com as it was before this deploy (the deploy failed)" {
		t.Fatalf("lines = %q", lines)
	}
}

// Nothing to put back: the edge isn't asked to reconcile.
func TestFailedDeployCleanupWithNothingChangedLeavesTheEdge(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	stored := certBindingDef(t, "keep.example.com")
	if err := e.srv.applyDefinition(ctx, "shop", stored, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	saveBinding(t, e, "shop", "web", "keep.example.com")
	prev := fullRows(t, e, "shop")
	last := recordCertHosts(t, e)
	e.srv.dropFailedDeployCertBindings(ctx, "shop", prev, func(l string) { t.Errorf("line %q", l) })
	if got := last(); got != nil {
		t.Errorf("the edge was reconciled with %v", got)
	}
}

// A record the clean-up can't put back is said in the deploy log and Mooring's log; the others are still put
// back, and the edge is reconciled.
func TestFailedDeployCleanupRestoreRefused(t *testing.T) {
	e := redirectEnv(t)
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx := context.Background()
	stored := certBindingDef(t, "a.example.com", "b.example.com")
	if err := e.srv.applyDefinition(ctx, "shop", stored, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	var prev []cfgstore.CertBinding
	for _, h := range []string{"a.example.com", "b.example.com"} {
		prev = append(prev, cfgstore.CertBinding{BindingName: certBindingKey("web", h), Hostname: h, SyncDirRel: definition.ManagedCertDir("web", h), Required: true})
		cb := prev[len(prev)-1]
		cb.CA = "internal"
		saveRow(t, e, "shop", cb)
	}
	if _, err := e.srv.db.Exec(`CREATE TRIGGER v038g_no_restore BEFORE UPDATE ON app_cert_bindings WHEN NEW.hostname = 'a.example.com' BEGIN SELECT RAISE(ABORT, 'restore refused for test'); END`); err != nil {
		t.Fatal(err)
	}
	last := recordCertHosts(t, e)
	var lines []string
	e.srv.dropFailedDeployCertBindings(ctx, "shop", prev, func(l string) { lines = append(lines, l) })
	const warn = "warning: the cert binding records this deploy changed could not all be put back as they were: a.example.com: "
	if len(lines) != 2 || !strings.HasPrefix(lines[1], warn) || !strings.Contains(lines[1], "restore refused for test") ||
		lines[0] != "put back the cert binding for b.example.com as it was before this deploy (the deploy failed)" {
		t.Fatalf("lines = %q, want b's put-back line, then %q…", lines, warn)
	}
	if !strings.Contains(logs.String(), `msg="deploy: could not put back the cert binding records a failed deploy changed" project=shop`) {
		t.Errorf("log lacks the warning:\n%s", logs.String())
	}
	for _, r := range fullRows(t, e, "shop") {
		if want := map[string]string{"a.example.com": "internal", "b.example.com": ""}[r.Hostname]; r.CA != want {
			t.Errorf("%s: CA %q, want %q", r.Hostname, r.CA, want)
		}
	}
	if last() == nil {
		t.Error("the edge must be reconciled after b's put-back")
	}
}

// ---- Item 2: a paced start that failed after compose created a container counts as started ----

// leaveContainerOnFailedUp makes p's container view list a container of svc in state, with an id it never
// had, once an `up … -- <svc>` failed: what compose leaves when it created the new container (and maybe
// started it) before the call failed.
func leaveContainerOnFailedUp(p *pacedDeployEnv, svc, state string) {
	base := p.e.srv.snapFn
	p.e.srv.snapFn = func() *monitor.Snapshot {
		snap := base()
		failed := p.docker.failed()
		for i, c := range p.docker.calls() {
			f := strings.Fields(c)
			if failed[i] && strings.Contains(c, " up ") && len(f) > 2 && f[len(f)-2] == "--" && f[len(f)-1] == svc {
				snap.Apps[0].Services = append(snap.Apps[0].Services, monitor.ServiceStatus{
					Service: svc, ContainerID: fmt.Sprintf("%064x", 0xfee00+i), State: state, Inspected: true,
				})
				break
			}
		}
		return snap
	}
}

// failViewAfterFailedUp makes p's container view unreadable (the list failed) once an `up` failed.
func failViewAfterFailedUp(p *pacedDeployEnv) {
	base := p.e.srv.snapFn
	p.e.srv.snapFn = func() *monitor.Snapshot {
		snap := base()
		if len(p.docker.failed()) > 0 {
			snap.ListFailed = true
		}
		return snap
	}
}

// The app's compose file after a paced deploy of startedEnv that failed: the new one (it mounts the binding's
// copy), or none (the app had none before, so the put-back removes it).
func composeAfter(t *testing.T, p *pacedDeployEnv) string {
	t.Helper()
	b, err := os.ReadFile(appComposeFile(p.e.srv, "shop"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ""
	case err != nil:
		t.Fatal(err)
	}
	return string(b)
}

// A paced deploy that can't compare the running services (no compose hashes) still reads the app's
// containers before its rollout: a failed start that left nothing new then started nothing, as before (the old
// container of the service isn't taken for one of the new release).
func TestPacedRolloutWithoutComposeHashesJudgesFailedStarts(t *testing.T) {
	p := startedEnv(t)
	script, err := os.ReadFile(p.docker.dir + "/docker")
	if err != nil {
		t.Fatal(err)
	}
	hashes := []byte(`cat "$d/hashes"` + "\n\texit 0 ;;")
	if !bytes.Contains(script, hashes) {
		t.Fatal("test setup: the stand-in must answer config --hash")
	}
	if err := os.WriteFile(p.docker.dir+"/docker", bytes.Replace(script, hashes, []byte("exit 1 ;;"), 1), 0o755); err != nil {
		t.Fatal(err)
	}
	p.docker.failUp(t, "all")
	if _, err := p.deploy(false); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
		t.Fatalf("deploy = %v\n%s", err, p.output())
	}
	if !strings.Contains(p.output(), "could not compare the running services with this deploy (compose config: ") {
		t.Fatalf("test setup: the hashes must fail:\n%s", p.output())
	}
	if rows, key := bindingKept(t, p.e, "web", "new.example.com"); len(rows) != 0 || !gone(copyOf(p.e.srv.appRunDir("shop"), "web", "new.example.com", "tls.key")) {
		t.Fatalf("rows = %q, key = %q: nothing of the new release exists", rows, key)
	}
	if got := composeAfter(t, p); got != "" {
		t.Fatalf("the compose file this deploy wrote must go:\n%s", got)
	}
}

// A paced start of a release job's dependency that failed, while the dependency runs all the same, counts as
// started, as for the all-at-once start: the new release's bindings stay when the job then fails.
func TestFailedReleaseDepStartThatRunsCountsAsStarted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		running bool
	}{{"the dependency runs", true}, {"the dependency didn't start", false}} {
		t.Run(tc.name, func(t *testing.T) {
			p := newReleaseEnv(t, releaseBindingYAML, releaseInitial()) // db has no container: the job starts it
			p.e.srv.caddyCertRoot = fakeCaddyLeaves(t, "new.example.com")
			p.docker.failUp(t, "db")
			if tc.running {
				leaveContainerOnFailedUp(p, "db", "running")
			}
			p.touch(t, "run-fail", "")
			if _, err := p.deploy(false); err == nil || !strings.Contains(err.Error(), "release job failed") {
				t.Fatalf("deploy = %v\n%s", err, p.output())
			}
			if !p.docker.failed()[callIndex(p.docker.calls(), " up -d --no-deps --no-build -- db")] {
				t.Fatalf("test setup: db's start must fail:\n%s", strings.Join(p.docker.calls(), "\n"))
			}
			rows, key := bindingKept(t, p.e, "db", "new.example.com")
			if tc.running {
				if !reflect.DeepEqual(rows, []string{certBindingKey("db", "new.example.com")}) || key != "PEM.key" {
					t.Fatalf("rows = %q, key = %q: db runs the new release", rows, key)
				}
				return
			}
			if len(rows) != 0 || !gone(copyOf(p.e.srv.appRunDir("shop"), "db", "new.example.com", "tls.key")) {
				t.Fatalf("rows = %q, key = %q: nothing of the new release runs", rows, key)
			}
		})
	}
}

// A paced deploy whose every start failed is handled as one that started the new release when a failed start
// left a container of it, as a failed all-at-once up is: what the deploy stopped is removed, never started again.
// When none was left, nothing of the new release exists: what it stopped is started again.
func TestPacedDeployFailedStartsAndWhatTheDeployStopped(t *testing.T) {
	for _, left := range []bool{true, false} {
		t.Run(fmt.Sprintf("a container left: %v", left), func(t *testing.T) {
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
			ctrs := []*fakeCtr{web}
			if left {
				// Created by the failed up: the read plane lists it from that call on.
				ctrs = append(ctrs, &fakeCtr{ID: strings.Repeat("fe", 32), Name: "shop-web-2", Project: "shop", Service: "web", AppearsOn: " -- web"})
			}
			m := newMountDeploy(t, ctrs...)
			web.Mounts = []fakeMount{m.bind("data", true)}
			m.paced()
			m.docker.failUp(t, "all")
			m.e.srv.snapFn = func() *monitor.Snapshot {
				cs := []monitor.ServiceStatus{{Service: "web", ContainerID: webID, State: "exited", Inspected: true}}
				return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop", Services: cs}}}
			}
			_, err := m.deployWith(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"), false)
			if err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
				t.Fatalf("deploy = %v\n%s", err, m.output())
			}
			calls := strings.Join(m.docker.calls(), "\n")
			up, start, rm := m.index(" up ", true), startCall(m, webID), m.index("rm -f -- "+webID, false)
			if m.index("stop -- "+webID, false) < 0 || up < 0 {
				t.Fatalf("test setup: web must be stopped and the rollout's up run:\n%s", calls)
			}
			if left {
				if start >= 0 || rm < up {
					t.Fatalf("web must be removed after the up, never started again:\n%s", calls)
				}
				if want := "removed shop-web-1: it was stopped before writing the new release, and the deploy had started the new release when it failed"; !strings.Contains(m.output(), want) {
					t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
				}
				return
			}
			if start < up || rm >= 0 {
				t.Fatalf("web must be started again, never removed:\n%s", calls)
			}
			if want := "started shop-web-1 again: the deploy ended before it started the new release"; !strings.Contains(m.output(), want) {
				t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
			}
		})
	}
}

// ---- Item 3: the apps the one-time pass couldn't read are registered once they read ----

// pendingApps is the pass's list of apps still to register (nil: no row).
func pendingApps(t *testing.T, e *testEnv) []string {
	t.Helper()
	var v string
	err := e.srv.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, certBindingRecordsPendingSetting).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		t.Fatalf("pending row %q: %v", v, err)
	}
	return out
}

// pendingEnv is app shop stored with web's bindings on a.example.com and b.example.com, a.example.com's record
// missing; and the apps in unreadable stored under another key (their mooring.yaml no longer verifies), each
// with web's binding on <app>.example.com and no record.
func pendingEnv(t *testing.T, unreadable ...string) *testEnv {
	t.Helper()
	e := redirectEnv(t)
	ctx := context.Background()
	if err := e.srv.applyDefinition(ctx, "shop", certBindingDef(t, "a.example.com", "b.example.com"), "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	saveBinding(t, e, "shop", "web", "b.example.com")
	other := definition.NewStore(e.srv.db, bytes.Repeat([]byte{7}, 32))
	for _, app := range unreadable {
		d := certBindingDef(t, app+".example.com")
		d.Metadata.Slug = app
		if _, err := other.SaveCanonical(ctx, d, "git deploy: 1", testDeploySHA); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// makeReadable stores app's mooring.yaml again, under the server's key: it reads from now on.
func makeReadable(t *testing.T, e *testEnv, app string) {
	t.Helper()
	d := certBindingDef(t, app+".example.com")
	d.Metadata.Slug = app
	if _, err := e.srv.defStore.SaveCanonical(context.Background(), d, "git deploy: 2", testDeploySHA); err != nil {
		t.Fatal(err)
	}
}

// The first pass lists the apps it couldn't read. At a later start, each listed app that reads now gets its
// missing records (once) and leaves the list; one that still can't be read stays, with a warning; one deleted
// meanwhile is dropped. No other app is looked at again: a record removed since stays removed.
func TestCertBindingRecordsRegisterUnreadableAppsOnceTheyRead(t *testing.T) {
	e := pendingEnv(t, "alpha", "beta", "gamma")
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx := context.Background()
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 1 || !markerSet(t, e) {
		t.Fatalf("first pass: %d, %v, marker %v", n, err, markerSet(t, e))
	}
	if got := pendingApps(t, e); !reflect.DeepEqual(got, []string{"alpha", "beta", "gamma"}) {
		t.Fatalf("pending = %q", got)
	}
	for _, app := range []string{"alpha", "beta", "gamma"} {
		want := `level=WARN msg="cert bindings: the stored mooring.yaml could not be read, so its cert bindings were not registered (tried again at every start until it reads)" app=` + app
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}
	// Since then: a failed deploy removed shop's record, alpha reads again, gamma was deleted.
	if _, err := e.srv.dropDefinitionCertBinding(ctx, "shop", "web", "a.example.com"); err != nil {
		t.Fatal(err)
	}
	makeReadable(t, e, "alpha")
	if err := e.srv.defStore.DeleteApp(ctx, "gamma"); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	last := recordCertHosts(t, e)
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 1 {
		t.Fatalf("second pass: %d, %v", n, err)
	}
	if got := bindingNamesOf(t, e, "alpha"); !reflect.DeepEqual(got, []string{certBindingKey("web", "alpha.example.com")}) {
		t.Errorf("alpha's records = %q", got)
	}
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "b.example.com")}) {
		t.Errorf("shop's records = %q: shop was read at the first pass, so the record removed since stays removed", got)
	}
	if got := pendingApps(t, e); !reflect.DeepEqual(got, []string{"beta"}) {
		t.Errorf("pending = %q, want beta only", got)
	}
	if !strings.Contains(logs.String(), `app=beta`) || strings.Contains(logs.String(), "app=gamma") || strings.Contains(logs.String(), "app=shop") {
		t.Errorf("log:\n%s", logs.String())
	}
	if got := last(); got == nil {
		t.Error("the edge must be reconciled after alpha's record")
	}
	// beta reads too: registered, and the list is gone.
	makeReadable(t, e, "beta")
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 1 {
		t.Fatalf("third pass: %d, %v", n, err)
	}
	if got := bindingNamesOf(t, e, "beta"); !reflect.DeepEqual(got, []string{certBindingKey("web", "beta.example.com")}) {
		t.Errorf("beta's records = %q", got)
	}
	if got := pendingApps(t, e); got != nil {
		t.Errorf("pending = %q, want no row", got)
	}
	// From now on the pass does nothing, also for a record a failed deploy removes.
	if _, err := e.srv.dropDefinitionCertBinding(ctx, "alpha", "web", "alpha.example.com"); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 0 {
		t.Fatalf("fourth pass: %d, %v", n, err)
	}
	if got := bindingNamesOf(t, e, "alpha"); len(got) != 0 {
		t.Errorf("alpha's records = %q", got)
	}
}

// With every app read, the first pass leaves no list; a list a pass that didn't finish left is replaced.
func TestCertBindingRecordsNoPendingRow(t *testing.T) {
	e := pendingEnv(t)
	if _, err := e.srv.db.Exec(`INSERT INTO settings(key, value) VALUES(?, '["old"]')`, certBindingRecordsPendingSetting); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.registerCertBindingRecords(context.Background()); err != nil || n != 1 || !markerSet(t, e) {
		t.Fatalf("pass: %d, %v, marker %v", n, err, markerSet(t, e))
	}
	if got := pendingApps(t, e); got != nil {
		t.Errorf("pending = %q, want no row", got)
	}
}

// A database error at a later start leaves the list as it was, so the next start tries again; what was
// written before the error is not written twice.
func TestCertBindingRecordsPendingDatabaseErrors(t *testing.T) {
	t.Run("list write", func(t *testing.T) {
		e := pendingEnv(t, "alpha")
		ctx := context.Background()
		if _, err := e.srv.registerCertBindingRecords(ctx); err != nil {
			t.Fatal(err)
		}
		makeReadable(t, e, "alpha")
		if _, err := e.srv.db.Exec(`CREATE TRIGGER v038g_no_list BEFORE DELETE ON settings WHEN OLD.key = '` + certBindingRecordsPendingSetting + `' BEGIN SELECT RAISE(ABORT, 'list refused for test'); END`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.registerCertBindingRecords(ctx); err == nil || !strings.Contains(err.Error(), "list refused for test") {
			t.Fatalf("pass = %v", err)
		}
		if got := pendingApps(t, e); !reflect.DeepEqual(got, []string{"alpha"}) {
			t.Fatalf("pending = %q, want it unchanged", got)
		}
		if _, err := e.srv.db.Exec(`DROP TRIGGER v038g_no_list`); err != nil {
			t.Fatal(err)
		}
		if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 0 || pendingApps(t, e) != nil {
			t.Fatalf("pass again: %d, %v, pending %q", n, err, pendingApps(t, e))
		}
		if got := bindingNamesOf(t, e, "alpha"); !reflect.DeepEqual(got, []string{certBindingKey("web", "alpha.example.com")}) {
			t.Errorf("alpha's records = %q", got)
		}
	})
	t.Run("record write", func(t *testing.T) {
		e := pendingEnv(t, "alpha")
		ctx := context.Background()
		if _, err := e.srv.registerCertBindingRecords(ctx); err != nil {
			t.Fatal(err)
		}
		makeReadable(t, e, "alpha")
		refuseRecordWrite(t, e, "alpha.example.com")
		if _, err := e.srv.registerCertBindingRecords(ctx); err == nil || !strings.Contains(err.Error(), "database is locked (test)") {
			t.Fatalf("pass = %v", err)
		}
		if got := pendingApps(t, e); !reflect.DeepEqual(got, []string{"alpha"}) {
			t.Fatalf("pending = %q, want it unchanged", got)
		}
	})
	t.Run("list unreadable", func(t *testing.T) {
		e := pendingEnv(t, "alpha")
		ctx := context.Background()
		if _, err := e.srv.registerCertBindingRecords(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.db.Exec(`UPDATE settings SET value = 'alpha' WHERE key = ?`, certBindingRecordsPendingSetting); err != nil {
			t.Fatal(err)
		}
		makeReadable(t, e, "alpha")
		if _, err := e.srv.registerCertBindingRecords(ctx); err == nil {
			t.Fatal("pass = nil, want the list's read error")
		}
		if got := bindingNamesOf(t, e, "alpha"); len(got) != 0 {
			t.Errorf("alpha's records = %q", got)
		}
	})
}

// A binding whose record the store refuses (not a database error) is skipped with a warning, and the pass
// goes on with the app's other bindings.
func TestCertBindingRecordsSkipARecordTheStoreRefuses(t *testing.T) {
	e := redirectEnv(t)
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	d := certBindingDef(t, "bad.example.com", "ok.example.com")
	// No stored mooring.yaml can hold this hostname today; the store refuses the record name it gives.
	d.Spec.Compose.Services["web"].CertBindings[0].Hostname = "bad host.example.com"
	n, err := e.srv.registerAppCertBindingRecords(context.Background(), "shop", d)
	if err != nil || n != 1 {
		t.Fatalf("registerAppCertBindingRecords = %d, %v", n, err)
	}
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "ok.example.com")}) {
		t.Errorf("records = %q", got)
	}
	want := `level=WARN msg="cert bindings: a cert binding of the stored mooring.yaml was not registered" app=shop service=web hostname="bad host.example.com" reason="binding name must be a simple identifier"`
	if !strings.Contains(logs.String(), want) {
		t.Errorf("log lacks %q:\n%s", want, logs.String())
	}
}
