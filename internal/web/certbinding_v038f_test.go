package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
)

// ---- Item 1: a failed deploy keeps the cert bindings of a version it started ----

// startedEnv is app shop deployed before with no cert binding (web runs an older definition), against the
// fake docker CLI, with a mooring.yaml staged that adds web's binding on new.example.com (the edge holds its
// leaf).
func startedEnv(t *testing.T) *pacedDeployEnv {
	t.Helper()
	p := newPacedServer(t, map[string]string{"web": "nginx:1.27"}, []monitor.ServiceStatus{
		{Service: "web", ContainerID: strings.Repeat("ab", 32), State: "running", Health: "healthy", Inspected: true, ConfigHash: testConfigHash("web-before"), ImageID: testImageID("nginx:1.27")},
	})
	p.e.srv.defStore = definition.NewStore(p.e.srv.db, make([]byte, 32))
	p.e.srv.caddyCertRoot = fakeCaddyLeaves(t, "new.example.com")
	if _, err := p.e.srv.defStore.SaveCanonical(context.Background(), certBindingDef(t), "git deploy: 1111111", strings.Repeat("1", 40)); err != nil {
		t.Fatal(err)
	}
	p.connect(t, string(mustCanonical(t, certBindingDef(t, "new.example.com"))))
	return p
}

// refuseDefinitionSave makes storing a git deploy's mooring.yaml fail (applyDefinition, after the start).
func refuseDefinitionSave(t *testing.T, e *testEnv) {
	t.Helper()
	if _, err := e.srv.db.Exec(`CREATE TRIGGER v038f_no_store BEFORE INSERT ON definition_versions WHEN NEW.note LIKE 'git deploy:%' BEGIN SELECT RAISE(ABORT, 'save refused for test'); END`); err != nil {
		t.Fatal(err)
	}
}

// bindingKept reports whether service's binding on host still has its record and the key copied for it.
func bindingKept(t *testing.T, e *testEnv, service, host string) (rows []string, key string) {
	t.Helper()
	return bindingNamesOf(t, e, "shop"), fileText(copyOf(e.srv.appRunDir("shop"), service, host, "tls.key"))
}

func TestFailedDeployKeepsTheBindingsOfAVersionItStarted(t *testing.T) {
	wantRows := []string{certBindingKey("web", "new.example.com")}
	t.Run("all at once: the up started it, then the save failed", func(t *testing.T) {
		p := startedEnv(t)
		refuseDefinitionSave(t, p.e)
		if _, err := p.deploy(true); err == nil || !strings.HasPrefix(err.Error(), "apply definition") {
			t.Fatalf("deploy = %v, want it to fail storing mooring.yaml\n%s", err, p.output())
		}
		if rows, key := bindingKept(t, p.e, "web", "new.example.com"); !reflect.DeepEqual(rows, wantRows) || key != "PEM.key" {
			t.Fatalf("rows = %q, key = %q: the running version's binding must keep both", rows, key)
		}
	})
	t.Run("paced: the rollout started it, then the save failed", func(t *testing.T) {
		p := startedEnv(t)
		refuseDefinitionSave(t, p.e)
		if _, err := p.deploy(false); err == nil || !strings.HasPrefix(err.Error(), "apply definition") {
			t.Fatalf("deploy = %v\n%s", err, p.output())
		}
		if got := p.docker.ups(); !reflect.DeepEqual(got, []string{"web"}) {
			t.Fatalf("test setup: the rollout must start web, started %v", got)
		}
		if rows, key := bindingKept(t, p.e, "web", "new.example.com"); !reflect.DeepEqual(rows, wantRows) || key != "PEM.key" {
			t.Fatalf("rows = %q, key = %q", rows, key)
		}
	})
	t.Run("all at once: the up failed after compose ran", func(t *testing.T) {
		p := startedEnv(t)
		p.docker.failUp(t, "all")
		if _, err := p.deploy(true); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
			t.Fatalf("deploy = %v\n%s", err, p.output())
		}
		if rows, key := bindingKept(t, p.e, "web", "new.example.com"); !reflect.DeepEqual(rows, wantRows) || key != "PEM.key" {
			t.Fatalf("rows = %q, key = %q: compose may have started some containers", rows, key)
		}
	})
	t.Run("paced: the rollout started nothing", func(t *testing.T) {
		p := startedEnv(t)
		p.docker.failUp(t, "all")
		if _, err := p.deploy(false); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
			t.Fatalf("deploy = %v\n%s", err, p.output())
		}
		if rows, key := bindingKept(t, p.e, "web", "new.example.com"); len(rows) != 0 || !gone(copyOf(p.e.srv.appRunDir("shop"), "web", "new.example.com", "tls.key")) {
			t.Fatalf("rows = %q, key = %q: nothing of the new version started, so its binding goes", rows, key)
		}
		if got := composeAfter(t, p); got != "" {
			t.Fatalf("the app had no compose file before the deploy; the one it wrote must go:\n%s", got)
		}
	})
	// As a failed all-at-once up: compose creates the new container before it starts it (and a call cut off by
	// its timeout may have started it), so a failed paced start that left one counts as started.
	t.Run("paced: a start failed after compose created the container", func(t *testing.T) {
		p := startedEnv(t)
		p.docker.failUp(t, "all")
		leaveContainerOnFailedUp(p, "web", "created")
		if _, err := p.deploy(false); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
			t.Fatalf("deploy = %v\n%s", err, p.output())
		}
		if rows, key := bindingKept(t, p.e, "web", "new.example.com"); !reflect.DeepEqual(rows, wantRows) || key != "PEM.key" {
			t.Fatalf("rows = %q, key = %q: a container of the new version exists", rows, key)
		}
		if got := composeAfter(t, p); !strings.Contains(got, ".mooring/certs/web/new.example.com") {
			t.Fatalf("the new compose file must stay:\n%s", got)
		}
		const line = "kept the new compose file: a container of the new release of web exists although its start failed"
		if !strings.Contains(p.output(), line) || strings.Contains(p.output(), "removed the compose file this deploy wrote") {
			t.Fatalf("deploy log must say %q and put nothing back:\n%s", line, p.output())
		}
	})
	t.Run("paced: the app's containers can't be read after a failed start", func(t *testing.T) {
		p := startedEnv(t)
		p.docker.failUp(t, "all")
		failViewAfterFailedUp(p)
		if _, err := p.deploy(false); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
			t.Fatalf("deploy = %v\n%s", err, p.output())
		}
		if rows, key := bindingKept(t, p.e, "web", "new.example.com"); !reflect.DeepEqual(rows, wantRows) || key != "PEM.key" {
			t.Fatalf("rows = %q, key = %q: a container of the new version may exist", rows, key)
		}
		if got := composeAfter(t, p); !strings.Contains(got, ".mooring/certs/web/new.example.com") {
			t.Fatalf("the new compose file must stay:\n%s", got)
		}
		const line = "kept the new compose file: this app's containers could not be read to tell whether a failed start left a container of the new release"
		if !strings.Contains(p.output(), line) {
			t.Fatalf("deploy log lacks %q:\n%s", line, p.output())
		}
	})
}

// releaseBindingYAML is releaseYAML with db binding new.example.com.
const releaseBindingYAML = `apiVersion: mooring/v1
kind: App
metadata: {slug: app}
spec:
  compose:
    source: generated
    services:
      api:
        build: {language: go}
        depends_on: [db]
      cache:
        image: redis:7
      db:
        image: postgres:16
        depends_on: [cache]
        cert_bindings:
          - {hostname: new.example.com, mount: /etc/certs/new}
      worker:
        build: {language: go}
  release:
    service: api
    command: [/app/migrate, --rm, -x]
`

func TestFailedReleaseKeepsTheBindingsOfAVersionItStarted(t *testing.T) {
	wantRows := []string{certBindingKey("db", "new.example.com")}
	t.Run("the job started a dependency, then failed", func(t *testing.T) {
		p := newReleaseEnv(t, releaseBindingYAML, releaseInitial()) // db has no container: the job starts it
		p.e.srv.caddyCertRoot = fakeCaddyLeaves(t, "new.example.com")
		p.touch(t, "run-fail", "")
		if _, err := p.deploy(false); err == nil || !strings.Contains(err.Error(), "release job failed") {
			t.Fatalf("deploy = %v\n%s", err, p.output())
		}
		if callIndex(p.docker.calls(), " up -d --no-deps --no-build -- db") < 0 {
			t.Fatalf("test setup: db must be started for the job:\n%s", strings.Join(p.docker.calls(), "\n"))
		}
		if rows, key := bindingKept(t, p.e, "db", "new.example.com"); !reflect.DeepEqual(rows, wantRows) || key != "PEM.key" {
			t.Fatalf("rows = %q, key = %q: db runs the new version", rows, key)
		}
	})
	t.Run("the job ran, then the rollout started nothing", func(t *testing.T) {
		initial := append(releaseInitial(), monitor.ServiceStatus{Service: "db", ContainerID: dbCopy, State: "running", Health: "healthy", Inspected: true,
			ConfigHash: testConfigHash("db"), ImageID: testImageID("postgres:16")})
		p := newReleaseEnv(t, releaseBindingYAML, initial)
		p.e.srv.caddyCertRoot = fakeCaddyLeaves(t, "new.example.com")
		p.touch(t, "run-then-fail-up", "")
		if _, err := p.deploy(false); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
			t.Fatalf("deploy = %v\n%s", err, p.output())
		}
		// The job's release stays: its compose file is the app's, which restarts and scheduled tasks start from.
		if !strings.Contains(p.runDirCompose(t), ".mooring/certs/db/new.example.com") {
			t.Fatalf("test setup: the new compose file must stay:\n%s", p.runDirCompose(t))
		}
		if rows, key := bindingKept(t, p.e, "db", "new.example.com"); !reflect.DeepEqual(rows, wantRows) || key != "PEM.key" {
			t.Fatalf("rows = %q, key = %q", rows, key)
		}
	})
}

// A failed whole-project up started nothing only when it was refused before compose ran.
func TestUpMayHaveStarted(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"start guard refused it", &StartRefusal{Msg: "refused"}, false},
		{"write plane off", fmt.Errorf("x: %w", dockerexec.ErrWritePlaneDisabled), false},
		{"compose failed", errors.New("exit status 1"), true},
		{"refused retry after a reap", errors.New("refused"), true},
		{"cut off", context.DeadlineExceeded, true},
	} {
		if got := upMayHaveStarted(tc.err); got != tc.want {
			t.Errorf("%s: upMayHaveStarted = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A binding that had its record before the deploy keeps it when the deploy fails before starting anything,
// although the stored mooring.yaml doesn't name it: an earlier deploy that started its version and then
// failed left it, and that version's containers mount its key.
func TestFailedDeployKeepsBindingsAnEarlierStartedVersionUses(t *testing.T) {
	p := startedEnv(t)
	refuseDefinitionSave(t, p.e)
	if _, err := p.deploy(true); err == nil {
		t.Fatal("the first deploy must fail after the start")
	}
	if _, err := p.e.srv.db.Exec(`DROP TRIGGER v038f_no_store`); err != nil {
		t.Fatal(err)
	}
	// The same commit again, this time failing before anything starts.
	p.docker.failUp(t, "all")
	if _, err := p.deploy(false); err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
		t.Fatalf("second deploy = %v\n%s", err, p.output())
	}
	if rows, key := bindingKept(t, p.e, "web", "new.example.com"); !reflect.DeepEqual(rows, []string{certBindingKey("web", "new.example.com")}) || key != "PEM.key" {
		t.Fatalf("rows = %q, key = %q: the first deploy's running containers mount it", rows, key)
	}
}

// ---- Item 3: a record that can't be written fails the deploy ----

// refuseRecordWrite makes every write of a cert-binding record on host fail, as a database error would.
func refuseRecordWrite(t *testing.T, e *testEnv, host string) {
	t.Helper()
	if _, err := e.srv.db.Exec(`CREATE TRIGGER v038f_no_record BEFORE INSERT ON app_cert_bindings WHEN NEW.hostname = '` + host + `' BEGIN SELECT RAISE(ABORT, 'database is locked (test)'); END`); err != nil {
		t.Fatal(err)
	}
}

const recordFailedSuffix = " — the deploy stopped before building anything; deploy again once Mooring's database accepts writes"

func TestDeployFailsWhenACertBindingRecordCannotBeWritten(t *testing.T) {
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "a.example.com", "b.example.com", "keep.example.com")
	ctx := context.Background()
	stored := certBindingDef(t, "keep.example.com")
	if err := e.srv.registerCertBindings(ctx, "shop", stored, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.applyDefinition(ctx, "shop", stored, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	rd := e.srv.appRunDir("shop")
	writeCertCopy(t, rd, "web", "keep.example.com")
	refuseRecordWrite(t, e, "b.example.com")

	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), string(mustCanonical(t, certBindingDef(t, "a.example.com", "b.example.com", "keep.example.com"))))
	cfg := configureRepo(t, e, "shop", sha)
	var lines []string
	_, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(l string) { lines = append(lines, l) })
	const prefix = `cert_binding "b.example.com" (service "web") could not be registered: `
	if err == nil || !strings.HasPrefix(err.Error(), prefix) || !strings.Contains(err.Error(), "database is locked (test)") || !strings.HasSuffix(err.Error(), recordFailedSuffix) {
		t.Fatalf("deploy = %v, want %q…(the database error)…%q", err, prefix, recordFailedSuffix)
	}
	if got, _, _ := e.srv.gitStore.Get(context.Background(), "shop"); got.UpdateState != "update_blocked" {
		t.Errorf("state = %q, want update_blocked", got.UpdateState)
	}
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "keep.example.com")}) {
		t.Errorf("rows = %q, want only the deployed binding's (a.example.com's, written before the failure, removed again)", got)
	}
	if got := fileText(copyOf(rd, "web", "keep.example.com", "tls.key")); got != "OLD key" {
		t.Errorf("the deployed binding's copy is untouched: %q", got)
	}
	for _, h := range []string{"a.example.com", "b.example.com"} {
		if !gone(copyOf(rd, "web", h, "tls.key")) {
			t.Errorf("no key may be copied for %s", h)
		}
	}
	for _, l := range lines {
		if strings.Contains(l, "issue") || strings.Contains(l, "docker compose") {
			t.Errorf("the deploy must stop before the cert wait and the build: %q", l)
		}
	}
	var n int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM deploys WHERE project='shop'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("deploy records = %d (%v), want none", n, err)
	}
}

// fullRows is every record of project with every field.
func fullRows(t *testing.T, e *testEnv, project string) []cfgstore.CertBinding {
	t.Helper()
	rows, err := e.srv.cfgStore.CertBindings(project)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// A failed write puts the records back as they were before the call: the ones it wrote are removed (a
// renamed binding keeps its old record), the one it rewrote gets its CA back, and nothing is pruned.
func TestCertBindingRecordWriteFailurePutsTheRecordsBack(t *testing.T) {
	e := redirectEnv(t)
	e.srv.cfg.Edge.CAs = []config.EdgeCA{{Name: "internal", DirectoryURL: "https://acme.example/directory"}}
	ctx := context.Background()
	for _, cb := range []cfgstore.CertBinding{
		{BindingName: certBindingKey("web", "keep.example.com"), Hostname: "keep.example.com", SyncDirRel: definition.ManagedCertDir("web", "keep.example.com"), Required: true},
		{BindingName: legacyCertBindingKey("web", "old.example.com"), Hostname: "old.example.com", SyncDirRel: definition.ManagedCertDir("web", "old.example.com"), Required: true},
		{BindingName: certBindingKey("web", "gone.example.com"), Hostname: "gone.example.com", SyncDirRel: definition.ManagedCertDir("web", "gone.example.com"), Required: true},
		{BindingName: "broker", Hostname: "mqtt.example.com", SyncDirRel: "certs/broker"},
	} {
		saveRow(t, e, "shop", cb)
	}
	before := fullRows(t, e, "shop")
	rd := e.srv.appRunDir("shop")
	writeCertCopy(t, rd, "web", "gone.example.com")
	refuseRecordWrite(t, e, "z.example.com")
	d := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n"+
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n"+
		"          - {hostname: keep.example.com, mount: /etc/certs/keep, ca: internal}\n"+
		"          - {hostname: old.example.com, mount: /etc/certs/old}\n"+
		"          - {hostname: z.example.com, mount: /etc/certs/z}\n")
	var lines []string
	err := e.srv.registerCertBindings(ctx, "shop", d, func(l string) { lines = append(lines, l) })
	if err == nil || !strings.HasPrefix(err.Error(), `cert_binding "z.example.com" (service "web") could not be registered: `) {
		t.Fatalf("registerCertBindings = %v", err)
	}
	if got := fullRows(t, e, "shop"); !reflect.DeepEqual(got, before) {
		t.Errorf("records =\n%+v\nwant them as before the call:\n%+v", got, before)
	}
	if got := fileText(copyOf(rd, "web", "gone.example.com", "tls.key")); got != "OLD key" {
		t.Errorf("nothing is pruned: gone.example.com's copy = %q", got)
	}
	if len(lines) != 0 {
		t.Errorf("lines = %q", lines)
	}
}

// When the records it wrote can't be removed again, the deploy still fails with the write's error, and the
// deploy log and Mooring's log say so.
func TestCertBindingRecordWriteFailureUndoRefused(t *testing.T) {
	e := redirectEnv(t)
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	refuseRecordWrite(t, e, "b.example.com")
	if _, err := e.srv.db.Exec(`CREATE TRIGGER v038f_keep BEFORE DELETE ON app_cert_bindings BEGIN SELECT RAISE(ABORT, 'delete refused for test'); END`); err != nil {
		t.Fatal(err)
	}
	var lines []string
	err := e.srv.registerCertBindings(context.Background(), "shop", certBindingDef(t, "a.example.com", "b.example.com"), func(l string) { lines = append(lines, l) })
	if err == nil || !strings.HasPrefix(err.Error(), `cert_binding "b.example.com" (service "web") could not be registered: `) {
		t.Fatalf("registerCertBindings = %v", err)
	}
	const warn = "warning: the cert binding records this deploy wrote before the failure could not all be put back as they were: "
	if len(lines) != 1 || !strings.HasPrefix(lines[0], warn) || !strings.Contains(lines[0], "a.example.com") {
		t.Fatalf("lines = %q, want %q… naming a.example.com", lines, warn)
	}
	if !strings.Contains(logs.String(), `msg="deploy: could not put back the cert binding records a failed registration wrote" project=shop`) {
		t.Errorf("log lacks the warning:\n%s", logs.String())
	}
}

// ---- Item 2: the one-time registration of the records a v0.37 database lacks ----

// v037Record writes a record exactly as v0.37.x did: binding name service-hostname with the dots as dashes
// (two bindings can share it: the second write replaced the first).
func v037Record(t *testing.T, e *testEnv, project, service, host string) {
	t.Helper()
	if _, err := e.srv.db.Exec(`INSERT INTO app_cert_bindings(project, binding_name, hostname, sync_dir_rel, required, tls_ca, updated_at)
		VALUES(?, ?, ?, ?, 1, '', 0)
		ON CONFLICT(project, binding_name) DO UPDATE SET hostname=excluded.hostname, sync_dir_rel=excluded.sync_dir_rel`,
		project, legacyCertBindingKey(service, host), host, definition.ManagedCertDir(service, host)); err != nil {
		t.Fatal(err)
	}
}

// upgradedApp is app shop as v0.37 left it: yaml stored by its deploy, the records v0.37 wrote for each of
// records (service, hostname), the copy of every binding, the edge holding a leaf for each of leaves, deployed.
func upgradedApp(t *testing.T, yaml string, records [][2]string, leaves ...string) (*testEnv, string) {
	t.Helper()
	e := redirectEnv(t)
	ctx := context.Background()
	d := parseDef(t, yaml)
	if err := e.srv.applyDefinition(ctx, "shop", d, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		v037Record(t, e, "shop", r[0], r[1])
	}
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, leaves...)
	rd := e.srv.appRunDir("shop")
	for _, name := range sortedServiceNames(d) {
		for _, cb := range d.Spec.Compose.Services[name].CertBindings {
			writeCertCopy(t, rd, name, cb.Hostname)
		}
	}
	configureRepo(t, e, "shop", testDeploySHA)
	e.srv.gitStore.SetDeployed(ctx, "shop", testDeploySHA)
	return e, rd
}

// markerSet reports whether the one-time registration's settings row is there.
func markerSet(t *testing.T, e *testEnv) bool {
	t.Helper()
	var n int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM settings WHERE key = ?`, certBindingRecordsSetting).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

const (
	collisionServicesYAML = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n" +
		"      web-mqtt:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: example.com, mount: /etc/certs/x}\n"
	collisionHostsYAML = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: a-b.example.com, mount: /etc/certs/1}\n          - {hostname: a.b.example.com, mount: /etc/certs/2}\n"
)

// The first start of this release registers the records v0.37 lost (two bindings that shared a record name)
// or never wrote (a binding added on the dashboard and not deployed yet): the first renewal then renews every
// key and raises no alert. No key is copied and nothing is recreated by the registration itself.
func TestFirstStartRegistersTheMissingRecords(t *testing.T) {
	check := func(t *testing.T, e *testEnv, rd string, bindings [][2]string) {
		t.Helper()
		e.srv.RegisterCertBindingRecords(context.Background())
		if !markerSet(t, e) {
			t.Fatal("the marker must be set once the pass completed")
		}
		e.srv.certRenewTick(context.Background())
		for _, b := range bindings {
			if got := fileText(copyOf(rd, b[0], b[1], "tls.key")); got != "PEM.key" {
				t.Errorf("%s/%s: key = %q, want renewed", b[0], b[1], got)
			}
		}
		if got := certCopyRows(t, e.srv); len(got) != 0 {
			t.Errorf("alerts = %q, want none", got)
		}
	}
	t.Run("two services shared a record name", func(t *testing.T) {
		// v0.37 wrote web's record, then web-mqtt's over it (sorted service order).
		e, rd := upgradedApp(t, collisionServicesYAML, [][2]string{{"web", "mqtt.example.com"}, {"web-mqtt", "example.com"}}, "mqtt.example.com", "example.com")
		check(t, e, rd, [][2]string{{"web", "mqtt.example.com"}, {"web-mqtt", "example.com"}})
		if got, want := bindingNamesOf(t, e, "shop"), []string{"web-mqtt-example-com", certBindingKey("web", "mqtt.example.com")}; !reflect.DeepEqual(got, want) {
			t.Errorf("records = %q, want %q (the v0.37 record kept, the lost one under its new name)", got, want)
		}
	})
	t.Run("two hostnames of one service shared a record name", func(t *testing.T) {
		e, rd := upgradedApp(t, collisionHostsYAML, [][2]string{{"web", "a-b.example.com"}, {"web", "a.b.example.com"}}, "a-b.example.com", "a.b.example.com")
		check(t, e, rd, [][2]string{{"web", "a-b.example.com"}, {"web", "a.b.example.com"}})
	})
	t.Run("a binding added on the dashboard, not deployed yet", func(t *testing.T) {
		e := redirectEnv(t)
		ctx := context.Background()
		d := certBindingDef(t, "a.example.com")
		if err := e.srv.applyDefinition(ctx, "shop", d, "git deploy: 1", testDeploySHA); err != nil {
			t.Fatal(err)
		}
		v037Record(t, e, "shop", "web", "a.example.com")
		// v0.37's dashboard add stored the definition and wrote no record.
		if err := e.srv.applyDefinition(ctx, "shop", certBindingDef(t, "a.example.com", "pending.example.com"), "dashboard: cert-binding web pending.example.com", ""); err != nil {
			t.Fatal(err)
		}
		e.srv.caddyCertRoot = fakeCaddyLeaves(t, "a.example.com", "pending.example.com")
		rd := e.srv.appRunDir("shop")
		writeCertCopy(t, rd, "web", "a.example.com")
		configureRepo(t, e, "shop", testDeploySHA)
		e.srv.gitStore.SetDeployed(ctx, "shop", testDeploySHA)
		e.srv.RegisterCertBindingRecords(ctx)
		if !gone(copyOf(rd, "web", "pending.example.com", "tls.key")) {
			t.Fatal("the registration copies no key")
		}
		check(t, e, rd, [][2]string{{"web", "a.example.com"}, {"web", "pending.example.com"}})
	})
	t.Run("every record there", func(t *testing.T) {
		y := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
			"      web:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n" +
			"      api:\n        image: nginx:1.27\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs/mqtt}\n"
		e, rd := upgradedApp(t, y, [][2]string{{"web", "mqtt.example.com"}, {"api", "mqtt.example.com"}}, "mqtt.example.com")
		before := fullRows(t, e, "shop")
		check(t, e, rd, [][2]string{{"web", "mqtt.example.com"}, {"api", "mqtt.example.com"}})
		if got := fullRows(t, e, "shop"); !reflect.DeepEqual(got, before) {
			t.Errorf("records = %+v, want them untouched: %+v", got, before)
		}
	})
}

// The registration runs once: after the marker is set, a record a failed deploy pruned stays unregistered.
func TestCertBindingRecordsRegisteredOnce(t *testing.T) {
	e, _ := upgradedApp(t, collisionServicesYAML, [][2]string{{"web", "mqtt.example.com"}, {"web-mqtt", "example.com"}}, "mqtt.example.com", "example.com")
	ctx := context.Background()
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 1 {
		t.Fatalf("first pass: %d, %v", n, err)
	}
	if _, err := e.srv.dropDefinitionCertBinding(ctx, "shop", "web", "mqtt.example.com"); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 0 {
		t.Fatalf("second pass: %d, %v", n, err)
	}
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{"web-mqtt-example-com"}) {
		t.Fatalf("records = %q: the pruned binding must stay unregistered", got)
	}
}

// A database error leaves the marker unset, so the next start runs the pass again; it then registers what is
// missing (a record written before the error is not written twice).
func TestCertBindingRecordsDatabaseErrorLeavesTheMarkerUnset(t *testing.T) {
	t.Run("record write", func(t *testing.T) {
		e, _ := upgradedApp(t, collisionServicesYAML, [][2]string{{"web", "mqtt.example.com"}, {"web-mqtt", "example.com"}}, "mqtt.example.com", "example.com")
		ctx := context.Background()
		refuseRecordWrite(t, e, "mqtt.example.com")
		if _, err := e.srv.registerCertBindingRecords(ctx); err == nil || !strings.Contains(err.Error(), "database is locked (test)") {
			t.Fatalf("pass = %v", err)
		}
		if markerSet(t, e) {
			t.Fatal("the marker must stay unset")
		}
		if _, err := e.srv.db.Exec(`DROP TRIGGER v038f_no_record`); err != nil {
			t.Fatal(err)
		}
		if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 1 || !markerSet(t, e) {
			t.Fatalf("pass again: %d, %v, marker %v", n, err, markerSet(t, e))
		}
	})
	t.Run("marker write", func(t *testing.T) {
		e, _ := upgradedApp(t, collisionServicesYAML, [][2]string{{"web", "mqtt.example.com"}, {"web-mqtt", "example.com"}}, "mqtt.example.com", "example.com")
		ctx := context.Background()
		if _, err := e.srv.db.Exec(`CREATE TRIGGER v038f_no_marker BEFORE INSERT ON settings BEGIN SELECT RAISE(ABORT, 'marker refused for test'); END`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.registerCertBindingRecords(ctx); err == nil || !strings.Contains(err.Error(), "marker refused for test") {
			t.Fatalf("pass = %v", err)
		}
		if _, err := e.srv.db.Exec(`DROP TRIGGER v038f_no_marker`); err != nil {
			t.Fatal(err)
		}
		if markerSet(t, e) {
			t.Fatal("the marker must stay unset")
		}
		if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 0 || !markerSet(t, e) {
			t.Fatalf("pass again: %d, %v, marker %v", n, err, markerSet(t, e))
		}
		if got, want := bindingNamesOf(t, e, "shop"), []string{"web-mqtt-example-com", certBindingKey("web", "mqtt.example.com")}; !reflect.DeepEqual(got, want) {
			t.Errorf("records = %q, want %q", got, want)
		}
	})
	t.Run("definitions unreadable", func(t *testing.T) {
		e, _ := upgradedApp(t, collisionServicesYAML, nil, "mqtt.example.com")
		if _, err := e.srv.db.Exec(`ALTER TABLE definition_versions RENAME TO definition_versions_gone`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.registerCertBindingRecords(context.Background()); err == nil {
			t.Fatal("pass = nil, want the read error")
		}
		if markerSet(t, e) {
			t.Fatal("the marker must stay unset")
		}
	})
}

// A binding the conflict rules refuse (the dashboard hostname, another app's routed or bound hostname, a CA
// config.yaml doesn't define) is not registered, and the log says why; the app's other bindings are, and
// the pass completes. An app whose stored mooring.yaml fails its check is skipped with a warning.
func TestCertBindingRecordsSkipRefusedBindings(t *testing.T) {
	e := certOwnersServer(t) // dashboard admin.example.com; blog routes www.example.com and binds mqtt.example.com
	e.srv.defStore = definition.NewStore(e.srv.db, make([]byte, 32))
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx := context.Background()
	d := parseDef(t, "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n"+
		"      web:\n        image: nginx:1.27\n        cert_bindings:\n"+
		"          - {hostname: admin.example.com, mount: /etc/certs/1}\n          - {hostname: www.example.com, mount: /etc/certs/2}\n"+
		"          - {hostname: mqtt.example.com, mount: /etc/certs/3}\n          - {hostname: ok.example.com, mount: /etc/certs/4}\n"+
		"          - {hostname: private.example.com, mount: /etc/certs/5, ca: private}\n")
	// Stored as an older release could have stored it: today's checks would refuse it.
	if _, err := e.srv.defStore.SaveCanonical(ctx, d, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	// Another app's mooring.yaml stored under another key: it no longer verifies.
	other := definition.NewStore(e.srv.db, bytes.Repeat([]byte{7}, 32))
	alpha := certBindingDef(t, "alpha.example.com")
	alpha.Metadata.Slug = "alpha"
	if _, err := other.SaveCanonical(ctx, alpha, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	n, err := e.srv.registerCertBindingRecords(ctx)
	if err != nil || n != 1 || !markerSet(t, e) {
		t.Fatalf("pass: %d, %v, marker %v", n, err, markerSet(t, e))
	}
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "ok.example.com")}) {
		t.Errorf("shop's records = %q, want only ok.example.com's", got)
	}
	if got := bindingNamesOf(t, e, "alpha"); len(got) != 0 {
		t.Errorf("alpha's records = %q", got)
	}
	for _, want := range []string{
		`level=WARN msg="cert bindings: a cert binding of the stored mooring.yaml was not registered" app=shop service=web hostname=admin.example.com reason="cert_binding \"admin.example.com\" is the dashboard hostname — pick a different one"`,
		`hostname=www.example.com reason="cert_binding \"www.example.com\" is used by app \"blog\"`,
		`hostname=mqtt.example.com reason="cert_binding \"mqtt.example.com\" is used by app \"blog\"`,
		`hostname=private.example.com reason="cert_binding \"private.example.com\" references unknown CA \"private\" — define it in config.yaml edge.cas"`,
		`level=WARN msg="cert bindings: the stored mooring.yaml could not be read, so its cert bindings were not registered (tried again at every start until it reads)" app=alpha`,
		`level=INFO msg="cert bindings: registered a cert binding an older release left without a record" app=shop service=web hostname=ok.example.com`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}
}

// The edge is reconciled once when the pass registered a record, so it issues the certificate; not when
// nothing was missing.
func TestCertBindingRecordsReconcileTheEdge(t *testing.T) {
	e, _ := upgradedApp(t, collisionServicesYAML, [][2]string{{"web", "mqtt.example.com"}, {"web-mqtt", "example.com"}}, "mqtt.example.com", "example.com")
	last := recordCertHosts(t, e)
	e.srv.RegisterCertBindingRecords(context.Background())
	if got := last(); !reflect.DeepEqual(got, []string{"example.com", "mqtt.example.com"}) {
		t.Fatalf("the edge was reconciled with %v", got)
	}

	e2, _ := upgradedApp(t, collisionServicesYAML, [][2]string{{"web-mqtt", "example.com"}}, "example.com")
	saveBinding(t, e2, "shop", "web", "mqtt.example.com")
	last2 := recordCertHosts(t, e2)
	e2.srv.RegisterCertBindingRecords(context.Background())
	if got := last2(); got != nil {
		t.Fatalf("nothing was registered, yet the edge was reconciled with %v", got)
	}
}

// A deploy stops before it builds anything when it can't read the app's cert-binding records (what a
// failure would keep), also for an app with no cert binding.
func TestDeployStopsWhenTheCertBindingRecordsCannotBeRead(t *testing.T) {
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), string(mustCanonical(t, certBindingDef(t))))
	cfg := configureRepo(t, e, "shop", sha)
	if _, err := e.srv.db.Exec(`ALTER TABLE app_cert_bindings RENAME TO app_cert_bindings_gone`); err != nil {
		t.Fatal(err)
	}
	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
	const prefix = "could not read the app's cert binding records: "
	const suffix = " — the deploy stopped before building anything; deploy again once Mooring's database can be read"
	if err == nil || !strings.HasPrefix(err.Error(), prefix) || !strings.HasSuffix(err.Error(), suffix) {
		t.Fatalf("deploy = %v, want %q…%q", err, prefix, suffix)
	}
	if got, _, _ := e.srv.gitStore.Get(context.Background(), "shop"); got.UpdateState != "update_blocked" {
		t.Errorf("state = %q, want update_blocked", got.UpdateState)
	}
}

// The put-back runs on a context of its own: a write that failed because the deploy's context ended still
// leaves the records as they were.
func TestCertBindingRecordPutBackOutlivesTheDeploy(t *testing.T) {
	e := redirectEnv(t)
	saveBinding(t, e, "shop", "web", "a.example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	written := []cfgstore.CertBinding{definitionCertBindingRecord("web", definition.CertBinding{Hostname: "a.example.com"})}
	e.srv.putBackCertBindingRecords(ctx, "shop", written, map[string]cfgstore.CertBinding{}, func(l string) { t.Errorf("line %q", l) })
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
		t.Fatalf("records = %q, want the one written removed", got)
	}
}

// A lookup the conflict check could not make is a database error: the pass stops and leaves the marker
// unset. So does a git operation that holds the gate until the start gives up waiting; nothing is written.
func TestCertBindingRecordsLookupFailures(t *testing.T) {
	t.Run("routes unreadable", func(t *testing.T) {
		e, _ := upgradedApp(t, collisionServicesYAML, [][2]string{{"web-mqtt", "example.com"}}, "example.com")
		if _, err := e.srv.db.Exec(`ALTER TABLE app_routes RENAME TO app_routes_gone`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.srv.registerCertBindingRecords(context.Background()); err == nil || !strings.Contains(err.Error(), "could not check the edge routes") {
			t.Fatalf("pass = %v", err)
		}
		if markerSet(t, e) || len(bindingNamesOf(t, e, "shop")) != 1 {
			t.Fatalf("marker %v, records %q", markerSet(t, e), bindingNamesOf(t, e, "shop"))
		}
	})
	t.Run("gate held", func(t *testing.T) {
		e, _ := upgradedApp(t, collisionServicesYAML, [][2]string{{"web-mqtt", "example.com"}}, "example.com")
		if !e.srv.gitDeploy.TryAcquire() {
			t.Fatal("the gate must be free")
		}
		defer e.srv.gitDeploy.Release()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if _, err := e.srv.registerCertBindingRecords(ctx); err == nil {
			t.Fatal("pass = nil while a git operation holds the gate")
		}
		if markerSet(t, e) || len(bindingNamesOf(t, e, "shop")) != 1 {
			t.Fatalf("marker %v, records %q", markerSet(t, e), bindingNamesOf(t, e, "shop"))
		}
	})
}
