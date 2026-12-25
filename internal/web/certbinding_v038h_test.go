package web

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
)

// ---- Item 1: a deploy ends the one-time registration for its app ----

// deployedApps is the list of apps a deploy registered while the first pass had not finished (nil: no row).
func deployedApps(t *testing.T, e *testEnv) []string {
	t.Helper()
	var v string
	err := e.srv.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, certBindingRecordsDeployedSetting).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		t.Fatalf("deployed row %q: %v", v, err)
	}
	return out
}

// setAppList writes the settings row key as the JSON list apps.
func setAppList(t *testing.T, e *testEnv, key string, apps ...string) {
	t.Helper()
	b, _ := json.Marshal(apps)
	if _, err := e.srv.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, string(b)); err != nil {
		t.Fatal(err)
	}
}

// failingDeployDropping deploys shop's mooring.yaml with only keep.example.com bound (none when keep is false)
// through deployRepoApp; the write plane is off, so the deploy fails after its cert bindings were registered
// and pruned, before anything starts. It returns the deploy log.
func failingDeployDropping(t *testing.T, e *testEnv, keep bool) string {
	t.Helper()
	var hosts []string
	if keep {
		hosts = []string{"keep.example.com"}
	}
	sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), string(mustCanonical(t, certBindingDef(t, hosts...))))
	cfg := configureRepo(t, e, "shop", sha)
	var lines []string
	if _, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(l string) { lines = append(lines, l) }); err == nil {
		t.Fatal("test setup: the deploy must fail")
	}
	return strings.Join(lines, "\n")
}

// The reaudit's scenario: an app the first pass couldn't read is deployed by this release, then a deploy that
// drops x.example.com fails after its prune. The next start must not register x again (its key would be copied
// back at the next renewal): the deploy ended the registration for the app.
func TestPendingAppDeployEndsTheRegistration(t *testing.T) {
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "keep.example.com", "x.example.com")
	ctx := context.Background()
	old := certBindingDef(t, "keep.example.com", "x.example.com")
	other := definition.NewStore(e.srv.db, bytes.Repeat([]byte{7}, 32))
	if _, err := other.SaveCanonical(ctx, old, "git deploy: 0", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.registerCertBindingRecords(ctx); err != nil {
		t.Fatal(err)
	}
	if got := pendingApps(t, e); !reflect.DeepEqual(got, []string{"shop"}) {
		t.Fatalf("test setup: pending = %q", got)
	}
	// A successful deploy of that mooring.yaml: records written, definition stored.
	if err := e.srv.registerCertBindings(ctx, "shop", old, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if got := pendingApps(t, e); got != nil {
		t.Fatalf("pending = %q after the deploy wrote the app's records, want no row", got)
	}
	if err := e.srv.applyDefinition(ctx, "shop", old, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	rd := e.srv.appRunDir("shop")
	writeCertCopy(t, rd, "web", "keep.example.com")
	writeCertCopy(t, rd, "web", "x.example.com")
	out := failingDeployDropping(t, e, true)
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "keep.example.com")}) || !gone(copyOf(rd, "web", "x.example.com", "tls.key")) {
		t.Fatalf("test setup: rows after the failed deploy = %q, x's copy gone %v\n%s", got, gone(copyOf(rd, "web", "x.example.com", "tls.key")), out)
	}
	// Restart, then the renewal.
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 0 {
		t.Fatalf("restart pass: %d, %v", n, err)
	}
	stored, err := e.srv.defStore.Current("shop")
	if err != nil || stored == nil {
		t.Fatalf("stored: %v", err)
	}
	e.srv.renewCertBindings(ctx, "shop", rd, stored)
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "keep.example.com")}) {
		t.Errorf("rows = %q: the restart registered the binding the failed deploy dropped", got)
	}
	if !gone(copyOf(rd, "web", "x.example.com", "tls.key")) {
		t.Errorf("tls.key = %q: the renewal copied the dropped binding's key back", fileText(copyOf(rd, "web", "x.example.com", "tls.key")))
	}
}

// The same when the first pass stopped on a database error (marker unset): the next start runs it again, and
// it skips every app a deploy registered meanwhile. Once it finishes, that list goes with the marker set.
func TestUnfinishedFirstPassSkipsDeployedApps(t *testing.T) {
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "keep.example.com", "x.example.com")
	ctx := context.Background()
	old := certBindingDef(t, "keep.example.com", "x.example.com")
	if err := e.srv.applyDefinition(ctx, "shop", old, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	z := certBindingDef(t, "z.example.com")
	z.Metadata.Slug = "zeta"
	if _, err := e.srv.defStore.SaveCanonical(ctx, z, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	refuseRecordWrite(t, e, "z.example.com")
	if _, err := e.srv.registerCertBindingRecords(ctx); err == nil || markerSet(t, e) {
		t.Fatalf("test setup: the first pass must stop on the database error, marker %v", markerSet(t, e))
	}
	if got := bindingNamesOf(t, e, "shop"); len(got) != 2 {
		t.Fatalf("test setup: the pass registered shop's records before it stopped: %q", got)
	}
	if _, err := e.srv.db.Exec(`DROP TRIGGER v038f_no_record`); err != nil {
		t.Fatal(err)
	}
	rd := e.srv.appRunDir("shop")
	writeCertCopy(t, rd, "web", "keep.example.com")
	writeCertCopy(t, rd, "web", "x.example.com")
	failingDeployDropping(t, e, true)
	if got := deployedApps(t, e); !reflect.DeepEqual(got, []string{"shop"}) {
		t.Fatalf("deployed = %q, want shop", got)
	}
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "keep.example.com")}) {
		t.Fatalf("test setup: rows after the failed deploy = %q", got)
	}
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 1 || !markerSet(t, e) {
		t.Fatalf("the pass again: %d, %v, marker %v", n, err, markerSet(t, e))
	}
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "keep.example.com")}) {
		t.Errorf("rows = %q: the pass registered the binding the failed deploy dropped", got)
	}
	if got := bindingNamesOf(t, e, "zeta"); !reflect.DeepEqual(got, []string{certBindingKey("web", "z.example.com")}) {
		t.Errorf("zeta's rows = %q", got)
	}
	if got := deployedApps(t, e); got != nil {
		t.Errorf("deployed = %q once the pass finished, want no row", got)
	}
}

// A deploy of a mooring.yaml with no cert binding prunes every binding the stored one names, so it ends the
// registration for its app too.
func TestDeployWithoutCertBindingsEndsTheRegistration(t *testing.T) {
	e := redirectEnv(t)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	e.srv.caddyCertRoot = fakeCaddyLeaves(t, "keep.example.com", "x.example.com")
	ctx := context.Background()
	old := certBindingDef(t, "keep.example.com", "x.example.com")
	other := definition.NewStore(e.srv.db, bytes.Repeat([]byte{7}, 32))
	if _, err := other.SaveCanonical(ctx, old, "git deploy: 0", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.registerCertBindingRecords(ctx); err != nil {
		t.Fatal(err)
	}
	// It reads again (re-signed), still pending; an older release wrote its records.
	if err := e.srv.applyDefinition(ctx, "shop", old, "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	saveBinding(t, e, "shop", "web", "keep.example.com")
	saveBinding(t, e, "shop", "web", "x.example.com")
	rd := e.srv.appRunDir("shop")
	writeCertCopy(t, rd, "web", "keep.example.com")
	writeCertCopy(t, rd, "web", "x.example.com")
	failingDeployDropping(t, e, false)
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
		t.Fatalf("test setup: rows after the failed deploy = %q", got)
	}
	if got := pendingApps(t, e); got != nil {
		t.Fatalf("pending = %q, want no row", got)
	}
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 0 {
		t.Fatalf("restart pass: %d, %v", n, err)
	}
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
		t.Errorf("rows = %q: the restart registered bindings the failed deploy dropped", got)
	}
}

const registrationFailedSuffix = " — the deploy stopped before building anything; deploy again once Mooring's database accepts writes"

// When the deploy can't record that it ended the registration for its app, it fails like a record write
// failure, before anything is built: the records go back as they were and nothing is pruned.
func TestDeployFailsWhenItCannotEndTheRegistration(t *testing.T) {
	t.Run("first pass unfinished", func(t *testing.T) {
		e := redirectEnv(t)
		e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
		e.srv.caddyCertRoot = fakeCaddyLeaves(t, "a.example.com", "keep.example.com", "x.example.com")
		ctx := context.Background()
		saveBinding(t, e, "shop", "web", "keep.example.com")
		saveBinding(t, e, "shop", "web", "x.example.com")
		before := fullRows(t, e, "shop")
		rd := e.srv.appRunDir("shop")
		writeCertCopy(t, rd, "web", "x.example.com")
		if _, err := e.srv.db.Exec(`CREATE TRIGGER v038h_no_list BEFORE INSERT ON settings WHEN NEW.key = '` + certBindingRecordsDeployedSetting + `' BEGIN SELECT RAISE(ABORT, 'list refused for test'); END`); err != nil {
			t.Fatal(err)
		}
		sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), string(mustCanonical(t, certBindingDef(t, "a.example.com", "keep.example.com"))))
		cfg := configureRepo(t, e, "shop", sha)
		var lines []string
		_, err := e.srv.deployRepoApp(ctx, cfg, sha, "manual", "operator", false, false, func(l string) { lines = append(lines, l) })
		const prefix = "could not record that this deploy registered the app's cert bindings: "
		if err == nil || !strings.HasPrefix(err.Error(), prefix) || !strings.Contains(err.Error(), "list refused for test") || !strings.HasSuffix(err.Error(), registrationFailedSuffix) {
			t.Fatalf("deploy = %v, want %q…(the database error)…%q", err, prefix, registrationFailedSuffix)
		}
		if got, _, _ := e.srv.gitStore.Get(context.Background(), "shop"); got.UpdateState != "update_blocked" {
			t.Errorf("state = %q, want update_blocked", got.UpdateState)
		}
		if got := fullRows(t, e, "shop"); !reflect.DeepEqual(got, before) {
			t.Errorf("records = %+v, want them as before the deploy: %+v", got, before)
		}
		if got := fileText(copyOf(rd, "web", "x.example.com", "tls.key")); got != "OLD key" {
			t.Errorf("nothing is pruned: x's copy = %q", got)
		}
		for _, l := range lines {
			if strings.Contains(l, "issue") || strings.Contains(l, "docker compose") || strings.Contains(l, "removed the cert binding") {
				t.Errorf("the deploy must stop before the prune, the cert wait and the build: %q", l)
			}
		}
	})
	t.Run("pending app", func(t *testing.T) {
		e := redirectEnv(t)
		ctx := context.Background()
		if _, err := e.srv.db.Exec(`INSERT INTO settings(key, value) VALUES(?, '1')`, certBindingRecordsSetting); err != nil {
			t.Fatal(err)
		}
		setAppList(t, e, certBindingRecordsPendingSetting, "alpha", "shop")
		if _, err := e.srv.db.Exec(`CREATE TRIGGER v038h_no_pending BEFORE UPDATE ON settings WHEN OLD.key = '` + certBindingRecordsPendingSetting + `' BEGIN SELECT RAISE(ABORT, 'list refused for test'); END`); err != nil {
			t.Fatal(err)
		}
		err := e.srv.registerCertBindings(ctx, "shop", certBindingDef(t, "a.example.com"), func(string) {})
		if err == nil || !strings.Contains(err.Error(), "list refused for test") || !strings.HasSuffix(err.Error(), registrationFailedSuffix) {
			t.Fatalf("registerCertBindings = %v", err)
		}
		if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
			t.Errorf("records = %q, want the one written removed again", got)
		}
		if got := pendingApps(t, e); !reflect.DeepEqual(got, []string{"alpha", "shop"}) {
			t.Errorf("pending = %q, want it unchanged", got)
		}
	})
}

// Before the first pass finished, each deploy adds its app to the list the pass skips, once; after it, a deploy
// takes its app off the list of apps still to register, and writes nothing for any other app.
func TestRegistrationListsFollowDeploys(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	for _, app := range []string{"shop", "alpha", "shop"} {
		if err := e.srv.registerCertBindings(ctx, app, certBindingDef(t), func(string) {}); err != nil {
			t.Fatal(err)
		}
	}
	if got := deployedApps(t, e); !reflect.DeepEqual(got, []string{"alpha", "shop"}) {
		t.Fatalf("deployed = %q, want [alpha shop]", got)
	}
	// The first pass: alpha and beta can't be read (beta wasn't deployed: it is listed), gamma misses a record,
	// shop was deployed (skipped, although a record is missing).
	other := definition.NewStore(e.srv.db, bytes.Repeat([]byte{7}, 32))
	for _, app := range []string{"alpha", "beta"} {
		d := certBindingDef(t, app+".example.com")
		d.Metadata.Slug = app
		if _, err := other.SaveCanonical(ctx, d, "git deploy: 1", testDeploySHA); err != nil {
			t.Fatal(err)
		}
	}
	for _, app := range []string{"gamma", "shop"} {
		d := certBindingDef(t, app+".example.com")
		d.Metadata.Slug = app
		if _, err := e.srv.defStore.SaveCanonical(ctx, d, "git deploy: 1", testDeploySHA); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 1 || !markerSet(t, e) {
		t.Fatalf("first pass: %d, %v, marker %v", n, err, markerSet(t, e))
	}
	if got := bindingNamesOf(t, e, "gamma"); len(got) != 1 {
		t.Errorf("gamma's records = %q", got)
	}
	if got := bindingNamesOf(t, e, "shop"); len(got) != 0 {
		t.Errorf("shop's records = %q: a deployed app is skipped", got)
	}
	if got := pendingApps(t, e); !reflect.DeepEqual(got, []string{"beta"}) {
		t.Errorf("pending = %q, want [beta] (alpha was deployed)", got)
	}
	if got := deployedApps(t, e); got != nil {
		t.Errorf("deployed = %q, want no row once the pass finished", got)
	}
	// From now on a deploy of an app that isn't listed writes no settings row.
	if _, err := e.srv.db.Exec(`CREATE TRIGGER v038h_frozen_i BEFORE INSERT ON settings BEGIN SELECT RAISE(ABORT, 'settings frozen for test'); END;
		CREATE TRIGGER v038h_frozen_u BEFORE UPDATE ON settings BEGIN SELECT RAISE(ABORT, 'settings frozen for test'); END;
		CREATE TRIGGER v038h_frozen_d BEFORE DELETE ON settings BEGIN SELECT RAISE(ABORT, 'settings frozen for test'); END`); err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"gamma", "shop", "alpha"} {
		if err := e.srv.registerCertBindings(ctx, app, certBindingDef(t), func(string) {}); err != nil {
			t.Fatalf("%s: %v", app, err)
		}
	}
	if _, err := e.srv.db.Exec(`DROP TRIGGER v038h_frozen_i; DROP TRIGGER v038h_frozen_u; DROP TRIGGER v038h_frozen_d`); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.registerCertBindings(ctx, "beta", certBindingDef(t), func(string) {}); err != nil {
		t.Fatal(err)
	}
	if got := pendingApps(t, e); got != nil {
		t.Errorf("pending = %q after beta's deploy, want no row", got)
	}
}

// Deleting an app takes it off both lists.
func TestAppDeleteLeavesTheRegistrationLists(t *testing.T) {
	e := redirectEnv(t)
	ctx := context.Background()
	setAppList(t, e, certBindingRecordsPendingSetting, "alpha", "shop")
	setAppList(t, e, certBindingRecordsDeployedSetting, "shop")
	if gateErr, errs := e.srv.teardownApp(ctx, "shop"); gateErr != nil || len(errs) != 0 {
		t.Fatalf("teardown = %v, %v", gateErr, errs)
	}
	if got := pendingApps(t, e); !reflect.DeepEqual(got, []string{"alpha"}) {
		t.Errorf("pending = %q, want [alpha]", got)
	}
	if got := deployedApps(t, e); got != nil {
		t.Errorf("deployed = %q, want no row", got)
	}
	if gateErr, errs := e.srv.teardownApp(ctx, "alpha"); gateErr != nil || len(errs) != 0 {
		t.Fatalf("teardown = %v, %v", gateErr, errs)
	}
	if got := pendingApps(t, e); got != nil {
		t.Errorf("pending = %q, want no row", got)
	}
}

// ---- Item 3: only the store's own refusal skips a record ----

// A record write that fails with any error but the store's refusal (a plain error from the database driver,
// say) stops the pass with the marker unset, so the next start runs it again; the store's refusal is skipped.
func TestCertBindingRecordsOnlyARefusalIsSkipped(t *testing.T) {
	e := redirectEnv(t)
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx := context.Background()
	if err := e.srv.applyDefinition(ctx, "shop", certBindingDef(t, "a.example.com", "b.example.com"), "git deploy: 1", testDeploySHA); err != nil {
		t.Fatal(err)
	}
	orig := saveMissingCertBindingRecord
	t.Cleanup(func() { saveMissingCertBindingRecord = orig })
	saveMissingCertBindingRecord = func(ctx context.Context, s *Server, app, service string, cb definition.CertBinding) error {
		if cb.Hostname == "a.example.com" {
			return errors.New("sqlite: cannot allocate 4096 bytes of memory")
		}
		return orig(ctx, s, app, service, cb)
	}
	if _, err := e.srv.registerCertBindingRecords(ctx); err == nil || !strings.Contains(err.Error(), "cannot allocate") || markerSet(t, e) {
		t.Fatalf("pass = %v, marker %v: want the error and the marker unset", err, markerSet(t, e))
	}
	// The store refuses a's record (as it refuses an invalid one): skipped, b registered, the pass finishes.
	saveMissingCertBindingRecord = func(ctx context.Context, s *Server, app, service string, cb definition.CertBinding) error {
		if cb.Hostname == "a.example.com" {
			return s.cfgStore.SaveCertBinding(ctx, app, cfgstore.CertBinding{BindingName: "not valid", Hostname: cb.Hostname, SyncDirRel: "certs"})
		}
		return orig(ctx, s, app, service, cb)
	}
	if n, err := e.srv.registerCertBindingRecords(ctx); err != nil || n != 1 || !markerSet(t, e) {
		t.Fatalf("pass again: %d, %v, marker %v", n, err, markerSet(t, e))
	}
	if got := bindingNamesOf(t, e, "shop"); !reflect.DeepEqual(got, []string{certBindingKey("web", "b.example.com")}) {
		t.Errorf("records = %q, want b.example.com's", got)
	}
	want := `level=WARN msg="cert bindings: a cert binding of the stored mooring.yaml was not registered" app=shop service=web hostname=a.example.com reason="binding name must be a simple identifier"`
	if !strings.Contains(logs.String(), want) {
		t.Errorf("log lacks %q:\n%s", want, logs.String())
	}
}

// ---- Item 2: a paced deploy reads the app's containers directly ----

// truncatedView is a monitor view of the app shop with only web's old container, cut short (Truncated, as on a
// host with more than the monitor's 500 containers), taken at.
func truncatedView(at time.Time) func() *monitor.Snapshot {
	return func() *monitor.Snapshot {
		return &monitor.Snapshot{At: at, DockerOK: true, Truncated: true, Apps: []monitor.App{{Project: "shop",
			Services: []monitor.ServiceStatus{{Service: "web", ContainerID: webID, State: "exited", Inspected: true}}}}}
	}
}

// failedStartsLeftContainers reads the app's containers from the read plane itself (no monitor view): a
// container of a failed service whose id the read before the rollout lacked, in any state, one-offs and other
// projects' containers left out, however many containers the host has. It can't tell when either read failed.
func TestFailedStartsLeftContainersReadsTheAppsContainers(t *testing.T) {
	old, fresh, job := strings.Repeat("ab", 32), strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	failedWeb := deployRolloutResult{steps: []string{"api", "web"}, problems: []rolloutProblem{
		{Service: "web", Reason: "start failed: exit status 1"}, {Service: "api", Reason: "start failed: exit status 1"}}}
	ctr := func(id, svc, state string) *fakeCtr {
		return &fakeCtr{ID: id, Name: "shop-" + svc, Project: "shop", Service: svc, State: state}
	}
	many := func() []*fakeCtr {
		var out []*fakeCtr
		for i := range 600 {
			out = append(out, &fakeCtr{ID: fmt.Sprintf("%064x", i+1), Name: fmt.Sprintf("other-%d", i), Project: "other", Service: "web", State: "exited"})
		}
		return out
	}
	for _, tc := range []struct {
		name      string
		r         deployRolloutResult
		before    map[string]bool
		ctrs      []*fakeCtr
		failList  bool
		noPlane   bool
		cancelled bool // the deploy's context ended (its deadline cut the rollout off)
		want      []string
		ok        bool
	}{
		{"only the container from before", failedWeb, map[string]bool{old: true}, []*fakeCtr{ctr(old, "web", "running")}, false, false, false, nil, true},
		{"a new created container", failedWeb, map[string]bool{old: true}, []*fakeCtr{ctr(old, "web", "exited"), ctr(fresh, "web", "created")}, false, false, false, []string{"web"}, true},
		{"a new container of a service whose start didn't fail", deployRolloutResult{steps: []string{"api", "web"},
			problems: []rolloutProblem{{Service: "web", Reason: "start failed: x"}, {Service: "api", Reason: "unhealthy"}}},
			map[string]bool{}, []*fakeCtr{ctr(fresh, "api", "running")}, false, false, false, nil, true},
		{"a one-off of a failed service", failedWeb, map[string]bool{}, []*fakeCtr{{ID: job, Name: "shop-web-run", Project: "shop", Service: "web", State: "running", OneOff: true}}, false, false, false, nil, true},
		{"another app's container", failedWeb, map[string]bool{}, []*fakeCtr{{ID: fresh, Name: "blog-web-1", Project: "blog", Service: "web", State: "running"}}, false, false, false, nil, true},
		{"more than 500 containers on the host", failedWeb, map[string]bool{old: true}, append(many(), ctr(old, "web", "exited"), ctr(fresh, "api", "created")), false, false, false, []string{"api"}, true},
		{"the app has none", failedWeb, map[string]bool{}, nil, false, false, false, nil, true},
		{"no read before the rollout", failedWeb, nil, []*fakeCtr{ctr(old, "web", "exited")}, false, false, false, nil, false},
		{"the list fails", failedWeb, map[string]bool{}, []*fakeCtr{ctr(old, "web", "exited")}, true, false, false, nil, false},
		{"no read plane", failedWeb, map[string]bool{}, nil, false, true, false, nil, false},
		{"no start ran: nothing read", deployRolloutResult{steps: []string{"web"}}, nil, nil, true, false, false, nil, true},
		{"the deploy's context ended", failedWeb, map[string]bool{old: true}, []*fakeCtr{ctr(old, "web", "exited"), ctr(fresh, "web", "created")}, false, false, true, []string{"web"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := redirectEnv(t)
			eng := newFakeEngine(t, tc.ctrs...)
			eng.failList = tc.failList
			e.srv.docker = eng.client()
			if tc.noPlane {
				e.srv.docker = nil
			}
			// The monitor's view is no source: cut short and 90 s old, it lists the old container only.
			e.srv.snapFn = truncatedView(time.Now().Add(-90 * time.Second))
			tc.r.before = tc.before
			ctx, cancel := context.WithCancel(context.Background())
			if tc.cancelled {
				cancel()
			}
			defer cancel()
			got, ok := e.srv.failedStartsLeftContainers(ctx, "shop", tc.r)
			if !reflect.DeepEqual(got, tc.want) || ok != tc.ok {
				t.Fatalf("got %q, %v; want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// The reaudit's scenario, against the read plane: a paced deploy whose every start failed, after the mount step
// stopped web's old container. The monitor's view doesn't decide: cut short (a host with more than 500
// containers) or stale, the deploy reads the app's containers itself. Nothing of the new release exists: web is
// started again. A failed start that left a container of the new release: web is compose's, removed.
func TestPacedDeployReadsTheAppsContainersDirectly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		view  func() *monitor.Snapshot
		many  bool // 600 containers of another app on the host
		fresh bool // the failed start left a container of the new release
	}{
		{"view cut short", truncatedView(time.Now()), false, false},
		{"more than 500 containers on the host", truncatedView(time.Now()), true, false},
		{"stale view, the failed start left a container", truncatedView(time.Now().Add(-90 * time.Second)), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
			ctrs := []*fakeCtr{web}
			if tc.fresh {
				ctrs = append(ctrs, &fakeCtr{ID: strings.Repeat("fe", 32), Name: "shop-web-2", Project: "shop", Service: "web", AppearsOn: " -- web"})
			}
			if tc.many {
				for i := range 600 {
					ctrs = append(ctrs, &fakeCtr{ID: fmt.Sprintf("%064x", i+1), Name: fmt.Sprintf("other-%d", i), Project: "other", Service: "web", State: "exited"})
				}
			}
			m := newMountDeploy(t, ctrs...)
			web.Mounts = []fakeMount{m.bind("data", true)}
			m.paced()
			m.docker.failUp(t, "all")
			m.e.srv.snapFn = tc.view
			_, err := m.deployWith(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"), false)
			if err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
				t.Fatalf("deploy = %v\n%s", err, m.output())
			}
			calls := strings.Join(m.docker.calls(), "\n")
			up, start, rm := m.index(" up ", true), startCall(m, webID), m.index("rm -f -- "+webID, false)
			if m.index("stop -- "+webID, false) < 0 || up < 0 {
				t.Fatalf("test setup: web must be stopped and the rollout's up run:\n%s", calls)
			}
			if tc.fresh {
				if start >= 0 || rm < up {
					t.Fatalf("web must be removed after the up, never started again:\n%s\n%s", calls, m.output())
				}
				if want := "kept the new compose file: a container of the new release of web exists although its start failed"; !strings.Contains(m.output(), want) {
					t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
				}
				return
			}
			if start < up || rm >= 0 {
				t.Fatalf("web must be started again, never removed:\n%s\n%s", calls, m.output())
			}
			if want := "started shop-web-1 again: the deploy ended before it started the new release"; !strings.Contains(m.output(), want) {
				t.Fatalf("deploy log lacks %q:\n%s", want, m.output())
			}
			// Read before and after the rollout: nothing of the new release, so the compose file is put back.
			if strings.Contains(m.output(), "kept the new compose file") {
				t.Fatalf("the compose file must be put back:\n%s", m.output())
			}
		})
	}
}

// When the app's containers can't be read after the failed starts (the socket proxy is down), the deploy keeps
// the new compose file (and the new release's cert bindings) but still starts again what the mount step
// stopped: the start goes through the start guard, which reads the containers itself.
func TestPacedDeployUnreadableContainersStillRestartsWhatItStopped(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)}
	m.paced()
	m.docker.failUp(t, "all")
	const kept = "kept the new compose file: this app's containers could not be read to tell whether a failed start left a container of the new release"
	failing := func(on bool) {
		m.engine.mu.Lock()
		m.engine.failList = on
		m.engine.mu.Unlock()
	}
	// The read plane fails from the failed start to the deploy's line about it.
	m.probe = func(l string) {
		switch {
		case strings.Contains(l, "web: start failed"):
			failing(true)
		case l == kept:
			failing(false)
		}
	}
	_, err := m.deployWith(t, mountReleaseYAML("          - {source: data/sub, target: /sub}\n"), false)
	if err == nil || !strings.HasPrefix(err.Error(), "docker compose up failed") {
		t.Fatalf("deploy = %v\n%s", err, m.output())
	}
	if !strings.Contains(m.output(), kept) {
		t.Fatalf("deploy log lacks %q:\n%s", kept, m.output())
	}
	calls := strings.Join(m.docker.calls(), "\n")
	up, start, rm := m.index(" up ", true), startCall(m, webID), m.index("rm -f -- "+webID, false)
	if up < 0 || start < up || rm >= 0 {
		t.Fatalf("web must be started again, never removed:\n%s\n%s", calls, m.output())
	}
	b, rerr := os.ReadFile(appComposeFile(m.e.srv, "shop"))
	if rerr != nil || !strings.Contains(string(b), "/sub") {
		t.Fatalf("the new compose file must stay: %v\n%s", rerr, b)
	}
}

// A release job's dependency whose start failed counts as started when the read plane lists it running now (the
// monitor's view doesn't decide); when the containers can't be read, every one counts.
func TestReleaseDepsRunningReadsTheAppsContainers(t *testing.T) {
	db, cache, job := strings.Repeat("ab", 32), strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	e := redirectEnv(t)
	eng := newFakeEngine(t,
		&fakeCtr{ID: db, Name: "shop-db-1", Project: "shop", Service: "db", State: "running"},
		&fakeCtr{ID: cache, Name: "shop-cache-1", Project: "shop", Service: "cache", State: "created"},
		&fakeCtr{ID: job, Name: "shop-queue-run", Project: "shop", Service: "queue", State: "running", OneOff: true},
		&fakeCtr{ID: webID, Name: "blog-search-1", Project: "blog", Service: "search", State: "running"},
	)
	e.srv.docker = eng.client()
	e.srv.snapFn = truncatedView(time.Now().Add(-90 * time.Second))
	deps := []string{"cache", "db", "queue", "search"}
	if got := e.srv.releaseDepsRunning(context.Background(), "shop", deps, nil); !reflect.DeepEqual(got, []string{"db"}) {
		t.Fatalf("running = %q, want [db]", got)
	}
	// Also once the deploy's context ended (its deadline cut the start off).
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if got := e.srv.releaseDepsRunning(ended, "shop", deps, nil); !reflect.DeepEqual(got, []string{"db"}) {
		t.Fatalf("context ended: running = %q, want [db]", got)
	}
	eng.failList = true
	if got := e.srv.releaseDepsRunning(context.Background(), "shop", deps, nil); !reflect.DeepEqual(got, deps) {
		t.Fatalf("unreadable: running = %q, want every one", got)
	}
	e.srv.docker = nil
	if got := e.srv.releaseDepsRunning(context.Background(), "shop", deps, nil); !reflect.DeepEqual(got, deps) {
		t.Fatalf("no read plane: running = %q, want every one", got)
	}
}
