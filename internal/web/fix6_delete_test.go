package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/selfheal"
	"github.com/daboss2003/mooring/internal/store"
)

// --- fixtures ---

// fix6Stores gives the server the per-app stores buildServer leaves out that an app deployed without mooring.yaml
// can hold rows in.
func fix6Stores(t *testing.T, e *testEnv) {
	t.Helper()
	cipher, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.scaling = scale.NewStore(e.srv.db)
	e.srv.selfHeal = selfheal.NewStore(e.srv.db)
	e.srv.opsStore = ops.NewConfigStore(e.srv.db, cipher)
	e.srv.apiTokens = apitoken.NewStore(e.srv.db)
}

// fix6Record is a table holding per-app rows, and its column naming the app.
type fix6Record struct{ table, col string }

// fix6Records is every table fix6SeedRecords writes a row of the app in.
var fix6Records = []fix6Record{
	{"env_blobs", "project"}, {"setup_scripts", "slug"}, {"setup_runs", "slug"},
	{"app_config_files", "project"}, {"app_cert_bindings", "project"},
	{"scaling_policy", "app"}, {"service_held", "app"}, {"supervisor_state", "app"},
	{"app_ops", "project"}, {"alert_rules", "scope"},
	{"deploys", "project"}, {"apps", "project"},
}

// fix6SeedRecords writes a row of slug in each of fix6Records, through the stores where they write it, and an API
// token whose only scope is deploy:write:<slug>.
func fix6SeedRecords(t *testing.T, e *testEnv, slug string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	_, err := e.srv.envStore.Save(ctx, slug, []envstore.Entry{{Key: "API_KEY", Value: secret.New("value-of-" + slug), Secret: true}}, "operator")
	must(err)
	_, err = e.srv.db.ExecContext(ctx, `INSERT INTO setup_scripts(slug, script_enc, trigger) VALUES(?, x'00', 'on_demand')`, slug)
	must(err)
	if e.srv.setupStore.RecordRunStart(ctx, slug, "sum", "operator") == 0 {
		t.Fatal("no setup run recorded")
	}
	must(e.srv.cfgStore.SaveConfigFile(ctx, slug, cfgstore.SaveInput{Name: "app.conf", RelPath: "config/app.conf", Template: "port = 8080\n"}))
	must(e.srv.cfgStore.SaveCertBinding(ctx, slug, cfgstore.CertBinding{BindingName: "web_cert", Hostname: slug + ".example.com", SyncDirRel: "certs", Required: true}))
	_, err = e.srv.db.ExecContext(ctx, `INSERT INTO scaling_policy(app, service) VALUES(?, 'web')`, slug)
	must(err)
	must(e.srv.selfHeal.SetHeld(ctx, selfheal.Key{App: slug, Service: "web"}, "operator", now.Unix()))
	must(e.srv.selfHeal.Save(ctx, selfheal.Key{App: slug, Service: "web"}, selfheal.FSM{Phase: selfheal.Healthy}, now.Unix()))
	_, err = e.srv.db.ExecContext(ctx, `INSERT INTO app_ops(project, secret_enc) VALUES(?, x'01')`, slug)
	must(err)
	_, err = e.srv.db.ExecContext(ctx, `INSERT INTO alert_rules(name, kind, scope) VALUES('down', 'container_down', ?)`, slug)
	must(err)
	if e.srv.recordRepoDeployStart(ctx, slug, "provision", "operator", "deploy") == 0 {
		t.Fatal("no deploy record")
	}
	_, err = e.srv.db.ExecContext(ctx, `INSERT INTO apps(project, first_seen, last_seen) VALUES(?, 1, 1)`, slug)
	must(err)
	m, err := apitoken.Mint([]string{"deploy:write:" + slug}, []string{"198.51.100.0/24"}, time.Hour, now)
	must(err)
	must(e.srv.apiTokens.Insert(ctx, m.Record, "ci", now))
}

// fix6Count is the number of rows of r's table for slug.
func fix6Count(t *testing.T, e *testEnv, r fix6Record, slug string) int {
	t.Helper()
	var n int
	if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM `+r.table+` WHERE `+r.col+` = ?`, slug).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", r.table, err)
	}
	return n
}

// fix6TokensWith is the number of API tokens holding the scope deploy:write:<slug>.
func fix6TokensWith(t *testing.T, e *testEnv, slug string) int {
	t.Helper()
	rows, err := e.srv.db.Query(`SELECT scopes FROM api_tokens`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var scopes string
		if err := rows.Scan(&scopes); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(strings.Fields(scopes), "deploy:write:"+slug) {
			n++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return n
}

// fix6EnvCount is the number of env values slug has.
func fix6EnvCount(t *testing.T, e *testEnv, slug string) int {
	t.Helper()
	cur, _, err := e.srv.envStore.Current(slug)
	if err != nil {
		t.Fatal(err)
	}
	return len(cur)
}

// --- 1. the provisioned delete removes what an app delete removes, but the data volumes ---

// The delete of an app deployed without mooring.yaml removes every per-app record an app delete removes: env values,
// setup scripts and runs, config files, cert bindings, scaling, held services and self-heal state, ops settings,
// alert rules, the monitor's and the deploy history's rows, and the app's scope on every API token. Another app's
// rows stay. Its `down` keeps the data volumes: no --volumes.
func TestFix6ProvisionDeleteRemovesEveryPerAppRecord(t *testing.T) {
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	fix6Stores(t, e)
	fix5SeedProv(t, e, "shop")
	fix6SeedRecords(t, e, "shop")
	fix6SeedRecords(t, e, "blog")
	for _, r := range fix6Records {
		if fix6Count(t, e, r, "shop") == 0 {
			t.Fatalf("premise: no %s row for shop", r.table)
		}
	}

	if w := fix5ProvDelete(e, "shop"); w.Code != http.StatusSeeOther {
		t.Fatalf("answer %d %q, want 303", w.Code, w.Body.String())
	}
	for _, r := range fix6Records {
		if n := fix6Count(t, e, r, "shop"); n != 0 {
			t.Errorf("%s: %d row(s) of the deleted app are still there", r.table, n)
		}
		if fix6Count(t, e, r, "blog") == 0 {
			t.Errorf("%s: another app's row was removed", r.table)
		}
	}
	if n := fix6TokensWith(t, e, "shop"); n != 0 {
		t.Errorf("%d API token(s) still hold deploy:write:shop", n)
	}
	if fix6TokensWith(t, e, "blog") != 1 {
		t.Error("another app's token lost its scope")
	}
	fix6Gone(t, e, "shop")
	downs := fix5CallsOf(e, "shop", calls)
	if len(downs) != 1 || !strings.HasSuffix(downs[0], " down --remove-orphans") || strings.Contains(downs[0], "--volumes") {
		t.Fatalf("docker calls %q, want one down without --volumes", downs)
	}
	if rows := secAuditRows(t, e, "provision_delete"); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
		t.Fatalf("audit rows %+v, want one ok", rows)
	}
}

// fix6Gone fails the test unless slug's run dir, compose directory and registry row are gone.
func fix6Gone(t *testing.T, e *testEnv, slug string) {
	t.Helper()
	if _, err := os.Lstat(e.srv.appRunDir(slug)); !os.IsNotExist(err) {
		t.Errorf("the run dir is still there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(e.srv.cfg.DataDir, "compose", slug)); !os.IsNotExist(err) {
		t.Errorf("the compose directory is still there: %v", err)
	}
	if _, ok, _ := e.srv.provStore.Get(slug); ok {
		t.Error("the registry row is still there")
	}
}

// --- 2. a name that is also a repository app ---

const fix6AlsoRepo = `"shop" is also a repository app — nothing was deleted; delete it from its app page`

// The provisioned delete of a name that is also a repository app (older versions could connect one under the name)
// is refused before anything is touched: every store is keyed by the name, so the cleanup would remove the repository
// app's records too. 409, a deny audit entry, no docker call; the repository app, its env values, the run dir and the
// registry row are kept.
func TestFix6ProvisionDeleteRefusesANameThatIsAlsoARepositoryApp(t *testing.T) {
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	fix5SeedProv(t, e, "shop")
	ctx := context.Background()
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "API_KEY", Value: secret.New("value-1"), Secret: true}}, "operator"); err != nil {
		t.Fatal(err)
	}
	w := fix5ProvDelete(e, "shop")
	if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != fix6AlsoRepo {
		t.Fatalf("answer %d %q, want 409 %q", w.Code, w.Body.String(), fix6AlsoRepo)
	}
	fix5ProvIntact(t, e, "shop")
	if _, ok, err := e.srv.gitStore.Get(ctx, "shop"); !ok || err != nil {
		t.Errorf("the repository app is gone (%v, %v)", ok, err)
	}
	if fix6EnvCount(t, e, "shop") != 1 {
		t.Error("the env values were removed")
	}
	if c := fix5CallsOf(e, "shop", calls); len(c) != 0 {
		t.Fatalf("docker calls %q, want none", c)
	}
	rows := secAuditRows(t, e, "provision_delete")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Level != string(audit.Security) || rows[0].Detail != "aborted before teardown: "+fix6AlsoRepo {
		t.Fatalf("audit rows %+v, want one deny %q", rows, "aborted before teardown: "+fix6AlsoRepo)
	}
	if e.srv.deleteRunning("shop") {
		t.Fatal("a refused delete left a mark")
	}
	gateFree(t, e)
}

// When the read of the repository apps does not answer within its bound, the provisioned delete answers 503 with the
// lookup refusal and deletes nothing.
func TestFix6ProvisionDeleteRepositoryReadFailureAnswers503(t *testing.T) {
	// lifecycleAfterWait bounds the delete's password check (reauth) too: room for argon2 under the race detector.
	setLifecycleAfterWait(t, 2*time.Second)
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	fix5SeedProv(t, e, "shop")
	// The repository apps are in a database of their own, which is busy; the registry and the re-authentication
	// answer.
	gitDB, err := store.Open(filepath.Join(t.TempDir(), "git.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gitDB.Close() })
	c, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.gitStore = gitstore.New(gitDB, c)
	// The database answers again past the bound: a delete that went on would then remove the app.
	time.AfterFunc(3*time.Second, holdDB(t, gitDB.DB))
	w := fix5ProvDelete(e, "shop")
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != fix5LookupRefused {
		t.Fatalf("answer %d %q, want 503 %q", w.Code, w.Body.String(), fix5LookupRefused)
	}
	fix5ProvIntact(t, e, "shop")
	if c := fix5CallsOf(e, "shop", calls); len(c) != 0 {
		t.Fatalf("docker calls %q, want none", c)
	}
	gateFree(t, e)
}

// --- 3. a missing run dir ---

// fix6Path is one of the two delete pages.
type fix6Path struct {
	name   string
	action string // its audit action
	down   string // its `down` by project name
	// seed registers the app legacy (compose file, env values, no run dir); intact checks that it still is.
	seed, intact func(t *testing.T, e *testEnv)
	gone         func(t *testing.T, e *testEnv)
	del          func(t *testing.T, e *testEnv) (int, string)
}

func fix6Paths() []fix6Path {
	seedEnv := func(t *testing.T, e *testEnv) {
		if _, err := e.srv.envStore.Save(context.Background(), "legacy", []envstore.Entry{{Key: "API_KEY", Value: secret.New("value-1"), Secret: true}}, "operator"); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.writeComposeFile("legacy", []byte("services: {}\n")); err != nil {
			t.Fatal(err)
		}
	}
	composeDir := func(e *testEnv) string { return filepath.Join(e.srv.cfg.DataDir, "compose", "legacy") }
	kept := func(t *testing.T, e *testEnv) {
		t.Helper()
		if fix6EnvCount(t, e, "legacy") != 1 {
			t.Error("the env values were removed")
		}
		if _, err := os.Stat(composeDir(e)); err != nil {
			t.Errorf("the compose directory was removed: %v", err)
		}
	}
	removed := func(t *testing.T, e *testEnv) {
		t.Helper()
		if fix6EnvCount(t, e, "legacy") != 0 {
			t.Error("the env values are still there")
		}
		if _, err := os.Lstat(composeDir(e)); !os.IsNotExist(err) {
			t.Errorf("the compose directory is still there: %v", err)
		}
	}
	return []fix6Path{
		{
			name: "provisioned delete", action: "provision_delete", down: "compose -p legacy down --remove-orphans",
			seed: func(t *testing.T, e *testEnv) {
				if err := e.srv.provStore.Save(context.Background(), provstoreApp("legacy")); err != nil {
					t.Fatal(err)
				}
				seedEnv(t, e)
			},
			intact: func(t *testing.T, e *testEnv) {
				t.Helper()
				kept(t, e)
				if _, ok, err := e.srv.provStore.Get("legacy"); !ok || err != nil {
					t.Errorf("the registry row is gone (%v, %v)", ok, err)
				}
			},
			gone: func(t *testing.T, e *testEnv) {
				t.Helper()
				removed(t, e)
				if _, ok, _ := e.srv.provStore.Get("legacy"); ok {
					t.Error("the registry row is still there")
				}
			},
			del: func(t *testing.T, e *testEnv) (int, string) {
				w := fix5ProvDelete(e, "legacy")
				return w.Code, strings.TrimSpace(w.Body.String())
			},
		},
		{
			name: "app delete", action: "app_delete", down: "compose -p legacy down --volumes --remove-orphans",
			seed: func(t *testing.T, e *testEnv) {
				if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "legacy", RepoURL: "https://example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
					t.Fatal(err)
				}
				seedEnv(t, e)
			},
			intact: func(t *testing.T, e *testEnv) {
				t.Helper()
				kept(t, e)
				if _, ok, err := e.srv.gitStore.Get(context.Background(), "legacy"); !ok || err != nil {
					t.Errorf("the repository app is gone (%v, %v)", ok, err)
				}
			},
			gone: func(t *testing.T, e *testEnv) {
				t.Helper()
				removed(t, e)
				if _, ok, _ := e.srv.gitStore.Get(context.Background(), "legacy"); ok {
					t.Error("the repository app is still there")
				}
			},
			del: func(t *testing.T, e *testEnv) (int, string) {
				sess, csrf := e.authed(t)
				resp := e.req(t, "POST", "/apps/legacy/delete", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
					[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}, "password": {testPassword}})
				return resp.StatusCode, strings.TrimSpace(readBody(resp))
			},
		},
	}
}

// provstoreApp is a registry row for an app deployed without mooring.yaml.
func provstoreApp(slug string) provstore.App {
	return provstore.App{Slug: slug, Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"` + slug + `","services":[{"name":"web","image":"nginx:1.27"}]}`}
}

// fix6Downs is the compose calls for the app legacy.
func fix6Downs(calls func() []string) []string {
	var out []string
	for _, c := range calls() {
		if strings.HasPrefix(c, "compose -p legacy ") {
			out = append(out, c)
		}
	}
	return out
}

// When the app's run dir does not exist, a delete stops the app by project name only when none of its containers
// mounts anything under that folder. A container that mounts a file from it (or the folder itself), or containers
// that can't be read, refuse the delete: 409, a deny audit entry, nothing deleted, no `down`. Both delete pages.
func TestFix6DeleteWithAMissingRunDir(t *testing.T) {
	for _, p := range fix6Paths() {
		t.Run(p.name, func(t *testing.T) {
			for _, c := range []struct {
				name string
				// prep sets up the read plane of e (rd: the missing run dir).
				prep func(t *testing.T, e *testEnv, rd string)
				// want is the refusal, "" for a delete that succeeds; prefix: want is the start of the answer.
				want   func(e *testEnv, rd string) string
				prefix bool
			}{
				{"no container mounts anything under it", func(t *testing.T, e *testEnv, rd string) {
					web := &fakeCtr{ID: webID, Name: "legacy-web-1", Project: "legacy", Service: "web", State: "running",
						Mounts: []fakeMount{{Type: "bind", Source: rd + "-old/data", RW: true}, {Type: "bind", Source: "/srv/shared", RW: false}, {Type: "volume", Source: rd + "/data"}}}
					worker := &fakeCtr{ID: workerID, Name: "legacy-worker-1", Project: "legacy", Service: "worker", State: "exited"}
					other := &fakeCtr{ID: otherID, Name: "blog-web-1", Project: "blog", Service: "web", State: "running",
						Mounts: []fakeMount{{Type: "bind", Source: rd + "/data", RW: true}}}
					e.srv.docker = newFakeEngine(t, web, worker, other).client()
				}, nil, false},
				{"a container mounts a file from it", func(t *testing.T, e *testEnv, rd string) {
					web := &fakeCtr{ID: webID, Name: "legacy-web-1", Project: "legacy", Service: "web", State: "running",
						Mounts: []fakeMount{{Type: "bind", Source: "/srv/shared", RW: false}, {Type: "bind", Source: rd + "/config/app.conf", RW: false}}}
					e.srv.docker = newFakeEngine(t, web).client()
				}, func(e *testEnv, rd string) string {
					return "the app's run folder is missing (" + rd + "), but its containers mount files from it — nothing was deleted; check that the disk holding " +
						e.srv.appsRoot() + " is mounted, then delete again"
				}, false},
				{"no compose file, and a container mounts a file from it", func(t *testing.T, e *testEnv, rd string) {
					// The app is stopped by project name without its compose file too: the rule is the run dir's.
					if err := os.Remove(appComposeFile(e.srv, "legacy")); err != nil {
						t.Fatal(err)
					}
					web := &fakeCtr{ID: webID, Name: "legacy-web-1", Project: "legacy", Service: "web", State: "running",
						Mounts: []fakeMount{{Type: "bind", Source: rd + "/config/app.conf", RW: false}}}
					e.srv.docker = newFakeEngine(t, web).client()
				}, func(e *testEnv, rd string) string {
					return "the app's run folder is missing (" + rd + "), but its containers mount files from it — nothing was deleted; check that the disk holding " +
						e.srv.appsRoot() + " is mounted, then delete again"
				}, false},
				{"a stopped container mounts the folder itself", func(t *testing.T, e *testEnv, rd string) {
					web := &fakeCtr{ID: webID, Name: "legacy-web-1", Project: "legacy", Service: "web", State: "exited",
						Mounts: []fakeMount{{Type: "bind", Source: rd, RW: true}}}
					e.srv.docker = newFakeEngine(t, web).client()
				}, func(e *testEnv, rd string) string {
					return "the app's run folder is missing (" + rd + "), but its containers mount files from it — nothing was deleted; check that the disk holding " +
						e.srv.appsRoot() + " is mounted, then delete again"
				}, false},
				{"the containers can't be listed", func(t *testing.T, e *testEnv, _ string) {
					eng := newFakeEngine(t)
					eng.failList = true
					e.srv.docker = eng.client()
				}, func(_ *testEnv, rd string) string {
					return "the app's run folder is missing (" + rd + "), and its containers can't be checked for files they mount from it ("
				}, true},
				{"a container can't be inspected", func(t *testing.T, e *testEnv, rd string) {
					eng := newFakeEngine(t, &fakeCtr{ID: webID, Name: "legacy-web-1", Project: "legacy", Service: "web", State: "running"})
					eng.failInspect = true
					e.srv.docker = eng.client()
				}, func(_ *testEnv, rd string) string {
					return "the app's run folder is missing (" + rd + "), and its containers can't be checked for files they mount from it (inspect container "
				}, true},
				{"there is no read plane", func(t *testing.T, e *testEnv, _ string) { e.srv.docker = nil }, func(_ *testEnv, rd string) string {
					return "the app's run folder is missing (" + rd + "), and its containers can't be checked for files they mount from it " +
						"(the container view (read plane) is unavailable) — nothing was deleted; delete again once Mooring can read the app's containers"
				}, false},
			} {
				t.Run(c.name, func(t *testing.T) {
					calls := lcDocker(t, "")
					e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
					e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
					p.seed(t, e)
					rd := filepath.Clean(e.srv.appRunDir("legacy"))
					if _, err := os.Lstat(rd); !os.IsNotExist(err) {
						t.Fatalf("premise: the run dir exists (%v)", err)
					}
					c.prep(t, e, rd)
					code, body := p.del(t, e)
					rows := secAuditRows(t, e, p.action)
					if c.want == nil {
						if code != http.StatusSeeOther {
							t.Fatalf("answer %d %q, want 303", code, body)
						}
						if d := fix6Downs(calls); len(d) != 1 || d[0] != p.down {
							t.Fatalf("docker calls %q, want %q", d, p.down)
						}
						p.gone(t, e)
						if len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
							t.Fatalf("audit rows %+v, want one ok", rows)
						}
						return
					}
					want := c.want(e, rd)
					if code != http.StatusConflict || (c.prefix && !strings.HasPrefix(body, want)) || (!c.prefix && body != want) {
						t.Fatalf("answer %d %q, want 409 %q", code, body, want)
					}
					if c.prefix && !strings.HasSuffix(body, ") — nothing was deleted; delete again once Mooring can read the app's containers") {
						t.Fatalf("answer %q: want it to say that nothing was deleted and what to do", body)
					}
					p.intact(t, e)
					if d := fix6Downs(calls); len(d) != 0 {
						t.Fatalf("docker calls %q, want none", d)
					}
					if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Detail != "aborted before teardown: "+body {
						t.Fatalf("audit rows %+v, want one deny %q", rows, "aborted before teardown: "+body)
					}
					if e.srv.deleteRunning("legacy") {
						t.Fatal("a refused delete left a mark")
					}
					gateFree(t, e)
				})
			}
		})
	}
}
