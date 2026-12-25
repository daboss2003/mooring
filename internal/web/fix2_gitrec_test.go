package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// setWait sets *v to d for the test; the old value comes back at its end, after the cleanups registered later.
func setWait(t *testing.T, v *time.Duration, d time.Duration) {
	t.Helper()
	old := *v
	*v = d
	t.Cleanup(func() { *v = old })
}

// waitForFile waits at most d for path to exist.
func waitForFile(t *testing.T, path string, d time.Duration, what func() string) {
	t.Helper()
	for deadline := time.Now().Add(d); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s within %s", what(), d)
		}
	}
}

// holdUp makes the `up` calls of m's fake docker CLI wait, once each has written started, until goOn exists
// (at most 20 s).
func (m *mountDeploy) holdUp(t *testing.T) (started, goOn string) {
	t.Helper()
	started, goOn = filepath.Join(m.docker.dir, "up-started"), filepath.Join(m.docker.dir, "up-go")
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	wait := "\ttouch '" + started + "'; i=0; while [ ! -e '" + goOn + "' ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done\n"
	patched := strings.Replace(string(body), "*\" up \"*)\n", "*\" up \"*)\n"+wait, 1)
	if patched == string(body) {
		t.Fatal("the fake CLI has no up case to patch")
	}
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
	return started, goOn
}

// gitRecordState is the app's update state and its deploys rows (finished ones counted apart), read once the
// database is free again.
func gitRecordState(t *testing.T, e *testEnv, app string) (state string, rows, finished int, outcome string) {
	t.Helper()
	cfg, ok, err := e.srv.gitStore.Get(context.Background(), app)
	if err != nil || !ok {
		t.Fatalf("repository of %s: %v ok=%v", app, err, ok)
	}
	var last sql.NullString
	if err := e.srv.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(finished_at != 0), 0), MAX(outcome) FROM deploys WHERE project = ?`, app).Scan(&rows, &finished, &last); err != nil {
		t.Fatal(err)
	}
	return cfg.UpdateState, rows, finished, last.String
}

// A dashboard deploy's own records wait for the database at most lifecycleAfterWait each: with the database busy
// from the deploy's `up` on (the up then fails), the deploy still ends while it stays busy. It writes its result
// last on the stream and in its saved log, and frees the deploy gate. The records it could not write meanwhile
// (the end of its deploys row, the update_blocked state) stay unwritten.
func TestGitDeployRecordsWaitAtMostTheirBound(t *testing.T) {
	setLifecycleAfterWait(t, 200*time.Millisecond)
	setWait(t, &maskDeployTextWait, 200*time.Millisecond)
	setWait(t, &deployAuditWait, 200*time.Millisecond)
	m := newMountDeploy(t)
	st := withDeployLogs(m.e)
	started, goOn := m.holdUp(t)
	m.docker.failUp(t, "all")
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n"))
	m.cfg = configureRepo(t, m.e, "shop", m.sha)

	r := httptest.NewRequest(http.MethodPost, "/apps/shop/git/deploy?sha="+m.sha+"&now=1", nil)
	r.SetPathValue("project", "shop")
	w := newStalledClient("\x00never")
	var hold dbHold
	done := runAsync(func() { m.e.srv.handleGitDeploy(w, r) })
	t.Cleanup(func() {
		hold.end()
		_ = os.WriteFile(goOn, nil, 0o600)
		<-done
	})
	waitForFile(t, started, 30*time.Second, func() string { return "the up never ran:\n" + w.String() })
	hold.take(t, m.e.srv.db.DB)
	if err := os.WriteFile(goOn, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("the deploy still waited for the database 5s after its records' bound:\n%s", w.String())
	}
	gateFree(t, m.e)
	lines := bodyLines(w.String())
	if n := len(lines); n < 2 || lines[n-2] != "" || !strings.HasPrefix(lines[n-1], "[failed: docker compose up failed") {
		t.Fatalf("want an empty line and the failure last:\n%s", w.String())
	}
	meta, text := savedLog(t, st, "shop")
	if meta.Outcome != deploylog.OutcomeFailed || !resultRe.MatchString(text) {
		t.Fatalf("saved log: outcome %q, want %q and a result line last:\n%s", meta.Outcome, deploylog.OutcomeFailed, text)
	}
	hold.end()
	if state, rows, finished, _ := gitRecordState(t, m.e, "shop"); state != "deploying" || rows != 1 || finished != 0 {
		t.Fatalf("premise: the database was busy for the deploy's end records: state %q, %d deploys rows, %d finished", state, rows, finished)
	}
}

// A git deploy's records are written on contexts of their own: a deploy whose context ends during its up (as at
// its deadline) still closes its deploys row as failed and marks the app update_blocked.
func TestGitDeployRecordsOutliveItsDeadline(t *testing.T) {
	m := newMountDeploy(t)
	started, goOn := m.holdUp(t)
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n"))
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var err error
	done := runAsync(func() {
		_, err = m.e.srv.deployRepoApp(ctx, m.cfg, m.sha, "manual", "operator", false, true, m.onLine)
	})
	t.Cleanup(func() {
		_ = os.WriteFile(goOn, nil, 0o600)
		<-done
	})
	waitForFile(t, started, 30*time.Second, func() string { return "the up never ran:\n" + m.output() })
	cancel()
	waitClosed(t, done, 30*time.Second, "the deploy")
	if err == nil {
		t.Fatalf("the deploy whose context ended during its up worked:\n%s", m.output())
	}
	if state, rows, finished, outcome := gitRecordState(t, m.e, "shop"); state != "update_blocked" || rows != 1 || finished != 1 || outcome != "error" {
		t.Fatalf("state %q, %d deploys rows, %d finished, outcome %q; want update_blocked and one row finished as error\n%s", state, rows, finished, outcome, m.output())
	}
}

// A deploy whose deployed commit, or a rollback whose pause of auto-deploy, the database doesn't take within the
// bound says so in its log instead of reporting it done: the database is busy from the deployed ref's pin on, until
// the deploy writes that line.
func TestGitDeployRecordsNotWrittenInTimeAreSaid(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(map[bool]string{false: "deploy", true: "rollback with auto-deploy on"}[rollback], func(t *testing.T) {
			setLifecycleAfterWait(t, 300*time.Millisecond)
			m := newMountDeploy(t)
			m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n"))
			m.cfg = configureRepo(t, m.e, "shop", m.sha)
			if rollback {
				if _, err := m.e.srv.db.Exec(`UPDATE app_git SET auto_deploy = 1 WHERE project = 'shop'`); err != nil {
					t.Fatal(err)
				}
				m.cfg.AutoDeploy = true
			}
			deployedLine := "warning: could not record the deployed commit: " + recordLate + "; the repository page shows the previous one until the next deploy"
			pauseLine := "warning: could not pause auto-deploy: " + recordLate + " — turn it off on the repo page"
			releaseAt := map[bool]string{false: deployedLine, true: pauseLine}[rollback]
			var hold dbHold
			m.probe = func(l string) {
				if l == releaseAt {
					hold.end()
				}
			}
			started, goOn := holdGit(t, "update-ref")
			var err error
			done := runAsync(func() {
				_, err = m.e.srv.deployRepoApp(context.Background(), m.cfg, m.sha, map[bool]string{false: "manual", true: "rollback"}[rollback], "operator", rollback, true, m.onLine)
			})
			t.Cleanup(func() {
				hold.end()
				_ = os.WriteFile(goOn, nil, 0o600)
				<-done
			})
			waitForFile(t, started, 30*time.Second, func() string { return "the deployed ref was never pinned:\n" + m.output() })
			hold.take(t, m.e.srv.db.DB)
			if err := os.WriteFile(goOn, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatalf("the deploy did not end 10s after the database became busy:\n%s", m.output())
			}
			hold.end() // in case the deploy never wrote the line
			out := m.output()
			if err != nil {
				t.Fatalf("deploy: %v\n%s", err, out)
			}
			at, end := strings.Index(out, "\n"+deployedLine+"\n"), strings.Index(out, "\ndeployed "+shortSha(m.sha))
			if at < 0 || end < at {
				t.Fatalf("want %q before the deployed line:\n%s", deployedLine, out)
			}
			cfg, _, gerr := m.e.srv.gitStore.Get(context.Background(), "shop")
			if gerr != nil || cfg.DeployedCommit == m.sha {
				t.Fatalf("premise: the database was busy for the deployed commit: %q %v", cfg.DeployedCommit, gerr)
			}
			if !rollback {
				return
			}
			if strings.Contains(out, "auto-deploy paused") || !strings.Contains(out, "\n"+pauseLine+"\n") {
				t.Fatalf("want %q and no line saying auto-deploy was paused:\n%s", pauseLine, out)
			}
			if !cfg.AutoDeploy {
				t.Fatal("premise: the database was busy for the pause of auto-deploy")
			}
			if rows := secAuditRows(t, m.e, "auto_deploy_paused"); len(rows) != 1 || rows[0].Outcome != "error" || !strings.Contains(rows[0].Detail, "not recorded: "+recordLate) {
				t.Fatalf("auto_deploy_paused audit rows %+v, want one error saying it was not recorded", rows)
			}
		})
	}
}

// holdGit puts a git first on PATH that, at `git <command>`, writes started and waits until goOn exists (at most
// 20 s), then runs the real git.
func holdGit(t *testing.T, command string) (started, goOn string) {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	started, goOn = filepath.Join(dir, "started"), filepath.Join(dir, "go")
	script := "#!/bin/sh\ncase \" $* \" in *' " + command + " '*) touch '" + started + "'; i=0; while [ ! -e '" + goOn + "' ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done ;; esac\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return started, goOn
}

// A fetch's records (the fetch error, the git_fetch audit entry) wait for the database at most lifecycleAfterWait
// each: with the database busy from the fetch on, the Fetch button's request and a webhook's fetch still end, and
// the gate is free, while it stays busy. The fetch fails before the network: the repository URL is refused.
func TestGitFetchRecordsWaitAtMostTheirBound(t *testing.T) {
	for _, via := range []string{"fetch button", "webhook"} {
		t.Run(via, func(t *testing.T) {
			setLifecycleAfterWait(t, 200*time.Millisecond)
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			ctx := context.Background()
			if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/r.git",
				Ref: "refs/heads/main", ComposePath: "docker-compose.yml", BuildPolicy: "never", AutoDeploy: true}); err != nil {
				t.Fatal(err)
			}
			// A URL Save refuses: the fetch fails at once, without the network.
			if _, err := e.srv.db.Exec(`UPDATE app_git SET repo_url = 'https://127.0.0.1/o/r.git' WHERE project = 'shop'`); err != nil {
				t.Fatal(err)
			}
			var hdr map[string]string
			var token string
			if via == "webhook" {
				var err error
				if token, _, err = e.srv.gitStore.RotateWebhook(ctx, "shop"); err != nil {
					t.Fatal(err)
				}
				_, secret, ok := e.srv.gitStore.WebhookLookup(token)
				if !ok {
					t.Fatal("webhook lookup failed")
				}
				ts := strconv.FormatInt(time.Now().Unix(), 10)
				mac := hmac.New(sha256.New, secret)
				mac.Write([]byte(ts + ".n-1"))
				hdr = map[string]string{"X-Mooring-Timestamp": ts, "X-Mooring-Nonce": "n-1", "X-Mooring-Signature": hex.EncodeToString(mac.Sum(nil))}
			}
			started, goOn := holdGit(t, "init")
			var hold dbHold
			w := httptest.NewRecorder()
			done := runAsync(func() {
				if via == "webhook" {
					if resp := e.req(t, "POST", "/webhook/"+token, "203.0.113.5:5000", hdr, nil, nil); resp.StatusCode != http.StatusAccepted {
						t.Errorf("webhook: status %d, want 202", resp.StatusCode)
					}
					return
				}
				r := httptest.NewRequest(http.MethodPost, "/apps/shop/git/fetch", nil)
				r.SetPathValue("project", "shop")
				e.srv.handleGitFetch(w, r)
			})
			t.Cleanup(func() {
				hold.end()
				_ = os.WriteFile(goOn, nil, 0o600)
				<-done
				gateFree(t, e)
			})
			waitForFile(t, started, 30*time.Second, func() string { return "the fetch never opened the object store" })
			hold.take(t, e.srv.db.DB)
			if err := os.WriteFile(goOn, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if via == "webhook" {
				waitClosed(t, done, 5*time.Second, "the webhook request")
				gateFree(t, e) // the fetch runs after the answer; it ends and frees the gate within 5 s
			} else {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("the fetch still waited for the database 5s after its records' bound")
				}
				if w.Code != http.StatusSeeOther {
					t.Fatalf("status %d, want 303", w.Code)
				}
				gateFree(t, e)
			}
			hold.end()
			cfg, _, err := e.srv.gitStore.Get(context.Background(), "shop")
			if err != nil || cfg.LastFetchError != "" {
				t.Fatalf("premise: the database was busy when the fetch error was recorded: %q %v", cfg.LastFetchError, err)
			}
			if via == "fetch button" {
				if rows := secAuditRows(t, e, "git_fetch"); len(rows) != 0 {
					t.Fatalf("premise: the database was busy when the git_fetch audit entry was written: %+v", rows)
				}
			}
		})
	}
}
