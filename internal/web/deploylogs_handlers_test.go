package web

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/monitor"
)

// deployLogsEnv is securityEnv (owner "operator", deployer "dep", viewer "vie") with the app "shop" connected
// to a repository and two deploy logs: 1 finished ("deployed") with a line that is HTML, 2 unfinished.
func deployLogsEnv(t *testing.T) (*testEnv, *deploylog.Store) {
	t.Helper()
	e := securityEnv(t, nil)
	st := withDeployLogs(e)
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "https://git.example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	commit := strings.Repeat("0123456789", 4)
	l, err := st.Begin(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator", Commit: commit}, nil, start)
	if err != nil {
		t.Fatal(err)
	}
	l.Line("building web")
	l.Line(`<script>alert("x")</script>`)
	if err := l.Finish(deploylog.OutcomeOK, "", start.Add(90*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Begin(deploylog.Meta{App: "shop", Source: "webhook", Actor: "webhook", Commit: commit}, nil, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return e, st
}

func TestDeployLogPagesByRole(t *testing.T) {
	e, _ := deployLogsEnv(t)
	paths := []string{"/apps/shop/git/deploy-logs", "/apps/shop/git/deploy-logs/1", "/apps/shop/git/deploy-logs/1/download"}
	for _, user := range []string{"operator", "dep"} {
		sess := e.loginAs(t, user)
		for _, p := range paths {
			if resp, body := e.get(t, p, sess); resp.StatusCode != http.StatusOK {
				t.Errorf("%s GET %s = %d %s", user, p, resp.StatusCode, body)
			}
		}
	}
	vie := e.loginAs(t, "vie")
	for _, p := range paths {
		if resp, _ := e.get(t, p, vie); resp.StatusCode != http.StatusForbidden {
			t.Errorf("viewer GET %s = %d, want 403", p, resp.StatusCode)
		}
	}
	for _, p := range paths {
		resp := e.req(t, "GET", p, secPeer, nil, nil, nil)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Errorf("signed out GET %s = %d %q, want the login redirect", p, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestDeployLogPagesNotFound(t *testing.T) {
	e, _ := deployLogsEnv(t)
	// An app with logs on disk but no repository is unknown too.
	if _, err := e.srv.deployLogs.Begin(deploylog.Meta{App: "other", Source: "manual", Actor: "operator"}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.ProtectedProjects = append(e.srv.cfg.ProtectedProjects, "locked")
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "locked", RepoURL: "https://git.example.com/o/l.git", Ref: "refs/heads/main", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.deployLogs.Begin(deploylog.Meta{App: "locked", Source: "manual", Actor: "operator"}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	sess := e.loginAs(t, "dep")
	for _, p := range []string{
		"/apps/shop/git/deploy-logs/0", "/apps/shop/git/deploy-logs/-1", "/apps/shop/git/deploy-logs/abc",
		"/apps/shop/git/deploy-logs/3", "/apps/shop/git/deploy-logs/99999999999999999999", "/apps/shop/git/deploy-logs/3/download",
		"/apps/shop/git/deploy-logs/x/download",
		"/apps/other/git/deploy-logs", "/apps/other/git/deploy-logs/1", "/apps/other/git/deploy-logs/1/download",
		"/apps/nope/git/deploy-logs", "/apps/Shop/git/deploy-logs/1",
		"/apps/locked/git/deploy-logs", "/apps/locked/git/deploy-logs/1", "/apps/locked/git/deploy-logs/1/download",
	} {
		if resp, body := e.get(t, p, sess); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404: %.200s", p, resp.StatusCode, body)
		}
	}
	if n := len(secAuditRows(t, e, "deploy_log_view")) + len(secAuditRows(t, e, "deploy_log_download")); n != 0 {
		t.Errorf("a refused request is not audited as a view: %d rows", n)
	}
}

func TestDeployLogDownload(t *testing.T) {
	e, st := deployLogsEnv(t)
	sess := e.loginAs(t, "dep")
	resp, body := e.get(t, "/apps/shop/git/deploy-logs/1/download", sess)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for k, want := range map[string]string{
		"Content-Type":           "text/plain; charset=utf-8",
		"Content-Disposition":    `attachment; filename="shop-deploy-1.log"`,
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	file, err := os.ReadFile(filepath.Join(st.Root(), "shop", "1.log"))
	if err != nil {
		t.Fatal(err)
	}
	if body != string(file) {
		t.Fatalf("the download is the file as it is:\n%s\n--- file:\n%s", body, file)
	}
	rows := secAuditRows(t, e, "deploy_log_download")
	if len(rows) != 1 || rows[0].Actor != "dep" || rows[0].Target != "shop#1" || rows[0].Outcome != "ok" {
		t.Fatalf("audit rows %+v", rows)
	}
}

func TestDeployLogViewPage(t *testing.T) {
	e, _ := deployLogsEnv(t)
	sess := e.loginAs(t, "operator")
	resp, body := e.get(t, "/apps/shop/git/deploy-logs/1", sess)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if strings.Contains(body, `<script>alert("x")</script>`) || !strings.Contains(body, `&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;`) {
		t.Fatalf("the log must be escaped:\n%s", body)
	}
	for _, want := range []string{
		"Deploy log 1", "building web", "result: deployed, finished 2026-12-01T10:01:30Z after 1m30s",
		"2026-12-01 10:00:00 UTC", "manual", "operator", strings.Repeat("0123456789", 4), "1m30s",
		`href="/apps/shop/git/deploy-logs/1/download"`, `href="/apps/shop/git/deploy-logs"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("view page lacks %q", want)
		}
	}
	rows := secAuditRows(t, e, "deploy_log_view")
	if len(rows) != 1 || rows[0].Actor != "operator" || rows[0].Target != "shop#1" || rows[0].Outcome != "ok" {
		t.Fatalf("audit rows %+v", rows)
	}
	// An unfinished log says so.
	if _, body := e.get(t, "/apps/shop/git/deploy-logs/2", sess); !strings.Contains(body, "unfinished") {
		t.Errorf("an unfinished log's page must say so:\n%s", body)
	}
}

func TestDeployLogListPage(t *testing.T) {
	e, _ := deployLogsEnv(t)
	sess := e.loginAs(t, "dep")
	resp, body := e.get(t, "/apps/shop/git/deploy-logs", sess)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{
		"<th>ID</th>", "<th>Started (UTC)</th>", "<th>Trigger</th>", "<th>By</th>", "<th>Commit</th>",
		"<th>Result</th>", "<th>Duration</th>", "<th>Size</th>",
		"2026-12-01 10:00:00 UTC", "2026-12-01 11:00:00 UTC", "webhook", ">012345678901<",
		">deployed<", ">unfinished<", "1m30s",
		`href="/apps/shop/git/deploy-logs/1"`, `href="/apps/shop/git/deploy-logs/1/download"`,
		`href="/apps/shop/git/deploy-logs/2"`, `href="/apps/shop/git/deploy-logs" class="active"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("list page lacks %q", want)
		}
	}
	// Newest first.
	if strings.Index(body, `deploy-logs/2"`) > strings.Index(body, `deploy-logs/1"`) {
		t.Error("the newest log comes first")
	}
	// The page lists; it is not a view.
	if n := len(secAuditRows(t, e, "deploy_log_view")); n != 0 {
		t.Errorf("listing is not audited as a view: %d", n)
	}
}

func TestDeployLogListEmpty(t *testing.T) {
	e := securityEnv(t, nil)
	withDeployLogs(e)
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "https://git.example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	_, body := e.get(t, "/apps/shop/git/deploy-logs", e.loginAs(t, "dep"))
	if !strings.Contains(body, "No deploy logs yet. Mooring keeps the last 5 deploys of this app.") {
		t.Fatalf("empty state:\n%s", body)
	}
}

// The repository pages have the tab, and the app page links to the list.
func TestDeployLogNavigation(t *testing.T) {
	e, _ := deployLogsEnv(t)
	sess := e.loginAs(t, "operator")
	for _, p := range []string{"/apps/shop/git", "/apps/shop/git/history", "/apps/shop/git/connection", "/apps/shop/git/automation"} {
		resp, body := e.get(t, p, sess)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `<a href="/apps/shop/git/deploy-logs">Deploy logs</a>`) {
			t.Errorf("GET %s = %d: no Deploy logs tab", p, resp.StatusCode)
		}
		if h := strings.Index(body, ">Deploy history</a>"); h < 0 || h > strings.Index(body, ">Deploy logs</a>") {
			t.Errorf("GET %s: the tab comes after Deploy history", p)
		}
	}
	e.srv.snapFn = func() *monitor.Snapshot {
		return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop", Services: []monitor.ServiceStatus{{Service: "web", Image: "nginx:1.27"}}}}}
	}
	resp, body := e.get(t, "/apps/shop", sess)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `href="/apps/shop/git/deploy-logs"`) {
		t.Fatalf("app page = %d: no Deploy logs link", resp.StatusCode)
	}
}
