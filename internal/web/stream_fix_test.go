package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/docker"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/sandbox"
)

// A lineQueue's Line never waits for the client: with every write stuck, thousands of lines go in at once. Once
// the client reads again every line is on the stream or counted in a skipped-lines line, in order, and the count
// of the lines dropped last ends the stream.
func TestStreamWriterQueueNeverWaitsForTheClient(t *testing.T) {
	setStreamKeepalive(t, time.Hour)
	g := newGateStream()
	sw := newLineStream(g)
	defer sw.Close()
	q := newLineQueue(sw)
	const n = 3000
	q.Line("line 0")
	<-g.entered // the writer is stuck on the first line
	lined := runAsync(func() {
		for i := 1; i < n; i++ {
			if i%3 == 0 {
				q.Line(fmt.Sprintf("line %d a\nline %d b", i, i)) // one Line of two lines
			} else {
				q.Line(fmt.Sprintf("line %d", i))
			}
		}
	})
	select {
	case <-lined:
	case <-time.After(2 * time.Second):
		close(g.gate)
		<-lined
		t.Fatalf("%d Lines not done 2s after the client got stuck", n-1)
	}
	close(g.gate)
	q.Settle()
	lines := bodyLines(g.body())
	if got, want := pageCount(t, lines), n+(n-1)/3; got != want {
		t.Fatalf("page count %d, want %d", got, want)
	}
	if last := lines[len(lines)-1]; !regexp.MustCompile(`^… [0-9]+ lines? not shown here …$`).MatchString(last) {
		t.Fatalf("last line %q, want the count of the lines dropped last", last)
	}
	prev := -1
	for _, l := range lines {
		if strings.HasPrefix(l, "… ") {
			if strings.Contains(l, "deploy log") {
				t.Fatalf("%q: a lifecycle stream has no saved log", l)
			}
			continue
		}
		f := strings.Fields(l)
		k, err := strconv.Atoi(f[1])
		if err != nil || k < prev || (k == prev && len(f) == 2) {
			t.Fatalf("line %q after line %d", l, prev)
		}
		prev = k
	}
}

// Settle writes every queued line before it returns; after it, Line writes to the stream itself. Settle is
// idempotent, and a nil queue's Settle does nothing.
func TestStreamWriterQueueSettle(t *testing.T) {
	setStreamKeepalive(t, time.Hour)
	f := newFakeStream()
	f.delay = time.Millisecond
	sw := newLineStream(f)
	defer sw.Close()
	q := newLineQueue(sw)
	for i := 0; i < 50; i++ {
		q.Line(fmt.Sprintf("queued %d", i))
	}
	q.Settle()
	if got := len(f.written()); got != 50 {
		t.Fatalf("%d lines written when Settle returned, want 50", got)
	}
	q.Line("[done]")
	q.Settle()
	if got := f.written(); len(got) != 51 || got[50].text != "[done]\n" {
		t.Fatalf("after Settle Line did not write at once: %+v", got[len(got)-1])
	}
	var nilQ *lineQueue
	nilQ.Settle()
}

// stalledClient is a response writer whose writes that hold stall wait until open is called: a client that stops
// reading for a while. Its other writes go through.
type stalledClient struct {
	header  http.Header
	stall   string
	gate    chan struct{}
	stalled chan struct{} // closed when a write first waits
	once    sync.Once
	opened  sync.Once

	mu   sync.Mutex
	body strings.Builder
}

func newStalledClient(stall string) *stalledClient {
	return &stalledClient{header: http.Header{}, stall: stall, gate: make(chan struct{}), stalled: make(chan struct{})}
}

func (c *stalledClient) Header() http.Header              { return c.header }
func (c *stalledClient) WriteHeader(int)                  {}
func (c *stalledClient) Flush()                           {}
func (c *stalledClient) SetWriteDeadline(time.Time) error { return nil }
func (c *stalledClient) open()                            { c.opened.Do(func() { close(c.gate) }) }
func (c *stalledClient) String() string                   { c.mu.Lock(); defer c.mu.Unlock(); return c.body.String() }
func (c *stalledClient) Write(p []byte) (int, error) {
	if strings.Contains(string(p), c.stall) {
		c.once.Do(func() { close(c.stalled) })
		<-c.gate
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.body.Write(p)
}

// runStalled runs h with a client that stops reading at the first line holding "STALL", a line the fake docker
// prints and exits after. The docker call must end while the client still reads nothing: the docker slot is
// free again within 3 s (dockerexec gives up on output still unread 5 s after the child exited, and the action
// then fails). Then the client reads on; runStalled returns the body once h has returned.
func runStalled(t *testing.T, sem *dockerexec.Semaphore, h func(w http.ResponseWriter)) string {
	t.Helper()
	w := newStalledClient("STALL")
	done := runAsync(func() { h(w) })
	t.Cleanup(func() {
		w.open()
		<-done
	})
	select {
	case <-w.stalled:
	case <-time.After(10 * time.Second):
		t.Fatalf("the docker output never reached the client:\n%s", w.String())
	}
	for deadline := time.Now().Add(3 * time.Second); !sem.TryAcquire(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the docker call still held the docker slot 3s after the client stopped reading its output:\n%s", w.String())
		}
	}
	sem.Release()
	w.open()
	waitClosed(t, done, 30*time.Second, "the action")
	return w.String()
}

// stallOn is a lcDocker extra: an invocation whose argv contains pattern prints STALL, "after", and then more
// lines than a lineQueue holds.
func stallOn(pattern string) string {
	return "case \"$*\" in *'" + pattern + "'*) echo STALL; echo after; seq 1 " + strconv.Itoa(lineQueueLen+100) + " ;; esac\n"
}

// A client that stops reading never holds up a docker call of an operator action, nor turns one that worked into
// a failure: the docker output reaches the stream through a queue, what the queue can't hold is counted, and the
// result line comes after all of it, never dropped.
// Every line stream that carries docker output: lifecycle (all at once, stop, paced, per copy both ways), the
// legacy provision deploy and disk reclaim.
func TestStreamWriterStalledClientNeverFailsTheAction(t *testing.T) {
	lifecycle := func(service, action, query, pattern string, paced bool) func(t *testing.T) (*testEnv, func(http.ResponseWriter)) {
		return func(t *testing.T) (*testEnv, func(http.ResponseWriter)) {
			calls := lcDocker(t, stallOn(pattern))
			e, wd := lcEnv(t, paced)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			path := "/apps/shop/" + action
			if service != "" {
				path = "/apps/shop/services/" + service + "/" + action
			}
			return e, func(w http.ResponseWriter) {
				e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, path+"?"+query, nil), "shop", service, action)
			}
		}
	}
	for _, c := range []struct {
		name    string
		env     func(t *testing.T) (*testEnv, func(http.ResponseWriter))
		audit   string
		record  bool // a deploys row
		verdict string
	}{
		{"app restart, all at once", lifecycle("", "restart", "now=1", " restart", false), "lifecycle_restart", true, "[done]"},
		{"app stop", lifecycle("", "stop", "", " stop", false), "lifecycle_stop", true, "[done]"},
		{"app restart, paced", lifecycle("", "restart", "", "restart -- ", true), "lifecycle_restart", true, "[done]"},
		{"copy restart, all at once", lifecycle("api", "restart", "copy="+lcAPI2+"&now=1", "restart -- ", false), "lifecycle_restart_copy", false, "[done]"},
		{"copy restart, paced", lifecycle("api", "restart", "copy="+lcAPI2, "restart -- ", true), "lifecycle_restart_copy", false, "[done]"},
		{"provision deploy", func(t *testing.T) (*testEnv, func(http.ResponseWriter)) {
			lcDocker(t, stallOn(" up -d --remove-orphans"))
			e, _ := lcEnv(t, false)
			if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
				SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
				t.Fatal(err)
			}
			return e, func(w http.ResponseWriter) {
				r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-deploy", nil)
				r.SetPathValue("project", "shop")
				e.srv.handleProvisionDeploy(w, r)
			}
		}, "provision_deploy", true, "[done]"},
		{"disk reclaim", func(t *testing.T) (*testEnv, func(http.ResponseWriter)) {
			e := reclaimEnv(t, stallOn("image prune"))
			return e, func(w http.ResponseWriter) { e.srv.handleReclaimDisk(w, reclaimRequest(context.Background())) }
		}, "disk_reclaim", false, "[done] reload the page to see updated disk usage"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, h := c.env(t)
			body := runStalled(t, e.srv.runner.Semaphore(), h)
			lines := bodyLines(body)
			stall, after, verdict := -1, -1, -1
			for i, l := range lines {
				switch {
				case l == "STALL" && stall < 0:
					stall = i
				case l == "after" && after < 0:
					after = i
				case l == c.verdict:
					verdict = i
				}
			}
			if stall < 0 || after < stall || verdict < after || verdict != len(lines)-1 || lines[verdict-1] != "" {
				t.Fatalf("want the docker lines, then an empty line and %q last:\n%s", c.verdict, body)
			}
			if !regexp.MustCompile(`(?m)^… [0-9]+ lines? not shown here …$`).MatchString(body) {
				t.Fatalf("premise: the queue was full at some point:\n%s", body)
			}
			if rows := secAuditRows(t, e, c.audit); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
				t.Fatalf("audit rows %s: %+v\n%s", c.audit, rows, body)
			}
			if c.record {
				if got := lcLastDeployOutcome(t, e); got != "ok" {
					t.Fatalf("deploy record %q", got)
				}
			}
		})
	}
}

// holdDB takes the server's only database connection until the returned func (idempotent, also a cleanup) is
// called.
func holdDB(t *testing.T, db *sql.DB) (release func()) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Error(err)
		return func() {}
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = tx.Rollback() }) }
	t.Cleanup(release)
	return release
}

// dbHold is a holdDB taken on another goroutine; end releases it (once), or does nothing before it is taken.
type dbHold struct {
	mu      sync.Mutex
	release func()
}

func (h *dbHold) take(t *testing.T, db *sql.DB) {
	r := holdDB(t, db)
	h.mu.Lock()
	h.release = r
	h.mu.Unlock()
}

func (h *dbHold) end() {
	h.mu.Lock()
	r := h.release
	h.mu.Unlock()
	if r != nil {
		r()
	}
}

// setLifecycleAfterWait sets lifecycleAfterWait to d for the test.
func setLifecycleAfterWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := lifecycleAfterWait
	lifecycleAfterWait = d
	t.Cleanup(func() { lifecycleAfterWait = old })
}

// recordDeployFinish waits for the database at most as long as its context lets it.
func TestLifecycleRecordsAfterTheClientLeftWaitAtMostTheirBound(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	id := e.srv.recordDeployStart(context.Background(), "shop", "", "restart", "operator")
	if id == 0 {
		t.Fatal("no deploy record")
	}
	release := holdDB(t, e.srv.db.DB)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := runAsync(func() { e.srv.recordDeployFinish(ctx, id, 0, "ok") })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		release()
		<-done
		t.Fatal("recordDeployFinish still waited for the database 2s after its context of 100ms")
	}
	release()
}

// A lifecycle action whose client left before it began (during its checks) is still recorded: the deploy record
// is written on a context of its own, as the action runs on one.
func TestLifecycleRecordsAfterTheClientLeftBeforeTheAction(t *testing.T) {
	for _, c := range []struct {
		name, query string
		paced       bool
	}{
		{"all at once", "now=1", false},
		{"paced", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := lcDocker(t, "")
			e, wd := lcEnv(t, c.paced)
			e.srv.snapFn = lcSlotSnapshot(calls, wd)
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // gone before the handler ran
			w := httptest.NewRecorder()
			e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, "/apps/shop/restart?"+c.query, nil).WithContext(ctx), "shop", "", "restart")
			if !strings.Contains(w.Body.String(), "[done]") || len(calls()) == 0 {
				t.Fatalf("calls %q body:\n%s", calls(), w.Body.String())
			}
			var n int
			var outcome sql.NullString
			if err := e.srv.db.QueryRow(`SELECT COUNT(*), MAX(outcome) FROM deploys WHERE project = 'shop' AND action = 'restart'`).Scan(&n, &outcome); err != nil {
				t.Fatal(err)
			}
			if n != 1 || outcome.String != "ok" {
				t.Fatalf("%d deploy records, outcome %q", n, outcome.String)
			}
		})
	}
}

// A setup run's records wait for the database at most lifecycleAfterWait: with the database busy from the
// self-test on (the start record), or from the script's run on (the end record, its start already
// written), the run (or its refusal) still ends, and so does the request.
func TestSetupRunRecordsWaitAtMostTheirBound(t *testing.T) {
	for _, c := range []struct {
		name     string
		selfTest error
		inRun    bool // the database is busy from the script's run on, not the self-test
		want     string
	}{
		{"run", nil, false, "[done]"},
		{"finish", nil, true, "[done]"},
		{"blocked", fmt.Errorf("no seccomp"), false, "[blocked: sandbox self-test failed: no seccomp]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			setLifecycleAfterWait(t, 200*time.Millisecond)
			var hold dbHold
			var e *testEnv
			e, form := setupRunEnv(t, func(context.Context) (sandbox.RunResult, error) {
				if c.inRun {
					hold.take(t, e.srv.db.DB)
				}
				return sandbox.RunResult{Output: "ran"}, nil
			})
			setupSandbox.SelfTest = func(context.Context, sandbox.Config) error {
				if !c.inRun {
					hold.take(t, e.srv.db.DB)
				}
				return c.selfTest
			}
			w := httptest.NewRecorder()
			done := runAsync(func() { e.srv.handleSetupRun(w, setupRunRequest(context.Background(), form)) })
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				hold.end()
				<-done
				t.Fatalf("the setup run still waited for the database 5s after its records' bound:\n%s", w.Body.String())
			}
			hold.end()
			if !strings.Contains(w.Body.String(), c.want) {
				t.Fatalf("want %q:\n%s", c.want, w.Body.String())
			}
		})
	}
}

// The legacy provision deploy's records wait for the database at most lifecycleAfterWait: with the database busy
// from its mount check on (its start record), or from its up on (its end record), the deploy still runs and
// writes its result.
func TestProvisionDeployRecordsWaitAtMostTheirBound(t *testing.T) {
	for _, from := range []string{"the mount check", "the up"} {
		t.Run(from, func(t *testing.T) {
			setLifecycleAfterWait(t, 200*time.Millisecond)
			dir := t.TempDir()
			up, goOn := filepath.Join(dir, "up"), filepath.Join(dir, "go")
			lcDocker(t, "case \"$*\" in *' up -d --remove-orphans'*) touch '"+up+"'; i=0; while [ ! -e '"+goOn+"' ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done ;; esac\n")
			e, _ := lcEnv(t, false)
			if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
				SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
				t.Fatal(err)
			}
			// Nothing else on the way from the mount check to the result may wait for the database (without a bound).
			e.srv.cfgStore, e.srv.defStore, e.srv.envStore = nil, nil, nil
			var (
				once sync.Once
				hold dbHold
				held = make(chan struct{})
			)
			take := func() {
				once.Do(func() {
					hold.take(t, e.srv.db.DB)
					close(held)
				})
			}
			engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/containers/json") {
					http.NotFound(w, r)
					return
				}
				if from == "the mount check" { // its list of the app's containers
					take()
				}
				_, _ = w.Write([]byte("[]"))
			}))
			t.Cleanup(engine.Close)
			e.srv.docker = docker.New(strings.TrimPrefix(engine.URL, "http://"))
			r := httptest.NewRequest(http.MethodPost, "/apps/shop/provision-deploy", nil)
			r.SetPathValue("project", "shop")
			w := newStalledClient("\x00never")
			done := runAsync(func() { e.srv.handleProvisionDeploy(w, r) })
			t.Cleanup(func() {
				hold.end()
				_ = os.WriteFile(goOn, nil, 0o600)
				<-done
			})
			if from == "the up" {
				for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
					if _, err := os.Stat(up); err == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("the up never ran:\n%s", w.String())
					}
				}
				take()
			}
			if err := os.WriteFile(goOn, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			select {
			case <-held:
			case <-time.After(10 * time.Second):
				t.Fatalf("the deploy never listed the app's containers:\n%s", w.String())
			}
			for deadline := time.Now().Add(5 * time.Second); !strings.Contains(w.String(), "\n[done]\n"); time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("no result 5s after the database became busy:\n%s", w.String())
				}
			}
			hold.end()
			waitClosed(t, done, 30*time.Second, "provision deploy")
			var n int
			if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM deploys WHERE project = 'shop' AND source = 'provision'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if want := map[string]int{"the mount check": 0, "the up": 1}[from]; n != want {
				t.Fatalf("premise: %d deploy records, want %d (the start record is written only while the database is free)", n, want)
			}
		})
	}
}

// pageVerdictRe is app.js's deployVerdictRe, compiled in Go.
func pageVerdictRe(t *testing.T) *regexp.Regexp {
	t.Helper()
	js, err := embeddedAssets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*var deployVerdictRe = /(.+?)/;`).FindSubmatch(js)
	if m == nil {
		t.Fatal("app.js has no var deployVerdictRe = /…/;")
	}
	return regexp.MustCompile(string(m[1]))
}

// What a dashboard deploy writes before its result never reads as the result to the page: each line the page
// would take for it gets a leading space, a line at a time, and nothing else changes.
func TestDeployStreamEscapesVerdictLookalikes(t *testing.T) {
	page := pageVerdictRe(t)
	var got []string
	emit := escapeVerdictLookalikes(func(s string) { got = append(got, s) })
	for _, c := range []struct{ in, want string }{
		{"[done]", " [done]"},
		{"[done — deployed with problems]", " [done — deployed with problems]"},
		{"[failed: x]", " [failed: x]"},
		{"[failedx", " [failedx"},
		{"step 1\n[done] built\nstep 2", "step 1\n [done] built\nstep 2"},
		{"\n[done]", "\n [done]"},
		{"[ done]", "[ done]"},
		{" [done]", " [done]"},
		{"[Done]", "[Done]"},
		{"x [failed", "x [failed"},
		{"", ""},
	} {
		got = nil
		emit(c.in)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%q: emitted %q, want %q", c.in, got, c.want)
			continue
		}
		for _, l := range strings.Split(got[0], "\n") {
			if page.MatchString(l) {
				t.Errorf("%q: the page takes %q for the result", c.in, l)
			}
		}
	}
	for _, l := range []string{"[done]", "[done — deployed with problems]", "[failed: x]"} {
		if !page.MatchString(l) {
			t.Errorf("premise: the page doesn't take %q for the result", l)
		}
	}
}

// A dashboard deploy or rollback whose repository prints a line that reads like the result writes it with a
// leading space; the saved log keeps it as printed, and the page's count of lines stays the log's.
func TestDeployStreamEscapesVerdictLookalikesOfTheRepository(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(map[bool]string{false: "deploy", true: "rollback"}[rollback], func(t *testing.T) {
			m := newMountDeploy(t)
			withDeployLogs(m.e)
			m.echoOnUp(t, "[done] built in 3s")
			m.echoOnUp(t, "[failed: not really]")
			m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n"))
			m.cfg = configureRepo(t, m.e, "shop", m.sha)
			path := "/apps/shop/git/deploy?sha=" + m.sha
			if rollback {
				path = saveRollbackVersion(t, m.e, m.sha)
			}
			sess, csrf := m.e.authed(t)
			resp := m.e.req(t, "POST", path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
				[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
			body := readBody(resp)
			logPath := resp.Header.Get(deployLogHeader)
			if resp.StatusCode != http.StatusOK || logPath == "" {
				t.Fatalf("status %d, %s %q:\n%s", resp.StatusCode, deployLogHeader, logPath, body)
			}
			lines := bodyLines(body)
			if last := lines[len(lines)-1]; last != "[done]" || lines[len(lines)-2] != "" {
				t.Fatalf("the deploy's own result is not last:\n%s", body)
			}
			live := beforeVerdict(t, lines)
			page := pageVerdictRe(t)
			escaped := map[string]int{}
			for i, l := range live {
				if page.MatchString(l) {
					t.Fatalf("live line %q reads as the result to the page:\n%s", l, body)
				}
				if l == " [done] built in 3s" || l == " [failed: not really]" {
					escaped[l] = pageCount(t, live[:i+1])
				}
			}
			if len(escaped) != 2 {
				t.Fatalf("the repository's lines are not on the stream with a leading space:\n%s", body)
			}
			r2 := m.e.req(t, "GET", logPath+"/follow?from=0", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil)
			evs := parseFollow(t, readBody(r2))
			_, rest := endOf(t, evs)
			logLines := dataEvents(t, rest)
			if n := pageCount(t, live); len(logLines) == 0 || logLines[len(logLines)-1].id != int64(n) {
				t.Fatalf("the page counted %d lines, the log has %+v", n, logLines)
			}
			byID := map[int64]string{}
			for _, ev := range logLines {
				byID[ev.id] = ev.data
			}
			for l, n := range escaped {
				if want := strings.TrimPrefix(l, " "); byID[int64(n)] != want {
					t.Errorf("live line %d %q is %q in the log, want %q", n, l, byID[int64(n)], want)
				}
			}
		})
	}
}
