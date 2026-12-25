package web

import (
	"context"
	"errors"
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

	"github.com/daboss2003/mooring/internal/deploylog"
)

// pageRegexes are app.js's deployKeepaliveRe, deploySkippedRe and deployLogPathRe, compiled in Go.
func pageRegexes(t *testing.T) (keepalive, skipped, logPath *regexp.Regexp) {
	t.Helper()
	js, err := embeddedAssets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	get := func(name string) *regexp.Regexp {
		t.Helper()
		m := regexp.MustCompile(`(?m)^\s*var ` + name + ` = /(.+)/;$`).FindSubmatch(js)
		if m == nil {
			t.Fatalf("app.js has no var %s = /…/;", name)
		}
		re, err := regexp.Compile(string(m[1]))
		if err != nil {
			t.Fatalf("app.js %s doesn't compile in Go: %v", name, err)
		}
		return re
	}
	return get("deployKeepaliveRe"), get("deploySkippedRe"), get("deployLogPathRe")
}

// pageCount is how many deploy lines the page counts in lines (deployLogLines in app.js): a keepalive none, a
// skipped-lines line its number, any other line one.
func pageCount(t *testing.T, lines []string) int {
	t.Helper()
	keepalive, skipped, _ := pageRegexes(t)
	n := 0
	for _, l := range lines {
		switch m := skipped.FindStringSubmatch(l); {
		case keepalive.MatchString(l):
		case m != nil:
			k, err := strconv.Atoi(m[1])
			if err != nil {
				t.Fatal(err)
			}
			n += k
		default:
			n++
		}
	}
	return n
}

// bodyLines is a line stream's body as lines (the last line break ends the last one).
func bodyLines(body string) []string {
	return strings.Split(strings.TrimSuffix(body, "\n"), "\n")
}

// beforeVerdict is a deploy stream's lines before its verdict: the empty line and the "[done…" or "[failed…"
// line deployVerdict writes last.
func beforeVerdict(t *testing.T, lines []string) []string {
	t.Helper()
	for i := len(lines) - 1; i > 0; i-- {
		if lines[i-1] == "" && (strings.HasPrefix(lines[i], "[done") || strings.HasPrefix(lines[i], "[failed")) {
			return lines[:i-1]
		}
	}
	t.Fatalf("no verdict in %q", lines)
	return nil
}

// A dashboard deploy and rollback name their saved log in a header. Followed from the start, the log has as many
// lines as the page counted before the verdict, each at the number the page gave it, masked.
func TestDeployStreamCarriesItsLogPath(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(map[bool]string{false: "deploy", true: "rollback"}[rollback], func(t *testing.T) {
			m := newMountDeploy(t)
			withDeployLogs(m.e)
			saveShopSecret(t, m.e, "API_TOKEN", journalToken)
			m.echoOnUp(t, "app: token "+journalToken)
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
			if resp.StatusCode != http.StatusOK || logPath != "/apps/shop/git/deploy-logs/1" {
				t.Fatalf("status %d, %s %q:\n%s", resp.StatusCode, deployLogHeader, logPath, body)
			}
			if _, _, re := pageRegexes(t); !re.MatchString(logPath) {
				t.Fatalf("the page doesn't take %q", logPath)
			}
			live := beforeVerdict(t, bodyLines(body))
			r2 := m.e.req(t, "GET", logPath+"/follow?from=0", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil)
			evs := parseFollow(t, readBody(r2))
			end, rest := endOf(t, evs)
			lines := dataEvents(t, rest)
			if end.Outcome != "ok" || len(lines) == 0 {
				t.Fatalf("follow %d: end %+v, %d lines", r2.StatusCode, end, len(lines))
			}
			if count := pageCount(t, live); lines[len(lines)-1].id != int64(count) {
				t.Fatalf("the log's last line is %d, the page counted %d:\n%q\n%+v", lines[len(lines)-1].id, count, live, lines)
			}
			byID := map[int64]string{}
			for _, ev := range lines {
				byID[ev.id] = ev.data
			}
			held := 0
			for i, l := range live {
				if !strings.Contains(l, journalToken) {
					continue
				}
				held++
				n := int64(pageCount(t, live[:i+1]))
				if want := strings.ReplaceAll(l, journalToken, deploylog.Redacted); byID[n] != want {
					t.Errorf("live line %d %q is %q in the log, want %q", n, l, byID[n], want)
				}
			}
			if held == 0 {
				t.Fatalf("premise: a live line holds the token:\n%s", body)
			}
		})
	}
}

// gateStream is a fakeStream whose Writes wait until gate is closed; entered is closed at the first.
type gateStream struct {
	*fakeStream
	gate    chan struct{}
	entered chan struct{}
	once    sync.Once
}

func newGateStream() *gateStream {
	return &gateStream{fakeStream: newFakeStream(), gate: make(chan struct{}), entered: make(chan struct{})}
}

func (g *gateStream) Write(p []byte) (int, error) {
	g.once.Do(func() { close(g.entered) })
	<-g.gate
	return g.fakeStream.Write(p)
}

// takeGate takes the git gate as a deploy handler does before streamDeploy, which gives it back.
func takeGate(t *testing.T, e *testEnv) {
	t.Helper()
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("could not take the git gate")
	}
}

// Without a log store a deploy stream names no log and doesn't wait for one.
func TestDeployStreamWithoutAStoreHasNoHeader(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	takeGate(t, e)
	release := make(chan struct{})
	r := httptest.NewRequest(http.MethodPost, "/apps/shop/git/deploy", nil)
	start := time.Now()
	rec, lines, done := serveStream(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		e.srv.streamDeploy(w, "shop", "$ deploy shop", func(_ context.Context, emit func(string)) {
			emit("first")
			select {
			case <-release:
			case <-time.After(10 * time.Second):
			}
		})
	}), r)
	select {
	case first := <-lines:
		if first != "$ deploy shop" || time.Since(start) > time.Second {
			t.Fatalf("first line %q after %s, want it at once", first, time.Since(start))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no first line")
	}
	if code, h := rec.sentHeader(); code != http.StatusOK || h.Get(deployLogHeader) != "" {
		t.Fatalf("status %d, %s %q", code, deployLogHeader, h.Get(deployLogHeader))
	}
	close(release)
	waitClosed(t, done, 5*time.Second, "the stream")
	gateFree(t, e)
}

// A client too slow for the deploy has the lines it missed counted, line by line (an emit can be several), so the
// page's count is the log's.
func TestDeployStreamSkippedLinesAreCounted(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	takeGate(t, e)
	g := newGateStream()
	const items = 1000 // half one line, half two: 1500 lines
	e.srv.streamDeploy(g, "shop", "$ deploy shop", func(bg context.Context, emit func(string)) {
		dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, emit)
		defer e.srv.finishDeployLog(dl, "shop", nil, nil)
		e.srv.noticeDeployLog(bg, dl)
		<-g.entered // the stream has taken the opening line and is stuck writing it
		for i := 0; i < items; i++ {
			if i%2 == 0 {
				tee(fmt.Sprintf("one %d", i))
			} else {
				tee(fmt.Sprintf("two %d a\ntwo %d b", i, i))
			}
		}
		close(g.gate)
		// The first 512 emits went in (256 of one line, 256 of two) and the rest were dropped; once those are
		// written the next emit goes in, after a line that stands for the dropped ones.
		for deadline := time.Now().Add(5 * time.Second); len(g.written()) < 1+256+512; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Error("the stream did not catch up")
				return
			}
		}
		tee("last")
	})
	lines := bodyLines(g.body())
	if got := pageCount(t, lines); got != 1+items/2+items+1 {
		t.Fatalf("page count %d, want %d", got, 1+items/2+items+1)
	}
	if lines[len(lines)-1] != "last" {
		t.Fatalf("last line %q", lines[len(lines)-1])
	}
	marker := lines[len(lines)-2]
	if !regexp.MustCompile(`^… [0-9]+ lines not shown here \(the deploy log has them\) …$`).MatchString(marker) {
		t.Fatalf("before the last line: %q", marker)
	}
	m, _ := savedLog(t, st, "shop")
	if m.Lines+1 != pageCount(t, lines) {
		t.Fatalf("the log has %d lines and its header, the page counted %d", m.Lines, pageCount(t, lines))
	}
	gateFree(t, e)
}

// Lines dropped after the last one that went out are counted at the end.
func TestDeployStreamSkippedLinesAtTheEnd(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	takeGate(t, e)
	g := newGateStream()
	e.srv.streamDeploy(g, "shop", "$ deploy shop", func(_ context.Context, emit func(string)) {
		<-g.entered
		for i := 0; i < 600; i++ {
			emit("a\nb")
		}
		close(g.gate)
	})
	lines := bodyLines(g.body())
	if got := pageCount(t, lines); got != 1+1200 {
		t.Fatalf("page count %d, want %d", got, 1+1200)
	}
	// No log: the line doesn't say the log has them.
	if want := skippedLinesLine(2*(600-512), false); lines[len(lines)-1] != want {
		t.Fatalf("last line %q, want %q", lines[len(lines)-1], want)
	}
	gateFree(t, e)
}

// A deploy line that reads like a line the stream writes itself is written with a leading space: the page counts
// it as one line.
func TestDeployStreamEscapesItsOwnLines(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	takeGate(t, e)
	rec := httptest.NewRecorder()
	emitted := []string{
		"… still working (5s)", "… 3 lines not shown here …", "… 1 line not shown here (the deploy log has them) …",
		"plain … still working (5s)", "x\n… still working (1h2m3s)",
	}
	e.srv.streamDeploy(rec, "shop", "$ deploy shop", func(_ context.Context, emit func(string)) {
		for _, l := range emitted {
			emit(l)
		}
	})
	want := []string{
		"$ deploy shop", " … still working (5s)", " … 3 lines not shown here …",
		" … 1 line not shown here (the deploy log has them) …", "plain … still working (5s)", "x", " … still working (1h2m3s)",
	}
	got := bodyLines(rec.Body.String())
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("body %q, want %q", got, want)
	}
	if n := pageCount(t, got); n != len(want) {
		t.Fatalf("page count %d, want %d", n, len(want))
	}
	gateFree(t, e)
}

// The page's regexes match the lines the server writes, and no line written with a leading space.
func TestDeployStreamPageCountMatchesTheServer(t *testing.T) {
	keepalive, skipped, logPath := pageRegexes(t)
	for _, d := range []time.Duration{0, 400 * time.Millisecond, 59 * time.Second, time.Minute, time.Hour + 2*time.Minute + 3*time.Second, 26 * time.Hour} {
		l := keepaliveLine(d)
		if !keepalive.MatchString(l) || keepalive.MatchString(" "+l) || skipped.MatchString(l) {
			t.Errorf("keepalive %q", l)
		}
	}
	for _, n := range []int{1, 7, 1500} {
		for _, saved := range []bool{true, false} {
			l := skippedLinesLine(n, saved)
			m := skipped.FindStringSubmatch(l)
			if m == nil || m[1] != strconv.Itoa(n) || skipped.MatchString(" "+l) || keepalive.MatchString(l) {
				t.Errorf("skipped %q: %q", l, m)
			}
			if !deployOwnLineRe.MatchString(l) {
				t.Errorf("the stream doesn't escape a deploy line that reads %q", l)
			}
		}
	}
	if !deployOwnLineRe.MatchString(keepaliveLine(time.Second)) {
		t.Error("the stream doesn't escape a deploy line that reads like a keepalive")
	}
	for _, p := range []string{deployLogPath("shop", 1), deployLogPath("web-2", 1234567)} {
		if !logPath.MatchString(p) {
			t.Errorf("log path %q", p)
		}
	}
	for _, p := range []string{"/apps/shop/git/deploy-logs/0", "/apps/Shop/git/deploy-logs/1", "https://example.com/apps/shop/git/deploy-logs/1", "/apps/shop/git/deploy-logs/1/download", "//example.com/apps/shop/git/deploy-logs/1"} {
		if logPath.MatchString(p) {
			t.Errorf("the page takes %q", p)
		}
	}
}

// A 409 while the same app's deploy runs names that deploy's log; while another app's, or none, it doesn't. The
// body is unchanged.
func TestDeployStream409NamesTheRunningLog(t *testing.T) {
	const busy = "a deploy is already in progress — it continues in the background even if you leave this page; refresh the app to see the result\n"
	e, sha := failingDeployEnv(t)
	paths := map[string]string{"deploy": "/apps/shop/git/deploy?sha=" + sha, "rollback": saveRollbackVersion(t, e, sha)}
	takeGate(t, e)
	defer e.srv.gitDeploy.Release()
	sess, csrf := e.authed(t)
	for name, path := range paths {
		t.Run(name, func(t *testing.T) {
			for _, c := range []struct {
				live map[string]int64
				want string
			}{
				{map[string]int64{"shop": 3}, "/apps/shop/git/deploy-logs/3"},
				{map[string]int64{"shop-pr1": 2, "web": 4}, ""},
				{nil, ""},
			} {
				for app, id := range c.live {
					e.srv.setDeployLogLive(app, id)
				}
				resp := e.req(t, "POST", path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
					[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
				if body := readBody(resp); resp.StatusCode != http.StatusConflict || body != busy {
					t.Fatalf("live %v: %d %q", c.live, resp.StatusCode, body)
				}
				if got := resp.Header.Get(deployLogHeader); got != c.want {
					t.Errorf("live %v: %s %q, want %q", c.live, deployLogHeader, got, c.want)
				}
				for app, id := range c.live {
					e.srv.endDeployLogLive(app, id)
				}
			}
		})
	}
}

// A log is live from beginDeployLog until finishDeployLog has finished it, all through Finish; a deploy without a
// log never is.
func TestDeployLogLiveRegistry(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	var id int64
	var steps []string
	e.srv.deployLogSeam = func(step, _ string) {
		switch {
		case step == "finish":
			steps = append(steps, fmt.Sprintf("finish live=%v", e.srv.deployLogIsLive("shop", id)))
			// The log's masker builds again at its next use: Finish masks the failure with it before it writes
			// the log's end, and so calls this at "build" from inside Finish.
			e.srv.deployMaskEpoch.Add(1)
		case step == "build" && len(steps) > 0:
			m, _ := savedLog(t, st, "shop")
			steps = append(steps, fmt.Sprintf("build live=%v finished=%v", e.srv.deployLogIsLive("shop", id), !m.Unfinished()))
		}
	}
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(string) {})
	if dl == nil {
		t.Fatal("no log")
	}
	id = dl.ID()
	if !e.srv.deployLogIsLive("shop", id) || e.srv.liveDeployLog("shop") != id || e.srv.deployLogIsLive("shop", id+1) || e.srv.liveDeployLog("web") != 0 {
		t.Fatal("a begun log is its app's live one, and only its")
	}
	tee("a line")
	e.srv.finishDeployLog(dl, "shop", nil, errors.New("boom"))
	if want := []string{"finish live=true", "build live=true finished=false"}; strings.Join(steps, "|") != strings.Join(want, "|") {
		t.Fatalf("steps %q, want %q", steps, want)
	}
	if e.srv.deployLogIsLive("shop", id) || e.srv.liveDeployLog("shop") != 0 {
		t.Fatal("a finished log is not live")
	}
	if m, _ := savedLog(t, st, "shop"); m.Unfinished() || m.Outcome != deploylog.OutcomeFailed {
		t.Fatalf("sidecar %+v", m)
	}
	// Another log of the app taking its place isn't ended by the first one's end.
	e.srv.setDeployLogLive("shop", id+1)
	e.srv.endDeployLogLive("shop", id)
	if e.srv.liveDeployLog("shop") != id+1 {
		t.Fatal("ending a log that is no longer live ended the live one")
	}
	e.srv.endDeployLogLive("shop", id+1)

	// No store, and a store whose log can't begin: nothing is live.
	e.srv.deployLogSeam = nil
	e.srv.deployLogs = nil
	if dl, _ := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(string) {}); dl != nil || e.srv.liveDeployLog("shop") != 0 {
		t.Fatal("no store: no live log")
	}
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.srv.deployLogs = deploylog.NewStore(filepath.Join(file, "deploy-logs"))
	if dl, _ := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(string) {}); dl != nil || e.srv.liveDeployLog("shop") != 0 {
		t.Fatal("a log that didn't begin is not live")
	}
}

// Lines written through the tee at once reach the live output in the order the log has them.
func TestDeployLogTeeKeepsTheOrder(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	st := withDeployLogs(e)
	aIn, bCalled := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var live []string
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(line string) {
		switch line {
		case "A": // saved; until B's live call comes (at most 200 ms), A isn't shown
			close(aIn)
			select {
			case <-bCalled:
			case <-time.After(200 * time.Millisecond):
			}
		case "B":
			close(bCalled)
		}
		mu.Lock()
		live = append(live, line)
		mu.Unlock()
	})
	if dl == nil {
		t.Fatal("no log")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); tee("A") }()
	go func() { defer wg.Done(); <-aIn; tee("B") }()
	wg.Wait()
	e.srv.finishDeployLog(dl, "shop", nil, nil)
	_, text := savedLog(t, st, "shop")
	saved := bodyLines(text)
	if len(saved) != 4 {
		t.Fatalf("log:\n%s", text)
	}
	if got, want := strings.Join(live, ","), strings.Join(saved[1:3], ","); got != want {
		t.Fatalf("live order %s, saved order %s", got, want)
	}
}
