package web

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// followEnv is securityEnv (owner "operator", deployer "dep", viewer "vie") with deploy logs and the app "shop"
// connected to a repository, with no logs yet.
func followEnv(t *testing.T) (*testEnv, *deploylog.Store) {
	t.Helper()
	e := securityEnv(t, nil)
	st := withDeployLogs(e)
	if err := e.srv.gitStore.Save(context.Background(), gitstore.SaveInput{
		Project: "shop", RepoURL: "https://git.example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never",
	}); err != nil {
		t.Fatal(err)
	}
	return e, st
}

// followLine is deploy line i (1-based) of the logs these tests write: it is the follow's line i+1.
func followLine(i int) string { return fmt.Sprintf("line %06d %s", i, strings.Repeat("x", 66)) }

// writeShopLog writes a log of shop with n lines (followLine) and finishes it with outcome and errText (masked
// by mask, nil: none); it returns the log's id.
func writeShopLog(t *testing.T, st *deploylog.Store, n int, outcome, errText string, mask func(string) string) int64 {
	t.Helper()
	l, err := st.Begin(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator", Commit: strings.Repeat("ab", 20)}, mask, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= n; i++ {
		l.Line(followLine(i))
	}
	if err := l.Finish(outcome, errText, time.Now()); err != nil {
		t.Fatal(err)
	}
	return l.ID()
}

// jsonUnmarshalStrict decodes s into v, refusing a field v doesn't have.
func jsonUnmarshalStrict(s string, v any) error {
	d := json.NewDecoder(strings.NewReader(s))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// followEvent is one event of a follow: a ping (a comment) or an event with its id, name and data.
type followEvent struct {
	ping bool
	id   int64
	name string
	data string
}

// followParser reads a follow's body line by line and returns each event whole; any line an event stream of the
// follow doesn't have fails the test.
type followParser struct {
	t   *testing.T
	cur followEvent
	has bool
}

func (p *followParser) line(line string) (followEvent, bool) {
	p.t.Helper()
	if line == "" {
		ev, ok := p.cur, p.has
		p.cur, p.has = followEvent{}, false
		return ev, ok
	}
	p.has = true
	switch {
	case line == ": ping":
		p.cur.ping = true
	case strings.HasPrefix(line, "id: "):
		id, err := strconv.ParseInt(strings.TrimPrefix(line, "id: "), 10, 64)
		if err != nil {
			p.t.Errorf("bad id line %q", line)
		}
		p.cur.id = id
	case strings.HasPrefix(line, "event: "):
		p.cur.name = strings.TrimPrefix(line, "event: ")
	case strings.HasPrefix(line, "data: "):
		p.cur.data = strings.TrimPrefix(line, "data: ")
	default:
		p.t.Errorf("a line no follow writes: %q", line)
	}
	return followEvent{}, false
}

// parseFollow is the events of a whole follow body; the body must end with an event.
func parseFollow(t *testing.T, body string) []followEvent {
	t.Helper()
	p := &followParser{t: t}
	var out []followEvent
	for _, line := range strings.Split(body, "\n") {
		if ev, ok := p.line(line); ok {
			out = append(out, ev)
		}
	}
	if p.has {
		t.Errorf("the body ends inside an event: %q", body)
	}
	return out
}

// followTo runs one follow through the whole handler to its end (an httptest recorder) and returns its response
// and events.
func followTo(t *testing.T, e *testEnv, sess *http.Cookie, path string) (*http.Response, []followEvent) {
	t.Helper()
	resp, body := e.get(t, path, sess)
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	return resp, parseFollow(t, body)
}

// endOf fails the test unless evs ends with exactly one end event, and returns it with the events before it.
func endOf(t *testing.T, evs []followEvent) (deployFollowEnd, []followEvent) {
	t.Helper()
	n := 0
	for _, ev := range evs {
		if ev.name == "end" {
			n++
		}
	}
	if n != 1 || len(evs) == 0 || evs[len(evs)-1].name != "end" {
		t.Fatalf("want one end event, last: %+v", evs)
	}
	last := evs[len(evs)-1]
	var end deployFollowEnd
	if err := jsonUnmarshalStrict(last.data, &end); err != nil {
		t.Fatalf("end data %q: %v", last.data, err)
	}
	return end, evs[:len(evs)-1]
}

// dataEvents is evs without the pings; it fails the test on an event that isn't a numbered line.
func dataEvents(t *testing.T, evs []followEvent) []followEvent {
	t.Helper()
	var out []followEvent
	for _, ev := range evs {
		switch {
		case ev.ping && ev.id == 0 && ev.name == "" && ev.data == "":
		case ev.ping:
			t.Errorf("a ping is a comment alone: %+v", ev)
		case ev.id <= 0 || ev.name != "":
			t.Errorf("a line event without its number: %+v", ev)
		default:
			out = append(out, ev)
		}
	}
	return out
}

// checkIDs fails the test unless evs are the follow's lines first..last, each once and in order.
func checkIDs(t *testing.T, evs []followEvent, first, last int64) {
	t.Helper()
	if int64(len(evs)) != last-first+1 {
		t.Fatalf("%d lines, want %d..%d: %+v", len(evs), first, last, evs)
	}
	for i, ev := range evs {
		if ev.id != first+int64(i) {
			t.Fatalf("line %d has id %d, want %d", i, ev.id, first+int64(i))
		}
	}
}

// streamRec is an http.ResponseWriter and http.Flusher whose body goes into a pipe as it is written, so a test
// reads a stream while its handler runs. Its header is the one at the first byte, as a server sends it.
type streamRec struct {
	pw     *io.PipeWriter
	header http.Header

	mu   sync.Mutex
	code int
	sent http.Header
}

func (s *streamRec) Header() http.Header { return s.header }

func (s *streamRec) WriteHeader(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.code == 0 {
		s.code, s.sent = code, s.header.Clone()
	}
}

func (s *streamRec) Write(p []byte) (int, error) {
	s.WriteHeader(http.StatusOK)
	return s.pw.Write(p)
}

func (s *streamRec) Flush() { s.WriteHeader(http.StatusOK) }

// sentHeader is the status and header the response went out with (0 and nil before its first byte).
func (s *streamRec) sentHeader() (int, http.Header) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.code, s.sent
}

// serveStream serves r through h on a goroutine into a streamRec and returns it, the body's lines as they come
// (closed when the response ends), and a channel closed once the handler has returned. The test's cleanup ends
// the request and waits for the handler.
func serveStream(t *testing.T, h http.Handler, r *http.Request) (*streamRec, <-chan string, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(r.Context())
	r = r.WithContext(ctx)
	pr, pw := io.Pipe()
	rec := &streamRec{pw: pw, header: http.Header{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer pw.Close()
		h.ServeHTTP(rec, r)
	}()
	lines := make(chan string)
	quit := make(chan struct{})
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-quit:
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		close(quit)
		_ = pr.Close()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the handler did not return")
		}
	})
	return rec, lines, done
}

// followLive serves GET path for sess as serveStream does and returns its events as they come.
func followLive(t *testing.T, e *testEnv, sess *http.Cookie, path string) (<-chan followEvent, <-chan struct{}) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = secPeer
	r.AddCookie(sess)
	_, lines, done := serveStream(t, e.srv.Handler(), r)
	evs := make(chan followEvent, 1024)
	go func() {
		defer close(evs)
		p := &followParser{t: t}
		for line := range lines {
			if ev, ok := p.line(line); ok {
				evs <- ev
			}
		}
	}()
	return evs, done
}

// nextEvent is the next event of evs, at most 5 s away; ok is false once the stream ended.
func nextEvent(t *testing.T, evs <-chan followEvent) (followEvent, bool) {
	t.Helper()
	select {
	case ev, ok := <-evs:
		return ev, ok
	case <-time.After(5 * time.Second):
		t.Fatal("no event within 5s")
		return followEvent{}, false
	}
}

func setFollowPoll(t *testing.T, d time.Duration) {
	t.Helper()
	old := deployLogFollowPoll
	deployLogFollowPoll = d
	t.Cleanup(func() { deployLogFollowPoll = old })
}

func setFollowLimit(t *testing.T, d time.Duration) {
	t.Helper()
	old := deployFollowLimit
	deployFollowLimit = func(*Server) time.Duration { return d }
	t.Cleanup(func() { deployFollowLimit = old })
}

// Owners and deployers follow a log; a viewer is refused, and a signed-out request goes to the login.
func TestDeployLogFollowByRole(t *testing.T) {
	e, _ := deployLogsEnv(t)
	const p = "/apps/shop/git/deploy-logs/1/follow"
	for _, user := range []string{"operator", "dep"} {
		resp, evs := followTo(t, e, e.loginAs(t, user), p)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("%s GET %s = %d %q", user, p, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if end, _ := endOf(t, evs); end.Outcome != "ok" {
			t.Errorf("%s: end %+v", user, end)
		}
	}
	if resp, _ := e.get(t, p, e.loginAs(t, "vie")); resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer GET %s = %d, want 403", p, resp.StatusCode)
	}
	resp := e.req(t, "GET", p, secPeer, nil, nil, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Errorf("signed out GET %s = %d %q, want the login redirect", p, resp.StatusCode, resp.Header.Get("Location"))
	}
	if n := len(secAuditRows(t, e, "deploy_log_follow")); n != 2 {
		t.Errorf("follow audit rows = %d, want the two that were let through", n)
	}
}

// What the log pages refuse with a 404 the follow refuses too, unaudited; a bad from is a 400.
func TestDeployLogFollowNotFound(t *testing.T) {
	e, _ := deployLogsEnv(t)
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
		"/apps/shop/git/deploy-logs/0/follow", "/apps/shop/git/deploy-logs/-1/follow", "/apps/shop/git/deploy-logs/abc/follow",
		"/apps/shop/git/deploy-logs/3/follow", "/apps/shop/git/deploy-logs/99999999999999999999/follow",
		"/apps/other/git/deploy-logs/1/follow", "/apps/nope/git/deploy-logs/1/follow", "/apps/Shop/git/deploy-logs/1/follow",
		"/apps/locked/git/deploy-logs/1/follow",
	} {
		if resp, body := e.get(t, p, sess); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404: %.200s", p, resp.StatusCode, body)
		}
	}
	for _, q := range []string{"from=-1", "from=x", "from=99999999999", "from=2147483648", "from=", "from=+1", "from=1.5", "from=1&from=2"} {
		if resp, body := e.get(t, "/apps/shop/git/deploy-logs/1/follow?"+q, sess); resp.StatusCode != http.StatusBadRequest || body != "invalid from\n" {
			t.Errorf("?%s = %d %q, want 400 invalid from", q, resp.StatusCode, body)
		}
	}
	if n := len(secAuditRows(t, e, "deploy_log_follow")); n != 0 {
		t.Errorf("a refused follow is not audited: %d rows", n)
	}
	// The largest from is taken: a follow from past the end has only the end.
	if resp, evs := followTo(t, e, sess, "/apps/shop/git/deploy-logs/1/follow?from=2147483647"); resp.StatusCode != http.StatusOK {
		t.Errorf("from=MaxInt32 = %d", resp.StatusCode)
	} else if _, rest := endOf(t, evs); len(dataEvents(t, rest)) != 0 {
		t.Errorf("lines past the end: %+v", rest)
	}
}

// A follow sends the lines after from, each once and in order, then the end.
func TestDeployLogFollowFromLineN(t *testing.T) {
	e, st := followEnv(t)
	id := writeShopLog(t, st, 50, deploylog.OutcomeOK, "", nil)
	sess := e.loginAs(t, "dep")
	base := "/apps/shop/git/deploy-logs/" + strconv.FormatInt(id, 10) + "/follow"
	for _, c := range []struct {
		query       string
		first, last int64 // 0, 0: no line
	}{
		{"?from=20", 21, 51}, {"?from=0", 1, 51}, {"", 1, 51}, {"?from=1", 2, 51}, {"?from=50", 51, 51},
		{"?from=51", 0, 0}, {"?from=60", 0, 0},
	} {
		resp, evs := followTo(t, e, sess, base+c.query)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", c.query, resp.StatusCode)
		}
		end, rest := endOf(t, evs)
		if end != (deployFollowEnd{Outcome: "ok"}) {
			t.Errorf("%s: end %+v", c.query, end)
		}
		lines := dataEvents(t, rest)
		if c.first == 0 {
			if len(lines) != 0 {
				t.Errorf("%s: want only the end, got %+v", c.query, lines)
			}
			continue
		}
		checkIDs(t, lines, c.first, c.last)
		for _, ev := range lines {
			want := followLine(int(ev.id) - 1)
			if ev.id == 1 {
				want = "deploy shop @ " // the log's first line stands for the page's "$ deploy" line
			}
			if !strings.HasPrefix(ev.data, want) {
				t.Errorf("%s: line %d = %q, want %q", c.query, ev.id, ev.data, want)
			}
		}
	}
}

// A failed deploy's follow ends with its masked error, and the response ends there.
func TestDeployLogFollowStopsAtTheEnd(t *testing.T) {
	e, st := followEnv(t)
	mask := func(s string) string { return strings.ReplaceAll(s, journalToken, deploylog.Redacted) }
	id := writeShopLog(t, st, 3, deploylog.OutcomeFailed, "image alpine:3 "+journalToken+" is invalid", mask)
	evs, done := followLive(t, e, e.loginAs(t, "dep"), "/apps/shop/git/deploy-logs/"+strconv.FormatInt(id, 10)+"/follow?from=2")
	var got []followEvent
	for {
		ev, ok := nextEvent(t, evs)
		if !ok {
			break
		}
		got = append(got, ev)
	}
	waitClosed(t, done, 5*time.Second, "the follow handler")
	end, rest := endOf(t, got)
	if want := (deployFollowEnd{Outcome: "failed", Error: "image alpine:3 [redacted] is invalid"}); end != want {
		t.Fatalf("end %+v, want %+v", end, want)
	}
	if last := got[len(got)-1]; last.data != `{"outcome":"failed","error":"image alpine:3 [redacted] is invalid"}` {
		t.Fatalf("end data %q", last.data)
	}
	checkIDs(t, dataEvents(t, rest), 3, 4)
}

// A log whose deploy isn't running and never finished (Mooring stopped during it) is sent to its last byte, a
// line without its newline included, and ends "unfinished".
func TestDeployLogFollowOfAnUnfinishedLog(t *testing.T) {
	setFollowLimit(t, 3*time.Second) // were it taken for running, the follow would end "running" after this
	e, st := followEnv(t)
	l, err := st.Begin(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		l.Line(followLine(i))
	}
	f, err := os.OpenFile(filepath.Join(st.Root(), "shop", strconv.FormatInt(l.ID(), 10)+".log"), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("partial line wri"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if e.srv.liveDeployLog("shop") != 0 {
		t.Fatal("premise: no deploy of shop runs")
	}
	resp, evs := followTo(t, e, e.loginAs(t, "dep"), "/apps/shop/git/deploy-logs/1/follow")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	end, rest := endOf(t, evs)
	if end != (deployFollowEnd{Outcome: "unfinished"}) {
		t.Fatalf("end %+v", end)
	}
	lines := dataEvents(t, rest)
	checkIDs(t, lines, 1, 5)
	if lines[3].data != followLine(3) || lines[4].data != "partial line wri" {
		t.Fatalf("lines %+v", lines)
	}
}

// A follow of a running deploy sends each line once as it is written, pings while the log is quiet, and ends
// with the deploy.
func TestDeployLogFollowLive(t *testing.T) {
	setFollowPoll(t, 5*time.Millisecond)
	setStreamKeepalive(t, 10*time.Millisecond)
	e, _ := followEnv(t)
	var mu sync.Mutex
	var live []string
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(l string) {
		mu.Lock()
		live = append(live, l)
		mu.Unlock()
	})
	if dl == nil {
		t.Fatal("no log")
	}
	evs, done := followLive(t, e, e.loginAs(t, "dep"), "/apps/shop/git/deploy-logs/"+strconv.FormatInt(dl.ID(), 10)+"/follow")
	var got []followEvent
	pings := 0
	// wait reads events until the line numbered id has come.
	wait := func(id int64) {
		t.Helper()
		for len(got) == 0 || got[len(got)-1].id < id {
			ev, ok := nextEvent(t, evs)
			if !ok {
				t.Fatalf("the follow ended early: %+v", got)
			}
			if ev.ping {
				pings++
				continue
			}
			got = append(got, ev)
		}
	}
	wait(1) // the header
	n := 0
	for burst := 0; burst < 3; burst++ {
		for i := 0; i < 10; i++ {
			n++
			tee(followLine(n))
		}
		wait(int64(1 + n))
		// Quiet: the follow pings, and sends nothing else.
		for p := pings; pings < p+2; {
			ev, ok := nextEvent(t, evs)
			if !ok || !ev.ping {
				t.Fatalf("while the log is quiet only pings come: %+v %v", ev, ok)
			}
			pings++
		}
	}
	e.srv.finishDeployLog(dl, "shop", nil, nil)
	for {
		ev, ok := nextEvent(t, evs)
		if !ok {
			break
		}
		if ev.ping {
			continue
		}
		got = append(got, ev)
	}
	waitClosed(t, done, 5*time.Second, "the follow handler")
	end, rest := endOf(t, got)
	if end != (deployFollowEnd{Outcome: "ok"}) {
		t.Fatalf("end %+v", end)
	}
	checkIDs(t, dataEvents(t, rest), 1, int64(1+n))
	for _, ev := range rest[1:] {
		if ev.data != followLine(int(ev.id)-1) {
			t.Fatalf("line %d = %q", ev.id, ev.data)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(live) != n {
		t.Fatalf("the deploy's own output got %d lines, want %d", len(live), n)
	}
}

// A log past the caps: the follow's numbers run on across the left-out line, which stands for the lines it
// replaced; from inside them, it stands for the ones the page doesn't have.
func TestDeployLogFollowAcrossTheCap(t *testing.T) {
	e, st := followEnv(t)
	const n = 60000
	id := writeShopLog(t, st, n, deploylog.OutcomeOK, "", nil)
	m, rc, err := st.Open("shop", id)
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()
	h, left := m.HeadLines, m.LeftOut
	if h <= 0 || left <= 0 || m.Lines+left != n {
		t.Fatalf("premise: the log goes past its caps: %+v", m)
	}
	sess := e.loginAs(t, "dep")
	base := "/apps/shop/git/deploy-logs/" + strconv.FormatInt(id, 10) + "/follow"
	_, evs := followTo(t, e, sess, base+"?from=0")
	if end, _ := endOf(t, evs); end.Outcome != "ok" {
		t.Fatalf("end %+v", end)
	}
	lines := dataEvents(t, evs[:len(evs)-1])
	marker := int64(1 + h + left)
	prev := int64(0)
	for _, ev := range lines {
		switch {
		case ev.id == marker:
			if prev != int64(1+h) || ev.data != deploylog.LeftOutLine(left) {
				t.Fatalf("the left-out line: id %d after %d, %q", ev.id, prev, ev.data)
			}
		case ev.id != prev+1:
			t.Fatalf("id %d after %d", ev.id, prev)
		case ev.id > 1 && ev.data != followLine(int(ev.id)-1):
			t.Fatalf("line %d = %.30q", ev.id, ev.data)
		}
		prev = ev.id
	}
	if prev != 1+n {
		t.Fatalf("last id %d, want %d", prev, 1+n)
	}
	for _, from := range []int64{int64(1 + h), int64(1+h) + 5, marker - 1} {
		_, evs := followTo(t, e, sess, base+"?from="+strconv.FormatInt(from, 10))
		lines := dataEvents(t, evs[:len(evs)-1])
		if len(lines) == 0 || lines[0].id != marker || lines[0].data != deploylog.LeftOutLine(int(marker-from)) {
			t.Fatalf("from=%d: first line %+v, want %d %q", from, lines[:min(len(lines), 1)], marker, deploylog.LeftOutLine(int(marker-from)))
		}
		if len(lines) < 2 || lines[1].id != marker+1 || lines[len(lines)-1].id != 1+n {
			t.Fatalf("from=%d: after the left-out line", from)
		}
	}
}

// A follow sends the saved log: an app secret the deploy printed is masked.
func TestDeployLogFollowIsMasked(t *testing.T) {
	e, _ := followEnv(t)
	saveShopSecret(t, e, "API_TOKEN", journalToken)
	var live []string
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(l string) { live = append(live, l) })
	if dl == nil {
		t.Fatal("no log")
	}
	tee("app: token " + journalToken)
	e.srv.finishDeployLog(dl, "shop", nil, nil)
	if len(live) != 1 || !strings.Contains(live[0], journalToken) {
		t.Fatalf("premise: the live output is unmasked: %q", live)
	}
	resp, body := e.get(t, "/apps/shop/git/deploy-logs/1/follow", e.loginAs(t, "operator"))
	if resp.StatusCode != http.StatusOK || strings.Contains(body, journalToken) || !strings.Contains(body, "id: 2\ndata: app: token [redacted]\n\n") {
		t.Fatalf("follow %d:\n%s", resp.StatusCode, body)
	}
}

// Each follow is an audit event; past maxDeployFollows at once the answer is 429.
func TestDeployLogFollowAuditedAndCapped(t *testing.T) {
	e, _ := deployLogsEnv(t)
	sess := e.loginAs(t, "dep")
	if resp, _ := e.get(t, "/apps/shop/git/deploy-logs/1/follow?from=1", sess); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if n := len(e.srv.deployFollows); n != 0 {
		t.Fatalf("%d follow slots still taken after the follow ended", n)
	}
	rows := secAuditRows(t, e, "deploy_log_follow")
	if len(rows) != 1 || rows[0].Actor != "dep" || rows[0].Target != "shop#1" || rows[0].Outcome != "ok" || rows[0].Level != "security" {
		t.Fatalf("audit rows %+v", rows)
	}
	for i := 0; i < maxDeployFollows; i++ {
		e.srv.deployFollows <- struct{}{}
	}
	resp, _ := e.get(t, "/apps/shop/git/deploy-logs/1/follow", sess)
	for i := 0; i < maxDeployFollows; i++ {
		<-e.srv.deployFollows
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("with %d follows running: %d, want 429", maxDeployFollows, resp.StatusCode)
	}
	if n := len(secAuditRows(t, e, "deploy_log_follow")); n != 1 {
		t.Fatalf("a refused follow is not audited: %d rows", n)
	}
	// The slot of a follow that ended is free again.
	if resp, _ := e.get(t, "/apps/shop/git/deploy-logs/1/follow", sess); resp.StatusCode != http.StatusOK {
		t.Fatalf("after the cap: %d", resp.StatusCode)
	}
}

// A follow of a deploy that runs past deployFollowLimit ends "running".
func TestDeployLogFollowWhileRunningStopsAtTheBound(t *testing.T) {
	setFollowPoll(t, 5*time.Millisecond)
	setFollowLimit(t, 50*time.Millisecond)
	e, _ := followEnv(t)
	dl, tee := e.srv.beginDeployLog(deploylog.Meta{App: "shop", Source: "manual", Actor: "operator"}, func(string) {})
	if dl == nil {
		t.Fatal("no log")
	}
	t.Cleanup(func() { e.srv.finishDeployLog(dl, "shop", nil, nil) })
	tee(followLine(1))
	evs, done := followLive(t, e, e.loginAs(t, "dep"), "/apps/shop/git/deploy-logs/1/follow")
	var got []followEvent
	for {
		ev, ok := nextEvent(t, evs) // a follow that runs on fails here
		if !ok {
			break
		}
		got = append(got, ev)
	}
	waitClosed(t, done, 5*time.Second, "the follow handler")
	end, rest := endOf(t, got)
	if end != (deployFollowEnd{Outcome: "running"}) {
		t.Fatalf("end %+v", end)
	}
	checkIDs(t, dataEvents(t, rest), 1, 2)
}
