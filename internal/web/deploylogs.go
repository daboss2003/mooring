package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/envstore"
)

// Deploy logs: every git deploy's output is kept, masked, in the app's deploy-log folder (internal/deploylog,
// the last deploylog.Keep per app), and the app's repository pages list, show and download them. The deploy
// lines Mooring's own log gets (auto-deploys, API deploys, previews) are masked the same way.

const (
	// maxDeployLineMask is how much of one deploy line is masked and handed to the log, which keeps
	// deploylog.MaxLineBytes of it: it bounds the cost of masking a pathological line.
	maxDeployLineMask = 64 << 10
	// maxDeployLogView is the most of a log the view page reads: a log is at most deploylog.HeadBytes +
	// deploylog.TailBytes plus a few lines.
	maxDeployLogView = deploylog.HeadBytes + deploylog.TailBytes + 64<<10
)

// cutDeployLine is line cut to maxDeployLineMask bytes (at the start of a character), ending in "…" when cut.
// Intentional: cut before it is masked, so a secret that straddles the cut is not masked whole; what is left of
// it is past deploylog.MaxLineBytes of the masked line, which the log drops, unless masking took more than
// 48 KiB out of the line before it.
func cutDeployLine(line string) string {
	if len(line) <= maxDeployLineMask {
		return line
	}
	n := maxDeployLineMask
	for i := 0; i < utf8.UTFMax-1 && n > 0 && !utf8.RuneStart(line[n]); i++ {
		n--
	}
	return line[:n] + "…"
}

// deployMasker is the mask of a deploy's lines (deploylog.NewMasker): the secret values (deploySecretValues) of
// its apps' env as stored when it is made, and of the env their deploy has read since (publishDeployMasks),
// then the credential patterns (deployLogText). When a deploy publishes, every masker takes the values in on its
// next line, from memory: a line never reads the database, so it never waits on the single SQLite connection
// (a deploy's end after a panic, a docker output reader). A value it has had stays masked: one changed after
// it was read is masked in both forms. Safe for concurrent use.
type deployMasker struct {
	s    *Server
	apps []string

	epoch  atomic.Uint64                       // the s.deployMaskEpoch mask was built at
	mask   atomic.Pointer[func(string) string] // the current mask
	broken atomic.Bool                         // masking panicked: every text is Redacted from then on

	mu      sync.Mutex // one build at a time; guards seen and secrets
	seen    map[string]bool
	secrets []string
}

// newDeployMasker is the deployMasker of apps: their stored values now (one read of the env store, on the
// caller's goroutine) and what their deploy has published. It never panics: a panic in the build is logged once
// and leaves the masker broken, every text Redacted.
func (s *Server) newDeployMasker(apps ...string) (m *deployMasker) {
	m = &deployMasker{s: s, apps: apps, seen: map[string]bool{}}
	defer func() {
		if rec := recover(); rec != nil {
			m.fail(rec)
		}
	}()
	m.build(true)
	return m
}

// publishDeployMasks hands every deployMasker of app the secret values of entries, the env a deploy has just read:
// each takes them in on its next line. Called on the deploy's goroutine before any line can show them.
func (s *Server) publishDeployMasks(app string, entries []envstore.Entry) {
	values := deploySecretValues(entries)
	s.deployMaskMu.Lock()
	if s.deployMaskPub == nil {
		s.deployMaskPub = map[string][]string{}
	}
	pub := s.deployMaskPub[app]
	have := make(map[string]bool, len(pub)+len(values))
	for _, v := range pub {
		have[v] = true
	}
	for _, v := range values {
		if !have[v] {
			have[v] = true
			pub = append(pub, v)
		}
	}
	s.deployMaskPub[app] = pub
	s.deployMaskMu.Unlock()
	if s.deployLogSeam != nil { // test seam: the values are in, the epoch hasn't moved
		s.deployLogSeam("publish", "")
	}
	// After the values are in: a masker that sees the new epoch finds them.
	s.deployMaskEpoch.Add(1)
}

// resetDeployMasks drops what the app's deploy published. Each deploy entry point defers it before its deploy, so
// it runs once the deploy's texts that leave it are written, after a panic too; beginDeployLog calls it first
// (before the s.deployLogs nil check, so for every deploy) to drop what a deploy run another way left.
func (s *Server) resetDeployMasks(app string) {
	s.deployMaskMu.Lock()
	delete(s.deployMaskPub, app)
	s.deployMaskMu.Unlock()
}

// maskDeployTextWait is the longest a deployTextMasker waits for the env store.
var maskDeployTextWait = 5 * time.Second

// deployTextMasker is the mask of a deploy's texts that leave it (audit detail, warnings, the deploy_problems
// alert, a failure that quotes the problems), for apps: a deployMasker (their stored values now and what their
// deploy published), built at the first non-empty text on a goroutine of its own and waited for at most
// maskDeployTextWait; past that, every non-empty text is deploylog.Redacted (one WARN). "" stays "". Never panics.
// Each place that masks such texts uses one for all of them (one store read there); one deploy end can have up to
// four (its failure error, reportDeployProblems, the entry point, previewDeploy), each waiting at most
// maskDeployTextWait.
// Intentional: the wait is bounded, and a text that can't be checked is Redacted whole; the read ends in the
// background. The deploy_problems alert is masked by a deferred call of the deploy, which runs after a panic too,
// and such a panic may have left the single database connection busy: like the deploy's other database steps
// there, it must not wait for ever.
func (s *Server) deployTextMasker(apps ...string) func(string) string {
	var once sync.Once
	var mask func(string) string
	return func(text string) string {
		if text == "" {
			return ""
		}
		once.Do(func() { mask = s.awaitDeployMasker(apps) })
		return mask(text)
	}
}

// awaitDeployMasker builds apps' deployMasker on a goroutine of its own and returns its Mask; when that takes
// longer than maskDeployTextWait, a mask that Redacts every text, with one WARN.
func (s *Server) awaitDeployMasker(apps []string) func(string) string {
	built := make(chan *deployMasker, 1)
	go func() { built <- s.newDeployMasker(apps...) }()
	wait := time.NewTimer(maskDeployTextWait)
	defer wait.Stop()
	select {
	case m := <-built:
		return m.Mask
	case <-wait.C:
		if s.log != nil {
			s.log.Warn("a deploy's text is not shown: the app's environment could not be read in time to mask it", "project", strings.Join(apps, ","))
		}
		return func(string) string { return deploylog.Redacted }
	}
}

// maskDeployText is text masked by a deployTextMasker of apps: "" for "". For one text; a deploy's end masks all
// of its texts with one deployTextMasker.
func (s *Server) maskDeployText(text string, apps ...string) string {
	if text == "" {
		return ""
	}
	return s.deployTextMasker(apps...)(text)
}

// Mask is text masked.
// Intentional: a panic in masking (a bug; the text is repository output) is recovered and logged once, without
// the text, and the text is Redacted whole, as is every later one: nothing is passed on unmasked, and the deploy
// goes on. beginDeployLog then stops writing the log.
func (m *deployMasker) Mask(text string) (out string) {
	if m.broken.Load() {
		return deploylog.Redacted
	}
	defer func() {
		if rec := recover(); rec != nil {
			m.fail(rec)
			out = deploylog.Redacted
		}
	}()
	if m.epoch.Load() != m.s.deployMaskEpoch.Load() {
		m.build(false)
	}
	return (*m.mask.Load())(text)
}

// fail breaks m after a panic in its build or its masking, and logs the panic once, without the text.
func (m *deployMasker) fail(rec any) {
	if m.broken.CompareAndSwap(false, true) {
		m.s.logDeployPanic("deploy line masking", strings.Join(m.apps, ","), rec)
	}
}

// build makes the mask from the values m has had, the stored values of its apps (readStore: its first build
// only) and what their deploy has published, unless another line has already built it at the current epoch.
func (m *deployMasker) build(readStore bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Read before what is published: a publish after this builds again on the next line.
	epoch := m.s.deployMaskEpoch.Load()
	if m.mask.Load() != nil && m.epoch.Load() == epoch {
		return
	}
	if m.s.deployLogSeam != nil { // test seam
		m.s.deployLogSeam("build", "")
	}
	had := len(m.secrets)
	if readStore && m.s.envStore != nil {
		for _, app := range m.apps {
			// Intentional: an env that can't be read adds nothing, silently: the deploy itself reads the env and
			// says why it can't.
			entries, _, err := m.s.envStore.Current(app)
			if err != nil {
				continue
			}
			m.take(deploySecretValues(entries))
		}
	}
	m.takePublished()
	if m.mask.Load() == nil || len(m.secrets) > had {
		mask := deploylog.NewMasker(m.secrets, m.s.deployLogText)
		m.mask.Store(&mask)
	}
	m.epoch.Store(epoch) // after the mask: a line that sees this epoch gets this mask
}

// takePublished takes in what the deploys of m's apps have published. The caller holds m.mu: the lock order is
// m.mu, then s.deployMaskMu.
func (m *deployMasker) takePublished() {
	m.s.deployMaskMu.Lock()
	defer m.s.deployMaskMu.Unlock()
	for _, app := range m.apps {
		m.take(m.s.deployMaskPub[app])
	}
}

// take adds the values m hasn't had. The caller holds m.mu.
func (m *deployMasker) take(values []string) {
	for _, v := range values {
		if !m.seen[v] {
			m.seen[v] = true
			m.secrets = append(m.secrets, v)
		}
	}
}

// deploySecretValues is the values of entries a deploy's lines must not show: every secret, and every literal
// that looks like one (looksLikeSecret: one stored before that check refused it); for a base64-stored value its
// decoded form too, when it is text. A value of one line longer than maxDeployLineMask is left out: no masked
// line is that long (cutDeployLine), and Docker's lines are shorter still.
// Intentional: a decoded value that isn't UTF-8 (a keystore) is left out: binary can't be in the text output,
// and its percent-encoded forms would make the masker about six times its size.
func deploySecretValues(entries []envstore.Entry) []string {
	var out []string
	add := func(v string) {
		if len(v) <= maxDeployLineMask || strings.IndexByte(v, '\n') >= 0 {
			out = append(out, v)
		}
	}
	for _, e := range entries {
		v := e.Value.Reveal()
		var decoded string
		hasDecoded := false
		if e.Enc == "b64" {
			if b, err := e.DecodedValue(); err == nil && utf8.Valid(b) {
				decoded, hasDecoded = string(b), true
			}
		}
		if !e.Secret && !looksLikeSecret(e.Key, v) && (!hasDecoded || !looksLikeSecret(e.Key, decoded)) {
			continue
		}
		add(v)
		if hasDecoded {
			add(decoded)
		}
	}
	return out
}

// beginDeployLog starts the log of the deploy m describes and returns it with the onLine the deploy writes
// through: each line goes to the log (saveDeployLine) and then, as it is, to onLine. A log that can't be started
// is a warning line on onLine and in Mooring's log, and the deploy runs without one (nil, onLine). With no store
// (s.deployLogs nil) there is no log and nothing is said. Either way it first drops what the app's previous
// deploy published (resetDeployMasks).
func (s *Server) beginDeployLog(m deploylog.Meta, onLine func(string)) (*deploylog.Log, func(string)) {
	s.resetDeployMasks(m.App)
	if s.deployLogs == nil {
		return nil, onLine
	}
	mask := s.newDeployMasker(m.App)
	l, err := s.deployLogs.Begin(m, mask.Mask, time.Now())
	if err != nil {
		onLine("warning: this deploy's log is not saved: " + err.Error())
		s.log.Warn("deploy log not started; the deploy goes on without it", "project", m.App, "err", err)
		return nil, onLine
	}
	return l, func(line string) {
		s.saveDeployLine(l, mask, m.App, line)
		onLine(line)
	}
}

// saveDeployLine hands line to the log l of app's deploy: cut, then masked by the log. A line that holds line
// breaks (a definition error with its caret) is that many lines of the log, as the live output shows it.
// Intentional: once a step of it has panicked (a bug; the line is repository output) or masking has failed, the
// log takes no more lines (the line masking failed on is Redacted in it): the panic is recovered and logged
// once, without the line, and the deploy, its live output and the log's end go on.
func (s *Server) saveDeployLine(l *deploylog.Log, mask *deployMasker, app, line string) {
	if mask.broken.Load() {
		return
	}
	defer func() {
		if rec := recover(); rec != nil && mask.broken.CompareAndSwap(false, true) {
			s.logDeployPanic("deploy log line", app, rec)
		}
	}()
	s.deployLineStep("cut", line)
	cut := cutDeployLine(line)
	if strings.IndexByte(cut, '\n') < 0 {
		s.deployLineStep("line", cut)
		l.Line(cut)
		return
	}
	// Intentional: masked whole before it is split, so a value written across lines (a PEM block) is masked
	// with all of it in view; the log then masks each line again.
	for _, one := range strings.Split(mask.Mask(cut), "\n") {
		s.deployLineStep("line", one)
		l.Line(one)
	}
}

// deployLineStep calls the test seam deployLogSeam, when set, at step of saving a deploy line.
func (s *Server) deployLineStep(step, line string) {
	if s.deployLogSeam != nil {
		s.deployLogSeam(step, line)
	}
}

// finishDeployLog ends l with the deploy's outcome: failed (err, which the log masks), deployed with problems,
// or deployed. l nil: no log. A log that could not be written in full is a warning in Mooring's log.
func (s *Server) finishDeployLog(l *deploylog.Log, project string, problems []rolloutProblem, err error) {
	if l == nil {
		return
	}
	outcome, errText := deploylog.OutcomeOK, ""
	switch {
	case err != nil:
		outcome, errText = deploylog.OutcomeFailed, err.Error()
	case len(problems) > 0:
		outcome = deploylog.OutcomeProblems
	}
	if ferr := l.Finish(outcome, errText, time.Now()); ferr != nil {
		s.log.Warn("deploy log not saved in full", "project", project, "id", l.ID(), "err", ferr)
	}
}

// deployJournal is the onLine of a deploy whose output goes to Mooring's log (an auto-deploy, an API deploy, a
// preview): each line is logged as msg with attrs and "line", masked as the deploy's saved log is, with the
// stored secrets of apps. The masker is made here, before the deploy; the deploy hands it the env it reads
// (publishDeployMasks).
func (s *Server) deployJournal(msg string, apps []string, attrs ...any) func(string) {
	mask := s.newDeployMasker(apps...)
	attrs = slices.Clip(attrs)
	return func(line string) {
		s.log.Info(msg, append(attrs, "line", mask.Mask(line))...)
	}
}

// previewApps is the apps whose stored values a preview's lines are masked with: pull request pr's preview of
// base, and base.
// Intentional: the base app's values are masked too. A preview's first deploy copies the base's literals (some
// may look like secrets) into an env the preview didn't have.
func previewApps(base string, pr int) []string {
	apps := []string{base}
	if slug, ok := previewSlug(base, pr); ok {
		apps = append(apps, slug)
	}
	return apps
}

// previewJournal is the deployJournal of pull request pr's preview of base.
func (s *Server) previewJournal(base string, pr int) func(string) {
	return s.deployJournal("preview", previewApps(base, pr), "base", base, "pr", pr)
}

// previewDeploy creates or updates pull request pr's preview of base (createOrUpdatePreview), its lines in
// Mooring's log (previewJournal), and logs a failure, masked as the lines are. The caller holds the gitDeploy gate.
func (s *Server) previewDeploy(ctx context.Context, base string, pr int) {
	if slug, ok := previewSlug(base, pr); ok {
		// Registered first, so it runs last, after a panic too: the failure below is masked with what the deploy
		// published.
		defer s.resetDeployMasks(slug)
	}
	if err := s.createOrUpdatePreview(ctx, base, pr, s.previewJournal(base, pr)); err != nil {
		// Masked now, with the env as the deploy left it (a secret it minted included); bounded (deployTextMasker).
		s.log.Warn("preview deploy failed", "base", base, "pr", pr, "err", s.maskDeployText(err.Error(), previewApps(base, pr)...))
	}
}

// --- the dashboard pages ---

// deployLogRow is one log in the Deploy logs list.
type deployLogRow struct {
	ID int64
	// Started is UTC text (unixTS), "—" when the sidecar has none. Intentional: not the "ts" template, which
	// app.js turns into the viewer's time zone: the column says UTC, as the CLI's list does.
	Started     string
	Trigger     string // the deploy's source: manual, rollback, api, preview, webhook, …
	By          string
	Commit      string // the first 12 characters
	Result      string // deployed, deployed with problems, failed, unfinished
	ResultClass string // the result's pill class
	Duration    string // rounded to the second; "—" while unfinished
	Size        string
}

// deployLogView is one log's page: its facts and its text.
type deployLogView struct {
	deployLogRow
	FullCommit string
	Error      string // the failure, masked (a failed deploy)
	Lines      int
	LeftOut    int
	Text       string
	Cut        bool // the file holds more than the page shows
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func deployLogRowOf(m deploylog.Meta) deployLogRow {
	row := deployLogRow{
		ID: m.ID, Started: unixTS(m.Started.Unix()), Trigger: dashIfEmpty(m.Source), By: dashIfEmpty(m.Actor),
		Commit: dashIfEmpty(shortSha(m.Commit)), Duration: "—", Size: humanBytes(uint64(max(m.Bytes, 0))),
	}
	switch {
	case m.Unfinished():
		row.Result = "unfinished"
	case m.Outcome == deploylog.OutcomeOK:
		row.Result, row.ResultClass = "deployed", "pill-ok"
	case m.Outcome == deploylog.OutcomeProblems:
		row.Result, row.ResultClass = "deployed with problems", "pill-warn"
	default:
		row.Result, row.ResultClass = "failed", "pill-down"
	}
	if !m.Unfinished() && !m.Started.IsZero() {
		// Intentional: a clock stepped back during the deploy reads as no time, as the log's result line does.
		row.Duration = max(m.Finished.Sub(m.Started), 0).Round(time.Second).String()
	}
	return row
}

// deployLogApp is the {project} of a deploy-log request: an app with a repository that is not protected
// (anything else is 404, as an unknown app is). When ok is false the answer has been written.
func (s *Server) deployLogApp(w http.ResponseWriter, r *http.Request) (project string, ok bool) {
	if s.deployLogs == nil || s.gitStore == nil {
		http.Error(w, "deploy logs unavailable", http.StatusServiceUnavailable)
		return "", false
	}
	project = r.PathValue("project")
	if s.cfg.IsProtectedProject(project) || !deploylog.ValidApp(project) {
		notFound(w)
		return "", false
	}
	_, found, err := s.gitStore.Get(project)
	if err != nil {
		s.log.Error("deploy logs: repository lookup failed", "project", project, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "", false
	}
	if !found {
		notFound(w)
		return "", false
	}
	return project, true
}

// deployLogID is the request's {id}: a positive decimal number.
func deployLogID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// openDeployLog opens log id of project; on failure it has written the answer (404 for no such log).
func (s *Server) openDeployLog(w http.ResponseWriter, project string, id int64) (deploylog.Meta, io.ReadCloser, bool) {
	m, rc, err := s.deployLogs.Open(project, id)
	switch {
	case errors.Is(err, deploylog.ErrNotFound):
		notFound(w)
		return deploylog.Meta{}, nil, false
	case err != nil:
		s.log.Error("deploy logs: open failed", "project", project, "id", id, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return deploylog.Meta{}, nil, false
	}
	return m, rc, true
}

// auditDeployLog records a view or download of log id of project.
func (s *Server) auditDeployLog(r *http.Request, action, project string, id int64) {
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: action,
		Target: project + "#" + strconv.FormatInt(id, 10), Outcome: audit.OK, Level: audit.Security,
	})
}

// handleDeployLogs is the Deploy logs sub-page: the app's kept logs, newest first.
func (s *Server) handleDeployLogs(w http.ResponseWriter, r *http.Request) {
	project, ok := s.deployLogApp(w, r)
	if !ok {
		return
	}
	logs, err := s.deployLogs.List(project)
	if err != nil {
		s.log.Error("deploy logs: list failed", "project", project, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	rows := make([]deployLogRow, 0, len(logs))
	for _, m := range logs {
		rows = append(rows, deployLogRowOf(m))
	}
	s.renderGitPage(w, r, "git_deploy_logs.html", "Deploy logs", &gitView{Configured: true, Project: project, DeployLogs: rows}, "deploylogs")
}

// handleDeployLog shows one log: its facts and its text (escaped).
func (s *Server) handleDeployLog(w http.ResponseWriter, r *http.Request) {
	project, ok := s.deployLogApp(w, r)
	if !ok {
		return
	}
	id, ok := deployLogID(r)
	if !ok {
		notFound(w)
		return
	}
	m, rc, ok := s.openDeployLog(w, project, id)
	if !ok {
		return
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxDeployLogView+1))
	if err != nil {
		s.log.Error("deploy logs: read failed", "project", project, "id", id, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	v := &deployLogView{deployLogRow: deployLogRowOf(m), FullCommit: dashIfEmpty(m.Commit), Error: m.Error, Lines: m.Lines, LeftOut: m.LeftOut}
	if len(b) > maxDeployLogView {
		b = b[:maxDeployLogView]
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			b = b[:i+1]
		}
		v.Cut = true
	}
	v.Text = string(b)
	s.auditDeployLog(r, "deploy_log_view", project, id)
	s.renderGitPage(w, r, "git_deploy_log.html", "Deploy log "+strconv.FormatInt(id, 10), &gitView{Configured: true, Project: project, DeployLog: v}, "deploylogs")
}

// handleDeployLogDownload sends one log as a text file.
func (s *Server) handleDeployLogDownload(w http.ResponseWriter, r *http.Request) {
	project, ok := s.deployLogApp(w, r)
	if !ok {
		return
	}
	id, ok := deployLogID(r)
	if !ok {
		notFound(w)
		return
	}
	_, rc, ok := s.openDeployLog(w, project, id)
	if !ok {
		return
	}
	defer rc.Close()
	s.auditDeployLog(r, "deploy_log_download", project, id)
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	// project is a valid app slug (deployLogApp) and id a number: nothing in the name needs quoting.
	h.Set("Content-Disposition", `attachment; filename="`+project+"-deploy-"+strconv.FormatInt(id, 10)+`.log"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = io.Copy(w, rc)
}
