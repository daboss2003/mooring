package web

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/safefs"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/secret"
)

// M9 setup-script sandbox (plan §7/§9, Mode 3). OFF by default; every run is
// confirm-token-gated, fail-closed (a live self-test must pass first), counted
// against the global one-docker-child semaphore, and NEVER triggered from an auto
// path. Captured output is treated as hostile data.

// --- single-use confirm-token store (bound to slug + script checksum) ---

type confirmStore struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]confirmEntry
}

type confirmEntry struct {
	slug     string
	checksum string
	exp      time.Time
}

func newConfirmStore(ttl time.Duration) *confirmStore {
	return &confirmStore{ttl: ttl, m: make(map[string]confirmEntry)}
}

func (c *confirmStore) mint(slug, checksum string) string {
	tok := crypto.RandomToken(18)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.m {
		if now.After(e.exp) {
			delete(c.m, k)
		}
	}
	if len(c.m) > 1024 {
		c.m = make(map[string]confirmEntry)
	}
	c.m[tok] = confirmEntry{slug: slug, checksum: checksum, exp: now.Add(c.ttl)}
	return tok
}

// take consumes a token once and reports whether it matches (slug, checksum) and
// is unexpired. A non-match still consumes it (single-use).
func (c *confirmStore) take(tok, slug, checksum string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[tok]
	if !ok {
		return false
	}
	delete(c.m, tok)
	return time.Now().Before(e.exp) && e.slug == slug && e.checksum == checksum
}

// --- view ---

type setupView struct {
	Project       string
	Script        string
	Trigger       string
	Produces      string
	Enabled       bool   // setup.enabled in config
	Available     bool   // jail backend available on this host
	Unavailable   string // why not (fail-closed reason)
	Checksum      string
	ConfirmToken  string
	PlanFindings  []string
	WriteDisabled string
}

func (s *Server) setupLimits() sandbox.Limits {
	return sandbox.Limits{
		WallClock: s.cfg.Setup.WallClock.D(), CPUs: s.cfg.Setup.CPUs,
		MemoryMB: s.cfg.Setup.MemoryMB, PidsLimit: s.cfg.Setup.PidsLimit,
		ScratchMB: s.cfg.Setup.ScratchMB, OutputCapKB: s.cfg.Setup.OutputCapKB,
	}
}

func (s *Server) handleSetupGet(w http.ResponseWriter, r *http.Request) {
	if s.setupStore == nil {
		http.Error(w, "setup unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	v := &setupView{Project: project, Trigger: sandbox.TriggerNever, Enabled: s.cfg.Setup.Enabled, WriteDisabled: s.writeDisabledReason()}
	avail, why := sandbox.Available()
	v.Available = avail
	v.Unavailable = why
	if ss, ok, _ := s.setupStore.Get(project); ok {
		v.Script = ss.Script
		v.Trigger = ss.Trigger
		v.Produces = strings.Join(ss.Produces, "\n")
		p := sandbox.Plan(ss.Script)
		v.PlanFindings = p.Findings
		v.Checksum = ss.Checksum(s.setupLimits())
		// Mint a single-use confirm token bound to THIS checksum, only when a run
		// could actually proceed (enabled + jail available + write plane armed).
		if s.cfg.Setup.Enabled && avail && v.WriteDisabled == "" {
			v.ConfirmToken = s.setupConfirm.mint(project, v.Checksum)
		}
	}
	s.render(w, r, "setup.html", tmplData{
		Title:     "Setup script — " + project,
		CSRFToken: CSRFToken(r.Context()),
		Username:  sessionUser(r),
		Project:   project,
		Setup:     v,
	})
}

// handleSetupSync ingests the setup script from an uploaded mooring.yaml — the setup
// script is DECLARED in the definition (spec.setup), never typed into the dashboard.
// The file goes through the hardened definition parser; only spec.setup is extracted
// and persisted (encrypted) into the setup store. Running it is still a separate,
// confirm-token-gated step.
func (s *Server) handleSetupSync(w http.ResponseWriter, r *http.Request) {
	if s.setupStore == nil {
		http.Error(w, "setup unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	if err := r.ParseMultipartForm(512 << 10); err != nil {
		http.Error(w, "attach your mooring.yaml", http.StatusBadRequest)
		return
	}
	file, hdr, err := r.FormFile("definition")
	if err != nil {
		http.Error(w, "attach your mooring.yaml (field 'definition')", http.StatusBadRequest)
		return
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 512<<10))
	if err != nil {
		http.Error(w, "could not read the upload", http.StatusBadRequest)
		return
	}
	// The name in the messages is the uploaded file's when it is a mooring file name; the browser
	// sends it, so anything else is not echoed.
	name := "mooring.yaml"
	if base := filepath.Base(hdr.Filename); gitstore.ValidMooringFile(base) {
		name = base
	}
	d, err := definition.ParseNamed(raw, name)
	if err != nil {
		msg := "mooring.yaml rejected: " + err.Error()
		if detail := definitionDetail(err); detail != "" {
			msg = "mooring.yaml rejected:\n" + detail
		}
		http.Error(w, msg, http.StatusUnprocessableEntity) // text/plain + nosniff: the excerpt is the upload's own text
		return
	}
	if d.Spec.Setup == nil {
		http.Error(w, "the uploaded mooring.yaml has no spec.setup", http.StatusUnprocessableEntity)
		return
	}
	// The audit entries wait for the database at most lifecycleAfterWait (afterAction).
	auditSync := func(outcome audit.Outcome, detail string) {
		actx, cancel := afterAction(r.Context())
		defer cancel()
		_ = s.audit.Log(actx, audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "setup_sync", Target: project, Outcome: outcome, Level: audit.Security, Detail: detail})
	}
	// Nothing is saved while the app is being deleted, and a delete marked from here on waits for the save to end
	// before it removes anything (waitCaptures): a script saved after the delete removed the app's would outlive it.
	// The save's check that the app exists comes after the mark for the same reason.
	if !s.beginSetupSave(project) {
		auditSync(audit.Error, setupAppDeleting)
		http.Error(w, "the app is being deleted", http.StatusConflict)
		return
	}
	ss := sandbox.ScriptSet{Script: d.Spec.Setup.Script, Trigger: d.Spec.Setup.Trigger, Produces: d.Spec.Setup.Produces}
	err = func() error {
		defer s.endCapture(project)
		return s.saveUploadedSetup(r.Context(), project, ss)
	}()
	var unread *repoSettingsReadError
	var unchecked *appCheckError
	switch {
	case errors.Is(err, errSetupNoApp):
		auditSync(audit.Deny, "app not found")
		http.Error(w, "app not found", http.StatusNotFound)
		return
	case errors.As(err, &unread):
		s.log.Warn("setup upload: the app's repository settings could not be read; nothing was saved", "app", project, "err", unread.err.Error())
		auditSync(audit.Error, "the app's repository settings could not be read")
		http.Error(w, "the app's repository settings could not be read; try again", http.StatusServiceUnavailable)
		return
	case errors.As(err, &unchecked):
		s.log.Warn("setup upload: could not check whether the app exists; nothing was saved", "app", project, "err", unchecked.err.Error())
		auditSync(audit.Error, "the app could not be checked")
		http.Error(w, "could not check whether the app exists; try again", http.StatusServiceUnavailable)
		return
	case errors.Is(err, errSetupSaveBusy):
		s.log.Warn("setup upload: the database stayed busy; nothing was saved", "app", project, "wait", lifecycleAfterWait.String())
		auditSync(audit.Error, "the database stayed busy")
		http.Error(w, "Mooring's database stayed busy, so the setup script was not saved; try again", http.StatusServiceUnavailable)
		return
	case err != nil:
		http.Error(w, "setup rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	auditSync(audit.OK, "")
	http.Redirect(w, r, "/apps/"+project+"/setup", http.StatusSeeOther)
}

// saveUploadedSetup saves ss as project's setup script (setupStore.Save, which refuses an auto trigger on an app that
// auto-deploys: plan §7) once it has checked that project is an app, within the wait of a delete marked meanwhile
// (waitCaptures): a delete that ended before removed the app, and its script with it. Its reads and the save wait for
// the database at most lifecycleAfterWait, on a context detached from ctx (the request's): a client that leaves
// mid-save ends neither. Nothing is saved when:
//   - project is no app: errSetupNoApp;
//   - the read of project's repository settings fails (whether the app auto-deploys is not known): a
//     *repoSettingsReadError;
//   - the check that project is an app deployed without mooring.yaml fails: an *appCheckError;
//   - the bound ends first, at a read or at the save: errSetupSaveBusy.
func (s *Server) saveUploadedSetup(ctx context.Context, project string, ss sandbox.ScriptSet) error {
	sctx, cancel := afterAction(ctx)
	defer cancel()
	autoDeploy, known := false, false
	if s.gitStore != nil {
		cfg, ok, err := s.gitStore.Get(sctx, project)
		if err != nil {
			if sctx.Err() != nil {
				return errSetupSaveBusy
			}
			return &repoSettingsReadError{err: err}
		}
		autoDeploy, known = ok && cfg.AutoDeploy, ok
	}
	// The other apps the delete page knows (appExists): one only running (the latest snapshot), one deployed without
	// mooring.yaml.
	if !known {
		if snap := s.snapshot(); snap != nil && snap.AppByProject(project) != nil {
			known = true
		}
	}
	if !known {
		ok, err := s.provisionedLookup(sctx, project)
		switch {
		case err != nil && sctx.Err() != nil:
			return errSetupSaveBusy
		case err != nil:
			return &appCheckError{err: err}
		case !ok:
			return errSetupNoApp
		}
	}
	if err := s.setupStore.Save(sctx, project, ss, autoDeploy); err != nil {
		if sctx.Err() != nil {
			return errSetupSaveBusy
		}
		return err
	}
	return nil
}

// errSetupSaveBusy is saveUploadedSetup's read or save that waited for the database past its bound: nothing was
// saved.
var errSetupSaveBusy = errors.New("the database stayed busy; nothing was saved")

// errSetupNoApp is saveUploadedSetup's upload for a name that is no app: nothing was saved.
var errSetupNoApp = errors.New("app not found")

// appCheckError is saveUploadedSetup's failed check that the app is one deployed without mooring.yaml.
type appCheckError struct{ err error }

func (e *appCheckError) Error() string { return "check whether the app exists: " + e.err.Error() }

func (e *appCheckError) Unwrap() error { return e.err }

// repoSettingsReadError is saveUploadedSetup's failed read of the app's repository settings.
type repoSettingsReadError struct{ err error }

func (e *repoSettingsReadError) Error() string {
	return "read the app's repository settings: " + e.err.Error()
}

func (e *repoSettingsReadError) Unwrap() error { return e.err }

func (s *Server) handleSetupDelete(w http.ResponseWriter, r *http.Request) {
	if s.setupStore == nil {
		http.Error(w, "setup unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	_ = s.setupStore.Delete(r.Context(), project)
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "setup_delete", Target: project, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/apps/"+project+"/setup", http.StatusSeeOther)
}

// handleSetupRun executes the setup script in the jail — the most dangerous path
// in Mooring, gated at every step (plan §7):
//  1. setup.enabled (config) — else 403.
//  2. NEVER an auto path (this is an operator POST with CSRF).
//  3. single-use confirm token bound to (slug, checksum) + typed app id.
//  4. the §0 write-plane gate (>=1GB).
//  5. sandbox.Available + a LIVE SelfTest immediately before the run (fail-closed).
//  6. the global one-docker-child semaphore.
//  7. capture-as-hostile-data; re-validate before persisting.
func (s *Server) handleSetupRun(w http.ResponseWriter, r *http.Request) {
	if s.setupStore == nil {
		http.Error(w, "setup unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	actor := sessionUser(r)
	peer := ClientIP(r.Context()).String()
	deny := func(code int, msg, detail string) {
		_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: detail})
		http.Error(w, msg, code)
	}

	if !s.cfg.Setup.Enabled {
		deny(http.StatusForbidden, "setup scripts are disabled (set setup.enabled over SSH)", "disabled")
		return
	}
	if s.cfg.IsProtectedProject(project) {
		deny(http.StatusForbidden, "protected project", "protected")
		return
	}
	// From here on the run is on record as one of the app's (beginSetupRun): a delete of the app marked from now on
	// keeps it from saving anything its script produced (beginCapture). A delete that ended before this removed the
	// app's setup script, which is read next.
	run, ok := s.beginSetupRun(project)
	if !ok {
		actx, cancel := afterAction(r.Context())
		_ = s.audit.Log(actx, audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Error, Level: audit.Security, Detail: setupAppDeleting})
		cancel()
		http.Error(w, "the app is being deleted", http.StatusConflict)
		return
	}
	defer s.endSetupRun(project, run)
	ss, ok, err := s.setupStore.Get(project)
	if err != nil || !ok {
		http.Error(w, "no setup script", http.StatusNotFound)
		return
	}
	_ = r.ParseForm()
	checksum := ss.Checksum(s.setupLimits())
	// Confirm token must be bound to THIS exact checksum (void on any byte change).
	if !s.setupConfirm.take(r.PostFormValue("confirm_token"), project, checksum) {
		deny(http.StatusForbidden, "stale or missing confirmation; reload the setup page and confirm again", "bad confirm token")
		return
	}
	// Typed app-id confirmation (plan §7).
	if strings.TrimSpace(r.PostFormValue("confirm_app_id")) != project {
		deny(http.StatusUnprocessableEntity, "type the app id exactly to confirm", "app id mismatch")
		return
	}
	if s.runner != nil {
		if allowed, reason := s.runner.WriteAllowed(); !allowed {
			deny(http.StatusForbidden, reason, "write plane gate closed")
			return
		}
	}
	if avail, why := setupSandbox.Available(); !avail {
		deny(http.StatusServiceUnavailable, "setup sandbox unavailable: "+why, "sandbox unavailable")
		return
	}
	if s.dockerSem == nil {
		http.Error(w, "write plane unavailable", http.StatusServiceUnavailable)
		return
	}

	sw := newLineStream(w)
	defer sw.Close()
	writeln := sw.Linef
	// The run goes on when the page is closed (a script killed midway may leave half its work done), and its
	// audit entries are written whether the page is still open or not.
	auditLog := func(e audit.Event) {
		actx, cancel := afterAction(r.Context())
		defer cancel()
		_ = s.audit.Log(actx, e)
	}

	// One docker child at a time across the whole process (plan §4); the wait is bounded, and outlives the page.
	wctx, wcancel := context.WithTimeout(context.WithoutCancel(r.Context()), setupSlotWait)
	err = s.dockerSem.Acquire(wctx)
	wcancel()
	if err != nil {
		writeln("[blocked: another docker action held the docker slot for %s; try again later]", setupSlotWait)
		s.recordSetupBlocked(r.Context(), project, run, checksum, actor)
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "docker slot busy"})
		return
	}
	// The script was read before the wait. Nothing runs for an app a delete was marked for since the run began: that
	// delete may have ended and removed the app's script and runs meanwhile. A delete marked from here on waits for
	// the slot to stop the app, and the run's capture refuses to save (beginCapture).
	if s.setupRunGone(project, run) {
		s.dockerSem.Release()
		writeln("[refused: the app is being deleted; nothing was run]")
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Error, Level: audit.Security, Detail: setupAppDeleting})
		return
	}
	// While the run holds the docker slot, nothing waits for the client: its lines go through a queue (lineQueue),
	// and its result line is written by end, once the slot is given back and the queue written.
	out := newLineQueue(sw)
	defer out.Settle()
	releaseSlot := sync.OnceFunc(s.dockerSem.Release)
	defer releaseSlot()
	say := func(format string, a ...any) { out.Line(fmt.Sprintf(format, a...)) }
	// end gives the slot back, writes the run's record (record), then the result line.
	end := func(record func(), format string, a ...any) {
		releaseSlot()
		record()
		out.Settle()
		writeln(format, a...)
	}

	// The self-test and the script: the script's wall clock plus setupRunSlack.
	wall := s.cfg.Setup.WallClock.D()
	if wall <= 0 {
		wall = 5 * time.Minute // sandbox.Run's own default
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), wall+setupRunSlack)
	defer cancel()

	cfg := sandbox.Config{Image: s.cfg.Setup.Image, Binary: "docker", Limits: s.setupLimits(), UID: os.Getuid(), GID: os.Getgid()}

	// LIVE self-test immediately before the run — fail-closed (plan §7 runtime
	// precondition / §15 escape test).
	say("$ verifying sandbox posture (self-test)…")
	if err := setupSandbox.SelfTest(ctx, cfg); err != nil {
		end(func() { s.recordSetupBlocked(r.Context(), project, run, checksum, actor) }, "[blocked: sandbox self-test failed: %v]", err)
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "self-test failed"})
		return
	}

	// Fresh, Mooring-owned 0700 scratch — the jail's ONLY writable mount.
	scratch, err := os.MkdirTemp(filepath.Dir(s.appRunDir(project)), ".setup-"+project+"-")
	if err != nil {
		end(func() {}, "[error: could not create scratch dir]")
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Error, Level: audit.Security, Detail: "could not create scratch dir"})
		return
	}
	defer os.RemoveAll(scratch)
	_ = os.Chmod(scratch, 0o700) // #nosec G302 -- a directory: 0700 is owner-only (x is needed to enter it)

	// The run's records are written whether the page is still open or not, and wait for the database at most
	// lifecycleAfterWait (afterAction).
	rctx, cancelRecord := afterAction(r.Context())
	runID := s.setupStore.RecordRunStart(rctx, project, checksum, actor)
	cancelRecord()
	finish := func(outcome string, exit int) {
		fctx, cancel := afterAction(r.Context())
		defer cancel()
		s.setupStore.RecordRunFinish(fctx, runID, outcome, exit)
	}
	say("$ running setup script in the jail (wall-clock %s)…", s.cfg.Setup.WallClock.D())
	res, runErr := setupSandbox.Run(ctx, cfg, ss, scratch)
	if res.Output != "" {
		say("--- script output ---\n%s", res.Output)
	}
	if runErr != nil {
		end(func() { finish("error", res.ExitCode) }, "[failed: %v]", runErr)
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Error, Level: audit.Security})
		return
	}
	if res.ExitCode != 0 {
		end(func() { finish("error", res.ExitCode) }, "[script exited %d]", res.ExitCode)
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Error, Level: audit.Security, Detail: fmt.Sprintf("script exited %d", res.ExitCode)})
		return
	}
	// The capture makes no docker call: the slot is given back first, so a wait for the database in it (the env
	// values' save) holds up no other docker action.
	releaseSlot()

	// Nothing is saved for an app a delete was marked for since the run began, and a delete marked from here on
	// waits for the capture to end before it removes anything (waitCaptures).
	if !s.beginCapture(project, run) {
		end(func() { finish("error", 0) }, "[capture refused: the app is being deleted; nothing was saved]")
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Error, Level: audit.Security, Detail: setupAppDeleting})
		return
	}
	// Capture outputs as HOSTILE DATA (validate before persisting).
	captured, cerr := func() (string, error) {
		defer s.endCapture(project)
		return s.captureSetupOutputs(scratch, project, ss, actor)
	}()
	if cerr != nil {
		end(func() { finish("error", 0) }, "[capture rejected: %v]", cerr)
		// Intentional: the detail never carries cerr: its text can quote what the script wrote.
		auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.Error, Level: audit.Security, Detail: "capture rejected"})
		return
	}
	if captured != "" {
		say("%s", captured)
	}
	end(func() { finish("ok", 0) }, "\n[done]")
	auditLog(audit.Event{Actor: actor, IP: peer, Action: "setup_run", Target: project, Outcome: audit.OK, Level: audit.Security})
}

// setupSlotWait is the longest a setup run waits for the docker slot.
var setupSlotWait = 10 * time.Minute

// setupRunSlack is added to setup.wall_clock for the context of a setup run's self-test (30 s at most) and script.
const setupRunSlack = 2 * time.Minute

// setupSandbox is how a setup run reaches the sandbox (a test seam).
var setupSandbox = struct {
	Available func() (bool, string)
	SelfTest  func(context.Context, sandbox.Config) error
	Run       func(context.Context, sandbox.Config, sandbox.ScriptSet, string) (sandbox.RunResult, error)
}{sandbox.Available, sandbox.SelfTest, sandbox.Run}

// recordSetupBlocked records the setup run run of project, refused before its script ran, on a context detached from
// ctx (the request's) and bounded by lifecycleAfterWait. It records nothing when a delete of project was marked since
// the run began: the delete removes the app's runs, and a record written after that would outlive the app. The record
// is written as a save of the run (beginCapture), so a delete marked meanwhile waits for it before it removes
// anything (waitCaptures).
func (s *Server) recordSetupBlocked(ctx context.Context, project, run, checksum, actor string) {
	if !s.beginCapture(project, run) {
		return
	}
	defer s.endCapture(project)
	rctx, cancel := afterAction(ctx)
	defer cancel()
	id := s.setupStore.RecordRunStart(rctx, project, checksum, actor)
	s.setupStore.RecordRunFinish(rctx, id, "blocked", 0)
}

// setupAppDeleting is the audit detail of a setup run refused, or that saved nothing, because the app is being
// deleted.
const setupAppDeleting = "the app is being deleted"

// Entries of s.heldDown that keep a setup run and a delete of its app apart:
//   - setupRunMarkPrefix begins the entry of one setup run in progress (beginSetupRun to endSetupRun);
//   - setupGoneMarkPrefix the entry markDelete adds for each of them: a delete was marked while the run ran;
//   - captureMarkID counts the setup saves into the app's stores in progress (to endCapture): a run saving what its
//     script produced (beginCapture), a run's "blocked" record (recordSetupBlocked), an upload saving the app's
//     setup script (beginSetupSave). A delete waits for each before it removes anything (waitCaptures).
//
// Intentional: kept with the delete's mark (deleteMarkID), under keys no container id can be (ids are hex), so all of
// them share one lock: a delete marks itself, a run begins and a capture begins each in one step under it, and none
// of the start guard's questions (heldDownByDeploy, about container ids) sees them.
const (
	setupRunMarkPrefix  = "(setup "
	setupGoneMarkPrefix = "(setup-gone "
	captureMarkID       = "(capture)"
)

// setupRunSeq numbers the setup runs' entries (beginSetupRun).
var setupRunSeq atomic.Uint64

// setupGoneKey is the entry markDelete adds for the setup run whose entry is run.
func setupGoneKey(run string) string {
	return setupGoneMarkPrefix + strings.TrimPrefix(run, setupRunMarkPrefix)
}

// beginSetupRun records a setup run of slug in progress, until endSetupRun, and returns its entry. While a delete of
// slug is marked (markDelete) it records nothing and returns false.
func (s *Server) beginSetupRun(slug string) (string, bool) {
	run := fmt.Sprintf("%s%d)", setupRunMarkPrefix, setupRunSeq.Add(1))
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	if s.heldDown[slug][deleteMarkID] > 0 {
		return "", false
	}
	s.heldDownOf(slug)[run] = 1
	return run, true
}

// endSetupRun drops the entries of the setup run run of slug: its own, and the one a delete marked during it added.
func (s *Server) endSetupRun(slug, run string) {
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	held := s.heldDown[slug]
	if held == nil {
		return
	}
	delete(held, run)
	delete(held, setupGoneKey(run))
	if len(held) == 0 {
		delete(s.heldDown, slug)
	}
}

// beginCapture records that the setup run run of slug saves what its script produced, until endCapture. While a
// delete of slug is marked, or when one was marked since the run began, it records nothing and returns false.
func (s *Server) beginCapture(slug, run string) bool {
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	if s.setupRunGoneLocked(slug, run) {
		return false
	}
	s.heldDownOf(slug)[captureMarkID]++
	return true
}

// endCapture ends a capture beginCapture (or beginSetupSave) recorded.
func (s *Server) endCapture(slug string) { s.endHoldDown(slug, []string{captureMarkID}) }

// setupRunGone reports whether a delete of slug is marked, or one was marked since the setup run run began.
func (s *Server) setupRunGone(slug, run string) bool {
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	return s.setupRunGoneLocked(slug, run)
}

// setupRunGoneLocked is setupRunGone for a caller that holds heldDownMu.
func (s *Server) setupRunGoneLocked(slug, run string) bool {
	held := s.heldDown[slug]
	return held[deleteMarkID] > 0 || held[setupGoneKey(run)] > 0
}

// beginSetupSave records that an upload saves slug's setup script, until endCapture, as a capture (captureMarkID): a
// delete marked meanwhile waits for it before it removes anything (waitCaptures). While a delete of slug is marked it
// records nothing and returns false.
func (s *Server) beginSetupSave(slug string) bool {
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	if s.heldDown[slug][deleteMarkID] > 0 {
		return false
	}
	s.heldDownOf(slug)[captureMarkID]++
	return true
}

// captureSetupOutputs ingests the jail's declared outputs (plan §7): env vars
// from a single .mooring.env file (only keys DECLARED in produces, each through
// the hostile-data validators → encrypted store) and declared files (regular,
// size-capped, confined under run_dir, 0600). Anything not declared is ignored.
func (s *Server) captureSetupOutputs(scratch, project string, ss sandbox.ScriptSet, actor string) (string, error) {
	declaredEnv := map[string]bool{}
	var declaredFiles []string
	for _, p := range ss.Produces {
		if strings.HasPrefix(p, "env:") {
			declaredEnv[strings.TrimPrefix(p, "env:")] = true
		} else if strings.HasPrefix(p, "file:") {
			declaredFiles = append(declaredFiles, strings.TrimPrefix(p, "file:"))
		}
	}
	// Before anything is captured: no declared file may land on a file Mooring keeps in the app
	// directory. The set may have been stored before that rule existed.
	for _, rel := range declaredFiles {
		if err := sandbox.ValidateCaptureTarget("file:" + rel); err != nil {
			return "", err
		}
		if mooringOwnedPath(rel) {
			return "", fmt.Errorf("produces %q: the path is one Mooring keeps for itself in the app directory: capture the file to another path", "file:"+rel)
		}
	}
	var notes []string

	// env capture from scratch/.mooring.env (KEY=VALUE lines).
	if len(declaredEnv) > 0 && s.envStore != nil {
		// Read without following a link anywhere on the path (a hostile `ln -s /etc/shadow
		// /work/.mooring.env` must not redirect this read).
		kv, err := readCapturedEnv(scratch, ".mooring.env")
		if errors.Is(err, safefs.ErrSymlink) {
			return "", fmt.Errorf("env capture resolves outside the scratch dir (symlink?)")
		}
		if err != nil {
			return "", err
		}
		captured := map[string]string{}
		for k, v := range kv {
			if !declaredEnv[k] {
				continue // only DECLARED keys are captured
			}
			if err := sandbox.ValidateCapturedEnvKey(k); err != nil {
				return "", err
			}
			if err := sandbox.ValidateCapturedEnvValue(v); err != nil {
				return "", err
			}
			captured[k] = v
		}
		if len(captured) > 0 {
			// Read and saved in one transaction, so a change saved meanwhile (the Env page, a deploy's
			// minting) is never dropped. A store that can't be read is never saved over: the save would keep
			// only the captured values. The wait for the database is bounded (lifecycleAfterWait); past it the
			// transaction is rolled back, so nothing is saved and the run fails.
			uctx, cancel := context.WithTimeout(context.Background(), lifecycleAfterWait)
			defer cancel()
			_, err := s.envStore.Update(uctx, project, actor, func(cur []envstore.Entry) ([]envstore.Entry, bool) {
				next := cur
				for k, v := range captured {
					next = upsertSecret(next, k, v)
				}
				return next, true
			})
			var re *envstore.ReadError
			switch {
			case err != nil && uctx.Err() != nil:
				return "", fmt.Errorf("persist captured env: the database stayed busy for %s; nothing was saved", lifecycleAfterWait)
			case errors.As(err, &re):
				return "", fmt.Errorf("read env store: %w", err)
			case err != nil:
				return "", fmt.Errorf("persist captured env: %w", err)
			}
			notes = append(notes, fmt.Sprintf("captured %d env secret(s)", len(captured)))
		}
	}

	// file captures, confined under the run dir, regular-file-only, 0600.
	runDir := s.appRunDir(project)
	for _, rel := range declaredFiles {
		srcDest, err := sandbox.ConfineCapturePath(scratch, rel)
		if err != nil {
			return "", err
		}
		dst, err := sandbox.ConfineCapturePath(runDir, rel)
		if err != nil {
			return "", err
		}
		srcRel, err := runDirRel(srcDest, scratch)
		if err != nil {
			return "", fmt.Errorf("capture %q resolves outside the scratch dir", rel)
		}
		dstRel, err := runDirRel(dst, runDir)
		if err != nil {
			return "", fmt.Errorf("capture %q escapes the app directory", rel)
		}
		// A hostile script can plant a SYMLINKED PARENT in scratch (e.g. ln -s /etc
		// certs): the read follows no link on the whole path (plan §7). This blocks the
		// host-file-read primitive.
		data, err := readRegularCapped(scratch, srcRel, int64(s.cfg.Setup.OutputCapKB)<<10*4)
		if errors.Is(err, safefs.ErrSymlink) {
			return "", fmt.Errorf("capture %q resolves outside the scratch dir (symlink?)", rel)
		}
		if err != nil {
			return "", fmt.Errorf("capture %q: %w", rel, err)
		}
		// The run dir may hold directories a container mounts read-write, so the write follows
		// no link either (one there could aim it outside the run dir or at a secret file).
		// The run dir itself is Mooring's own (created 0700 like a deploy does).
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			return "", err
		}
		if err := safefs.WriteFile(runDir, dstRel, data, safefs.WriteOptions{Perm: 0o600, DirPerm: 0o700}); err != nil {
			return "", fmt.Errorf("write capture %q: %w", rel, err)
		}
		notes = append(notes, fmt.Sprintf("captured file %s (0600)", rel))
	}
	if len(notes) == 0 {
		return "", nil
	}
	return "captured: " + strings.Join(notes, "; "), nil
}

// readCapturedEnv reads KEY=VALUE lines from a regular, size-capped file.
func readCapturedEnv(root, rel string) (map[string]string, error) {
	data, err := readRegularCapped(root, rel, 256<<10)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil // no env file produced — fine
		}
		return nil, err
	}
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, '='); i > 0 {
			out[strings.TrimSpace(line[:i])] = line[i+1:]
		}
	}
	return out, nil
}

// readRegularCapped reads rel under root following no link on the way (safefs: a FIFO or
// device is refused without being opened, so it can't block the capture), asserting a
// regular file and a size cap on the open descriptor (capture-as-hostile-data).
func readRegularCapped(root, rel string, max int64) ([]byte, error) {
	f, err := safefs.Open(root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("file exceeds the %d-byte capture cap", max)
	}
	buf := make([]byte, fi.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// upsertSecret replaces (or adds) a captured value as a SECRET env entry (opaque,
// masked — never re-expanded through compose interpolation).
func upsertSecret(entries []envstore.Entry, key, value string) []envstore.Entry {
	out := make([]envstore.Entry, 0, len(entries)+1)
	for _, e := range entries {
		if e.Key != key {
			out = append(out, e)
		}
	}
	return append(out, envstore.Entry{Key: key, Value: secret.New(value), Secret: true})
}
