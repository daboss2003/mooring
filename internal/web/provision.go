package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
)

// M8 app provisioning (plan §7). Mooring GENERATES and owns the compose from a
// typed spec (mooring.yaml under the hood) — there is deliberately NO raw-compose
// or Dockerfile paste path: the same definition drives the app from the web or the
// CLI, dangerous compose keys cannot be expressed, and the generated YAML still
// passes §5.6. Commit writes to a 0700 staging dir + atomic rename(2), then a
// §0-gated deploy.

// provisionSlugRe gates the app id BEFORE it is ever used to build a run-dir path,
// fail-closed, on every wizard route.
var provisionSlugRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

type provisionedView struct {
	Slug     string
	Source   string
	Deployed bool
	UpCount  int
	Total    int
}

// handleProvisionNew redirects to the repo-connect flow. The single-service "New app"
// FORM was retired: a repo's mooring.yaml is the source of truth for an app, so
// creating an app means connecting a Git repo whose mooring.yaml defines it (Mooring
// scaffolds a starter if the repo has none). Old links/bookmarks land here.
func (s *Server) handleProvisionNew(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/git/new", http.StatusSeeOther)
}

// handleProvisionDeploy brings a committed provisioned app up — a §0-gated
// write-plane action: generate the compose from the stored spec and §5.6 it, write it
// to the app's compose file, materialize config files + env, then `docker compose up`
// under the one-docker-child semaphore.
func (s *Server) handleProvisionDeploy(w http.ResponseWriter, r *http.Request) {
	if s.provStore == nil || s.runner == nil {
		http.Error(w, "write plane unavailable", http.StatusServiceUnavailable)
		return
	}
	slug := r.PathValue("project")
	actor := sessionUser(r)
	peer := ClientIP(r.Context()).String()
	if s.cfg.IsProtectedProject(slug) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	app, ok, err := s.provStore.Get(slug)
	if err != nil || !ok {
		http.Error(w, "app not found", http.StatusNotFound)
		return
	}
	if allowed, reason := s.runner.WriteAllowed(); !allowed {
		http.Error(w, reason, http.StatusForbidden)
		return
	}
	if !s.gitDeploy.TryAcquire() { // shared single-flight with git deploys
		http.Error(w, "a deploy is already in progress; try again shortly", http.StatusConflict)
		return
	}
	defer s.gitDeploy.Release()
	defer func() { // runs before the gate is released
		nctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
		defer cancel()
		s.noteAppRules(nctx, slug)
	}()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	clearWriteDeadline(w) // long-lived deploy stream — exempt from the 60s WriteTimeout
	flusher, _ := w.(http.Flusher)
	writeln := func(format string, a ...any) {
		fmt.Fprintf(w, format+"\n", a...)
		if flusher != nil {
			flusher.Flush()
		}
	}

	target, terr := s.composeTarget(slug)
	mapp, merr := s.composeApp(slug, nil)
	if terr != nil || merr != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		writeln("deploy blocked: %v", errors.Join(terr, merr))
		return
	}
	env := s.composeEnv(mapp)

	writeln("$ deploy %s", slug)
	// Intentional: the compose is generated again from the stored spec (the retired flow's source of truth)
	// on every deploy, like a git deploy generates it from mooring.yaml — never read back from a file.
	composeBytes, why := s.legacyProvisionCompose(app, env)
	if why != "" {
		w.WriteHeader(http.StatusUnprocessableEntity)
		writeln("deploy blocked: %s", why)
		_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "compose generation or validation failed"})
		return
	}
	// An env renderEnvFile would refuse fails here, before the stop step and the compose write (a refusal
	// after them would leave the stopped containers and the new compose file). renderEnvFile checks again.
	if err := s.envFileRefusal(slug, env, runDirDotEnv(mapp), composeBytes); err != nil {
		writeln("deploy blocked: %s", envFileProblem(err)) // names a file or a key, never a value
		_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.Deny, Level: audit.Security, Detail: "env file refused"})
		return
	}
	// As a git deploy does, before anything is written: stop the running containers whose binds conflict
	// with this compose's (mountguard.go); if the up is never reached they are started again. The record and its
	// end are set up before the stop step runs, so a panic in it still ends its holds and its lease.
	failed := true
	mounts := &mountStops{slug: slug}
	defer func() { s.finishMountStops(mounts, failed, func(l string) { writeln("%s", l) }) }()
	// Suppress the self-healing supervisor for this app while we intentionally provision/recreate it (plan
	// §8.5), from before the compose file is written: self-heal and the autoscaler must not run it first.
	defer s.leaseExpectedDown(r.Context(), slug)()
	if merr := s.stopMountConflicts(r.Context(), mounts, composeBytes, func(l string) { writeln("%s", l) }); merr != nil {
		w.WriteHeader(http.StatusConflict)
		writeln("deploy blocked: %v", merr)
		return
	}
	if err := s.writeComposeFile(slug, composeBytes); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeln("deploy blocked: could not write the compose file: %v", err)
		return
	}
	s.retireLegacyCompose(slug)
	if err := s.materializeConfigFiles(mapp, env); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		writeln("deploy blocked: %v", err)
		return
	}
	envFile, cleanup, ferr := s.renderEnvFile(mapp, env)
	defer cleanup()
	if ferr != nil {
		writeln("deploy blocked: %s", envFileProblem(ferr)) // names a file or a key, never a value
		return
	}
	depID := s.recordRepoDeployStart(context.Background(), slug, "provision", actor, "deploy")
	writeln("$ docker compose up -d --remove-orphans")
	job := target
	job.EnvFile, job.Action = envFile, []string{"up", "-d", "--remove-orphans"}
	onl := func(line string) { writeln("%s", line) }
	declared := s.reapScope(r.Context(), slug)
	upStart := time.Now()
	mounts.newReleaseStarting()
	runErr := s.runUpWithConflictReap(r.Context(), slug, declared,
		func(c context.Context, ol func(string)) error { return s.runner.Run(c, job, ol) },
		s.runner.RemoveContainers, onl)
	s.recordStart(slug, "", upStart, false) // never held back, but automatic starters wait for it
	if refusal := (*StartRefusal)(nil); errors.As(runErr, &refusal) {
		// The start guard refused the first up before compose ran: nothing of this compose was created or
		// started, so the containers the stop step stopped are started again, as a git deploy does.
		mounts.newReleaseNotStarted()
	}
	code, outcome := classifyExit(runErr)
	s.recordDeployFinish(context.Background(), depID, code, outcome)
	if runErr != nil {
		s.streamOOMHint(r.Context(), slug, declared, onl)
		writeln("\n[failed: %v]", runErr)
		_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.Error, Level: audit.Security})
		return
	}
	failed = false
	writeln("\n[done]")
	_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "provision_deploy", Target: slug, Outcome: audit.OK, Level: audit.Security})
}

// handleProvisionDelete tears down a provisioned app: best-effort `compose down`,
// remove the run dir and the compose directory (with the app's record), drop the registry row. (Env/config
// rows are left for now; a full purge lands with backup/restore in M18.) All of it under the deploy gate, as
// every writer of an app's compose directory: a provision deploy running meanwhile would otherwise write the
// compose file or the record back after the delete (an orphan record for an app that no longer exists).
func (s *Server) handleProvisionDelete(w http.ResponseWriter, r *http.Request) {
	if s.provStore == nil {
		http.Error(w, "provisioning unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	slug := r.PathValue("project")
	if s.cfg.IsProtectedProject(slug) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	if _, ok, _ := s.provStore.Get(slug); !ok {
		http.Error(w, "app not found", http.StatusNotFound)
		return
	}
	runDir := s.appRunDir(slug)
	if !s.gitDeploy.TryAcquire() {
		http.Error(w, "a deploy is in progress; delete the app when it has finished", http.StatusConflict)
		return
	}
	defer s.gitDeploy.Release()
	// From before the `down` to the end, as for an app delete (teardownApp): an operator's start, restart or
	// redeploy waiting for the docker slot is refused once it has it, so it can't run `up` between the `down`
	// and the removal of the compose directory.
	s.markDelete(slug)
	defer s.endDeleteMark(slug)
	// Best-effort stop (only if the write plane is armed).
	if s.runner != nil {
		if allowed, _ := s.runner.WriteAllowed(); allowed {
			_ = s.runner.Run(r.Context(), s.downJob(slug, "down", "--remove-orphans"), func(string) {})
		}
	}
	// Remove the run dir, confined under appsRoot (defense-in-depth), and the compose file's directory.
	if confinedUnder(runDir, s.appsRoot()) && filepath.Dir(filepath.Clean(runDir)) == filepath.Clean(s.appsRoot()) {
		_ = os.RemoveAll(runDir)
	}
	_ = s.removeComposeDir(slug)
	_ = s.provStore.Delete(r.Context(), slug)
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "provision_delete", Target: slug, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// provisionedApps returns the registry rows annotated with live deploy status
// from the snapshot (for the home "Provisioned apps" panel).
func (s *Server) provisionedApps() []provisionedView {
	if s.provStore == nil {
		return nil
	}
	apps, err := s.provStore.List()
	if err != nil {
		return nil
	}
	snap := s.snapshot()
	var out []provisionedView
	for _, a := range apps {
		v := provisionedView{Slug: a.Slug, Source: a.Source}
		if snap != nil {
			if app := snap.AppByProject(a.Slug); app != nil {
				v.Deployed = true
				v.UpCount = app.UpCount()
				v.Total = app.Total()
			}
		}
		out = append(out, v)
	}
	return out
}
