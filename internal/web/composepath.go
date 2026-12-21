package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provision"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/safefs"
)

// Where an app's generated compose file lives, and how every docker compose call for an app finds it.
//
// The file is <data_dir>/compose/<slug>/docker-compose.yml (directories 0700, file 0600, owned by the
// service user: only its docker CLI reads it). Every compose call for an app passes it with -f and the
// app's run dir with --project-directory, so relative bind sources, build contexts and the run dir's .env
// resolve as before. No container can reach the file: a bind source must stay under the run dir, which
// is under the apps root (<data_dir>-apps, a sibling of data_dir), and data_dir is a protected path to
// the compose validator. So the file the validator judged is the file compose reads.
//
// Both paths come from the slug alone. A container's compose labels (project working_dir, config_files)
// are never used to run compose: whoever created the container chose them.

const composeFileName = "docker-compose.yml"

// emptyEnvFile is the env file of a compose call that needs no variables (a stop by project name, a teardown).
// Intentional: /dev/null, not a file Mooring writes. With --env-file set, docker compose never opens a .env of
// its own — neither the run dir's, which a container can turn into a link, a FIFO (blocking the call while it
// holds the docker slot) or a huge file, nor its working directory's (a call by project name alone) — and it
// reads /dev/null as an empty env file (TestComposeWithTheEmptyEnvFileReadsNoDotEnv).
const emptyEnvFile = os.DevNull

// errNoComposeFile means an app's compose file isn't there (never deployed by this version, its move out of
// the run dir failed, or its definition breaks a rule). Every compose call for the app but a stop fails
// until a deploy writes the file; the error a call gets says which case it is (missingComposeError), and
// errors.Is(err, errNoComposeFile) holds for it.
var errNoComposeFile = errors.New("this app has no compose file")

// composeRoot holds every app's compose directory.
func (s *Server) composeRoot() string { return filepath.Join(s.cfg.DataDir, "compose") }

// composeFile returns the path of slug's generated compose file. It is the only place that path is made.
func (s *Server) composeFile(slug string) (string, error) {
	if !provisionSlugRe.MatchString(slug) {
		return "", fmt.Errorf("%q is not the name of an app Mooring deploys", slug)
	}
	root := filepath.Clean(s.composeRoot())
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("data_dir %q is not an absolute path", s.cfg.DataDir)
	}
	return filepath.Join(root, slug, composeFileName), nil
}

// composeTarget is the compose project Mooring runs slug as: `-p <slug> --project-directory <run dir>
// -f <compose file>`. Callers add the env file, action and service.
func (s *Server) composeTarget(slug string) (dockerexec.Job, error) {
	f, err := s.composeFile(slug)
	if err != nil {
		return dockerexec.Job{}, err
	}
	rd := filepath.Clean(s.appRunDir(slug))
	if !filepath.IsAbs(rd) || rd == "/" || isSensitiveDir(rd) {
		return dockerexec.Job{}, fmt.Errorf("app run directory %q is unsafe", rd)
	}
	return dockerexec.Job{Project: slug, Dir: rd, ConfigFiles: []string{f}}, nil
}

// existingComposeTarget is composeTarget for an app whose compose file must be there already (every
// compose call but a deploy's, which writes it first).
func (s *Server) existingComposeTarget(slug string) (dockerexec.Job, error) {
	t, err := s.composeTarget(slug)
	if err != nil {
		return t, err
	}
	if _, err := s.readComposeFile(slug); err != nil {
		return dockerexec.Job{}, err
	}
	return t, nil
}

// downJob is a teardown call (`down …`) for slug: with its compose file when it has one, else by project
// name alone, which finds the project's containers by their project label. Never with the run dir's old
// compose file: a container could have rewritten it. A teardown needs no variables, so it gets the empty env
// file and compose never reads the run dir's .env: a teardown is never refused because of that file.
func (s *Server) downJob(slug string, action ...string) dockerexec.Job {
	if t, err := s.existingComposeTarget(slug); err == nil {
		t.Action, t.EnvFile = action, emptyEnvFile
		return t
	}
	return byNameJob(slug, action...)
}

// byNameJob is a compose call for slug by project name alone (no -f, no project directory): compose reads no
// compose file and finds the project's containers by their project label. With the empty env file it reads
// no .env either.
func byNameJob(slug string, action ...string) dockerexec.Job {
	return dockerexec.Job{Project: slug, EnvFile: emptyEnvFile, Action: action}
}

// composeApp returns a copy of app (a bare one when nil) whose WorkingDir and ConfigFiles are slug's run
// dir and compose file, for the env, env-file and config-file helpers that read them.
func (s *Server) composeApp(slug string, app *monitor.App) (*monitor.App, error) {
	t, err := s.composeTarget(slug)
	if err != nil {
		return nil, err
	}
	out := monitor.App{Project: slug}
	if app != nil {
		out = *app
		out.Project = slug
	}
	out.WorkingDir, out.ConfigFiles = t.Dir, t.ConfigFiles
	return &out, nil
}

// ComposeLayout is the monitor's compose layout (monitor.ComposeLayout): the run dir and compose file of an
// app Mooring deploys. Protected projects (Mooring's own) and names that aren't app slugs get none.
func (s *Server) ComposeLayout(project string) (string, []string, bool) {
	if s.cfg.IsProtectedProject(project) {
		return "", nil, false
	}
	t, err := s.composeTarget(project)
	if err != nil {
		return "", nil, false
	}
	return t.Dir, t.ConfigFiles, true
}

// readComposeFile reads slug's compose file. When there is none the error says why
// (missingComposeError; errors.Is(err, errNoComposeFile)). Only a regular file counts.
func (s *Server) readComposeFile(slug string) ([]byte, error) {
	b, err := s.readOwnComposeFile(slug)
	if errors.Is(err, errNoComposeFile) {
		return nil, s.missingComposeError(slug)
	}
	return b, err
}

// readOwnComposeFile is readComposeFile with errNoComposeFile itself for a missing file.
func (s *Server) readOwnComposeFile(slug string) ([]byte, error) {
	f, err := s.composeFile(slug)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(f)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, errNoComposeFile
	case err != nil:
		return nil, fmt.Errorf("compose file: %w", err)
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("compose file %s is not a regular file", f)
	}
	return os.ReadFile(f) // #nosec G304 -- composeFile(slug): Mooring's own compose file for the app, checked a regular file above
}

// validateAppCompose runs slug's compose file through the §5.6 validator, as a deploy checks the compose
// it generates, with env for interpolation and the run dir for confinement. A missing or unreadable file
// is a violation.
func (s *Server) validateAppCompose(slug string, env compose.Env) compose.Result {
	var res compose.Result
	t, err := s.composeTarget(slug)
	if err != nil {
		res.Violations = append(res.Violations, compose.Violation{Message: err.Error()})
		return res
	}
	data, err := s.readComposeFile(slug)
	if err != nil {
		res.Violations = append(res.Violations, compose.Violation{Message: err.Error()})
		return res
	}
	return compose.ValidateBytes(data, env, t.Dir, s.composeOptions())
}

// composeRefusal is why slug's compose file may not be run (a missing file, or validator findings outside
// review mode, or a Hard one in it), or "". In review mode other findings only warn, as for a deploy (warn may
// be nil).
func (s *Server) composeRefusal(slug string, env compose.Env, warn func(string)) string {
	res := s.validateAppCompose(slug, env)
	if res.OK() {
		return ""
	}
	res.SortViolations()
	bad := res.Violations
	if review := s.cfg.ComposeValidation.Mode == "review"; review && res.Refused(review) {
		bad = res.Refusing(review)
	} else if review {
		if _, err := s.readOwnComposeFile(slug); err == nil {
			if warn != nil {
				warn(fmt.Sprintf("WARNING (review mode): compose has %d validator finding(s); proceeding.", len(res.Violations)))
			}
			return ""
		}
	}
	if len(bad) == 1 {
		return bad[0].String()
	}
	return fmt.Sprintf("the compose file fails the compose validator (%d finding(s), first: %s)", len(bad), bad[0].String())
}

// composeSlotWait bounds how long a write of an app's compose file waits for the docker slot.
var composeSlotWait = 15 * time.Minute

// withDockerSlot runs fn holding the one-docker-child slot, waiting for it at most composeSlotWait (and no
// longer than ctx). Every change to an app's compose file goes through here (or a *Held variant whose caller
// holds the slot): the start guard reads the file and the runner execs compose on it inside one slot hold,
// so a write between the two would start containers from a file the guard never judged. Without a runner no
// docker call can read the file meanwhile.
func (s *Server) withDockerSlot(ctx context.Context, fn func() error) error {
	if s.runner == nil || s.runner.Semaphore() == nil {
		return fn()
	}
	wctx, cancel := context.WithTimeout(ctx, composeSlotWait)
	defer cancel()
	sem := s.runner.Semaphore()
	if err := sem.Acquire(wctx); err != nil {
		return fmt.Errorf("waiting for the docker slot to change the compose file: %w", err)
	}
	defer sem.Release()
	return fn()
}

// writeComposeFile writes data as slug's compose file (writeComposeFileHeld), holding the docker slot.
// Callers: the start-up move (MigrateComposeFiles) and the legacy provision deploy. A deploy uses
// replaceComposeFile; a caller that holds the slot already uses writeComposeFileHeld.
func (s *Server) writeComposeFile(slug string, data []byte) error {
	return s.withDockerSlot(context.Background(), func() error { return s.writeComposeFileHeld(slug, data) })
}

// writeComposeFileHeld writes data as slug's compose file: directories 0700, file 0600, temp file + rename,
// no link followed. The caller holds the docker slot (the semaphore is not reentrant).
func (s *Server) writeComposeFileHeld(slug string, data []byte) error {
	return s.writeComposeDirFile(slug, composeFileName, data)
}

// composeWriteFault, when set (tests only), runs before every write in an app's compose directory: an error
// fails the write, as a full disk would.
var composeWriteFault func(slug, name string) error

// writeComposeDirFile writes name in slug's compose directory (0700, created as needed; the file 0600), the
// way safefs writes: a new file renamed over the old name, a link anywhere on the way refused.
func (s *Server) writeComposeDirFile(slug, name string, data []byte) error {
	if _, err := s.composeFile(slug); err != nil {
		return err
	}
	if composeWriteFault != nil {
		if err := composeWriteFault(slug, name); err != nil {
			return err
		}
	}
	root := filepath.Clean(s.composeRoot())
	for _, d := range []string{root, filepath.Join(root, slug)} {
		if err := privateDir(d); err != nil {
			return err
		}
	}
	return ComposeDirError(root, safefs.WriteFile(root, slug+"/"+name, data, safefs.WriteOptions{Perm: 0o600, DirPerm: 0o700}))
}

// ComposeDirError is err (from a safefs call rooted at root, the compose root) in words about that directory:
// safefs speaks of "the app directory", which the compose directory isn't. Other errors are returned as they
// are; nil stays nil.
func ComposeDirError(root string, err error) error {
	var se *safefs.Error
	if err == nil || !errors.As(err, &se) {
		return err
	}
	p := root
	if se.Path != "" {
		p = filepath.Join(root, filepath.FromSlash(se.Path))
	}
	switch {
	case errors.Is(se.Err, safefs.ErrSymlink):
		return fmt.Errorf("%s %w; Mooring does not follow links in its compose directory: remove it", p, se.Err)
	case errors.Is(se.Err, safefs.ErrNotDir), errors.Is(se.Err, safefs.ErrNotRegular), errors.Is(se.Err, safefs.ErrTooLarge), errors.Is(se.Err, safefs.ErrBadPath):
		return fmt.Errorf("%s %w", p, se.Err)
	}
	return fmt.Errorf("%s %s: %w", se.Op, p, se.Err)
}

// composeSnapshot is an app's compose file as it was before a deploy wrote its own: its bytes, or the fact
// that there was none.
type composeSnapshot struct {
	slug string
	data []byte
	had  bool
}

// replaceComposeFile writes data as slug's compose file and returns the file it replaced, both inside one
// hold of the docker slot. A file that is there but can't be read fails it before anything is written: a
// failed deploy could not put that file back.
func (s *Server) replaceComposeFile(ctx context.Context, slug string, data []byte) (*composeSnapshot, error) {
	var snap *composeSnapshot
	err := s.withDockerSlot(ctx, func() error {
		b, err := s.readOwnComposeFile(slug)
		switch {
		case errors.Is(err, errNoComposeFile):
			snap = &composeSnapshot{slug: slug}
		case err != nil:
			return fmt.Errorf("the current compose file can't be kept for a failed deploy to put back: %w", err)
		default:
			snap = &composeSnapshot{slug: slug, data: b, had: true}
		}
		return s.writeComposeFileHeld(slug, data)
	})
	return snap, err
}

// putBackCompose puts slug's compose file back as snap took it (putBackComposeHeld), holding the docker slot.
// The wait for the slot ignores the deploy's own deadline (it may have passed) and has its own bound; when it
// runs out, putBackComposeWithoutSlot removes the deploy's file instead.
func (s *Server) putBackCompose(ctx context.Context, snap *composeSnapshot, prefix string, onLine func(string)) {
	if snap == nil {
		return
	}
	if err := s.withDockerSlot(context.WithoutCancel(ctx), func() error {
		s.putBackComposeHeld(snap, prefix, onLine)
		return nil
	}); err != nil {
		s.putBackComposeWithoutSlot(snap, prefix, err.Error(), onLine)
	}
}

// putBackComposeHeld puts slug's compose file back exactly as it was before the deploy wrote its own: the
// same bytes, or no file when there was none. The caller holds the docker slot. nil: nothing was replaced.
// When the old bytes can't be written (a full disk), the deploy's file is removed instead (dropDeployCompose).
//
// Intentional: the bytes that were there, never a compose generated again from the deployed definition. The
// file lives under data_dir, where no container reaches it; it is what ran before this deploy; and every
// compose call checks it with the validator before running it. Generated again, it could be a release that
// never ran, or (a definition that now fails the validator) not be written at all and leave this deploy's
// never-deployed file in place.
func (s *Server) putBackComposeHeld(snap *composeSnapshot, prefix string, onLine func(string)) {
	if snap == nil {
		return
	}
	if snap.had {
		if err := s.writeComposeFileHeld(snap.slug, snap.data); err != nil {
			s.dropDeployCompose(snap.slug, prefix, "could not put back the app's compose file as it was before this deploy ("+err.Error()+")", onLine)
			return
		}
		onLine(prefix + "put back the app's compose file as it was before this deploy")
		return
	}
	s.removeDeployCompose(snap.slug, prefix, onLine)
}

// putBackComposeWithoutSlot is the put-back when the docker slot couldn't be had (why): the old bytes can't be
// written without it, so the deploy's file is removed (dropDeployCompose); with no file before, that removal
// is the put-back itself.
//
// Intentional: these removals don't hold the docker slot (waiting for it is what failed). The slot keeps a
// start's guard and its compose call on one file; a removal between the two can only make that compose call
// fail, never make it run a file nobody judged.
func (s *Server) putBackComposeWithoutSlot(snap *composeSnapshot, prefix, why string, onLine func(string)) {
	if snap == nil {
		return
	}
	if !snap.had {
		s.removeDeployCompose(snap.slug, prefix, onLine)
		return
	}
	s.dropDeployCompose(snap.slug, prefix, "the app's compose file was not put back as it was before this deploy ("+why+")", onLine)
}

// removeDeployCompose removes the compose file a deploy wrote for an app that had none before it.
func (s *Server) removeDeployCompose(slug, prefix string, onLine func(string)) {
	root := filepath.Clean(s.composeRoot())
	if err := safefs.Remove(root, slug+"/"+composeFileName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		onLine(prefix + "warning: could not remove the compose file this deploy wrote (the app had none before it): " + ComposeDirError(root, err).Error())
		return
	}
	onLine(prefix + "removed the compose file this deploy wrote: the app had none before it")
}

// dropDeployCompose removes the compose file a failed deploy wrote when the file it replaced can't be put back
// (why says what failed). Left in place, it is a release that never ran, which a restart, a self-heal recreate,
// a scale-up or a scheduled task would run; without a file every compose call for the app but a stop fails
// closed with the no-compose-file message (missingComposeError) until a deploy writes one. An unlink works on a
// full disk.
func (s *Server) dropDeployCompose(slug, prefix, why string, onLine func(string)) {
	root := filepath.Clean(s.composeRoot())
	if err := safefs.Remove(root, slug+"/"+composeFileName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		onLine(prefix + "warning: " + why + "; the compose file this deploy wrote could not be removed either (" + ComposeDirError(root, err).Error() + "): it stays in place")
		return
	}
	onLine(prefix + "warning: " + why + "; removed the compose file this deploy wrote instead: every compose call for the app but a stop fails until a deploy writes it again")
}

// privateDir makes dir a 0700 directory: it creates it, or checks an existing one is a directory (not a
// symlink) and tightens its mode.
func privateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; Mooring does not follow links in its compose directory: remove it", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return os.Chmod(dir, 0o700) // #nosec G302 -- a directory: 0700 is owner-only (x is needed to enter it)
	}
	return nil
}

// removeComposeDir removes slug's compose directory (app delete), confined to the compose root. A name
// that isn't an app slug has none.
func (s *Server) removeComposeDir(slug string) error {
	f, err := s.composeFile(slug)
	if err != nil {
		return nil
	}
	dir, root := filepath.Dir(f), filepath.Clean(s.composeRoot())
	if !confinedUnder(dir, root) || filepath.Dir(dir) != root {
		return fmt.Errorf("compose directory %s escapes %s", dir, root)
	}
	return os.RemoveAll(dir)
}

// legacyComposePath is where Mooring wrote slug's compose file before it moved out of the run dir.
func (s *Server) legacyComposePath(slug string) string {
	return filepath.Join(s.appRunDir(slug), composeFileName)
}

// retireLegacyCompose removes the compose file an earlier Mooring version wrote into slug's run dir, and says
// what it did: "none" (no file), "removed", or why it left the path alone. Only a regular file is removed,
// and only in a run dir that is a real directory; a symlink is never followed. Nothing reads that path any
// more, and its content is never used: a container with a bind of the run dir could have rewritten it.
func (s *Server) retireLegacyCompose(slug string) string {
	rd := filepath.Clean(s.appRunDir(slug))
	if fi, err := os.Lstat(rd); err != nil || !fi.IsDir() {
		if errors.Is(err, fs.ErrNotExist) {
			return "none"
		}
		return "left: the app directory is not a directory"
	}
	old := s.legacyComposePath(slug)
	fi, err := os.Lstat(old)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "none"
	case err != nil:
		return "left: " + err.Error()
	case fi.Mode()&fs.ModeSymlink != 0:
		return "left: it is a symlink (not followed)"
	case !fi.Mode().IsRegular():
		return "left: it is not a regular file"
	}
	if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "left: " + err.Error()
	}
	return "removed"
}

// MigrateComposeFiles moves every app's compose file out of its run dir, once, on the first start of a
// version that keeps it under data_dir. The old file is never copied: a container could have rewritten
// it. The file is generated again from the app's stored, HMAC-verified definition (a legacy provisioned
// app: its stored spec), checked by the §5.6 validator, and written to the new place; then the old file is
// removed. An app whose compose can't be generated or fails the validator gets no file and an ERROR line:
// its containers keep running untouched, a stop works, and every other compose call for it fails until it
// is deployed again. Nothing here starts, stops or recreates a container. Safe to run on every start: an app
// that has its file already only loses a leftover old file.
//
// Then each app's record is written or removed (noteAppRules): the rules its deployed definition breaks, or why
// it has no compose file when no rule says so. One ERROR line for an app that can't be started (blocked, or
// no compose file) and one WARN line for an app whose deployed version can't be deployed again.
func (s *Server) MigrateComposeFiles(ctx context.Context) {
	if err := s.gitDeploy.Acquire(ctx); err != nil {
		return
	}
	defer s.gitDeploy.Release()
	gitApps := map[string]bool{}
	if s.gitStore != nil {
		apps, err := s.gitStore.List()
		if err != nil {
			s.log.Error("compose files: could not list the apps to move their compose files", "err", err)
		}
		for _, cfg := range apps {
			if ctx.Err() != nil {
				return
			}
			gitApps[cfg.Project] = true
			// A run dir an earlier version deployed into still holds the repository's raw root .dockerignore
			// and no file next to each Dockerfile; a build outside a deploy would read those.
			if cfg.DeployedCommit != "" {
				if err := s.refreshBuildIgnores(ctx, cfg.Project, cfg.DeployedCommit); err != nil {
					s.log.Error("build ignore files not rewritten from the deployed commit", "app", cfg.Project, "err", err)
				}
			}
			mv := s.migrateCompose(cfg.Project, cfg.DeployedCommit != "", func() ([]byte, string) {
				return s.regenerateGitCompose(ctx, cfg)
			})
			rec, known := s.gitAppRules(ctx, cfg)
			s.startupAppRules(cfg.Project, rec, known, mv)
		}
	}
	if s.provStore != nil {
		apps, err := s.provStore.List()
		if err != nil {
			s.log.Error("compose files: could not list the provisioned apps to move their compose files", "err", err)
		}
		for _, a := range apps {
			if ctx.Err() != nil || gitApps[a.Slug] {
				continue
			}
			mv := s.migrateCompose(a.Slug, false, func() ([]byte, string) {
				capp, err := s.composeApp(a.Slug, nil)
				if err != nil {
					return nil, err.Error()
				}
				return s.legacyProvisionCompose(a, s.composeEnv(capp))
			})
			rec, known := s.legacyAppRules(a)
			s.startupAppRules(a.Slug, rec, known, mv)
		}
	}
}

// refusedWithoutComposeFile is what an app with no usable compose file can't do (every compose call but a
// stop needs the file). A copy's own start or restart (by container id) is not a compose call.
const refusedWithoutComposeFile = "start, restart, scaling, self-healing restarts, recreates and restores, scheduled tasks, certificate renewals and redeploys"

// noMoveLine is the start-up ERROR line of an app whose compose file couldn't be generated again, when no
// record says it (its record couldn't be computed: the database couldn't be read).
const noMoveLine = "compose file not moved out of the app directory: it can't be generated again from the app's stored definition; its containers keep running and stop works, but " + refusedWithoutComposeFile + " fail until it is deployed again"

// composeMove is what the start-up move of one app's compose file found: why the compose couldn't be
// generated again ("" when it could, or wasn't needed), or why the file couldn't be written.
type composeMove struct {
	why      string
	writeErr error
}

// startupAppRules saves slug's record and logs it at start, one line per app: the record's (logAppRules),
// or, when no record says why the app can't be started, why its compose file couldn't be moved.
func (s *Server) startupAppRules(slug string, rec *AppRules, known bool, mv composeMove) {
	if mv.writeErr != nil && rec != nil && rec.Kind == AppRulesNoComposeFile {
		rec.Reason = plainText(reasonWritePrefix+mv.writeErr.Error(), appRulesMaxRule)
	}
	s.saveAppRules(slug, rec, known)
	if rec != nil {
		s.logAppRules(slug, rec, mv.why)
		if rec.Kind != AppRulesNextDeploy {
			return
		}
	}
	if mv.why != "" {
		s.log.Error(noMoveLine, "app", slug, "reason", mv.why)
	}
	if mv.writeErr != nil {
		s.log.Error("compose file not moved out of the app directory: it can't be written; its containers keep running and stop works, but "+refusedWithoutComposeFile+" fail until it is deployed again",
			"app", slug, "err", mv.writeErr)
	}
}

// migrateCompose moves one app's compose file (MigrateComposeFiles). deployed says the app has a deployed
// release even when its run dir has no old file. It returns why the compose couldn't be generated again or
// written (nothing when it could, or was not needed); the caller logs that.
func (s *Server) migrateCompose(slug string, deployed bool, regenerate func() ([]byte, string)) composeMove {
	path, err := s.composeFile(slug)
	if err != nil {
		s.log.Error("compose file not moved", "app", slug, "reason", err.Error())
		return composeMove{}
	}
	if _, err := s.readOwnComposeFile(slug); err == nil {
		if out := s.retireLegacyCompose(slug); out != "none" {
			s.log.Info("compose file: the old copy in the app directory", "app", slug, "old_file", out)
		}
		return composeMove{}
	}
	if _, err := os.Lstat(s.legacyComposePath(slug)); err != nil && !deployed {
		return composeMove{} // never deployed: its first deploy writes the file
	}
	// Intentional: the old file is never read, not even to compare — a container could have rewritten it.
	b, why := regenerate()
	if why != "" {
		return composeMove{why: why}
	}
	if err := s.writeComposeFile(slug, b); err != nil {
		return composeMove{writeErr: err}
	}
	s.log.Info("compose file moved out of the app directory, generated again from the app's stored definition",
		"app", slug, "compose_file", path, "old_file", s.retireLegacyCompose(slug))
	return composeMove{}
}

// regenerateGitCompose is a git app's compose generated again from its deployed definition and checked by
// the validator with the env of its deployed commit (deployedCompose).
func (s *Server) regenerateGitCompose(ctx context.Context, cfg gitstore.Config) ([]byte, string) {
	env := mergeEnv(compose.Env{}, s.storeEnv(cfg.Project))
	if cfg.DeployedCommit != "" {
		if repo, err := git.Open(s.gitObjectDir(cfg.Project)); err == nil {
			env = s.repoComposeEnv(ctx, repo, cfg.DeployedCommit, cfg)
		}
	}
	b, why := s.deployedCompose(cfg.Project, filepath.Clean(s.appRunDir(cfg.Project)), env, func(l string) {
		s.log.Warn("compose file: "+l, "app", cfg.Project)
	})
	if why == noPreviousRelease {
		why = "the app has no stored definition"
	}
	return b, why
}

// legacyProvisionCompose is a legacy provisioned app's compose generated from its stored spec (the source of
// truth of that retired flow) and checked by the §5.6 validator with env.
func (s *Server) legacyProvisionCompose(a provstore.App, env compose.Env) ([]byte, string) {
	var spec provision.Spec
	if err := json.Unmarshal([]byte(a.SpecJSON), &spec); err != nil {
		return nil, "the stored spec can't be read: " + err.Error()
	}
	if spec.Slug != a.Slug {
		return nil, "the stored spec names another app"
	}
	b, err := provision.Generate(spec)
	if err != nil {
		return nil, "the compose can't be generated from the stored spec: " + err.Error()
	}
	res := compose.ValidateBytes(b, env, filepath.Clean(s.appRunDir(a.Slug)), s.composeOptions())
	if review := s.cfg.ComposeValidation.Mode == "review"; res.Refused(review) {
		res.SortViolations()
		refusing := res.Refusing(review)
		return nil, fmt.Sprintf("the compose fails the compose validator (%d finding(s), first: %s)", len(refusing), refusing[0].String())
	}
	return b, ""
}
