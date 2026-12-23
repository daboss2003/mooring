// Package dockerexec is the write-plane exec wrapper: it shells out to
// `docker compose` with STATIC ARGV only — never a shell, never string
// interpolation, always a `--` terminator before service names (plan §3, §5.6).
// It enforces the global one-docker-child semaphore and the ≥1 GB write-plane
// gate, and reaps the whole process group on context cancellation.
package dockerexec

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrWritePlaneDisabled is returned when the host is below the §0 resource gate (RAM + swap).
var ErrWritePlaneDisabled = errors.New("dockerexec: write plane disabled (host below the RAM+swap resource gate)")

// ErrBusy is returned when the one-docker-child semaphore could not be acquired.
var ErrBusy = errors.New("dockerexec: another docker operation is in progress")

const maxLineBytes = 8 << 10 // truncate pathological lines (plan §M4 bufio truncation)

// Semaphore caps concurrent `docker` children at 1 across the whole process
// (poller stats go through the proxy and don't count; only exec children do).
// Remediation/scale-up use TryAcquire (never queue — queuing children IS the OOM
// vector, plan §4).
type Semaphore struct{ ch chan struct{} }

// NewSemaphore returns the global one-docker-child semaphore.
func NewSemaphore() *Semaphore { return &Semaphore{ch: make(chan struct{}, 1)} }

// Acquire blocks until the slot is free or ctx is done.
func (s *Semaphore) Acquire(ctx context.Context) error {
	select {
	case s.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TryAcquire grabs the slot without blocking; false means held.
func (s *Semaphore) TryAcquire() bool {
	select {
	case s.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

// Release frees the slot.
func (s *Semaphore) Release() { <-s.ch }

// Job is one `docker compose` invocation. Project/Dir/ConfigFiles come from the
// app's compose labels; they are passed as discrete argv elements (no shell), so
// they cannot inject commands.
type Job struct {
	Project     string
	Dir         string
	ConfigFiles []string
	EnvFile     string   // optional 0600 --env-file rendered from the env store
	Action      []string // e.g. ["up","-d","--force-recreate"]
	Service     string   // optional; appended after a "--" terminator
	// Args follow the service (`run … -- <svc> <args…>`): a one-off's command, handed to the container
	// as-is. Ignored without Service, since nothing would separate them from compose's own flags.
	Args []string
}

// defaultWritePlaneFloor is the §0 write-plane resource gate, against RAM + swap. It is 900 MiB, NOT
// 1 GiB: a VPS sold as "1 GB" reports MemTotal a little under 1 GiB (~970–1015 MiB) after the kernel's
// reservation, and the old 1-GiB floor tripped on essentially every genuine 1 GB box. 900 MiB sits
// comfortably below that, and swap counts on top — so a 1 GB box (with or without swap) clears it,
// while a truly tiny (≤ 512 MiB, no swap) box is still gated unless the operator overrides.
const defaultWritePlaneFloor = 900 << 20 // 900 MiB

// WritePlaneGate decides whether the write plane is armed from the host's addressable memory
// (RAM + swap). memTotal==0 means unknown (non-Linux dev) → armed, with a caveat note. floorBytes
// overrides the default floor when non-zero (operator's `docker.write_plane_min_mb`), so an operator
// who accepts the risk can run on a smaller box. Counting swap is what lets a 1 GB + swap VPS deploy.
func WritePlaneGate(memTotal, swapTotal, floorBytes uint64) (bool, string) {
	if memTotal == 0 {
		return true, "host RAM unknown; write plane armed (ensure enough RAM/swap on the real host)"
	}
	floor := floorBytes
	if floor == 0 {
		floor = defaultWritePlaneFloor
	}
	if memTotal+swapTotal < floor {
		return false, fmt.Sprintf("this server has less than %d MiB of RAM and swap together, so deploys and builds are disabled. Add swap, or lower docker.write_plane_min_mb if you accept the risk; image builds still need real headroom.", floor>>20)
	}
	return true, ""
}

// Runner executes Jobs under the gate + semaphore.
type Runner struct {
	sem          *Semaphore
	writeAllowed bool
	writeReason  string
	binary       string // "docker"; overridable in tests

	keepFlagOnce sync.Once // memoizes the build-cache keep-size flag name (see keepStorageFlag)
	keepFlag     string

	guard atomic.Pointer[StartGuard] // consulted before every call that creates or starts a container
}

// StartRequest is a docker call that is about to create or start containers. Exactly one form is set: Job
// for a compose job (startsContainers(Job.Action)), or IDs with Verb "start" / "restart" for a start or
// restart by container id.
type StartRequest struct {
	Job  *Job
	IDs  []string
	Verb string
}

// StartGuard decides whether a StartRequest may run. The runner calls it after it holds the
// one-docker-child slot and before it execs, so nothing can start a container in between. It runs with the
// slot HELD: it may only use *Held runner methods or the read plane (the semaphore is not reentrant; any
// other runner call deadlocks). A non-nil error refuses the call: nothing executes and the caller gets the
// error as is.
type StartGuard func(ctx context.Context, req StartRequest) error

// SetStartGuard installs g (nil removes it). Safe to call while the runner is in use.
func (r *Runner) SetStartGuard(g StartGuard) {
	if g == nil {
		r.guard.Store(nil)
		return
	}
	r.guard.Store(&g)
}

// checkStart asks the guard, if one is installed, about req. The caller holds the slot.
func (r *Runner) checkStart(ctx context.Context, req StartRequest) error {
	g := r.guard.Load()
	if g == nil {
		return nil
	}
	return (*g)(ctx, req)
}

// nonStartActions are the compose subcommands that never create or start a container.
var nonStartActions = map[string]bool{
	"build": true, "config": true, "down": true, "events": true, "images": true, "kill": true, "logs": true,
	"ls": true, "pause": true, "port": true, "ps": true, "pull": true, "push": true, "rm": true, "stop": true,
	"top": true, "unpause": true, "version": true,
}

// startsContainers reports whether a compose job with this action may create or start a container.
// Intentional: anything not known to start nothing counts as a start (an unknown subcommand, a global flag
// written ahead of the subcommand), so a new action can't slip past the guard.
func startsContainers(action []string) bool {
	return len(action) == 0 || !nonStartActions[action[0]]
}

// checkJob asks the guard about job when its action may start containers.
func (r *Runner) checkJob(ctx context.Context, job Job) error {
	if !startsContainers(job.Action) {
		return nil
	}
	j := job
	j.ConfigFiles = append([]string(nil), job.ConfigFiles...)
	j.Action = append([]string(nil), job.Action...)
	return r.checkStart(ctx, StartRequest{Job: &j})
}

// NewRunner builds a Runner. writeAllowed/writeReason come from the §0 gate.
func NewRunner(sem *Semaphore, writeAllowed bool, writeReason string) *Runner {
	return &Runner{sem: sem, writeAllowed: writeAllowed, writeReason: writeReason, binary: "docker"}
}

// Semaphore returns the one-docker-child semaphore the runner guards, for a caller that holds it
// across several *Held calls.
func (r *Runner) Semaphore() *Semaphore { return r.sem }

// WriteAllowed reports whether the write plane is armed, and why not if not.
func (r *Runner) WriteAllowed() (bool, string) { return r.writeAllowed, r.writeReason }

// argv builds the static argument vector. No element is ever a shell string.
func (j Job) argv() []string {
	argv := []string{"compose", "-p", j.Project}
	if j.Dir != "" {
		argv = append(argv, "--project-directory", j.Dir)
	}
	for _, f := range j.ConfigFiles {
		argv = append(argv, "-f", f)
	}
	if j.EnvFile != "" {
		argv = append(argv, "--env-file", j.EnvFile) // global flag, before the subcommand action
	}
	argv = append(argv, j.Action...)
	if j.Service != "" {
		argv = append(argv, "--", j.Service) // -- terminator before the service
		argv = append(argv, j.Args...)
	}
	return argv
}

// Run executes the job, invoking onLine for each (truncated) output line. It
// acquires the semaphore (blocking on ctx), and on ctx cancellation kills the
// whole process group and reaps it. Returns the command error (incl. non-zero
// exit) or a gate/semaphore error.
func (r *Runner) Run(ctx context.Context, job Job, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.runHeld(ctx, job, onLine)
}

// RunHeld is Run for a caller that ALREADY HOLDS the one-docker-child semaphore
// (the self-healing supervisor, which acquires it non-blocking via its safety gate
// so it never queues a docker child). It must not be called without holding the
// semaphore.
func (r *Runner) RunHeld(ctx context.Context, job Job, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	return r.runHeld(ctx, job, onLine)
}

// RunInternal runs a Mooring-OWNED infrastructure job (bringing up the embedded
// read-only socket-proxy) REGARDLESS of the §0 write-plane resource gate — the read
// plane must come up even on a sub-1 GB box. It is NOT for app workloads: the caller
// passes a fixed, embedded, Mooring-authored compose (never operator input), so it
// bypasses the RAM gate while keeping the static-argv discipline, the
// one-docker-child semaphore, and process-group reaping. It acquires the semaphore
// (blocking on ctx) like Run.
func (r *Runner) RunInternal(ctx context.Context, job Job, onLine func(string)) error {
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.runHeld(ctx, job, onLine)
}

func (r *Runner) runHeld(ctx context.Context, job Job, onLine func(string)) error {
	if err := r.checkJob(ctx, job); err != nil {
		return err
	}
	return r.runArgv(ctx, job.Dir, job.argv(), onLine)
}

// PruneBuildCache reclaims BuildKit build cache, keeping at most `keep` of the
// most-recently-used cache (LRU eviction): `docker builder prune -a -f --keep-storage
// <keep>`. It runs under the §0 write gate + the one-docker-child semaphore, exactly like
// a deploy. `keep` is a validated size (e.g. "5GB") passed as a discrete argv element (no
// shell). Best-effort by design — callers log the outcome and never fail a deploy on error.
func (r *Runner) PruneBuildCache(ctx context.Context, keep string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.pruneBuildCacheHeld(ctx, keep, onLine)
}

// PruneBuildCacheHeld is PruneBuildCache for a caller that ALREADY HOLDS the one-docker-child
// semaphore (the disk-pressure auto-GC, which holds the slot across the image + cache prune —
// calling the non-Held PruneBuildCache there would self-deadlock re-acquiring the one slot).
func (r *Runner) PruneBuildCacheHeld(ctx context.Context, keep string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	return r.pruneBuildCacheHeld(ctx, keep, onLine)
}

func (r *Runner) pruneBuildCacheHeld(ctx context.Context, keep string, onLine func(string)) error {
	return r.runArgv(ctx, "", []string{"builder", "prune", "-a", "-f", r.keepStorageFlag(ctx), keep}, onLine)
}

// ReconcileHelperImage is the tiny throwaway image (busybox has stat + chown) used to read and fix a
// data volume's ownership: the same pinned image as the backup helper (config's default
// backups.helper_image). The digest is busybox 1.36's multi-arch index (linux/amd64, linux/arm64/v8),
// so a registry or tag change can't swap what runs next to an app's data.
const ReconcileHelperImage = "busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"

// ReconcileVolumeOwner ensures a named docker volume's root is owned by uid (recursively), but only
// when it currently differs — STAT-FIRST, so an already-correct volume costs one cheap helper-container
// run and no tree walk. It exists to heal the UID-drift class: a build image's user UID could shift
// when a package was added, and since Docker copies ownership onto a volume only while it is empty, a
// shifted UID left the app unable to write its own data. Running just before `up`, this restores the
// volume to the image's (now pinned) UID. Runs throwaway helper containers with STATIC argv (never a
// shell) under the §0 write gate + one-docker-child semaphore, like a deploy. `volName` is a
// compose-derived name and `uid` a fixed number — both are discrete argv elements. Returns whether it
// chowned. Best-effort by contract: the caller logs failures and never fails a deploy on them.
func (r *Runner) ReconcileVolumeOwner(ctx context.Context, volName string, uid int, onLine func(string)) (prevUID int, changed bool, err error) {
	if !r.writeAllowed {
		return 0, false, ErrWritePlaneDisabled
	}
	if uid <= 0 || !validVolumeName(volName) {
		return 0, false, fmt.Errorf("reconcile: invalid volume %q or uid %d", volName, uid)
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return 0, false, err
	}
	defer r.sem.Release()

	// Read the current owner UID of the volume root (read-only mount; --network none — no network is
	// needed to stat/chown, only the volume is exposed, so the blast radius is that one volume).
	var out bytes.Buffer
	statArgv := []string{"run", "--rm", "--network", "none", "-v", volName + ":/v:ro", ReconcileHelperImage, "stat", "-c", "%u", "/v"}
	if err := r.runStreamHeld(ctx, statArgv, &out, func(string) {}); err != nil {
		return 0, false, err
	}
	cur, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil {
		return 0, false, fmt.Errorf("reconcile: could not read owner of volume %q: %v", volName, err)
	}
	if cur == uid {
		return cur, false, nil // already correct — the common case, no tree walk
	}
	chownArgv := []string{"run", "--rm", "--network", "none", "-v", volName + ":/v", ReconcileHelperImage, "chown", "-R", fmt.Sprintf("%d:%d", uid, uid), "/v"}
	if err := r.runStreamHeld(ctx, chownArgv, io.Discard, onLine); err != nil {
		return cur, false, err // chown failed — ownership is unchanged (still cur)
	}
	return cur, true, nil // returns the PRIOR owner so the caller can roll back if the deploy then fails
}

// validVolumeName bounds a docker volume name to the safe character set docker itself allows
// ([a-zA-Z0-9][a-zA-Z0-9_.-]*), so a compose-derived name can never smuggle an argv/option, and can't be
// read as a path: docker CLI 29 binds a `-v` source that starts with "." (".", "..", ".x") relative to the
// working directory.
func validVolumeName(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	if c := s[0]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// RunStream execs `docker <argv...>` and streams its RAW stdout bytes to `stdout` (an
// io.Writer — e.g. the tar→gzip→encrypt backup pipeline), while stderr is line-truncated to
// onErrLine for logging. Unlike Run, stdout is NOT line-buffered or merged with stderr, so a
// binary dump/tar stream passes through byte-for-byte. Static argv only (Mooring-authored,
// never operator input); it runs under the §0 write gate + the one-docker-child semaphore and
// reaps the process group on ctx cancel. Used for backup SIDECARS (`docker run --rm … pg_dump`
// / `… tar`) — a fresh one-shot container, never an exec into a running one.
func (r *Runner) RunStream(ctx context.Context, argv []string, stdout io.Writer, onErrLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.runStreamHeld(ctx, argv, stdout, onErrLine)
}

// RunStreamHeld is RunStream for a caller that ALREADY HOLDS the one-docker-child semaphore
// (the backup scheduler, which TryAcquires so it never queues a docker child). It must not be
// called without holding the semaphore.
func (r *Runner) RunStreamHeld(ctx context.Context, argv []string, stdout io.Writer, onErrLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	return r.runStreamHeld(ctx, argv, stdout, onErrLine)
}

func (r *Runner) runStreamHeld(ctx context.Context, argv []string, stdout io.Writer, onErrLine func(string)) error {
	if err := rawArgvRefusal(argv); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, r.binary, argv...) // #nosec G204 -- r.binary is "docker" (tests swap in a fake); argv is Mooring-built, no shell, and rawArgvRefusal above admits only the raw commands Mooring runs
	cmd.Env = minimalEnv()
	setPgid(cmd)                                        // own process group (unix)
	cmd.Cancel = func() error { return killGroup(cmd) } // kill the group on ctx cancel
	cmd.WaitDelay = 5 * time.Second

	cmd.Stdout = stdout // raw bytes straight to the sink (no truncation, no line-buffering)
	pr, pw := io.Pipe()
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close() // an io.PipeWriter's Close always returns nil
		return err
	}
	// Drain stderr line-by-line with truncation, off the command goroutine.
	done := make(chan struct{})
	go func() {
		defer close(done)
		reader := bufio.NewReaderSize(pr, maxLineBytes)
		for {
			line, err := readLineTruncated(reader)
			if line != "" && onErrLine != nil {
				onErrLine(line)
			}
			if err != nil {
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	_ = pw.Close() // unblock the stderr reader (an io.PipeWriter's Close always returns nil)
	<-done
	return waitErr
}

// rawRunValueFlags and rawRunBoolFlags are the only `docker run|create` flags a raw call may use: the ones
// Mooring's sidecars (backups, restores, volume-owner fixes) write.
var (
	rawRunValueFlags = map[string]bool{"--network": true, "--env-file": true, "--name": true, "-v": true, "--volume": true, "-e": true, "--env": true,
		"-u": true, "--user": true, "-w": true, "--workdir": true, "--entrypoint": true, "-l": true, "--label": true, "--cap-drop": true, "--security-opt": true}
	rawRunBoolFlags = map[string]bool{"--rm": true, "-i": true, "--interactive": true, "-t": true, "--tty": true, "-d": true, "--detach": true,
		"--init": true, "--read-only": true}
)

// rawCommands are the only commands the raw-argv methods may run: the ones Mooring runs raw. `run` is the
// sidecars' (backups, restores, volume-owner fixes: ReconcileVolumeOwner, internal/appbackup); the rest are
// read-only queries (CaptureTry by internal/imageupdate and the plane check, RunStream* by the deploy's image
// and container reads and the backup volume listing, ReapOneOffHeld's ps).
var rawCommands = [][]string{
	{"run"}, {"info"}, {"ps"}, {"image", "inspect"}, {"container", "inspect"}, {"volume", "ls"},
	{"buildx", "imagetools", "inspect"},
}

// rawArgvRefusal keeps the raw-argv methods (RunStream*, CaptureTry, ReconcileVolumeOwner, ReapOneOffHeld)
// from starting a container past the start guard. Only rawCommands are allowed, with nothing before the
// command (a global flag such as --context or -H ahead of it would skip every check below); starts and
// restarts by id have their own guarded methods and compose calls are Jobs. A raw `run` may mount only named
// volumes — never a host path (a bind source is resolved again at every start), --mount or --volumes-from —
// and use only the flags the sidecars write. Everything after the image is the container's command and is not
// read.
func rawArgvRefusal(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	refuse := func(why string) error {
		return fmt.Errorf("dockerexec: refused raw docker %s: %s", strconv.Quote(cut(argv[0], 40)), why)
	}
	if strings.HasPrefix(argv[0], "-") {
		return refuse("nothing may come before the command")
	}
	known := false
	for _, c := range rawCommands {
		if len(argv) >= len(c) && slices.Equal(argv[:len(c)], c) {
			known = true
			break
		}
	}
	switch {
	case !known:
		return refuse("not a command Mooring runs raw (starts by id go through StartContainers or RestartContainers, compose through Run with a Job)")
	case argv[0] != "run":
		return nil
	}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			// The end of the flags: the image follows (and can't be read as a flag), then its command.
			if i+1 >= len(argv) {
				return refuse("no image")
			}
			return nil
		}
		if !strings.HasPrefix(a, "-") {
			return nil // the image: what follows is the container's command
		}
		name, val, inline := strings.Cut(a, "=")
		if !inline && strings.HasPrefix(a, "-v") && len(a) > 2 {
			name, val, inline = "-v", a[2:], true
		}
		switch {
		case rawRunBoolFlags[name] && !inline:
			continue
		case !rawRunValueFlags[name]:
			return refuse("flag " + strconv.Quote(cut(a, 80)) + " is not allowed")
		}
		if !inline {
			if i+1 >= len(argv) {
				return refuse("flag " + name + " has no value")
			}
			i++
			val = argv[i]
		}
		if name == "-v" || name == "--volume" {
			src, _, ok := strings.Cut(val, ":")
			if !ok || !validVolumeName(src) {
				return refuse("only a named volume may be mounted, not " + strconv.Quote(cut(val, 120)))
			}
		}
	}
	return refuse("no image")
}

// CaptureTry runs `docker <argv...>` and returns its captured stdout, WITHOUT ever queuing: if the
// one-docker-child slot is held it returns ErrBusy immediately (skip-don't-queue, like the
// cron/backup/GC paths) so a slow child — e.g. a registry round-trip — can never stall a deploy that
// is waiting on the slot. stderr is discarded (metadata reads don't need it). Static argv only
// (Mooring-authored, never operator input); runs under the §0 write gate and reaps the process group
// on ctx cancel. The caller MUST bound ctx with a timeout. Used by the image-update checker to read
// the local + registry image digests (`docker image inspect` / `docker buildx imagetools inspect`).
func (r *Runner) CaptureTry(ctx context.Context, argv []string) (string, error) {
	if !r.writeAllowed {
		return "", ErrWritePlaneDisabled
	}
	if !r.sem.TryAcquire() {
		return "", ErrBusy
	}
	defer r.sem.Release()
	var out bytes.Buffer
	err := r.runStreamHeld(ctx, argv, &out, nil)
	return out.String(), err
}

// RunStreamStdin execs `docker <argv...>` feeding `stdin` to the child's STDIN (e.g. a
// decrypted+gunzipped tar stream piped into a `docker run -i … tar -x` restore sidecar),
// while stdout+stderr are line-truncated to onLine. Static argv only (Mooring-authored); runs
// under the §0 write gate + the one-docker-child semaphore and reaps the process group on ctx
// cancel. The counterpart of RunStream for the RESTORE direction.
func (r *Runner) RunStreamStdin(ctx context.Context, argv []string, stdin io.Reader, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.runStreamStdinHeld(ctx, argv, stdin, onLine)
}

// RunStreamStdinHeld is RunStreamStdin for a caller that ALREADY HOLDS the semaphore.
func (r *Runner) RunStreamStdinHeld(ctx context.Context, argv []string, stdin io.Reader, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	return r.runStreamStdinHeld(ctx, argv, stdin, onLine)
}

func (r *Runner) runStreamStdinHeld(ctx context.Context, argv []string, stdin io.Reader, onLine func(string)) error {
	if err := rawArgvRefusal(argv); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, r.binary, argv...) // #nosec G204 -- r.binary is "docker" (tests swap in a fake); argv is Mooring-built, no shell, and rawArgvRefusal above admits only the raw commands Mooring runs
	cmd.Env = minimalEnv()
	setPgid(cmd)
	cmd.Cancel = func() error { return killGroup(cmd) }
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = stdin

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		_ = pw.Close() // an io.PipeWriter's Close always returns nil
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		reader := bufio.NewReaderSize(pr, maxLineBytes)
		for {
			line, err := readLineTruncated(reader)
			if line != "" && onLine != nil {
				onLine(line)
			}
			if err != nil {
				return
			}
		}
	}()
	waitErr := cmd.Wait()
	_ = pw.Close() // unblock the reader (an io.PipeWriter's Close always returns nil)
	<-done
	return waitErr
}

// PruneImages reclaims DANGLING (untagged, unreferenced) images — the superseded builds that
// pile up as apps redeploy and are the usual disk hog. `docker image prune -f` NEVER removes
// an image referenced by a container (running OR stopped) or a tagged image, so it frees only
// genuine garbage; and since a Mooring rollback rebuilds its image, this can't break rollback.
// Runs under the §0 write gate + the one-docker-child semaphore. Output (incl. "Total
// reclaimed space") streams to onLine.
func (r *Runner) PruneImages(ctx context.Context, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.runArgv(ctx, "", []string{"image", "prune", "-f"}, onLine)
}

// PruneImagesHeld is PruneImages for a caller that ALREADY HOLDS the one-docker-child
// semaphore (the disk-pressure auto-GC, which TryAcquires so it never queues a docker child).
func (r *Runner) PruneImagesHeld(ctx context.Context, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	return r.runArgv(ctx, "", []string{"image", "prune", "-f"}, onLine)
}

// ReapOneOffHeld force-removes any orphaned ONE-SHOT (`compose run`) containers of a project —
// the leftovers a KILLED `run --rm` CLI (timeout/shutdown) couldn't remove itself. Best-effort:
// all errors are ignored. The CALLER must hold the one-docker-child semaphore (the cron
// scheduler, which runs one task at a time, so no live one-shot is being reaped).
func (r *Runner) ReapOneOffHeld(ctx context.Context, project string) {
	if !r.writeAllowed || project == "" {
		return
	}
	var out strings.Builder
	_ = r.runStreamHeld(ctx, []string{"ps", "-aq", "--no-trunc",
		"--filter", "label=com.docker.compose.project=" + project,
		"--filter", "label=com.docker.compose.oneoff=True"}, &out, nil)
	var ids []string
	for _, line := range strings.Split(out.String(), "\n") {
		if id := strings.TrimSpace(line); containerIDRe.MatchString(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	_ = r.runArgv(ctx, "", append([]string{"rm", "-f", "--"}, ids...), nil)
}

var (
	imageIDRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageRefRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,127}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?$`)
)

// validImageRef reports whether ref is a local repository name (compose's <project>-<service>) with an
// optional tag: no option, registry host or digest, and not "sha256:<hex>", which docker reads as an image id.
func validImageRef(ref string) bool {
	return imageRefRe.MatchString(ref) && !strings.HasPrefix(ref, "sha256:")
}

// tagArgv is `docker tag -- <id> <ref>`: id a full sha256 image id, ref a validImageRef.
func tagArgv(id, ref string) ([]string, error) {
	if !imageIDRe.MatchString(id) || !validImageRef(ref) {
		return nil, fmt.Errorf("tag: invalid image id %q or reference %q", id, ref)
	}
	return []string{"tag", "--", id, ref}, nil
}

// untagArgv is `docker rmi -- <ref>` for a reference with an explicit tag other than latest, so it can only
// ever drop a tag Mooring added, never a service's own image name or an image by id.
func untagArgv(ref string) ([]string, error) {
	_, tag, ok := strings.Cut(ref, ":")
	if !validImageRef(ref) || !ok || tag == "latest" {
		return nil, fmt.Errorf("untag: invalid reference %q", ref)
	}
	return []string{"rmi", "--", ref}, nil
}

// TagImage points the local reference ref at image id (`docker tag -- <id> <ref>`) under the §0 gate and
// the one-docker-child semaphore.
func (r *Runner) TagImage(ctx context.Context, id, ref string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.TagImageHeld(ctx, id, ref, onLine)
}

// TagImageHeld is TagImage for a caller that ALREADY HOLDS the one-docker-child semaphore.
func (r *Runner) TagImageHeld(ctx context.Context, id, ref string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	argv, err := tagArgv(id, ref)
	if err != nil {
		return err
	}
	return r.runArgv(ctx, "", argv, onLine)
}

// UntagImage removes the reference ref (`docker rmi -- <ref>`), which must carry an explicit tag other
// than latest. Docker deletes the image too when that was its last reference and no container uses it,
// and refuses (an error) while a container still does. Under the §0 gate and the semaphore.
func (r *Runner) UntagImage(ctx context.Context, ref string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	argv, err := untagArgv(ref)
	if err != nil {
		return err
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.runArgv(ctx, "", argv, onLine)
}

// RemoveContainers force-removes containers by id (`docker rm -f -- <id>...`) — write-plane, §0
// resource-gated, acquiring the one-docker-child semaphore. It does NO scoping of its own: the
// CALLER must pass only ids it has already verified belong to the intended project (the web-layer
// conflict reconcile resolves each id's compose project/service label over the READ plane first,
// so a foreign or system container is never passed here). Returns the rm exit error (if any).
func (r *Runner) RemoveContainers(ctx context.Context, ids []string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := validContainerIDs(ids); err != nil || len(ids) == 0 {
		return err
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.RemoveContainersHeld(ctx, ids, onLine)
}

// RemoveContainersHeld is RemoveContainers for a caller that ALREADY HOLDS the one-docker-child
// semaphore (e.g. the self-heal remediation path, which runs its `up` via RunHeld). It must not
// be called without holding the semaphore. Same no-scoping contract as RemoveContainers. Only hex container
// ids are accepted.
func (r *Runner) RemoveContainersHeld(ctx context.Context, ids []string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := validContainerIDs(ids); err != nil || len(ids) == 0 {
		return err
	}
	return r.runArgv(ctx, "", append([]string{"rm", "-f", "--"}, ids...), onLine)
}

// RestartContainersHeld restarts specific containers by id (`docker restart <id>...`) for a caller that
// ALREADY HOLDS the one-docker-child semaphore (the self-heal supervisor, restarting only the
// unhealthy/down replicas of a SCALED service instead of bouncing every copy via `compose restart`).
// docker restart starts a stopped/exited container and cycles a running one, honoring its stop grace.
// Same no-scoping contract as RemoveContainersHeld: the CALLER passes only ids it has verified belong
// to the intended app+service.
func (r *Runner) RestartContainersHeld(ctx context.Context, ids []string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	return r.startByIDHeld(ctx, "restart", ids, onLine)
}

// startByIDHeld is `docker start|restart -- <id>...` after the start guard allowed it. Only hex container ids
// are passed, guard or no guard. The caller holds the slot.
func (r *Runner) startByIDHeld(ctx context.Context, verb string, ids []string, onLine func(string)) error {
	if len(ids) == 0 {
		return nil
	}
	if err := validContainerIDs(ids); err != nil {
		return err
	}
	if err := r.checkStart(ctx, StartRequest{IDs: append([]string(nil), ids...), Verb: verb}); err != nil {
		return err
	}
	return r.runArgv(ctx, "", append([]string{verb, "--"}, ids...), onLine)
}

// containerIDRe is a container id, short or full: the only thing StopContainers passes to `docker stop`.
var containerIDRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// StopContainers stops containers by id (`docker stop -- <id>...`, each with its own stop grace) under the
// §0 gate and the one-docker-child semaphore. Only hex container ids are accepted. Same no-scoping contract as
// RemoveContainers: the CALLER passes only ids it verified belong to the intended app.
func (r *Runner) StopContainers(ctx context.Context, ids []string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := validContainerIDs(ids); err != nil || len(ids) == 0 {
		return err
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.StopContainersHeld(ctx, ids, onLine)
}

// StopContainersHeld is StopContainers for a caller that ALREADY HOLDS the one-docker-child semaphore.
func (r *Runner) StopContainersHeld(ctx context.Context, ids []string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if err := validContainerIDs(ids); err != nil || len(ids) == 0 {
		return err
	}
	return r.runArgv(ctx, "", append([]string{"stop", "--"}, ids...), onLine)
}

func validContainerIDs(ids []string) error {
	for _, id := range ids {
		if !containerIDRe.MatchString(id) {
			return fmt.Errorf("dockerexec: %q is not a container id", cut(id, 80))
		}
	}
	return nil
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// StartContainersHeld starts specific containers by id (`docker start <id>...`) for a caller that
// ALREADY HOLDS the one-docker-child semaphore (a paced rollout starting one copy at a time).
// Same no-scoping contract as RestartContainersHeld: the caller verifies the ids.
func (r *Runner) StartContainersHeld(ctx context.Context, ids []string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	return r.startByIDHeld(ctx, "start", ids, onLine)
}

// RestartContainers restarts specific containers by id under the §0 gate + the one-docker-child
// semaphore — for the operator's per-copy "Restart this copy" (a targeted `docker restart` instead of
// `compose restart <service>`, which cycles every copy). Same no-scoping contract as RemoveContainers.
func (r *Runner) RestartContainers(ctx context.Context, ids []string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if len(ids) == 0 {
		return nil
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.startByIDHeld(ctx, "restart", ids, onLine)
}

// StartContainers starts specific stopped containers by id under the §0 gate + the one-docker-child
// semaphore — for the operator's per-copy "Start this copy" (a targeted `docker start` instead of
// `compose start <service>`, which starts every copy). Same no-scoping contract as RemoveContainers.
func (r *Runner) StartContainers(ctx context.Context, ids []string, onLine func(string)) error {
	if !r.writeAllowed {
		return ErrWritePlaneDisabled
	}
	if len(ids) == 0 {
		return nil
	}
	if err := r.sem.Acquire(ctx); err != nil {
		return err
	}
	defer r.sem.Release()
	return r.startByIDHeld(ctx, "start", ids, onLine)
}

// keepStorageFlag returns the correct "keep this much cache" flag for `docker builder
// prune` on this host. Newer BuildKit renamed --keep-storage → --reserved-space (the old
// name prints a deprecation warning and will be removed); older Docker only knows
// --keep-storage. Probed once from `--help` — a daemon-less, instant CLI call — and cached.
func (r *Runner) keepStorageFlag(ctx context.Context) string {
	r.keepFlagOnce.Do(func() {
		r.keepFlag = "--keep-storage" // older Docker default
		// #nosec G204 -- r.binary is "docker" (tests swap in a fake); the args are literals
		out, err := exec.CommandContext(ctx, r.binary, "builder", "prune", "--help").CombinedOutput()
		if err == nil && strings.Contains(string(out), "--reserved-space") {
			r.keepFlag = "--reserved-space"
		}
	})
	return r.keepFlag
}

// runArgv execs `docker <argv...>` in dir, streaming truncated output to onLine, with a
// dedicated process group reaped on ctx cancel. Shared by compose jobs and maintenance
// commands (build-cache prune). The argv is always static (no shell), keeping the
// no-command-injection discipline.
func (r *Runner) runArgv(ctx context.Context, dir string, argv []string, onLine func(string)) error {
	cmd := exec.CommandContext(ctx, r.binary, argv...) // #nosec G204 -- r.binary is "docker" (tests swap in a fake); argv is built in this package (a Job's argv, -- before the service, or a fixed verb with container ids); no shell
	cmd.Dir = dir
	cmd.Env = minimalEnv()
	setPgid(cmd)                                        // own process group (unix)
	cmd.Cancel = func() error { return killGroup(cmd) } // kill the group on ctx cancel
	cmd.WaitDelay = 5 * time.Second

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close() // an io.PipeWriter's Close always returns nil
		return err
	}
	// Drain output line-by-line with truncation, off the command goroutine.
	done := make(chan struct{})
	go func() {
		defer close(done)
		reader := bufio.NewReaderSize(pr, maxLineBytes)
		for {
			line, err := readLineTruncated(reader)
			if line != "" && onLine != nil {
				onLine(line)
			}
			if err != nil {
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	_ = pw.Close() // unblock the reader (an io.PipeWriter's Close always returns nil)
	<-done
	return waitErr
}

// readLineTruncated reads one line, discarding the remainder of any line longer
// than the reader's buffer so a hostile/huge log line can't be buffered whole.
func readLineTruncated(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		chunk, isPrefix, err := r.ReadLine()
		sb.Write(chunk)
		if sb.Len() > maxLineBytes {
			// keep only the cap; drain the rest of this physical line
			truncated := sb.String()[:maxLineBytes] + "…"
			for isPrefix && err == nil {
				_, isPrefix, err = r.ReadLine()
			}
			return truncated, err
		}
		if !isPrefix || err != nil {
			return sb.String(), err
		}
	}
}

// minimalEnv passes only what `docker compose` needs, never Mooring's full env
// (which could leak GOMEMLIMIT et al. or, later, secrets) to the child.
func minimalEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	// Disable BuildKit's default provenance/SBOM attestations. Without this, even a
	// FULLY-CACHED `compose up --build` re-exports the image wrapped in a fresh
	// attestation manifest (it embeds a build timestamp), which changes the image's
	// manifest-list digest every deploy — so Compose sees "the image changed" and
	// RECREATES the container of a service that didn't change at all (only its build
	// dir is cache-keyed, so the layers are CACHED, but the attestation churns the
	// digest). Turning attestations off makes a cached build reproduce the identical
	// digest, so unchanged build-services stay running across deploys. Provenance for a
	// locally-built app image (that never leaves the host) adds no supply-chain value
	// here; upstream-image integrity is handled by digest-pinning instead.
	env = append(env, "BUILDX_NO_DEFAULT_ATTESTATIONS=1")
	// Pin the compose settings compose would otherwise pick up from an env file. Compose fills any
	// setting the process environment doesn't define from the --env-file — a copy of the app's .env
	// when its Environment page is empty, a file from the app's repository — and copies every COMPOSE_
	// key of that file into its own process environment before it reads its settings from there
	// (Compose v5.6 setEnvWithDotEnv). Defined here (even empty), the process value wins, so an app
	// can't: enable the scheduled profile on every `up` (COMPOSE_PROFILES), rename containers and images
	// to the v1 "_" scheme (COMPOSE_COMPATIBILITY), make `--remove-orphans` a hard error
	// (COMPOSE_IGNORE_ORPHANS), force a foreign build platform (DOCKER_DEFAULT_PLATFORM), make every
	// compose call fail (COMPOSE_PARALLEL_LIMIT=abc) or run one container at a time (=1), remove the
	// project's containers of services no longer in the file on `up` and `down` (COMPOSE_REMOVE_ORPHANS),
	// put terminal escapes in the deploy log (COMPOSE_ANSI=always), or turn on `up`'s interactive menu
	// (COMPOSE_MENU). Each is pinned to compose's own default: -1 is "no limit", the --ansi default is
	// auto, and the menu is off without a terminal. The rest are read only on paths Mooring never takes
	// and pinned to their defaults all the same (an empty value is the default for those readers): the
	// relay image of `provider:` services, git and OCI remote compose files, `watch`'s tar sync, and the
	// Windows path conversion (a no-op off Windows). COMPOSE_FILE / COMPOSE_PROJECT_NAME /
	// COMPOSE_PATH_SEPARATOR need no pin: Mooring always passes -f and -p, which take precedence.
	// COMPOSE_STATUS_STDOUT, COMPOSE_PROGRESS and COMPOSE_ENV_FILES are read before the env file is, and
	// COMPOSE_DISABLE_ENV_FILE only without --env-file, which every compose call for an app passes.
	env = append(env,
		"COMPOSE_PROFILES=",
		"COMPOSE_COMPATIBILITY=false",
		"COMPOSE_IGNORE_ORPHANS=false",
		"DOCKER_DEFAULT_PLATFORM=",
		"COMPOSE_PARALLEL_LIMIT=-1",
		"COMPOSE_REMOVE_ORPHANS=false",
		"COMPOSE_ANSI=auto",
		"COMPOSE_MENU=false",
		"COMPOSE_RELAY_IMAGE=",
		"COMPOSE_EXPERIMENTAL=",
		"COMPOSE_EXPERIMENTAL_GIT_REMOTE=",
		"COMPOSE_EXPERIMENTAL_OCI_REMOTE=",
		"COMPOSE_EXPERIMENTAL_WATCH_TAR=true",
		"COMPOSE_CONVERT_WINDOWS_PATHS=false",
	)
	return env
}
