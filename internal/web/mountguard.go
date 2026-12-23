package web

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/docker"
	"github.com/daboss2003/mooring/internal/dockerexec"
)

// Bind sources inside one another, across releases.
//
// Docker resolves a bind source on the host every time it starts a container, and follows a symlink in
// it. A running container that can write a directory can rename a subdirectory of it away and put a
// symlink to / in its place; a container started next with that subdirectory as a bind source then gets
// the host's /. The compose validator refuses nested bind sources within one compose file, but the
// containers of the release being replaced still run while the next one deploys, and Docker re-resolves
// the sources of an existing container on every start or restart.
//
// Two defences, both judging only bind sources under the app's run dir:
//   - StartGuard runs inside the runner, with the docker slot held, before every call that creates or
//     starts a container of an app: it refuses the call while a live container of the app can write a
//     directory that contains a bind source the call mounts (or the reverse), and when a component of such
//     a source is a symlink.
//   - stopMountConflicts runs at the start of a deploy, before it writes into the run dir: it stops the
//     app's live containers that conflict that way with the new release. A deploy that fails before it
//     starts the new release's own services (a failed release job included) starts them again, and removes
//     those that can't start next to what runs by then (a dependency the release job started); once it has
//     started them, whatever its outcome, it removes those compose did not replace.
//
// A live container is one whose processes may run: running, restarting or paused, and also stopped (exited
// or created) with a restart policy other than "no", since Docker starts such a container again by itself
// (`always` at the daemon's next start, `on-failure` after the nonzero exit a stop gives), past this check.

// StartRefusal is every refusal of the start guard (StartGuard). Error() is the message for the user.
// Unavailable: the app's containers could not be read (no read plane, an inspect that failed), as opposed
// to a conflict or a link that the app itself has to resolve. Callers tell them apart with errors.As.
type StartRefusal struct {
	Msg         string
	Unavailable bool
}

func (e *StartRefusal) Error() string { return e.Msg }

// refuseStart is a StartRefusal the app has to resolve.
func refuseStart(format string, a ...any) error { return &StartRefusal{Msg: fmt.Sprintf(format, a...)} }

// containersUnreadable is a failure to read the app's containers from the read plane (none, a list or an
// inspect that failed): the guard's refusal is then Unavailable.
type containersUnreadable struct{ err error }

func (e containersUnreadable) Error() string { return e.err.Error() }
func (e containersUnreadable) Unwrap() error { return e.err }

// containersRefusal refuses a start because the app's containers can't be checked (err from appContainers).
func containersRefusal(err error) error {
	var cu containersUnreadable
	return &StartRefusal{Unavailable: errors.As(err, &cu),
		Msg: fmt.Sprintf("not started: this app's containers can't be checked (%v); Mooring starts no container of an app while it can't see what the others mount", err)}
}

// startGuardTimeout bounds the read-plane calls of one guard decision (the docker slot is held meanwhile).
const startGuardTimeout = 30 * time.Second

// mountSlotWait bounds how long a deploy's end (finishMountStops) waits for the docker slot to start again, or
// remove, what its stop step stopped: as long as a write of the compose file waits (composeSlotWait). Another
// app's self-heal or an operator's action can hold the slot for minutes, and a container left unchecked may be
// one Docker starts by itself next to a conflicting one. Each docker call made once the slot is held keeps its
// own bound (mountCallTimeout). Variables so tests can shrink them.
var (
	mountSlotWait    = 15 * time.Minute
	mountCallTimeout = 3 * time.Minute
)

// waitMountSlot takes the docker slot for a deploy's end, waiting at most mountSlotWait on a context of its
// own (the deploy's may be over), and returns its release. The error says the slot stayed busy, for the deploy
// log's lines.
func (s *Server) waitMountSlot() (release func(), err error) {
	if s.runner == nil || s.runner.Semaphore() == nil {
		return nil, errors.New("the docker runner is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), mountSlotWait)
	defer cancel()
	sem := s.runner.Semaphore()
	if err := sem.Acquire(ctx); err != nil {
		return nil, fmt.Errorf("the docker slot stayed busy for %s: another docker action held it all that time", mountSlotWait)
	}
	return sem.Release, nil
}

// warnMountSlot logs that a deploy's end could not check users (by name) for want of the docker slot (err).
func (s *Server) warnMountSlot(slug string, users []mountUser, err error) {
	if s.log == nil {
		return
	}
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.name)
	}
	s.log.Warn("deploy: the containers its mount stop step stopped were left as they are, unchecked against the app's other containers", "app", slug,
		"containers", strings.Join(names, ","), "reason", err.Error())
}

// maxGuardContainers bounds the containers of one app the guard inspects.
const maxGuardContainers = 500

// mountBind is one host-path bind of a container or a compose service: src absolute and clean.
type mountBind struct {
	src string
	rw  bool
}

// mountUser is a container (id set) or a service of a compose file (id empty), with its binds.
type mountUser struct {
	id      string
	name    string // container name without the leading slash, or the service name
	service string
	oneOff  bool
	state   string // a container's state (running, exited, ...)
	restart string // a container's restart policy ("" or "no" for none)
	binds   []mountBind
}

func (u mountUser) label() string {
	switch {
	case u.id != "":
		return "container " + u.name
	case u.name == "":
		return "the compose file"
	}
	return "service " + u.name
}

// running reports whether a container's processes may be running now.
func (u mountUser) running() bool {
	switch u.state {
	case "running", "restarting", "paused":
		return true
	}
	return false
}

// dormant reports whether a container is stopped but Docker starts it again by itself: exited or created,
// with a restart policy other than "no". Intentional: every such policy counts, unless-stopped too (fail
// closed), whatever Docker would decide for this particular stop.
func (u mountUser) dormant() bool {
	switch u.state {
	case "exited", "created":
		return u.restart != "" && u.restart != "no"
	}
	return false
}

// live reports whether a container's processes may run, now or later without Mooring: they can write what it
// mounts.
func (u mountUser) live() bool { return u.running() || u.dormant() }

// dormantText says why a dormant container counts as live.
func (u mountUser) dormantText() string {
	return "is stopped, but Docker starts it again by itself (restart policy " + u.restart + ")"
}

// mountConflict is a writable bind (writer) that strictly contains another bind (inner), where at least one
// of the two belongs to what is being started.
type mountConflict struct {
	writer, inner         mountUser
	writerSrc, innerSrc   string
	writerLive, innerLive bool
}

// strictlyUnder reports whether child is inside parent (not equal to it).
func strictlyUnder(child, parent string) bool {
	if child == parent {
		return false
	}
	if parent == "/" {
		return strings.HasPrefix(child, "/")
	}
	return strings.HasPrefix(child, parent+"/")
}

// inRoot reports whether p is root or inside it.
func inRoot(root, p string) bool { return p == root || strictlyUnder(p, root) }

// mountConflicts returns every conflict between the binds of start (what is being started) and live (the
// app's live containers, less those being started), in a stable order. A writable bind S conflicts with a
// bind T inside root when T lies strictly inside S and at least one of the two is in start: the owner of S
// could swap part of T's path for a symlink before Docker resolves T. Equal sources are no conflict (to
// replace a directory one has to write its parent). Only T is required to be inside root: a writable bind
// of root itself, or of a directory above it, contains every bind source of the app.
func mountConflicts(root string, start, live []mountUser) []mountConflict {
	type entry struct {
		u    mountUser
		b    mountBind
		live bool
	}
	var es []entry
	for _, group := range []struct {
		us   []mountUser
		live bool
	}{{start, false}, {live, true}} {
		us := slices.Clone(group.us)
		sort.SliceStable(us, func(i, j int) bool { return us[i].name < us[j].name })
		for _, u := range us {
			for _, b := range u.binds {
				es = append(es, entry{u: u, b: b, live: group.live})
			}
		}
	}
	var out []mountConflict
	for _, w := range es {
		if !w.b.rw {
			continue
		}
		for _, in := range es {
			if w.live && in.live {
				continue // nothing of these two is being started
			}
			if !inRoot(root, in.b.src) || !strictlyUnder(in.b.src, w.b.src) {
				continue
			}
			out = append(out, mountConflict{writer: w.u, inner: in.u, writerSrc: w.b.src, innerSrc: in.b.src, writerLive: w.live, innerLive: in.live})
		}
	}
	return out
}

// relToRoot names p for a message: relative to root, "the app directory" for root, else as is.
func relToRoot(root, p string) string {
	switch {
	case p == root:
		return "the app directory"
	case strictlyUnder(p, root):
		return p[len(root)+1:]
	}
	return p
}

// dormantAdvice is what to do about a dormant container in a refusal.
const dormantAdvice = "deploy the app again (a deploy removes such containers once the new release has started) or remove "

// refusal is the guard's message for c.
func (c mountConflict) refusal(root string) string {
	w, in := relToRoot(root, c.writerSrc), relToRoot(root, c.innerSrc)
	switch {
	case c.writerLive && c.writer.dormant():
		return fmt.Sprintf("not started: %s of this app %s, and it can write %s, which contains %s that %s mounts; %s%s",
			c.writer.label(), c.writer.dormantText(), w, in, c.inner.label(), dormantAdvice, c.writer.name)
	case c.writerLive:
		return fmt.Sprintf("not started: %s of this app can write %s, which contains %s that %s mounts; deploy the app again (a deploy stops such containers first) or stop %s",
			c.writer.label(), w, in, c.inner.label(), c.writer.name)
	case c.innerLive && c.inner.dormant():
		return fmt.Sprintf("not started: %s would be able to write %s, which contains %s that %s of this app mounts; %s %s; %s%s",
			c.writer.label(), w, in, c.inner.label(), c.inner.name, c.inner.dormantText(), dormantAdvice, c.inner.name)
	case c.innerLive:
		return fmt.Sprintf("not started: %s would be able to write %s, which contains %s that %s of this app mounts; deploy the app again (a deploy stops such containers first) or stop %s",
			c.writer.label(), w, in, c.inner.label(), c.inner.name)
	}
	// Both are being started. An existing container among them was created from another release.
	advice := "bind directories of one app must not be inside each other"
	switch {
	case c.writer.id != "" && c.writer.id != c.inner.id:
		advice = "deploy the app again (the deploy replaces " + c.writer.name + ") or remove " + c.writer.name
	case c.inner.id != "" && c.writer.id != c.inner.id:
		advice = "deploy the app again (the deploy replaces " + c.inner.name + ") or remove " + c.inner.name
	}
	return fmt.Sprintf("not started: %s can write %s, which contains %s that %s mounts; %s",
		c.writer.label(), w, in, c.inner.label(), advice)
}

// bindLinkProblem checks src, a bind source, from root down without following anything: root and every
// component below it must be a real directory, the last a directory or a regular file. A missing component
// passes (Docker creates it; nothing live can write where it would go, by the conflict rule). A source
// outside root is not judged. The message is "" when src passes.
func bindLinkProblem(root, src string) string {
	if !inRoot(root, src) {
		return ""
	}
	prefix := "not started: the bind source " + relToRoot(root, src) + " of this app "
	fi, err := os.Lstat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ""
	case err != nil:
		return prefix + "could not be checked: " + err.Error()
	case fi.Mode()&fs.ModeSymlink != 0:
		return "not started: the app directory of this app is a symbolic link"
	case !fi.IsDir():
		return "not started: the app directory of this app is not a directory"
	}
	if src == root {
		return ""
	}
	parts := strings.Split(src[len(root)+1:], "/")
	cur := root
	for i, p := range parts {
		cur = filepath.Join(cur, p)
		last := i == len(parts)-1
		fi, err := os.Lstat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return ""
		case err != nil:
			return prefix + "could not be checked: " + err.Error()
		case fi.Mode()&fs.ModeSymlink != 0 && last:
			return prefix + "is a symbolic link"
		case fi.Mode()&fs.ModeSymlink != 0:
			return prefix + "goes through the symbolic link " + relToRoot(root, cur)
		case last && !fi.IsDir() && !fi.Mode().IsRegular():
			return prefix + "is not a directory or a regular file"
		case !last && !fi.IsDir():
			return prefix + "goes through " + relToRoot(root, cur) + ", which is not a directory"
		}
	}
	return ""
}

// composeUsers groups binds by service, in the order they appear.
func composeUsers(binds []compose.BindMount) []mountUser {
	var out []mountUser
	at := map[string]int{}
	for _, b := range binds {
		i, ok := at[b.Service]
		if !ok {
			i = len(out)
			at[b.Service] = i
			out = append(out, mountUser{name: b.Service, service: b.Service})
		}
		out[i].binds = append(out[i].binds, mountBind{src: b.Source, rw: !b.ReadOnly})
	}
	return out
}

// guardedProject reports whether project's containers are judged: an app slug, not one of Mooring's own
// projects.
func guardedProject(cfg *config.Config, project string) bool {
	return provisionSlugRe.MatchString(project) && (cfg == nil || !cfg.IsProtectedProject(project))
}

func (s *Server) guarded(project string) bool { return guardedProject(s.cfg, project) }

// StartGuardUntilReady is the runner's start guard from the runner's creation until the dashboard's server
// exists, when Server.StartGuard takes over (cmd_serve installs it before anything can run docker). It lets
// Mooring's own projects and names that are not app slugs through, as StartGuard does, and refuses every other
// start: nothing can check an app's containers yet, and nothing Mooring runs that early starts one.
func StartGuardUntilReady(cfg *config.Config, req dockerexec.StartRequest) error {
	if req.Job != nil && !guardedProject(cfg, req.Job.Project) {
		return nil
	}
	return &StartRefusal{Msg: "not started: Mooring is still starting and can't check this app's containers yet", Unavailable: true}
}

// errGone is an inspect of a container that no longer exists.
func errGone(err error) bool { return err != nil && strings.HasSuffix(err.Error(), "status 404") }

// appContainers returns every container of slug (any state, one-offs included), each inspected and its
// project label checked on the inspect. It uses only the read plane, so it may run with the docker slot
// held. A failure to read is a containersUnreadable.
func (s *Server) appContainers(ctx context.Context, slug string) ([]mountUser, error) {
	if s.docker == nil {
		return nil, containersUnreadable{errors.New("the container view (read plane) is unavailable")}
	}
	list, err := s.docker.ListContainers(ctx, true)
	if err != nil {
		return nil, containersUnreadable{err}
	}
	var out []mountUser
	for _, c := range list {
		if c.Project() != slug {
			continue
		}
		if len(out) >= maxGuardContainers {
			return nil, fmt.Errorf("the app has more than %d containers", maxGuardContainers)
		}
		if !hexIDRe.MatchString(c.ID) {
			return nil, fmt.Errorf("a container of the app has the malformed id %q", cutText(c.ID, 80))
		}
		u, gone, err := s.inspectMountUser(ctx, c.ID)
		switch {
		case gone:
			continue // removed since the list: it runs nothing
		case err != nil:
			return nil, err
		case u.project != slug:
			continue
		}
		out = append(out, u.mountUser)
	}
	return out, nil
}

type inspectedUser struct {
	mountUser
	project string
}

// inspectMountUser reads one container's labels, state, restart policy and bind mounts. gone is true for a
// container that no longer exists; an inspect that failed is a containersUnreadable.
func (s *Server) inspectMountUser(ctx context.Context, id string) (inspectedUser, bool, error) {
	ci, err := s.docker.InspectContainer(ctx, id)
	if errGone(err) {
		return inspectedUser{}, true, nil
	}
	if err != nil {
		return inspectedUser{}, false, containersUnreadable{fmt.Errorf("inspect container %s: %w", shortContainerID(id), err)}
	}
	u := inspectedUser{project: ci.Config.Labels[docker.LabelProject], mountUser: mountUser{
		id: ci.ID, name: strings.TrimPrefix(ci.Name, "/"), service: ci.Config.Labels[docker.LabelService],
		oneOff: ci.Config.Labels[docker.LabelOneOff] == "True", state: ci.State.Status,
		restart: ci.HostConfig.RestartPolicy.Name,
	}}
	if u.id == "" {
		u.id = id
	}
	if u.name == "" {
		u.name = shortContainerID(u.id)
	}
	for _, m := range ci.Mounts {
		if m.Type != "bind" {
			continue
		}
		if !filepath.IsAbs(m.Source) {
			return inspectedUser{}, false, fmt.Errorf("container %s has a bind mount with the source %q, which is not an absolute path", u.name, cutText(m.Source, 120))
		}
		u.binds = append(u.binds, mountBind{src: filepath.Clean(m.Source), rw: m.RW})
	}
	return u, false, nil
}

// cutText shortens s to n bytes for a message.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// holdDown records id as held down by slug's running deploy. s.heldDown is, per app, what a running deploy's
// stop step stopped or found dormant (stopMountConflicts), from that step until the deploy ends
// (finishMountStops): app → id → holders. An entry is deleted when its last holder ends, so a finished deploy
// leaves nothing behind.
func (s *Server) holdDown(slug, id string) {
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	if s.heldDown == nil {
		s.heldDown = map[string]map[string]int{}
	}
	if s.heldDown[slug] == nil {
		s.heldDown[slug] = map[string]int{}
	}
	s.heldDown[slug][id]++
}

// endHoldDown drops ids from slug's running deploy's record.
func (s *Server) endHoldDown(slug string, ids []string) {
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	held := s.heldDown[slug]
	if held == nil {
		return
	}
	for _, id := range ids {
		if held[id]--; held[id] <= 0 {
			delete(held, id)
		}
	}
	if len(held) == 0 {
		delete(s.heldDown, slug)
	}
}

// heldDownByDeploy reports whether slug's running deploy holds id down.
func (s *Server) heldDownByDeploy(slug, id string) bool {
	s.heldDownMu.Lock()
	defer s.heldDownMu.Unlock()
	return s.heldDown[slug][id] > 0
}

// deployMarkID is the entry of s.heldDown that marks a running deploy of the app itself (deployRunning).
// Intentional: kept in the record of what a running deploy holds down, under a key no container id can be
// (ids are hex), so the mark shares its lock and its end with the deploy's holds; heldDownByDeploy is only
// ever asked about container ids, so the guard never sees it.
const deployMarkID = "(deploy)"

// markDeploy marks ms.slug as being deployed, once per deploy (stopMountConflicts, the first step of every
// deploy that writes the app's run dir or compose file). finishMountStops ends it (endDeployMark).
func (s *Server) markDeploy(ms *mountStops) {
	if ms.marked {
		return
	}
	ms.marked = true
	s.holdDown(ms.slug, deployMarkID)
}

// endDeployMark ends ms's mark, when it took one.
func (s *Server) endDeployMark(ms *mountStops) {
	if ms.marked {
		ms.marked = false
		s.endHoldDown(ms.slug, []string{deployMarkID})
	}
}

// deployRunning reports whether a deploy of slug is between its stop step and its end: from before it writes
// the new release's files and compose file until it has put back, started again or removed what it changed.
// An operator's start, restart or redeploy is refused meanwhile (runLifecycle): it would start containers from
// a compose file the deploy hasn't started, or the one it is about to replace.
func (s *Server) deployRunning(slug string) bool {
	return s.heldDownByDeploy(slug, deployMarkID)
}

// liveFor returns the containers of all (slug's) that count as live for a start, less those the start itself
// starts (starting). A container slug's running deploy holds down counts only while it runs: until the deploy
// ends, it holds the app's lease (self-heal, the autoscaler and scheduled tasks stay off the app), and its own
// start replaces such a container or the deploy removes it afterwards; meanwhile only a restart of Docker
// itself could start it, and then it is running.
func (s *Server) liveFor(slug string, all []mountUser, starting func(mountUser) bool) []mountUser {
	var live []mountUser
	for _, u := range all {
		if !u.live() || starting(u) || (!u.running() && s.heldDownByDeploy(slug, u.id)) {
			continue
		}
		live = append(live, u)
	}
	return live
}

// StartGuard is the runner's dockerexec.StartGuard: it refuses a call that would create or start a container
// of an app while a live container of the app can write a directory that holds one of the call's bind
// sources (or the reverse), or while such a source runs through a symlink. Mooring's own projects and names
// that are not app slugs are not judged. It runs with the docker slot held, so it only uses the read plane.
// Every refusal is a *StartRefusal.
//
// Intentional: compose_validation.mode: review does not waive it. Review mode lets a hand-written compose
// file through the validator; this check is about what other containers of the app can do to the host
// paths a start mounts, which no compose file can make safe.
func (s *Server) StartGuard(ctx context.Context, req dockerexec.StartRequest) error {
	gctx, cancel := context.WithTimeout(ctx, startGuardTimeout)
	defer cancel()
	if req.Job != nil {
		return s.guardJob(gctx, *req.Job)
	}
	return s.guardIDs(gctx, req.IDs)
}

// guardJob judges a compose job: what it starts is every bind of every service in the app's compose file,
// plus the existing containers the action may start as they are (with the binds they were created with).
func (s *Server) guardJob(ctx context.Context, job dockerexec.Job) error {
	slug := job.Project
	if !s.guarded(slug) {
		return nil
	}
	target, err := s.composeTarget(slug)
	if err != nil {
		return refuseStart("not started: %v", err)
	}
	if job.Dir != target.Dir || !slices.Equal(job.ConfigFiles, target.ConfigFiles) {
		return refuseStart("not started: the call does not use this app's compose file and app directory")
	}
	data, err := s.readComposeFile(slug)
	if err != nil {
		return refuseStart("not started: %v", err)
	}
	root := target.Dir
	binds, err := compose.BindMounts(data, root)
	if err != nil {
		return refuseStart("not started: the mounts of this app's compose file can't be checked: %v", err)
	}
	deps, err := compose.DependsOn(data)
	if err != nil {
		return refuseStart("not started: the dependencies of this app's compose file can't be checked: %v", err)
	}
	all, err := s.appContainers(ctx, slug)
	if err != nil {
		return containersRefusal(err)
	}
	asIs := existingStarts(job, all, deps)
	starting := map[string]bool{}
	for _, u := range asIs {
		starting[u.id] = true
	}
	start := append(composeUsers(binds), asIs...)
	return judgeStart(root, start, s.liveFor(slug, all, func(u mountUser) bool { return starting[u.id] }))
}

// jobServices returns the services a compose job names: its Service, and anything after "--" in its action.
func jobServices(job dockerexec.Job) []string {
	var out []string
	if job.Service != "" {
		out = append(out, job.Service)
	}
	if i := slices.Index(job.Action, "--"); i >= 0 {
		out = append(out, job.Action[i+1:]...)
	}
	return out
}

// existingStarts returns the existing containers job may start or restart as they are, with the binds they were
// created with (they leave the live set: they are being started). The services reached are the ones the job
// names (jobServices; none = every service), widened where compose widens them:
//   - start starts the stopped containers of the named services and of everything they depend on (the
//     depends_on chain of the compose file, deps);
//   - restart restarts every container of the named services, running ones included (not their dependencies);
//   - up/create recreate a container whose definition changed and start one whose definition matches the file
//     (so its binds are the file's), except with --no-recreate, which starts stopped ones whatever they hold:
//     only the named services' with --no-deps, every service's without;
//   - run creates a one-off from the file and, without --no-deps, starts dependencies like up --no-recreate;
//   - anything else, and every action on a file where a dependency restarts its dependents (deps.Restarts),
//     counts as restarting every container of every service.
//
// One-off containers (compose run) are never started again by compose.
func existingStarts(job dockerexec.Job, all []mountUser, deps compose.ServiceDeps) []mountUser {
	action := job.Action
	if i := slices.Index(action, "--"); i >= 0 {
		action = action[:i]
	}
	verb := ""
	if len(action) > 0 {
		verb = action[0]
	}
	named := jobServices(job)
	var services []string // nil: every service
	withRunning := false  // running containers are restarted too
	switch {
	case deps.Restarts:
		// Intentional: compose restarts (as they are) the dependents of a dependency it restarts or
		// recreates, beyond anything the call names. The generator never writes such a file.
		withRunning = true
	case verb == "start":
		if len(named) > 0 {
			services = deps.Closure(named...)
		}
	case verb == "restart":
		services, withRunning = named, true
	case verb == "up" || verb == "create":
		if !slices.Contains(action, "--no-recreate") {
			return nil
		}
		if slices.Contains(action, "--no-deps") {
			services = named
		}
		// Intentional: without --no-deps every service counts (wider than the dependencies compose starts;
		// no caller of Mooring's runs it that way).
	case verb == "run":
		if slices.Contains(action, "--no-deps") {
			return nil
		}
	default:
		withRunning = true
	}
	var out []mountUser
	for _, u := range all {
		if u.oneOff || (services != nil && !slices.Contains(services, u.service)) || (u.running() && !withRunning) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// guardIDs judges a start or restart by container id: what it starts is those containers' own binds.
func (s *Server) guardIDs(ctx context.Context, ids []string) error {
	if s.docker == nil {
		return &StartRefusal{Msg: "not started: the container view (read plane) is unavailable, so the containers can't be checked", Unavailable: true}
	}
	byProject := map[string][]mountUser{}
	var projects []string
	for _, id := range ids {
		if !hexIDRe.MatchString(id) {
			return refuseStart("not started: %q is not a container id", cutText(id, 80))
		}
		u, gone, err := s.inspectMountUser(ctx, id)
		var cu containersUnreadable
		switch {
		case gone:
			return refuseStart("not started: container %s does not exist", shortContainerID(id))
		case err != nil:
			return &StartRefusal{Msg: "not started: " + err.Error(), Unavailable: errors.As(err, &cu)}
		case u.project == "":
			return refuseStart("not started: container %s belongs to no app", u.name)
		case !s.guarded(u.project):
			continue
		}
		if _, ok := byProject[u.project]; !ok {
			projects = append(projects, u.project)
		}
		byProject[u.project] = append(byProject[u.project], u.mountUser)
	}
	for _, slug := range projects {
		start := byProject[slug]
		all, err := s.appContainers(ctx, slug)
		if err != nil {
			return containersRefusal(err)
		}
		live := s.liveFor(slug, all, func(u mountUser) bool {
			return slices.ContainsFunc(start, func(st mountUser) bool { return idMatch(u.id, st.id) })
		})
		if err := judgeStart(filepath.Clean(s.appRunDir(slug)), start, live); err != nil {
			return err
		}
	}
	return nil
}

// judgeStart refuses the first conflict between start and live, then any start bind source under root that
// runs through a symlink or something that is not a directory.
func judgeStart(root string, start, live []mountUser) error {
	if cs := mountConflicts(root, start, live); len(cs) > 0 {
		return &StartRefusal{Msg: cs[0].refusal(root)}
	}
	seen := map[string]bool{}
	for _, u := range start {
		for _, b := range u.binds {
			if seen[b.src] {
				continue
			}
			seen[b.src] = true
			if msg := bindLinkProblem(root, b.src); msg != "" {
				return &StartRefusal{Msg: msg}
			}
		}
	}
	return nil
}

// mountStops is what a deploy's stopMountConflicts stopped (stopped: they were running) or found dormant
// (dormant: stopped, with a restart policy). Until the deploy starts the new release's own services (started
// is set), a failed deploy starts the stopped ones again; once it has, the deploy removes what compose didn't
// replace. A deploy creates it, and defers finishMountStops, before the stop step runs.
type mountStops struct {
	slug    string
	stopped []mountUser
	dormant []mountUser
	held    []string // the ids held down for the deploy (deployHeldDown)
	started bool     // the deploy has started the new release's own services
	// depsStarted are the release job's dependencies the deploy started (releaseDepsStarted): they run the new
	// version even when the deploy ends before its own services start.
	depsStarted []string
	release     func() // the expected_down lease taken for the stop
	marked      bool   // the deploy's mark (markDeploy) is on
}

// releaseDepsStarted records the release job's dependencies the deploy started before the job.
func (m *mountStops) releaseDepsStarted(svcs []string) {
	if m != nil {
		m.depsStarted = slices.Clone(svcs)
	}
}

// endedText says, for a deploy that ended before the new release's own services started, what of the new
// release it did start.
func (m *mountStops) endedText() string {
	if len(m.depsStarted) == 0 {
		return "the deploy ended before it started the new release"
	}
	return "the deploy ended before it started the new release, except " + strings.Join(m.depsStarted, ", ") + ", which it started for the release job"
}

// newReleaseStarting records that the deploy is about to start the new release's own services (its rollout,
// or its up): from here on, what stopMountConflicts stopped is never started again; compose replaces it, or
// finishMountStops removes it. A release job's dependencies and its one-off run come before this.
func (m *mountStops) newReleaseStarting() {
	if m != nil {
		m.started = true
	}
}

// newReleaseNotStarted undoes newReleaseStarting when the new release's start call ended with nothing of it
// created or started (a paced rollout where every step that ran failed and left no container of the new
// release, none ran included, or where the app's containers couldn't be read to tell; an up the start guard
// refused before compose ran): the containers the deploy stopped are then handled as before the boundary
// (started again through the start guard, or removed when they can't start next to what runs).
func (m *mountStops) newReleaseNotStarted() {
	if m != nil {
		m.started = false
	}
}

// names lists the stopped containers by name, in the order they were stopped.
func (m *mountStops) names() []string {
	if m == nil {
		return nil
	}
	out := make([]string, 0, len(m.stopped))
	for _, u := range m.stopped {
		out = append(out, u.name)
	}
	return out
}

// stopMountConflicts stops, before a deploy writes into ms.slug's run dir, every live container of the app that
// conflicts with what the new release (newCompose) mounts: it can write a directory that contains one of
// the release's bind sources, or the release can write one that contains one of its bind sources. One line
// per container goes to the deploy log. A dormant one (stopped, with a restart policy) is not stopped again,
// only recorded. The docker slot is held from reading the containers to the last stop, so no other docker
// call of Mooring's starts one in between, and the app's expected_down lease (taken first) keeps self-heal and
// the autoscaler off it until the deploy ends (finishMountStops). While the deploy runs, the start guard counts
// what this step recorded as live only once it runs again (liveFor), so the deploy's own start isn't refused
// over it. Everything goes into ms, which the caller created and whose finishMountStops it deferred before the
// call, so the holds and the lease end with the deploy even if this step fails or panics halfway. An error
// fails the deploy; what was stopped by then is started again by finishMountStops.
func (s *Server) stopMountConflicts(ctx context.Context, ms *mountStops, newCompose []byte, onLine func(string)) error {
	slug := ms.slug
	// First, whatever follows: from here until the deploy ends, the app is being deployed (deployRunning).
	s.markDeploy(ms)
	// Intentional: without a read plane (tests, a dev box) there is nothing to read; the runner's start guard
	// then refuses the deploy's first start for an app instead.
	if s.runner == nil || s.docker == nil || !s.guarded(slug) {
		return nil
	}
	root := filepath.Clean(s.appRunDir(slug))
	binds, err := compose.BindMounts(newCompose, root)
	if err != nil {
		return fmt.Errorf("the mounts of the new release can't be checked: %w", err)
	}
	newUsers := composeUsers(binds)
	sem := s.runner.Semaphore()
	if err := sem.Acquire(ctx); err != nil {
		return err
	}
	defer sem.Release()
	all, err := s.appContainers(ctx, slug)
	if err != nil {
		return fmt.Errorf("could not read this app's containers to check what the new release mounts: %w", err)
	}
	var live []mountUser
	for _, u := range all {
		if u.live() {
			live = append(live, u)
		}
	}
	type victim struct {
		u      mountUser
		reason string
	}
	var victims []victim
	seen := map[string]bool{}
	for _, c := range mountConflicts(root, newUsers, live) {
		var v victim
		switch {
		case c.writerLive:
			v = victim{c.writer, fmt.Sprintf("it can write %s, which contains %s that this release mounts", relToRoot(root, c.writerSrc), relToRoot(root, c.innerSrc))}
		case c.innerLive:
			v = victim{c.inner, fmt.Sprintf("it mounts %s, inside %s that this release can write", relToRoot(root, c.innerSrc), relToRoot(root, c.writerSrc))}
		default:
			continue // within the new release itself: the start guard refuses that
		}
		if !seen[v.u.id] {
			seen[v.u.id] = true
			victims = append(victims, v)
		}
	}
	if len(victims) == 0 {
		return nil
	}
	ms.release = s.leaseExpectedDown(ctx, slug)
	for _, v := range victims {
		// On the record before the hold: finishMountStops ends every hold taken (dropping one never taken is a
		// no-op).
		ms.held = append(ms.held, v.u.id)
		s.holdDown(slug, v.u.id)
		if !v.u.running() {
			// Intentional: not stopped (it runs nothing) and never started again by finishMountStops (the deploy
			// didn't stop it); it only has to go once the new release runs.
			ms.dormant = append(ms.dormant, v.u)
			onLine(fmt.Sprintf("%s %s: %s (removed once the new release has started)", v.u.name, v.u.dormantText(), v.reason))
			continue
		}
		// The id came from this app's container list and its inspect showed this app's project label.
		if err := s.runner.StopContainersHeld(ctx, []string{v.u.id}, nil); err != nil {
			return fmt.Errorf("could not stop %s before writing the new release (%s): %w", v.u.name, v.reason, err)
		}
		ms.stopped = append(ms.stopped, v.u)
		onLine(fmt.Sprintf("stopped %s before writing the new release: %s (started again if the deploy ends before the new release starts, else replaced or removed)", v.u.name, v.reason))
	}
	return nil
}

// finishMountStops ends a deploy's mount stops, then gives up the lease. A deploy calls it once it returns,
// whatever the outcome; failed says it failed (a panic included). Once the deploy started the new release's own
// services, it removes what compose didn't replace (removeMountStops). Before that, it starts each stopped
// container again, one at a time, through the start guard, and then removes what may not start again next to
// the app's other containers (removeLeftStoppedHeld: a release job's dependency the deploy started, a container
// an operator started meanwhile), leaving the rest stopped. One line per container says what happened: started
// again, removed, refused (it stays stopped, with the guard's reason), running already, gone (removed or
// replaced while the deploy ran: a release job's dependencies' up can recreate it), left as it was. None of
// these fails the cleanup. The docker slot is waited for at most mountSlotWait, then held for all of it; when
// it stays busy that long, each line says the container was left unchecked, and Mooring's log says so too.
// The deploy's mark (deployRunning) ends last, with the lease.
func (s *Server) finishMountStops(ms *mountStops, failed bool, onLine func(string)) {
	if ms == nil {
		return
	}
	defer s.endDeployMark(ms)
	defer func() {
		if ms.release != nil {
			ms.release()
		}
	}()
	// Intentional: the deploy's hold ends before anything below starts a container: a start again is judged
	// with every dormant container live, as any start outside a deploy.
	s.endHoldDown(ms.slug, ms.held)
	if ms.started {
		s.removeMountStops(ms, failed, onLine)
		return
	}
	ended := ms.endedText()
	// stopState is what finishMountStops says of a stopped container it does not start again ("" when it is to
	// be started): read before the slot is waited for (nothing to start, no wait), and again once it is held.
	stopState := func(u mountUser) string {
		switch gone, state := s.mountStopState(u.id); {
		case gone:
			return fmt.Sprintf("%s (%s) was not started again: that container no longer exists (it was removed or replaced while the deploy ran)", u.name, shortContainerID(u.id))
		case state != "":
			return fmt.Sprintf("%s was not started again: it is %s already", u.name, state)
		}
		return ""
	}
	var toStart []mountUser
	for _, u := range ms.stopped {
		if line := stopState(u); line != "" {
			onLine(line)
			continue
		}
		toStart = append(toStart, u)
	}
	if len(toStart) == 0 && len(ms.dormant) == 0 {
		return
	}
	// The slot is held from the first start again to the last removal (removeLeftStoppedHeld), so no other
	// docker call of Mooring's starts or removes one of the app's containers in between.
	release, werr := s.waitMountSlot()
	if werr != nil {
		s.warnMountSlot(ms.slug, append(slices.Clone(toStart), ms.dormant...), werr)
		for _, u := range toStart {
			onLine(fmt.Sprintf("%s stays stopped: it was not started again (not checked against this app's other containers: %v)", u.name, werr))
		}
		for _, u := range ms.dormant {
			onLine(fmt.Sprintf("%s was left as it was (stopped): %s (not checked against this app's other containers: %v)", u.name, ended, werr))
		}
		return
	}
	defer release()
	var left []leftStopped
	for _, u := range toStart {
		if line := stopState(u); line != "" {
			onLine(line)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), mountCallTimeout)
		err := s.runner.StartContainersHeld(ctx, []string{u.id}, nil)
		cancel()
		if err != nil {
			left = append(left, leftStopped{u: u, keep: fmt.Sprintf("%s stays stopped: %v", u.name, err)})
			continue
		}
		onLine(fmt.Sprintf("started %s again: %s", u.name, ended))
	}
	for _, u := range ms.dormant {
		left = append(left, leftStopped{u: u, keep: fmt.Sprintf("%s was left as it was (stopped): %s", u.name, ended)})
	}
	s.removeLeftStoppedHeld(ms, left, ended, onLine)
}

// leftStopped is a container finishMountStops would leave stopped (a start again the start guard refused, or a
// dormant one), with the line that says so.
type leftStopped struct {
	u    mountUser
	keep string
}

// removeLeftStoppedHeld removes, for a deploy that ended before the new release's own services started, each
// container of left that still exists and isn't running when its start would be refused by the start guard: it
// conflicts with one of the app's live containers, its own binds nest, or one of its bind sources runs through
// a link. Left stopped, Docker would start it by itself (restart policy) past the guard, or it could only be
// started into the conflict: say a release job's dependency the deploy started can write a parent of what it
// mounts. The others keep their line (left). The caller holds the docker slot (finishMountStops), from reading
// the containers to the last removal; each container is re-inspected (project label checked) before it is
// removed; one line each.
func (s *Server) removeLeftStoppedHeld(ms *mountStops, left []leftStopped, ended string, onLine func(string)) {
	if len(left) == 0 {
		return
	}
	unchecked := func(why error) {
		for _, l := range left {
			onLine(l.keep + " (not checked against this app's other containers: " + why.Error() + ")")
		}
	}
	if s.runner == nil || s.docker == nil {
		unchecked(errors.New("the container view (read plane) is unavailable"))
		return
	}
	ctx := context.Background()
	actx, acancel := context.WithTimeout(ctx, startGuardTimeout)
	all, err := s.appContainers(actx, ms.slug)
	acancel()
	if err != nil {
		unchecked(err)
		return
	}
	held := map[string]bool{}
	for _, u := range append(slices.Clone(ms.stopped), ms.dormant...) {
		held[u.id] = true
	}
	root := filepath.Clean(s.appRunDir(ms.slug))
	for _, l := range left {
		ictx, icancel := context.WithTimeout(ctx, startGuardTimeout)
		cur, gone, err := s.inspectMountUser(ictx, l.u.id)
		icancel()
		switch {
		case gone:
			onLine(fmt.Sprintf("%s (%s) no longer exists", l.u.name, shortContainerID(l.u.id)))
			continue
		case err != nil:
			onLine(l.keep + " (not checked against this app's other containers: " + err.Error() + ")")
			continue
		case cur.project != ms.slug || !hexIDRe.MatchString(cur.id):
			onLine(fmt.Sprintf("%s was left alone: its inspect no longer shows a container of this app", l.u.name))
			continue
		case cur.running():
			onLine(fmt.Sprintf("%s was left as it is: it is %s", l.u.name, cur.state))
			continue
		}
		var live []mountUser
		for _, u := range all {
			// Intentional: what this deploy stopped or found dormant and still isn't running is not counted against
			// the others. Two of them that nest (containers from before v0.35.0) were both live before the deploy;
			// it leaves them stopped, as it found them or with less running, and removes only what can't start next
			// to what runs (or Docker starts by itself) without having been held down by this deploy.
			if !u.live() || u.id == cur.id || (held[u.id] && !u.running()) {
				continue
			}
			live = append(live, u)
		}
		why := leftStoppedProblem(root, cur.mountUser, live)
		if why == "" {
			onLine(l.keep)
			continue
		}
		var out []string
		rctx, rcancel := context.WithTimeout(ctx, mountCallTimeout)
		err = s.runner.RemoveContainersHeld(rctx, []string{cur.id}, func(x string) { out = append(out, x) })
		rcancel()
		if err != nil {
			msg := fmt.Sprintf("%s was not removed and stays stopped (%s): docker rm: %v", l.u.name, why, err)
			if len(out) > 0 {
				msg += " (" + cutText(out[len(out)-1], 200) + ")"
			}
			onLine(msg)
			continue
		}
		onLine(fmt.Sprintf("removed %s rather than leave it stopped: %s; %s", l.u.name, why, ended))
	}
}

// leftStoppedProblem says why u, a stopped container, may not start again next to live (the app's live
// containers, less u), as the start guard judges u's start: a conflict with one of them or within u's own
// binds, else a bind source of u's that runs through a link or something that isn't a directory. "" when none.
func leftStoppedProblem(root string, u mountUser, live []mountUser) string {
	if cs := mountConflicts(root, []mountUser{u}, live); len(cs) > 0 {
		c := cs[0]
		w, in := relToRoot(root, c.writerSrc), relToRoot(root, c.innerSrc)
		switch {
		case c.innerLive:
			return fmt.Sprintf("it can write %s, which contains %s that %s of this app mounts", w, in, c.inner.label())
		case c.writerLive:
			return fmt.Sprintf("%s of this app can write %s, which contains %s that it mounts", c.writer.label(), w, in)
		}
		return fmt.Sprintf("it can write %s, which contains %s that it mounts too", w, in)
	}
	for _, b := range u.binds {
		if msg := bindLinkProblem(root, b.src); msg != "" {
			return strings.TrimPrefix(msg, "not started: ")
		}
	}
	return ""
}

// removeMountStops removes, once the deploy has started the new release's own services, every container the
// stop step stopped or found dormant that still exists and isn't running, one line each. compose removes a
// stopped container only after it has created its successor, so one whose successor Docker refused stays
// behind, stopped; with a restart policy, Docker would start it again by itself at its next start, mounting
// paths the new release can change meanwhile. The docker slot (waited for at most mountSlotWait) is held from
// the first inspect (project label checked) to the last removal. A container that is gone was replaced, as it
// should be: no line.
func (s *Server) removeMountStops(ms *mountStops, failed bool, onLine func(string)) {
	users := append(slices.Clone(ms.stopped), ms.dormant...)
	if len(users) == 0 || s.runner == nil || s.docker == nil {
		return
	}
	why := "this release replaces it"
	if failed {
		why = "the deploy had started the new release when it failed"
	}
	release, werr := s.waitMountSlot()
	if werr != nil {
		s.warnMountSlot(ms.slug, users, werr)
		for _, u := range users {
			onLine(fmt.Sprintf("%s was not removed and stays stopped: %v", u.name, werr))
		}
		return
	}
	defer release()
	ctx := context.Background()
	for _, u := range users {
		ictx, icancel := context.WithTimeout(ctx, startGuardTimeout)
		cur, gone, err := s.inspectMountUser(ictx, u.id)
		icancel()
		switch {
		case gone:
			continue
		case err != nil:
			onLine(fmt.Sprintf("%s was not removed and stays stopped: %v", u.name, err))
			continue
		case cur.project != ms.slug || !hexIDRe.MatchString(cur.id):
			onLine(fmt.Sprintf("%s was not removed: its inspect no longer shows a container of this app", u.name))
			continue
		case cur.running():
			onLine(fmt.Sprintf("%s was not removed: it is %s", u.name, cur.state))
			continue
		}
		var out []string
		rctx, rcancel := context.WithTimeout(ctx, mountCallTimeout)
		err = s.runner.RemoveContainersHeld(rctx, []string{cur.id}, func(l string) { out = append(out, l) })
		rcancel()
		if err != nil {
			msg := fmt.Sprintf("%s was not removed and stays stopped: docker rm: %v", u.name, err)
			if len(out) > 0 {
				msg += " (" + cutText(out[len(out)-1], 200) + ")"
			}
			onLine(msg)
			continue
		}
		onLine(fmt.Sprintf("removed %s: it was stopped before writing the new release, and %s", u.name, why))
	}
}

// mountStopState reads a container finishMountStops looks at: gone when it no longer exists, else its state
// when it is running (running, restarting, paused). An inspect that fails reports neither: a start then goes
// to the start guard, which refuses what it can't check.
func (s *Server) mountStopState(id string) (gone bool, running string) {
	if s.docker == nil {
		return false, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), startGuardTimeout)
	defer cancel()
	u, gone, err := s.inspectMountUser(ctx, id)
	if err != nil || gone || !u.running() {
		return gone, ""
	}
	return false, u.state
}
