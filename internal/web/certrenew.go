package web

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// RunCertRenewWatcher closes the cert-renewal gap (plan §7.5): the edge auto-renews
// each leaf (~30 days before expiry), but the copy mounted into a TLS-terminating
// service (cert_bindings — EMQX :8883, a DoT resolver :853, …) is otherwise refreshed
// only on a deploy, so the service serves the OLD leaf until a manual redeploy. This
// watcher re-syncs each app's cert_bindings from the edge and, when a leaf ACTUALLY
// changed, recreates the affected services via the EXACT deploy machinery — no
// redeploy needed.
//
// Safe + idempotent by construction:
//   - acts ONLY when the synced leaf digest changed (changedServices); an unchanged
//     leaf is a no-op (re-sync writes identical bytes → same digest → nothing recreated)
//   - takes the single-flight deploy lock (gitDeploy) so it never races a deploy — with paced
//     starts only around each service's docker call, stopping when a git operation holds it; the
//     copies are made under it too, and a tick that finds it held copies nothing more
//   - holds an expected-down lease per app so self-heal ignores the brief recreate
//   - reuses the deploy's checks and copy (renewCertBindings, one binding at a time) +
//     managedDigests/changedServices + renderEnvFile + the deploy's `up --force-recreate`
//     job, so a renewal recreate == a deploy recreate
//   - a binding it can't copy is logged at warning level and alerted (cert_binding_not_copied),
//     and its service is not recreated; the app's other bindings are still renewed
//   - a binding the service's compose file doesn't mount yet (added on the dashboard) is copied but
//     recreates nothing (renewalDigests)
//
// Gated by the caller to the write plane + managed edge. Linux/runtime path — not
// exercised off-Linux.
func (s *Server) RunCertRenewWatcher(ctx context.Context, interval time.Duration) {
	if s.gitStore == nil || s.defStore == nil || s.runner == nil || s.edgeRecon == nil {
		return // no repo apps / no canonical / no write plane / edge not owned
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.certRenewTick(ctx)
		}
	}
}

// certRenewBusyLog is the log line of a renewal tick that found a git operation running.
const certRenewBusyLog = "cert-renew: a git operation is running; this tick copies nothing (the next tick retries)"

// errCertRenewBusy is refreshCertsForApp's answer when a git operation holds the git-deploy gate.
var errCertRenewBusy = errors.New("a git operation is running")

func (s *Server) certRenewTick(ctx context.Context) {
	apps, err := s.gitStore.List()
	if err != nil {
		return
	}
	tick := newCertCopyTick()
	busy := false
	for _, cfg := range apps {
		if ctx.Err() != nil {
			return
		}
		if cfg.DeployedCommit == "" { // never deployed → nothing is mounted to refresh
			continue
		}
		if busy {
			// Intentional: once a git operation is found running, the rest of the tick copies nothing, even
			// if it ends meanwhile; every app left counts as unsure (its alerts stay as they are).
			tick.unsure[cfg.Project] = true
			continue
		}
		def, derr := s.defStore.Current(cfg.Project)
		if derr != nil {
			tick.unsure[cfg.Project] = true // its alerts stay as they are
			continue
		}
		if def == nil || !defHasCertBindings(def) {
			continue
		}
		def, problems, rerr := s.refreshCertsForApp(ctx, cfg)
		switch {
		case errors.Is(rerr, errCertRenewBusy):
			busy = true
			tick.unsure[cfg.Project] = true
			s.log.Info(certRenewBusyLog, "app", cfg.Project)
		case rerr != nil:
			tick.unsure[cfg.Project] = true // the definition could not be read again; its alerts stay as they are
		case def != nil:
			tick.add(cfg.Project, def, problems)
		}
	}
	s.alertCertCopies(ctx, tick)
}

// refreshCertsForApp re-syncs one app's issued leaves and recreates the services whose leaf changed. A leaf
// that hasn't renewed is a no-op. It returns the app's definition the copies followed (nil when it no longer
// has a cert binding) and the bindings it did not copy; errCertRenewBusy when a git operation holds the
// git-deploy gate (nothing copied).
//
// The copies are made under the gate, on the definition and rows read under it (renewCertBindings): a
// deploy removes a dropped binding's row and copy before it builds and stores its mooring.yaml only after
// the rollout, and a dashboard delete removes them too; copying in between from a definition read before
// would put the key back. The gate is released before any docker work (the recreate takes it again around
// its own calls).
func (s *Server) refreshCertsForApp(ctx context.Context, cfg gitstore.Config) (*definition.Definition, []certCopyProblem, error) {
	slug := cfg.Project
	rd := filepath.Clean(s.appRunDir(slug))

	// Re-copy each issued leaf into the run dir. Idempotent: identical bytes when not
	// renewed. A binding that can't be copied (refused, or its leaf not there) is logged and
	// alerted (certRenewTick); the app's other bindings are still copied.
	def, problems, err := s.renewCopiesGated(ctx, slug, rd)
	if err != nil || def == nil {
		return nil, nil, err
	}
	for _, p := range problems {
		s.log.Warn("cert-renew: a cert binding was not copied", "app", slug, "service", p.Service, "hostname", p.Host, "err", p.Err)
	}
	s.recreateRenewedServices(ctx, cfg, def, rd, problems)
	return def, problems, nil
}

// renewCopiesGated is refreshCertsForApp's copy: under the git-deploy gate, taken without waiting, it reads
// the app's stored definition and copies its cert bindings (renewCertBindings). def is nil when it has none.
func (s *Server) renewCopiesGated(ctx context.Context, slug, rd string) (def *definition.Definition, problems []certCopyProblem, err error) {
	if !s.gitDeploy.TryAcquire() {
		return nil, nil, errCertRenewBusy
	}
	defer s.gitDeploy.Release()
	if def, err = s.defStore.Current(slug); err != nil || def == nil || !defHasCertBindings(def) {
		return nil, nil, err
	}
	return def, s.renewCertBindings(ctx, slug, rd, def), nil
}

// recreateRenewedServices recreates the services whose managed files changed since the digests were last
// recorded. A service with a binding that was not copied is left as it is: its files may be half
// copied, or removed (a refused binding), and recreating it would start it on them. It keeps its
// recorded digest, so a later tick compares it again.
func (s *Server) recreateRenewedServices(ctx context.Context, cfg gitstore.Config, def *definition.Definition, rd string, problems []certCopyProblem) {
	slug := cfg.Project
	oldDigests := readDigestState(rd)
	newDigests := s.renewalDigests(slug, rd, def)
	for _, p := range problems {
		if d, ok := oldDigests[p.Service]; ok {
			newDigests[p.Service] = d
		} else {
			delete(newDigests, p.Service)
		}
	}
	allChanged := changedServices(oldDigests, newDigests)
	if len(allChanged) == 0 {
		return // no leaf changed
	}
	// A scheduled-only service is never recreated here: naming it in `up … -- <svc>` would start it as a
	// long-running container. It picks the renewed leaf up on its next scheduled run.
	changed := withoutScheduled(def, allChanged)
	if len(changed) == 0 {
		// Only scheduled services use the renewed leaf — record the digests so it isn't rediscovered
		// on every tick.
		if werr := s.writeDigestState(rd, newDigests); werr != nil {
			s.log.Warn("cert-renew: could not record digests", "app", slug, "err", werr)
		}
		return
	}

	// Never recreate a service the operator has HELD (manually stopped): a cert renewal must not
	// relaunch a service the operator deliberately took down (self-heal + the scaler already skip held
	// services; the cert-renew recreate must too). Drop held services from the recreate set.
	if s.selfHeal != nil {
		held, herr := s.selfHeal.ActiveHeld()
		if herr != nil {
			// Intentional: fail closed — any changed service may be held. Nothing is recreated and no digest is
			// recorded, so the next check finds the same services changed and tries again.
			s.log.Warn("cert-renew: renewed certificate not applied: the held services can't be read; the next check retries",
				"app", slug, "services", changed, "err", herr)
			return
		}
		if len(held) > 0 {
			kept := changed[:0:0]
			for _, svc := range changed {
				if held[selfheal.Key{App: slug, Service: svc}] {
					s.log.Info("cert-renew: skipping held service (operator-stopped)", "app", slug, "service", svc)
					continue
				}
				kept = append(kept, svc)
			}
			changed = kept
			if len(changed) == 0 {
				// Everything changed is held — record the new digests so we don't recheck every tick.
				if werr := s.writeDigestState(rd, newDigests); werr != nil {
					s.log.Warn("cert-renew: could not record digests", "app", slug, "err", werr)
				}
				return
			}
		}
	}

	// A leaf renewed → recreate the affected services, exactly as a deploy would.
	if s.pacedStartsEnabled() {
		s.renewCertsPaced(ctx, cfg, def, rd, changed, oldDigests, newDigests)
		return
	}
	if !s.gitDeploy.TryAcquire() {
		return // a deploy/another renewal holds the lock; retry next tick
	}
	defer s.gitDeploy.Release()
	defer s.beginForeground()()

	repo, err := git.Open(s.gitObjectDir(slug))
	if err != nil {
		s.log.Warn("cert-renew: open repo failed", "app", slug, "err", err)
		return
	}
	env := s.repoComposeEnv(ctx, repo, cfg.DeployedCommit, cfg)
	job, envFile, cleanup, ok := s.certRenewTarget(slug, env)
	defer cleanup()
	if !ok {
		return
	}
	// Suppress the supervisor for this app while we intentionally recreate it.
	defer s.leaseExpectedDown(ctx, slug)()
	job.EnvFile, job.Action = envFile, append([]string{"up", "-d", "--no-build", "--force-recreate", "--"}, changed...)
	recreateStart := time.Now()
	rerr := s.runner.Run(ctx, job, func(l string) { s.log.Debug("cert-renew", "out", l) })
	s.recordStart(slug, "", recreateStart, false)
	if rerr != nil {
		s.log.Warn("cert-renew: recreate failed", "app", slug, "services", changed, "err", rerr)
		return
	}
	if werr := s.writeDigestState(rd, newDigests); werr != nil {
		s.log.Warn("cert-renew: could not record digests", "app", slug, "err", werr)
	}
	s.reconcileEdgeAfter(ctx) // the recreated containers have new addresses
	s.log.Info("cert-renew: renewed leaf synced + services recreated", "app", slug, "services", changed)
	_ = s.audit.Log(ctx, audit.Event{
		Actor: "system", Action: "cert_renew", Target: slug, Outcome: audit.OK,
		Level: audit.Security, Detail: "recreated: " + strings.Join(changed, ","),
	})
}

// renewalDigests is managedDigests for a renewal: a cert binding the app's compose file shows its service
// without (one added on the dashboard since the last deploy, which the next deploy's compose mounts) is left
// out, so copying its certificate recreates nothing: the service can't see the copy until then.
//
// Intentional: only a binding the compose file positively shows its service without is left out. When the
// file can't be read or its mounts can't be judged, or it doesn't define the service, every binding counts
// and the renewal recreates as before: leaving out one that is mounted would keep the service on its old
// certificate.
func (s *Server) renewalDigests(slug, rd string, def *definition.Definition) map[string]string {
	data, err := s.readOwnComposeFile(slug)
	if err != nil {
		return s.managedDigests(rd, def)
	}
	deps, err := compose.DependsOn(data)
	if err != nil {
		return s.managedDigests(rd, def)
	}
	binds, err := compose.BindMounts(data, rd)
	if err != nil {
		return s.managedDigests(rd, def)
	}
	mounted := map[string]bool{} // service + "\x00" + host source
	for _, b := range binds {
		mounted[b.Service+"\x00"+b.Source] = true
	}
	return s.managedDigestsOf(rd, def, func(service, host string) bool {
		if _, defined := deps.On[service]; !defined {
			return true
		}
		return mounted[service+"\x00"+filepath.Join(rd, filepath.FromSlash(definition.ManagedCertDir(service, host)))]
	})
}

// renewCertsPaced is the renewal's recreate when starts are paced: the changed services one at a time,
// dependencies first, each waited for (recreateRenewed). The whole renewal counts as a foreground
// operation, so scheduled tasks don't take the docker slot in its settle gaps.
func (s *Server) renewCertsPaced(ctx context.Context, cfg gitstore.Config, def *definition.Definition, rd string, changed []string, oldDigests, newDigests map[string]string) {
	slug := cfg.Project
	defer s.beginForeground()()
	repo, err := git.Open(s.gitObjectDir(slug))
	if err != nil {
		s.log.Warn("cert-renew: open repo failed", "app", slug, "err", err)
		return
	}
	env := s.repoComposeEnv(ctx, repo, cfg.DeployedCommit, cfg)
	base, envFile, cleanup, ok := s.certRenewTarget(slug, env)
	defer cleanup()
	if !ok {
		return
	}
	base.EnvFile = envFile
	s.recreateRenewed(ctx, slug, rd, def, base, changed, oldDigests, newDigests)
}

// certRenewTarget is the app's compose target for a renewal's recreate, with its env file rendered from
// env: only when the compose file is there and passes the §5.6 validator, as a deploy's would (the
// recreate creates containers from it). ok=false (logged) skips the renewal; the next tick retries it.
func (s *Server) certRenewTarget(slug string, env compose.Env) (job dockerexec.Job, envFile string, cleanup func(), ok bool) {
	cleanup = func() {}
	job, err := s.existingComposeTarget(slug)
	if err != nil {
		s.log.Warn("cert-renew: no compose file to recreate from", "app", slug, "err", err)
		return job, "", cleanup, false
	}
	if why := s.composeRefusal(slug, env, func(l string) { s.log.Warn("cert-renew: "+l, "app", slug) }); why != "" {
		s.log.Warn("cert-renew: recreate refused by the compose validator", "app", slug, "reason", why)
		return job, "", cleanup, false
	}
	app, err := s.composeApp(slug, nil)
	if err != nil {
		return job, "", cleanup, false
	}
	envFile, cleanup, err = s.renderEnvFile(app, env)
	if err != nil {
		s.log.Warn("cert-renew: render env failed", "app", slug, "err", err)
		return job, "", cleanup, false
	}
	return job, envFile, cleanup, true
}

// recreateRenewed force-recreates changed one service at a time (runRollout) and records the
// managed-file digests. The git-deploy single-flight is taken only around each docker call, never
// across a settle wait, so a renewal doesn't turn deploys and webhooks away while it waits; when a git
// operation holds it, the renewal stops without recording anything and the next tick picks up what is
// left. A service whose recreate didn't start keeps its old digest, so the next tick retries only it.
func (s *Server) recreateRenewed(ctx context.Context, slug, rd string, def *definition.Definition, base dockerexec.Job, changed []string, oldDigests, newDigests map[string]string) {
	rctx, cancel := context.WithTimeout(ctx, s.deployTimeout())
	defer cancel()
	// Suppress the supervisor for this app while we intentionally recreate it.
	defer s.leaseExpectedDown(rctx, slug)()
	gs := s.startGateSettings()
	var steps []rolloutStep
	for _, svc := range rolloutOrder(changed, lifecycleDeps(def)) {
		st := lifecycleStep(def, svc, gs)
		st.Job, st.Reap = base, true
		st.Job.Action, st.Job.Service = []string{"up", "-d", "--no-deps", "--no-build", "--force-recreate"}, svc
		steps = append(steps, st)
	}
	started := map[string]bool{}
	problems, err := s.runRollout(rctx, steps, rolloutOpts{
		App:     slug,
		OnLine:  func(l string) { s.log.Debug("cert-renew", "app", slug, "out", l) },
		Renew:   s.expectedDownRenewer(slug),
		Started: func(svc string) { started[svc] = true },
		Lock: func() bool {
			if !s.gitDeploy.TryAcquire() {
				return false
			}
			// Intentional: a git deploy that finished since this renewal began has re-synced the leaves,
			// recorded new digests and recreated what changed. Recreating the rest with this renewal's
			// env file (rendered for the commit deployed before it) could undo that deploy, so stop as
			// if it were still running.
			if !maps.Equal(readDigestState(rd), oldDigests) {
				s.gitDeploy.Release()
				return false
			}
			return true
		},
		Unlock: s.gitDeploy.Release,
	})
	recreated := make([]string, 0, len(started))
	for _, svc := range changed {
		if started[svc] {
			recreated = append(recreated, svc)
		}
	}
	// record is the digest state after this renewal: the new digest for each service it recreated, the old
	// one for the rest (retried next tick).
	record := maps.Clone(newDigests)
	for _, svc := range changed {
		if !started[svc] {
			record[svc] = oldDigests[svc]
		}
	}
	if err != nil {
		// Stopped part-way: another app's git operation holds the lock, or the renewal was interrupted. Keep
		// what was recreated, so the next tick doesn't recreate it again — unless a deploy of this app ran
		// meanwhile (the digest file moved on), whose own record then stands.
		if len(recreated) > 0 && maps.Equal(readDigestState(rd), oldDigests) {
			if werr := s.writeDigestState(rd, record); werr != nil {
				s.log.Warn("cert-renew: could not record digests", "app", slug, "err", werr)
			}
		}
		if errors.Is(err, errRolloutLocked) {
			s.log.Info("cert-renew: a git operation is running; the rest of the renewal waits for the next tick", "app", slug, "recreated", recreated)
		} else {
			s.log.Warn("cert-renew: renewal interrupted", "app", slug, "recreated", recreated, "err", err)
		}
		return
	}
	if len(recreated) == 0 {
		s.log.Warn("cert-renew: recreate failed", "app", slug, "services", changed, "problems", lifecycleProblemSummary(problems))
		return
	}
	if werr := s.writeDigestState(rd, record); werr != nil {
		s.log.Warn("cert-renew: could not record digests", "app", slug, "err", werr)
	}
	s.reconcileEdgeAfter(rctx) // the recreated containers have new addresses
	detail := "recreated: " + strings.Join(recreated, ",")
	if len(problems) > 0 {
		detail += "; problems: " + lifecycleProblemSummary(problems)
		s.log.Warn("cert-renew: renewed leaf synced; some services had problems", "app", slug, "recreated", recreated, "problems", lifecycleProblemSummary(problems))
	} else {
		s.log.Info("cert-renew: renewed leaf synced + services recreated", "app", slug, "services", recreated)
	}
	_ = s.audit.Log(ctx, audit.Event{
		Actor: "system", Action: "cert_renew", Target: slug, Outcome: audit.OK,
		Level: audit.Security, Detail: detail,
	})
}

// certNotCopiedKind is the alert for a cert binding a renewal could not copy into its app.
const certNotCopiedKind = alert.AppKindCertBindingNotCopied

// certCopyKeyPrefix starts the certNotCopiedKind dedupe key: cert-copy:<app>/<service>/<hostname>.
const certCopyKeyPrefix = "cert-copy:"

func certCopyKey(app, service, host string) string {
	return certCopyKeyPrefix + app + "/" + service + "/" + host
}

// certCopyFailure is a certCopyProblem of an app.
type certCopyFailure struct {
	App string
	certCopyProblem
}

// certCopyTick is what one renewal tick found, by certCopyKey: the bindings it did not copy, every
// binding of the apps it renewed (copied unless failing), and the apps whose definition could not be
// read.
type certCopyTick struct {
	failing map[string]certCopyFailure
	bound   map[string]bool
	unsure  map[string]bool
}

func newCertCopyTick() certCopyTick {
	return certCopyTick{failing: map[string]certCopyFailure{}, bound: map[string]bool{}, unsure: map[string]bool{}}
}

// add records the renewal of app: the bindings of def, of which those in problems were not copied.
func (t certCopyTick) add(app string, def *definition.Definition, problems []certCopyProblem) {
	for _, p := range problems {
		t.failing[certCopyKey(app, p.Service, p.Host)] = certCopyFailure{App: app, certCopyProblem: p}
	}
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			t.bound[certCopyKey(app, name, cb.Hostname)] = true
		}
	}
}

// alertCertCopies raises a certNotCopiedKind alert for each binding the tick did not copy, once while it
// lasts (critical when it was refused and its copy removed, else warning), and resolves each open one
// whose binding was copied or is no longer a cert binding of a deployed app. The open alerts are read
// back from the outbox on every tick, so a restart neither raises them again nor forgets them.
func (s *Server) alertCertCopies(ctx context.Context, tick certCopyTick) {
	if s.alertStore == nil {
		return
	}
	open, err := s.alertStore.OpenInfraAlerts(ctx, certNotCopiedKind)
	if err != nil {
		s.log.Warn("cert-renew: could not read the open alerts", "err", err)
		return
	}
	for _, key := range slices.Sorted(maps.Keys(tick.failing)) {
		if _, raised := open[key]; raised {
			continue
		}
		f := tick.failing[key]
		where := "app " + f.App + ", service " + f.Service + ": "
		level, summary := alert.LevelWarning, where+"the certificate for "+f.Host+" could not be copied into the app: "+f.Err.Error()+
			". The service keeps the copy it has; Mooring tries again every hour."
		if f.Refused {
			fix := ". Mooring removed the certificate and key it had copied into the app; fix the cert binding in mooring.yaml and deploy."
			if !f.Removed { // the error says what could not be removed
				fix = ". Fix the cert binding in mooring.yaml and deploy."
			}
			level, summary = alert.LevelCritical, where+f.Err.Error()+fix
		}
		if err := s.alertStore.EnqueueInfra(ctx, alert.Outbox{
			Target: f.App, Kind: certNotCopiedKind, Level: level, Transition: "firing",
			Summary: deployText(summary, 1000), DedupeKey: key,
		}); err != nil {
			s.log.Warn("cert-renew: could not raise the alert", "app", f.App, "hostname", f.Host, "err", err)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(open)) {
		if _, still := tick.failing[key]; still {
			continue
		}
		app, rest, ok1 := strings.Cut(strings.TrimPrefix(key, certCopyKeyPrefix), "/")
		service, host, ok2 := strings.Cut(rest, "/")
		if !ok1 || !ok2 || tick.unsure[app] {
			continue
		}
		summary := host + " is no longer a cert binding of app " + app + " (service " + service + ")"
		if tick.bound[key] { // and not failing: copied
			summary = "the certificate for " + host + " is copied into app " + app + " (service " + service + ") again"
		}
		level, ok := s.alertStore.InfraResolveLevel(ctx, key)
		if !ok {
			level = alert.LevelWarning
		}
		if err := s.alertStore.EnqueueInfra(ctx, alert.Outbox{
			Target: open[key], Kind: certNotCopiedKind, Level: level, Transition: "resolved",
			Summary: summary, DedupeKey: key,
		}); err != nil {
			s.log.Warn("cert-renew: could not resolve the alert", "app", app, "hostname", host, "err", err)
		}
	}
}

// defHasCertBindings reports whether any service binds a managed cert.
func defHasCertBindings(def *definition.Definition) bool {
	for _, svc := range def.Spec.Compose.Services {
		if len(svc.CertBindings) > 0 {
			return true
		}
	}
	return false
}
