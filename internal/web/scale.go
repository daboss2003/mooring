package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provision"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/selfheal"
)

// Scale makes *Server the auto-scaler's Scaler: it changes a service's replica count
// with a static-argv `docker compose up -d --no-deps --no-recreate --no-build --scale <svc>=<n> -- <svc>`
// through the gated write path (env render + §5.6 validation), via RunHeld — the
// scaler's safety gate already holds the one-docker-child semaphore. A protected
// project is refused (authority never widens what may run). The service positional scopes the
// call to that one service: without it compose converges every service of the project (resetting
// other scaled services to one copy and starting stopped or held ones).
func (s *Server) Scale(ctx context.Context, appProject, service string, replicas int) error {
	if s.runner == nil {
		return fmt.Errorf("write plane unavailable")
	}
	if s.cfg.IsProtectedProject(appProject) {
		return fmt.Errorf("refusing to scale a protected project %q", appProject)
	}
	var app *monitor.App
	if snap := s.snapshot(); snap != nil {
		app = snap.AppByProject(appProject)
	}
	if app == nil {
		return fmt.Errorf("app %q not found", appProject)
	}
	// The compose target comes from the app's name, never from the snapshot's (container label) view.
	target, err := s.existingComposeTarget(appProject)
	if err != nil {
		return fmt.Errorf("%s: %w", appProject, err)
	}
	capp, err := s.composeApp(appProject, app)
	if err != nil {
		return err
	}
	env := s.composeEnv(capp)
	envFile, cleanup, err := s.renderEnvFile(capp, env)
	defer cleanup()
	if err != nil {
		return fmt.Errorf("render env file: %w", err)
	}
	if res, review := s.validateAppCompose(appProject, env), s.cfg.ComposeValidation.Mode == "review"; res.Refused(review) {
		return fmt.Errorf("compose validation failed (%d findings)", len(res.Refusing(review)))
	}
	// Read again with the slot held: a deploy's stop step may have taken the lease since the tick read it.
	if err := s.leaseRecheck("scale", appProject, service); err != nil {
		return err
	}
	target.EnvFile = envFile
	return s.runner.RunHeld(ctx, scaleJob(target, service, replicas), nil)
}

// scaleJob is the compose call that sets service's copy count to replicas; target is the app's compose
// target with its env file.
func scaleJob(target dockerexec.Job, service string, replicas int) dockerexec.Job {
	job := target
	job.Action = []string{"up", "-d", "--no-deps", "--no-recreate", "--no-build", "--scale", service + "=" + strconv.Itoa(replicas)}
	job.Service = service
	return job
}

// RemoveReplica removes copies of one service by id (`docker rm -f -- <id>…`) for the autoscaler: the
// operator's "Stop this copy", the copies it sheds from a service self-healing gave up on, and a down-move
// of a service with a stopped copy. Called with the one-docker-child semaphore already held (the scaler takes
// it first, like Scale). A protected project is refused, and so is any id that isn't a container of the
// service in the current snapshot. The app's expected_down lease is read again with the slot held
// (selfheal.ErrLeased: nothing ran).
func (s *Server) RemoveReplica(ctx context.Context, appProject, service string, ids []string) error {
	if s.runner == nil {
		return fmt.Errorf("write plane unavailable")
	}
	if s.cfg.IsProtectedProject(appProject) {
		return fmt.Errorf("refusing to modify a protected project %q", appProject)
	}
	var app *monitor.App
	if snap := s.snapshot(); snap != nil {
		app = snap.AppByProject(appProject)
	}
	if app == nil {
		return fmt.Errorf("app %q not found", appProject)
	}
	for _, id := range ids {
		if !hexIDRe.MatchString(id) || !serviceHasCopy(*app, service, id) {
			return fmt.Errorf("container %s is not a copy of %s/%s", shortContainerID(id), appProject, service)
		}
	}
	// Read again with the slot held: a deploy's stop step may have taken the lease since the tick read it.
	if err := s.leaseRecheck("scale", appProject, service); err != nil {
		return err
	}
	return s.runner.RemoveContainersHeld(ctx, ids, nil)
}

// copiesNotListed is the refusal of "Stop this copy" (runLifecycle) and of ±1 replica (handleReplicaNudge) while the
// latest container list is capped (monitor.Snapshot.Truncated): copies of the service can be missing from it.
const copiesNotListed = "this host runs more containers than Mooring lists (500), so the copies of this service can't all be seen; nothing was changed"

// SetReplicaNudger wires the scaler's manual ±replica entry point (set post-construction by
// cmd_serve, like the circuit clearer, to avoid an import cycle with the watcher goroutine).
func (s *Server) SetReplicaNudger(f func(app, service string, delta int)) { s.replicaNudger = f }

// SetReplicaStopper wires the scaler's targeted per-replica stop (remove one specific copy). Set
// post-construction like SetReplicaNudger.
func (s *Server) SetReplicaStopper(f func(app, service, containerID string)) { s.replicaStopper = f }

// SetRemovalNoter wires the scaler's record of copies removed by id outside it (scale.Watcher.NoteRemoval):
// Remediate calls it after removing copies of a service, with the docker slot still held, so the scaler plans
// no removal of its own on a view taken before. f must not block. Set post-construction like SetReplicaNudger;
// nil unsets it.
func (s *Server) SetRemovalNoter(f func(app, service string)) {
	if f == nil {
		s.removalNoter.Store(nil)
		return
	}
	s.removalNoter.Store(&f)
}

// handleReplicaNudge applies a manual one-step replica change (dir=up/down → +1/−1) to a scalable
// service. Only a service with an ENABLED scaling policy can be nudged — the scaler manages only
// those, and the change is bounded by that policy + host capacity on the next tick, then rejoins
// normal autoscaling. Auth+CSRF gated; protected projects refused; audited.
func (s *Server) handleReplicaNudge(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	service := r.PathValue("service")
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	var delta int
	switch r.PathValue("dir") {
	case "up":
		delta = 1
	case "down":
		delta = -1
	default:
		http.Error(w, "unknown direction", http.StatusNotFound)
		return
	}
	if s.scaling == nil {
		http.Error(w, "scaling unavailable", http.StatusServiceUnavailable)
		return
	}
	// Only a scaler-managed (enabled-policy) service can be nudged; otherwise the tick would
	// silently drop the request (it steps only enabled policies).
	pr, ok, err := s.scaling.PolicyFor(scale.Key{App: project, Service: service})
	if err != nil {
		// Fail closed, and say so: nothing is queued for a policy that can't be read.
		s.log.Warn("replica nudge: the scaling policy can't be read", "project", project, "service", service, "err", err)
		http.Error(w, "the scaling policy can't be read; try again later", http.StatusServiceUnavailable)
		return
	}
	if !ok || !pr.Enabled {
		http.Error(w, "auto-scaling is not enabled for this service", http.StatusBadRequest)
		return
	}
	// The scaler makes no scale call while the container list is capped: nothing is queued for it.
	if snap := s.snapshot(); snap != nil && snap.Truncated {
		http.Error(w, copiesNotListed, http.StatusConflict)
		return
	}
	// The scaler never adds a copy to a service self-healing gave up on: the tick would drop the +1.
	if delta > 0 {
		states, err := s.readSupervisorStates(project)
		if err != nil {
			// Fail closed: the scaler doesn't scale while this state can't be read either.
			s.log.Warn("replica +1: the self-healing state can't be read", "project", project, "service", service, "err", err)
			http.Error(w, "the self-healing state can't be read; try again later", http.StatusServiceUnavailable)
			return
		}
		if states[service] == string(selfheal.CircuitOpen) {
			http.Error(w, "self-healing gave up on this service; clear its self-heal circuit first", http.StatusConflict)
			return
		}
	}
	if s.replicaNudger != nil {
		s.replicaNudger(project, service, delta)
	}
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "scale_nudge_" + r.PathValue("dir"), Target: project + "/" + service, Outcome: audit.OK, Level: audit.Info})
	http.Redirect(w, r, "/apps/"+url.PathEscape(project)+"/services/"+url.PathEscape(service), http.StatusSeeOther)
}

// handleScalingSave persists a per-service scaling policy. Enabling scaling is hard-
// gated: a protected project, a stateful image (C4 — refused at the chokepoint, not
// merely attested), or an invalid policy / missing reservation is rejected.
func (s *Server) handleScalingSave(w http.ResponseWriter, r *http.Request) {
	if s.scaling == nil {
		http.Error(w, "scaling unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	_ = r.ParseForm()
	service := r.PostFormValue("service")
	if service == "" {
		http.Error(w, "service is required", http.StatusUnprocessableEntity)
		return
	}
	enabled := r.PostFormValue("enabled") == "on"
	// The form's min= is only the browser's: a negative reservation gets the refusal mooring.yaml gets
	// (definition.validateNewInput), before anything is written.
	if sc := scalingFromForm(service, enabled, r); sc.PerReplicaMemMiB < 0 || sc.PerReplicaCPUMilli < 0 {
		key := "per_replica_mem_mib"
		if sc.PerReplicaMemMiB >= 0 {
			key = "per_replica_cpu_milli"
		}
		http.Error(w, fmt.Sprintf("scaling %q: %s must be >= 0", service, key), http.StatusUnprocessableEntity)
		return
	}

	if enabled {
		// The service must exist in the running deployment, so the C4 image gate is
		// actually evaluated (a typo'd / not-yet-deployed service can't slip enablement
		// past the denylist).
		img := s.serviceImage(project, service)
		if img == "" {
			http.Error(w, "service not found in the running deployment", http.StatusUnprocessableEntity)
			return
		}
		// C4 hard gate: never scale a known stateful/clustered image, whatever the
		// operator attests — scaling a database risks data corruption.
		if scale.StatefulImage(img) {
			http.Error(w, "this service runs a stateful image ("+img+") and cannot be auto-scaled (C4)", http.StatusUnprocessableEntity)
			return
		}
		// C1/C2/C3/C6 attestation: the operator must confirm the candidacy contract.
		if r.PostFormValue("attest") != "on" {
			http.Error(w, "you must confirm the service is a stateless, edge-fronted HTTP service with no fixed host port and no read-write volume", http.StatusUnprocessableEntity)
			return
		}
	}

	// Write-back: a dashboard edit updates the CANONICAL mooring.yaml (the source of
	// truth) and reconciles the scale store FROM it — so editing here is the same as
	// editing the file. If the app has no canonical yet (never deployed under the
	// canonical store), fall back to writing the projection directly, after the same
	// copies check (noDefinitionScalingCheck).
	var readErr error
	if s.defStore != nil {
		def, derr := s.defStore.Current(project)
		if derr != nil {
			readErr = derr
			s.log.Warn("scaling save: can't read the app's stored definition", "project", project, "err", derr)
		}
		if derr == nil && def != nil {
			// Preserve custom metrics (source: edge / source: ops): they're deploy-time config authored
			// in mooring.yaml, NOT editable in this CPU/mem panel, and must survive a dashboard tune.
			entry := preserveMetrics(def.Spec.Scaling, scalingFromForm(service, enabled, r))
			def.Spec.Scaling = upsertScaling(def.Spec.Scaling, entry)
			// More than one copy of a service the copies can't share is refused like `replicas` in
			// mooring.yaml. Intentional: only this check, not the whole ValidateForSubmit: a rule for new
			// input that the stored definition predates would block every scaling edit of the app.
			if err := definition.CheckScalingCopies(&def.Spec, entry); err != nil {
				http.Error(w, "scaling policy rejected: "+err.Error(), http.StatusUnprocessableEntity)
				return
			}
			if err := s.applyDefinition(r.Context(), project, def, "dashboard: scaling "+service, ""); err != nil {
				http.Error(w, "scaling policy rejected: "+err.Error(), http.StatusUnprocessableEntity)
				return
			}
			_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "scaling_policy_save", Target: project + "/" + service, Outcome: audit.OK, Level: audit.Security})
			http.Redirect(w, r, "/apps/"+project+"/services/"+url.PathEscape(service), http.StatusSeeOther)
			return
		}
	}

	entry := scalingFromForm(service, enabled, r)
	if err := s.noDefinitionScalingCheck(project, entry, readErr); err != nil {
		http.Error(w, "scaling policy rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	pr := scalingPolicyRow(entry)
	if err := s.scaling.SavePolicy(r.Context(), scale.Key{App: project, Service: service}, pr); err != nil {
		http.Error(w, "scaling policy rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "scaling_policy_save", Target: project + "/" + service, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/apps/"+project+"/services/"+url.PathEscape(service), http.StatusSeeOther)
}

// noDefinitionScalingCheck is definition.CheckScalingCopies for a scaling save of an app with no stored
// definition to read the service from (readErr: there is one, but it can't be read). A legacy provisioned
// app is checked against the service in its stored spec; any other app is refused.
func (s *Server) noDefinitionScalingCheck(project string, entry definition.Scaling, readErr error) error {
	// Intentional: an entry that can't run more than one copy (disabled, or max(min, max) <= 1) is saved
	// unchecked, as CheckScalingCopies passes it without reading the service: it adds no copy, and turning
	// autoscaling off must not need a readable definition.
	if !entry.Enabled || max(entry.Min, entry.Max) <= 1 {
		return nil
	}
	if readErr != nil {
		return fmt.Errorf("app %q's stored mooring.yaml can't be read — deploy it again, then set scaling", project)
	}
	if s.provStore != nil {
		app, ok, err := s.provStore.Get(project)
		if err != nil {
			s.log.Warn("scaling save: can't read the app's provisioned spec", "project", project, "err", err)
			return fmt.Errorf("app %q's stored spec can't be read", project)
		}
		if ok {
			spec, err := provisionedScalingSpec(app, entry.Service)
			if err != nil {
				return err
			}
			return definition.CheckScalingCopies(spec, entry)
		}
	}
	return fmt.Errorf("app %q has no stored mooring.yaml yet — deploy it once, then set scaling", project)
}

// provisionedScalingSpec is a definition spec holding what CheckScalingCopies reads (image, volumes,
// ports) of the service named service in a legacy provisioned app's stored spec.
func provisionedScalingSpec(app provstore.App, service string) (*definition.Spec, error) {
	var ps provision.Spec
	if err := json.Unmarshal([]byte(app.SpecJSON), &ps); err != nil || ps.Slug != app.Slug {
		return nil, fmt.Errorf("app %q's stored spec can't be read", app.Slug)
	}
	for _, svc := range ps.Services {
		if svc.Name != service {
			continue
		}
		d := definition.Service{Image: svc.Image}
		for _, v := range svc.Volumes {
			d.Volumes = append(d.Volumes, definition.Volume{Name: v.Name, Source: v.Source, Target: v.Target, ReadOnly: v.ReadOnly})
		}
		for _, p := range svc.Ports {
			d.Ports = append(d.Ports, definition.Port{Internal: p.Internal, Publish: p.Publish, Public: p.Public, Protocol: p.Protocol, Published: p.Published})
		}
		spec := &definition.Spec{}
		spec.Compose.Services = map[string]definition.Service{service: d}
		return spec, nil
	}
	return nil, fmt.Errorf("service %q is not in app %q's stored spec", service, app.Slug)
}

// scalingFromForm builds a definition scaling entry from the dashboard form.
func scalingFromForm(service string, enabled bool, r *http.Request) definition.Scaling {
	// The "scale on CPU/memory" checkbox (checked = on). A checkbox sends nothing when unchecked, so
	// absence = off. Recorded explicitly (the dashboard owns the policy).
	scaleOnCPUMem := r.PostFormValue("scale_on_cpu_mem") == "on"
	return definition.Scaling{
		Service:            service,
		Enabled:            enabled,
		Min:                atoiDefault(r.PostFormValue("min"), 1),
		Max:                atoiDefault(r.PostFormValue("max"), 1),
		UpCPUPct:           atofDefault(r.PostFormValue("up_cpu"), 80),
		DownCPUPct:         atofDefault(r.PostFormValue("down_cpu"), 40),
		UpMemPct:           atofDefault(r.PostFormValue("up_mem"), 80),
		DownMemPct:         atofDefault(r.PostFormValue("down_mem"), 40),
		PerReplicaMemMiB:   atoiDefault(r.PostFormValue("per_replica_mem_mib"), 0),
		PerReplicaCPUMilli: atoiDefault(r.PostFormValue("per_replica_cpu_milli"), 0),
		BreachForSecs:      atoiDefault(r.PostFormValue("breach_for"), 60),
		CooldownUpSecs:     atoiDefault(r.PostFormValue("cooldown_up"), 60),
		CooldownDownSecs:   atoiDefault(r.PostFormValue("cooldown_down"), 300),
		ScaleOnCPUMem:      &scaleOnCPUMem,
	}
}

// upsertScaling replaces the entry for e.Service (or appends it), so the canonical
// holds exactly one policy per service.
// preserveMetrics carries an existing service's custom metrics (source: edge/ops) into a
// dashboard-form entry, which never sets them (scalingFromForm covers only CPU/mem/min/max). Without
// this, a dashboard scaling save would REPLACE the entry and silently drop mooring.yaml-authored
// signals. Metrics are edited in the file, not this panel; here we only keep them intact.
func preserveMetrics(existing []definition.Scaling, entry definition.Scaling) definition.Scaling {
	for _, ex := range existing {
		if ex.Service == entry.Service {
			entry.Metrics = ex.Metrics
			break
		}
	}
	return entry
}

func upsertScaling(list []definition.Scaling, e definition.Scaling) []definition.Scaling {
	for i := range list {
		if list[i].Service == e.Service {
			list[i] = e
			return list
		}
	}
	return append(list, e)
}

// scalingDesired returns the per-service desired replica count for a project (the
// controller's current target), for the read-only app view.
func (s *Server) scalingDesired(project string) map[string]int {
	out := map[string]int{}
	if s.scaling == nil {
		return out
	}
	states, err := s.scaling.LoadStates()
	if err != nil {
		return out
	}
	for k, st := range states {
		if k.App == project {
			out[k.Service] = st.Replicas
		}
	}
	return out
}

// serviceImage returns a service's image from the latest snapshot ("" if unknown).
func (s *Server) serviceImage(project, service string) string {
	snap := s.snapshot()
	if snap == nil {
		return ""
	}
	app := snap.AppByProject(project)
	if app == nil {
		return ""
	}
	for _, svc := range app.Services {
		if svc.Service == service {
			return svc.Image
		}
	}
	return ""
}

func atoiDefault(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

func atofDefault(s string, def float64) float64 {
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return def
}
