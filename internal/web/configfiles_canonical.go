package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
)

// configfiles_canonical.go backs the config-files editor: config files + cert bindings
// are dashboard-EDITABLE per service (persisted to the app's stored definition and
// reconciled), like scaling and ops. They may also be declared in mooring.yaml, which
// seeds them on deploy. (Edge & L4 routes are NOT editable here — they come read-only
// from the repo's mooring.yaml.) The legacy app-level cfgStore editor (configfiles.go)
// stays for provisioned apps with no stored definition; a one-time migration moves
// legacy rows into the per-service model.

// currentDef returns the app's canonical definition, or nil when there is none (no
// definition store, a read error, or a legacy provisioned app). The config-files and
// cert-binding editors use configDef, which tells a read error apart.
func (s *Server) currentDef(project string) *definition.Definition {
	if s.defStore == nil {
		return nil
	}
	def, err := s.defStore.Current(project)
	if err != nil {
		return nil
	}
	return def
}

// configDef is the app's canonical definition for the config-files and cert-binding editors: nil, nil when
// it has none (the legacy cfgStore editor then). One that is stored but can't be read (a wrong MAC after a
// key change, a damaged row) is an error, never a reason to fall back to the legacy editor
// (unreadableDefinition is the refusal).
func (s *Server) configDef(project string) (*definition.Definition, error) {
	if s.defStore == nil {
		return nil, nil
	}
	def, err := s.defStore.Current(project)
	if err != nil {
		s.log.Warn("config files: can't read the app's stored definition", "project", project, "err", err)
		return nil, err
	}
	return def, nil
}

// unreadableDefinition is the refusal of an editor action (verb: "change cert bindings", …) for an app whose
// stored mooring.yaml can't be read (configDef), worded as the scaling form's (noDefinitionScalingCheck).
func unreadableDefinition(w http.ResponseWriter, project, verb string) {
	http.Error(w, fmt.Sprintf("app %q's stored mooring.yaml can't be read — deploy it again, then %s", project, verb), http.StatusUnprocessableEntity)
}

// The refusals of a dashboard cert-binding add or delete while the git-deploy gate is busy (certBindingGate).
const (
	certBindingDeployRunning = "a deploy of this app is running — try again when it finishes"
	certBindingGateBusy      = "a deploy or another git operation is running — try again when it finishes"
)

// certBindingGate takes the git-deploy gate for a dashboard cert-binding add or delete of project, without
// waiting, as a certificate renewal takes it, and returns its release. A deploy holds the gate from start to
// end and writes the app's cert-binding rows long before it copies the keys and stores its mooring.yaml: a
// delete in between would leave the binding and its key copy with no row, so other apps' routes on the
// hostname would no longer be refused. why (409) is the refusal while the gate is busy: the app's own deploy
// (deployRunning) or any other git operation, which the gate doesn't tell apart.
func (s *Server) certBindingGate(project string) (release func(), why string) {
	if s.gitDeploy == nil {
		return func() {}, ""
	}
	if !s.gitDeploy.TryAcquire() {
		if s.deployRunning(project) {
			return nil, certBindingDeployRunning
		}
		return nil, certBindingGateBusy
	}
	return s.gitDeploy.Release, ""
}

// canonServiceNames returns the app's service names, sorted (for the editor selects).
func canonServiceNames(def *definition.Definition) []string {
	names := make([]string, 0, len(def.Spec.Compose.Services))
	for n := range def.Spec.Compose.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// populateCanonicalConfig fills the view from the canonical (per-service) config files
// + cert bindings, plus the service list for the add/update selects, plus any legacy
// cfgStore rows still awaiting migration into the canonical.
func (s *Server) populateCanonicalConfig(data *tmplData, def *definition.Definition, project string) {
	data.ConfigCanonical = true
	data.ConfigServices = canonServiceNames(def)
	for _, name := range data.ConfigServices {
		svc := def.Spec.Compose.Services[name]
		for _, cf := range svc.ConfigFiles {
			secretBearing := configFileSecretBearing(svc, cf)
			src := "(inline)"
			if cf.Repo != "" {
				src = cf.Repo
			}
			mode := "0640"
			if secretBearing {
				mode = "0600"
			}
			data.ManagedFiles = append(data.ManagedFiles, configFileView{
				Service: name, Name: path.Base(cf.Mount), Mount: cf.Mount, RelPath: cf.Mount,
				Source: src, Bindings: bindingViewsFromCanonical(cf.Bindings),
				SecretBearing: secretBearing, Mode: mode,
			})
		}
		for _, cb := range svc.CertBindings {
			data.CertBindings = append(data.CertBindings, certBindingView{
				Service: name, Hostname: cb.Hostname, Mount: cb.Mount, Required: true,
			})
		}
	}
	// Legacy rows still in the app-level store → offer migration into the canonical.
	if s.cfgStore != nil {
		if legacy, err := s.cfgStore.ConfigFiles(project); err == nil {
			for _, f := range legacy {
				data.LegacyFiles = append(data.LegacyFiles, configFileView{
					Name: f.Name, RelPath: f.RelPath, Bindings: legacyBindingViews(f.Bindings),
					SecretBearing: f.SecretBearing,
				})
			}
		}
	}
}

// configFileSecretBearing reports whether rendering this config file would emit a
// secret value (a secret: binding, or an env: binding backed by a secret) — so the
// view + the materialized file are tightened to 0600.
func configFileSecretBearing(svc definition.Service, cf definition.ConfigFile) bool {
	for _, b := range cf.Bindings {
		if b.Secret != "" {
			return true
		}
		if b.Env != "" {
			if ev, ok := svc.Env[b.Env]; ok && ev.Secret != "" {
				return true
			}
		}
	}
	return false
}

// bindingViewsFromCanonical renders a canonical binding map (sorted) for display.
func bindingViewsFromCanonical(bs map[string]definition.Binding) []bindingView {
	keys := make([]string, 0, len(bs))
	for k := range bs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]bindingView, 0, len(keys))
	for _, k := range keys {
		out = append(out, bindingView{Key: k, Source: bindingSourceString(bs[k])})
	}
	return out
}

// bindingSourceString renders one binding as its editor source string.
func bindingSourceString(b definition.Binding) string {
	switch {
	case b.Secret != "":
		return "secret:" + b.Secret
	case b.Env != "":
		return "env:" + b.Env
	case b.App != "":
		return "app:" + b.App
	case b.Cert != "":
		return "cert:" + b.Cert
	default:
		return "literal:" + b.Value
	}
}

// parseCanonicalBindings parses "key=source" lines into canonical bindings. source is
// one of secret:NAME, env:NAME, app:FIELD, cert:HOST.field, literal:VALUE. Field-level
// validity (declared secret, same-service cert, …) is re-checked by applyDefinition.
func parseCanonicalBindings(text string) (map[string]definition.Binding, error) {
	out := map[string]definition.Binding{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.IndexByte(line, '=')
		if i <= 0 {
			return nil, fmt.Errorf("binding line %q must be key=source", line)
		}
		key := strings.TrimSpace(line[:i])
		b, err := parseBindingSourceStr(strings.TrimSpace(line[i+1:]))
		if err != nil {
			return nil, fmt.Errorf("binding %q: %v", key, err)
		}
		out[key] = b
	}
	return out, nil
}

func parseBindingSourceStr(src string) (definition.Binding, error) {
	kind, arg, ok := strings.Cut(src, ":")
	if !ok || arg == "" {
		return definition.Binding{}, fmt.Errorf("source %q must be kind:arg (secret|env|app|cert|literal)", src)
	}
	switch kind {
	case "secret":
		return definition.Binding{Secret: arg}, nil
	case "env":
		return definition.Binding{Env: arg}, nil
	case "app":
		return definition.Binding{App: arg}, nil
	case "cert":
		return definition.Binding{Cert: arg}, nil
	case "literal":
		return definition.Binding{Value: arg}, nil
	default:
		return definition.Binding{}, fmt.Errorf("unknown source kind %q (secret|env|app|cert|literal)", kind)
	}
}

// --- config-file write-back ---

func (s *Server) saveCanonicalConfigFile(w http.ResponseWriter, r *http.Request, def *definition.Definition, project string) {
	service := strings.TrimSpace(r.PostFormValue("service"))
	mount := strings.TrimSpace(r.PostFormValue("mount"))
	svc, ok := def.Spec.Compose.Services[service]
	if !ok {
		http.Error(w, "unknown service "+service, http.StatusUnprocessableEntity)
		return
	}
	bindings, err := parseCanonicalBindings(r.PostFormValue("bindings"))
	if err != nil {
		http.Error(w, "config file rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	svc.ConfigFiles = upsertConfigFileByMount(svc.ConfigFiles, definition.ConfigFile{
		Template: r.PostFormValue("template"), Mount: mount, Bindings: bindings,
	})
	def.Spec.Compose.Services[service] = svc
	if err := s.applyDefinition(r.Context(), project, def, "dashboard: config-file "+service+" "+mount, ""); err != nil {
		http.Error(w, "config file rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "config_file_save", Target: project + "/" + service + mount, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

func (s *Server) deleteCanonicalConfigFile(w http.ResponseWriter, r *http.Request, def *definition.Definition, project string) {
	service := strings.TrimSpace(r.PostFormValue("service"))
	mount := strings.TrimSpace(r.PostFormValue("mount"))
	svc, ok := def.Spec.Compose.Services[service]
	if !ok {
		http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
		return
	}
	svc.ConfigFiles = removeConfigFileByMount(svc.ConfigFiles, mount)
	def.Spec.Compose.Services[service] = svc
	if err := s.applyDefinition(r.Context(), project, def, "dashboard: config-file delete "+service+" "+mount, ""); err != nil {
		http.Error(w, "delete rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "config_file_delete", Target: project + "/" + service + mount, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

// --- cert-binding write-back ---

// The answers when a dashboard cert-binding add or delete saved the definition but could not write or
// remove the binding's row in the cert store (what the edge issues certificates for, and what other
// apps' routes are checked against). Saving the binding again writes the row; a deleted binding is no
// longer listed, so it is added back and deleted again.
const (
	dashboardCertAddFailed    = "cert binding saved, but it could not be registered with the edge — save it again"
	dashboardCertDeleteFailed = "cert binding removed, but it could not be unregistered from the edge — add it again, then delete it"
)

// dashboardCertCopyNotRemoved is the answer when a dashboard delete removed the binding and its row, but not
// the certificate and key a deploy copied into the app for it (removeCertCopy). The app's containers mount
// the copy until its next deploy.
const dashboardCertCopyNotRemoved = "cert binding removed, but the copy of its certificate and key in the app directory could not be removed — deploy the app so its containers no longer mount it"

// dashboardCertWriteTimeout bounds a dashboard cert-binding add or delete's writes (certBindingWriteCtx). A
// var so tests can shrink it.
var dashboardCertWriteTimeout = time.Minute

// certBindingWriteCtx is the context of a dashboard cert-binding add or delete's writes: the definition,
// the row, the key copy's removal and the audit record. A closed browser tab doesn't cancel them, so the
// definition is never left with a binding its row doesn't match. The row and the copy get one of their own,
// taken once the definition is saved: saving it also reconciles the edge and the L4 load balancer, which
// can use up a budget.
func certBindingWriteCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), dashboardCertWriteTimeout)
}

func (s *Server) saveCanonicalCertBinding(w http.ResponseWriter, r *http.Request, def *definition.Definition, project string) {
	service := strings.TrimSpace(r.PostFormValue("service"))
	hostname := strings.TrimSpace(r.PostFormValue("hostname"))
	mount := strings.TrimSpace(r.PostFormValue("mount"))
	svc, ok := def.Spec.Compose.Services[service]
	if !ok {
		http.Error(w, "unknown service "+service, http.StatusUnprocessableEntity)
		return
	}
	cb := definition.CertBinding{Hostname: hostname, Mount: mount}
	svc.CertBindings = upsertCertBindingByHost(svc.CertBindings, cb)
	def.Spec.Compose.Services[service] = svc
	actx, acancel := certBindingWriteCtx(r)
	defer acancel()
	if err := s.applyDefinition(actx, project, def, "dashboard: cert-binding "+service+" "+hostname, ""); err != nil {
		http.Error(w, "cert binding rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	ctx, cancel := certBindingWriteCtx(r)
	defer cancel()
	_ = s.audit.Log(ctx, audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "cert_binding_save", Target: project + "/" + service + "/" + hostname, Outcome: audit.OK, Level: audit.Security})
	// Registered as a deploy registers it, once the definition holds it: the edge issues the certificate now,
	// and other apps' new routes on the hostname are refused.
	if err := s.registerDashboardCertBinding(ctx, project, service, cb); err != nil {
		s.log.Warn("dashboard cert binding: could not write its row", "project", project, "service", service, "hostname", hostname, "err", err)
		http.Error(w, dashboardCertAddFailed, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

func (s *Server) deleteCanonicalCertBinding(w http.ResponseWriter, r *http.Request, def *definition.Definition, project string) {
	service := strings.TrimSpace(r.PostFormValue("service"))
	hostname := strings.TrimSpace(r.PostFormValue("hostname"))
	svc, ok := def.Spec.Compose.Services[service]
	if !ok {
		http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
		return
	}
	// The hostnames of the entries the delete removes, as the definition has them (they passed its hostname
	// check): the folder of their key copies is built from these, never from the form's value.
	var dropped []string
	for _, cb := range svc.CertBindings {
		if cb.Hostname == hostname {
			dropped = append(dropped, cb.Hostname)
		}
	}
	svc.CertBindings = removeCertBindingByHost(svc.CertBindings, hostname)
	def.Spec.Compose.Services[service] = svc
	actx, acancel := certBindingWriteCtx(r)
	defer acancel()
	if err := s.applyDefinition(actx, project, def, "dashboard: cert-binding delete "+service+" "+hostname, ""); err != nil {
		http.Error(w, "delete rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	ctx, cancel := certBindingWriteCtx(r)
	defer cancel()
	_ = s.audit.Log(ctx, audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "cert_binding_delete", Target: project + "/" + service + "/" + hostname, Outcome: audit.OK, Level: audit.Security})
	// Its row goes too, once the definition no longer holds it, with the certificate and key copied for it
	// (also when it has no row): the edge stops issuing the certificate, and another app may route or bind the
	// hostname. A row the legacy form saved stays. (The hostname is matched exactly in the definition, so
	// another spelling removes nothing there and keeps the row.)
	if !serviceBindsHost(def.Spec.Compose.Services[service], hostname) {
		if err := s.unregisterDashboardCertBinding(ctx, project, service, hostname, dropped); err != nil {
			msg := dashboardCertDeleteFailed
			if errors.Is(err, errCopyNotRemoved) {
				msg = dashboardCertCopyNotRemoved
			}
			s.log.Warn("dashboard cert binding: could not remove its row or key copy", "project", project, "service", service, "hostname", hostname, "err", err)
			http.Error(w, msg, http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

// serviceBindsHost reports whether svc has a cert binding on hostname (compared as cfgstore.NormalHostname).
func serviceBindsHost(svc definition.Service, hostname string) bool {
	for _, cb := range svc.CertBindings {
		if cfgstore.NormalHostname(cb.Hostname) == cfgstore.NormalHostname(hostname) {
			return true
		}
	}
	return false
}

// --- legacy → canonical migration (operator assigns a service + mount) ---

// handleConfigFileMigrate moves one legacy app-level config file into the canonical
// per-service model. The operator picks the target service + container mount; the
// stored template + bindings are carried over (cert: bindings are remapped from the
// legacy binding NAME to its hostname). applyDefinition re-validates the result, and
// only on success is the legacy row removed (fail-safe: a reject leaves it in place).
func (s *Server) handleConfigFileMigrate(w http.ResponseWriter, r *http.Request) {
	if s.cfgStore == nil || s.defStore == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	def, derr := s.configDef(project)
	if derr != nil {
		unreadableDefinition(w, project, "migrate config files")
		return
	}
	if def == nil {
		http.Error(w, "no canonical mooring.yaml to migrate into", http.StatusConflict)
		return
	}
	name := r.PostFormValue("name")
	service := strings.TrimSpace(r.PostFormValue("service"))
	mount := strings.TrimSpace(r.PostFormValue("mount"))
	svc, ok := def.Spec.Compose.Services[service]
	if !ok {
		http.Error(w, "unknown service "+service, http.StatusUnprocessableEntity)
		return
	}
	files, err := s.cfgStore.ConfigFiles(project)
	if err != nil {
		http.Error(w, "could not read legacy files", http.StatusInternalServerError)
		return
	}
	var legacy *legacyConfigFile
	for i := range files {
		if files[i].Name == name {
			legacy = &legacyConfigFile{template: files[i].Template.Reveal(), bindings: files[i].Bindings}
			break
		}
	}
	if legacy == nil {
		http.Error(w, "legacy config file not found", http.StatusNotFound)
		return
	}
	bindings, err := s.convertLegacyBindings(project, legacy.bindings)
	if err != nil {
		http.Error(w, "migration rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	svc.ConfigFiles = upsertConfigFileByMount(svc.ConfigFiles, definition.ConfigFile{
		Template: legacy.template, Mount: mount, Bindings: bindings,
	})
	def.Spec.Compose.Services[service] = svc
	if err := s.applyDefinition(r.Context(), project, def, "dashboard: migrate config-file "+name+" → "+service+mount, ""); err != nil {
		http.Error(w, "migration rejected (legacy file kept): "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	_ = s.cfgStore.DeleteConfigFile(r.Context(), project, name) // only after a clean apply
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "config_file_migrate", Target: project + "/" + name + " → " + service + mount, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

type legacyConfigFile struct {
	template string
	bindings []cfgfile.Binding
}

// convertLegacyBindings maps legacy cfgfile.Binding (Key + "kind:arg" Source) to the
// canonical Binding type. A cert source names a legacy binding NAME (as materializeConfigFiles
// finds it: certBindingLookup); it is remapped to that binding's hostname (the canonical
// references certs by hostname).
func (s *Server) convertLegacyBindings(project string, bs []cfgfile.Binding) (map[string]definition.Binding, error) {
	var certs *certBindingLookup
	out := map[string]definition.Binding{}
	for _, b := range bs {
		kind, arg, err := cfgfile.ParseSource(b.Source)
		if err != nil {
			return nil, err
		}
		switch kind {
		case "secret":
			out[b.Key] = definition.Binding{Secret: arg}
		case "env":
			out[b.Key] = definition.Binding{Env: arg}
		case "app":
			out[b.Key] = definition.Binding{App: arg}
		case "cert":
			if certs == nil {
				rows, _ := s.cfgStore.CertBindings(project)
				l := newCertBindingLookup(rows)
				certs = &l
			}
			bindingName, field, _ := strings.Cut(arg, ".")
			cb, ok, ferr := certs.find(bindingName)
			if ferr != nil {
				return nil, ferr
			}
			if !ok {
				return nil, fmt.Errorf("cert binding %q has no hostname — migrate the cert binding first", bindingName)
			}
			out[b.Key] = definition.Binding{Cert: cb.Hostname + "." + field}
		default:
			return nil, fmt.Errorf("unsupported legacy binding source %q", b.Source)
		}
	}
	return out, nil
}

// --- slice helpers (match by the canonical identity: mount / hostname) ---

func upsertConfigFileByMount(list []definition.ConfigFile, e definition.ConfigFile) []definition.ConfigFile {
	for i := range list {
		if list[i].Mount == e.Mount {
			list[i] = e
			return list
		}
	}
	return append(list, e)
}

func removeConfigFileByMount(list []definition.ConfigFile, mount string) []definition.ConfigFile {
	out := list[:0]
	for _, cf := range list {
		if cf.Mount != mount {
			out = append(out, cf)
		}
	}
	return out
}

func upsertCertBindingByHost(list []definition.CertBinding, e definition.CertBinding) []definition.CertBinding {
	for i := range list {
		if list[i].Hostname == e.Hostname {
			list[i] = e
			return list
		}
	}
	return append(list, e)
}

func removeCertBindingByHost(list []definition.CertBinding, hostname string) []definition.CertBinding {
	out := list[:0]
	for _, cb := range list {
		if cb.Hostname != hostname {
			out = append(out, cb)
		}
	}
	return out
}
