package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/safefs"
)

type configFileView struct {
	Service       string // canonical: the service this file mounts into ("" for legacy)
	Name          string // display: legacy name, or the mount basename (canonical)
	RelPath       string // legacy rel_path (display)
	Mount         string // canonical container mount
	Source        string // canonical: "(inline)" or the repo path
	Bindings      []bindingView
	SecretBearing bool
	Mode          string
	Drift         string // "", "ok", "host-edited", "not-rendered"
}

// bindingView is the display form of one {{hm.KEY}} binding: "key" + its source
// string ("secret:NAME", "env:NAME", "app:slug", "cert:HOST.field", "literal:VALUE").
type bindingView struct{ Key, Source string }

type certBindingView struct {
	Service     string // canonical: the service the cert mounts into ("" for legacy)
	BindingName string // legacy binding name
	Hostname    string
	SyncDirRel  string // legacy sync dir (display)
	Mount       string // canonical container mount
	Required    bool
}

func (s *Server) handleConfigFilesGet(w http.ResponseWriter, r *http.Request) {
	if s.cfgStore == nil {
		http.Error(w, "config files unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	data := tmplData{
		Title:     "Config files — " + project,
		CSRFToken: CSRFToken(r.Context()),
		Username:  sessionUser(r),
		Project:   project,
		BackURL:   s.appBackURL(project),
	}
	var app *monitor.App
	if snap := s.snapshot(); snap != nil {
		app = snap.AppByProject(project)
	}
	// Per-service first: an app with a stored definition edits config files + cert
	// bindings PER SERVICE (dashboard-editable; mooring.yaml may also seed them).
	// Legacy provisioned apps (no stored definition) keep the app-level cfgStore editor.
	def, derr := s.configDef(project)
	if derr != nil {
		unreadableDefinition(w, project, "open config files")
		return
	}
	if def != nil {
		s.populateCanonicalConfig(&data, def, project)
		s.render(w, r, "config_files.html", data)
		return
	}
	files, _ := s.cfgStore.ConfigFiles(project)
	for _, f := range files {
		v := configFileView{Name: f.Name, RelPath: f.RelPath, Bindings: legacyBindingViews(f.Bindings), SecretBearing: f.SecretBearing, Mode: fmt.Sprintf("%#o", f.Mode)}
		v.Drift = s.configDrift(app, f)
		data.ManagedFiles = append(data.ManagedFiles, v)
	}
	certs, _ := s.cfgStore.CertBindings(project)
	for _, c := range certs {
		data.CertBindings = append(data.CertBindings, certBindingView{BindingName: c.BindingName, Hostname: c.Hostname, SyncDirRel: c.SyncDirRel, Required: c.Required})
	}
	s.render(w, r, "config_files.html", data)
}

// legacyBindingViews renders cfgStore bindings (Key + "kind:arg" Source) for display.
func legacyBindingViews(bs []cfgfile.Binding) []bindingView {
	out := make([]bindingView, 0, len(bs))
	for _, b := range bs {
		out = append(out, bindingView{Key: b.Key, Source: b.Source})
	}
	return out
}

// configDrift compares the on-disk file's sha to the last rendered sha. The file is in the run dir, where
// a container may have put a link, a FIFO or a huge file in its place: it is read with a cap, never
// through a link, and only when it is a regular file. Anything else there is not the file Mooring wrote.
func (s *Server) configDrift(app *monitor.App, f cfgstore.ConfigFile) string {
	if app == nil || app.WorkingDir == "" {
		return ""
	}
	if f.RenderedSHA256 == "" {
		return "not-rendered"
	}
	b, err := safefs.ReadFileLimit(app.WorkingDir, f.RelPath, maxManagedFile)
	switch {
	case errors.Is(err, safefs.ErrSymlink), errors.Is(err, safefs.ErrNotRegular), errors.Is(err, safefs.ErrTooLarge), errors.Is(err, safefs.ErrNotDir):
		return "host-edited"
	case err != nil:
		return "missing"
	}
	if sha256Hex(b) == f.RenderedSHA256 {
		return "ok"
	}
	return "host-edited"
}

func (s *Server) handleConfigFileSave(w http.ResponseWriter, r *http.Request) {
	if s.cfgStore == nil {
		http.Error(w, "config files unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	project := r.PathValue("project")
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	// Per-service edit: store the file under its service's config_files in the app's
	// stored definition, then reconcile. Falls back to the legacy cfgStore.
	def, derr := s.configDef(project)
	if derr != nil {
		unreadableDefinition(w, project, "change config files")
		return
	}
	if def != nil {
		s.saveCanonicalConfigFile(w, r, def, project)
		return
	}
	in := cfgstore.SaveInput{
		Name:     r.PostFormValue("name"),
		RelPath:  r.PostFormValue("rel_path"),
		Template: r.PostFormValue("template"),
		Bindings: parseBindingsForm(r.PostFormValue("bindings")),
	}
	if err := s.cfgStore.SaveConfigFile(r.Context(), project, in); err != nil {
		if errors.Is(err, cfgstore.ErrInternal) {
			http.Error(w, "internal error", http.StatusInternalServerError)
		} else {
			http.Error(w, "config file rejected: "+err.Error(), http.StatusUnprocessableEntity)
		}
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "config_file_save", Target: project + "/" + in.Name, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

func (s *Server) handleConfigFileDelete(w http.ResponseWriter, r *http.Request) {
	if s.cfgStore == nil {
		http.Error(w, "config files unavailable", http.StatusServiceUnavailable)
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
		unreadableDefinition(w, project, "change config files")
		return
	}
	if def != nil {
		s.deleteCanonicalConfigFile(w, r, def, project)
		return
	}
	_ = s.cfgStore.DeleteConfigFile(r.Context(), project, r.PostFormValue("name"))
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

// handleConfigFilePreview renders the template with secret bindings shown as
// masked placeholders — the dashboard never transmits a secret byte (plan §7.4).
func (s *Server) handleConfigFilePreview(w http.ResponseWriter, r *http.Request) {
	if s.cfgStore == nil {
		http.Error(w, "config files unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	tmpl := []byte(r.PostFormValue("template"))
	bindings := parseBindingsForm(r.PostFormValue("bindings"))
	if err := cfgfile.ValidateBindings(bindings); err != nil {
		http.Error(w, "binding error: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	byKey := map[string]cfgfile.Binding{}
	for _, b := range bindings {
		byKey[b.Key] = b
	}
	out, _, err := cfgfile.Render(tmpl, boundedResolver(func(key string) (string, bool, error) {
		b, ok := byKey[key]
		if !ok {
			return "", false, cfgfile.ErrUnknownBinding
		}
		kind, arg, perr := cfgfile.ParseSource(b.Source)
		if perr != nil {
			return "", false, perr
		}
		// Masked placeholder for secrets; structural stand-in for others.
		return fmt.Sprintf("‹%s:%s›", kind, arg), kind == "secret", nil
	}))
	if err != nil {
		http.Error(w, "preview error: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out)
}

func (s *Server) handleCertBindingSave(w http.ResponseWriter, r *http.Request) {
	if s.cfgStore == nil {
		http.Error(w, "config files unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	release, why := s.certBindingGate(project)
	if why != "" {
		http.Error(w, why, http.StatusConflict)
		return
	}
	defer release()
	// Read with the gate held: no deploy stores a definition between this read and the save.
	def, derr := s.configDef(project)
	if derr != nil {
		unreadableDefinition(w, project, "change cert bindings")
		return
	}
	// The dashboard's hostname and another app's are refused on both paths below.
	if err := s.certBindingConflict(r.Context(), project, strings.TrimSpace(r.PostFormValue("hostname"))); err != nil {
		http.Error(w, "cert binding rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if def != nil {
		s.saveCanonicalCertBinding(w, r, def, project)
		return
	}
	cb := cfgstore.CertBinding{
		BindingName: r.PostFormValue("binding_name"),
		Hostname:    r.PostFormValue("hostname"),
		SyncDirRel:  r.PostFormValue("sync_dir_rel"),
		Required:    r.PostFormValue("required") == "on",
	}
	if err := s.cfgStore.SaveCertBinding(r.Context(), project, cb); err != nil {
		http.Error(w, "cert binding rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "cert_binding_save", Target: project + "/" + cb.BindingName, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

func (s *Server) handleCertBindingDelete(w http.ResponseWriter, r *http.Request) {
	if s.cfgStore == nil {
		http.Error(w, "config files unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	release, why := s.certBindingGate(project)
	if why != "" {
		http.Error(w, why, http.StatusConflict)
		return
	}
	defer release()
	def, derr := s.configDef(project)
	if derr != nil {
		unreadableDefinition(w, project, "change cert bindings")
		return
	}
	if def != nil {
		s.deleteCanonicalCertBinding(w, r, def, project)
		return
	}
	_ = s.cfgStore.DeleteCertBinding(r.Context(), project, r.PostFormValue("binding_name"))
	http.Redirect(w, r, "/apps/"+project+"/config-files", http.StatusSeeOther)
}

// parseBindingsForm parses "key=source" lines into bindings.
func parseBindingsForm(s string) []cfgfile.Binding {
	var out []cfgfile.Binding
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, '='); i > 0 {
			out = append(out, cfgfile.Binding{Key: strings.TrimSpace(line[:i]), Source: strings.TrimSpace(line[i+1:])})
		}
	}
	return out
}

// --- deploy-time materialization (plan §7.4) ---

// materializeConfigFiles resolves + renders every managed config file for an app
// and writes it atomically under run_dir with forced 0644/0600, recording the
// rendered sha. It also enforces the cert-wait ordering gate. Any missing binding
// key, unsafe value, or missing required cert is a HARD failure before `up`.
func (s *Server) materializeConfigFiles(app *monitor.App, env compose.Env) error {
	if s.cfgStore == nil {
		return nil
	}
	runDir := filepath.Clean(app.WorkingDir)
	// run_dir sanity, independent of compose validation (review #4): refuse a
	// missing/relative/sensitive run_dir even in compose "review" mode.
	if app.WorkingDir == "" || !filepath.IsAbs(runDir) || runDir == "/" || isSensitiveDir(runDir) {
		return fmt.Errorf("app working directory %q is missing or unsafe; refusing to materialize", app.WorkingDir)
	}

	files, err := s.cfgStore.ConfigFiles(app.Project)
	if err != nil {
		return err
	}
	certs, err := s.cfgStore.CertBindings(app.Project)
	if err != nil {
		return err
	}
	certByName := newCertBindingLookup(certs)

	// Cert-wait ordering gate (plan §7.5): required cert files must already exist.
	// Gate the union of {crt,key} and any fields actually referenced by config
	// files (so cert:<b>.ca is gated iff used — review #7). Symlink-safe (review #9).
	for _, cb := range certs {
		if !cb.Required {
			continue
		}
		for _, fn := range gatedCertFiles(cb, files, certByName) {
			rel, err := runDirRel(filepath.Join(runDir, cb.SyncDirRel, fn), runDir)
			if err != nil {
				return fmt.Errorf("cert binding %q sync dir escapes the app directory", cb.BindingName)
			}
			fi, err := safefs.Lstat(runDir, rel) // no link on the way, and a link doesn't satisfy the gate
			if err != nil || !fi.Mode().IsRegular() {
				return fmt.Errorf("cert binding %q (%s): required cert %s not present yet; deploy blocked (the managed edge issues it in M11)", cb.BindingName, cb.Hostname, fn)
			}
		}
	}

	for _, f := range files {
		resolver := s.bindingResolver(app, env, f.Bindings, certByName, runDir)
		out, _, rerr := cfgfile.Render([]byte(f.Template.Reveal()), resolver)
		if rerr != nil {
			return fmt.Errorf("config file %q: %w", f.Name, rerr)
		}
		dest := filepath.Join(runDir, f.RelPath)
		// atomicWrite refuses a link anywhere on the path (review #1); this only names the file when
		// the stored path itself leads out of the run dir.
		if _, err := runDirRel(dest, runDir); err != nil {
			return fmt.Errorf("config file %q path escapes the app directory", f.Name)
		}
		// 0644 (world-readable): a managed config file is bind-mounted read-only INTO the
		// service container, which usually runs non-root (EMQX uid 1000, hardened built
		// images), so it must be readable by "other". The 0700 run dir keeps other host
		// users out. f.Mode is unreliable for this — unset → 0000, or the store default
		// 0640, BOTH unreadable by the container — so we standardize on 0644 here (this is
		// also the second materialization pass, which previously clobbered the 0644 that
		// materializeManaged wrote in pass one).
		mode := os.FileMode(0o644)
		// Defense-in-depth (review #3): if a non-secret-bearing file's RENDERED output
		// trips the literal-secret lint (e.g. a secret bound via env:), tighten to 0600
		// rather than leave it world-readable. (Declared secret-bearing files stay 0644 —
		// confined by the run dir — so the container can still read them.)
		if !f.SecretBearing {
			if _, hit := cfgfile.LiteralSecretLint(out); hit {
				mode = 0o600
			}
		}
		if err := atomicWrite(dest, out, mode, runDir); err != nil {
			return fmt.Errorf("config file %q: %w", f.Name, err)
		}
		s.cfgStore.SetRenderedSHA(context.Background(), app.Project, f.Name, sha256Hex(out))
	}
	return nil
}

// gatedCertFiles returns the cert filenames to gate for a binding: crt+key
// always, plus tls.ca iff a config file references cert:<binding>.ca (by any name certs resolves to it).
func gatedCertFiles(cb cfgstore.CertBinding, files []cfgstore.ConfigFile, certs certBindingLookup) []string {
	out := []string{"tls.crt", "tls.key"}
	for _, f := range files {
		for _, b := range f.Bindings {
			if kind, arg, err := cfgfile.ParseSource(b.Source); err == nil && kind == "cert" {
				name, field, _ := strings.Cut(arg, ".")
				if field != "ca" {
					continue
				}
				if got, ok, err := certs.find(name); err == nil && ok && got.BindingName == cb.BindingName {
					return append(out, "tls.ca")
				}
			}
		}
	}
	return out
}

// certBindingLookup finds the cert-binding row a legacy config file's cert:<name> names: the app's row of
// that name, else the row a deploy wrote for a mooring.yaml cert binding whose name before v0.38.0
// (legacyCertBindingKey) it is. A legacy config file may still use that name after a deploy renamed the
// row (certBindingKey).
type certBindingLookup struct {
	byName map[string]cfgstore.CertBinding
	byOld  map[string][]cfgstore.CertBinding // old name → the renamed rows that had it
}

func newCertBindingLookup(certs []cfgstore.CertBinding) certBindingLookup {
	l := certBindingLookup{byName: map[string]cfgstore.CertBinding{}, byOld: map[string][]cfgstore.CertBinding{}}
	for _, c := range certs {
		l.byName[c.BindingName] = c
	}
	for _, c := range certs {
		service, ok := certBindingService(c)
		if !ok {
			continue // a legacy-form row never had another name
		}
		if old := legacyCertBindingKey(service, c.Hostname); old != c.BindingName {
			l.byOld[old] = append(l.byOld[old], c)
		}
	}
	return l
}

// find returns the row name names (ok=false: none). An old name that several bindings had (the old names
// collided) is an error naming each of them: which one the file means can't be told.
func (l certBindingLookup) find(name string) (cfgstore.CertBinding, bool, error) {
	if c, ok := l.byName[name]; ok {
		return c, true, nil
	}
	rows := l.byOld[name]
	switch len(rows) {
	case 0:
		return cfgstore.CertBinding{}, false, nil
	case 1:
		return rows[0], true, nil
	}
	type named struct{ service, host, current string }
	var all []named
	for _, c := range rows {
		service, _ := certBindingService(c)
		all = append(all, named{service, c.Hostname, c.BindingName})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].service != all[j].service {
			return all[i].service < all[j].service
		}
		return all[i].host < all[j].host
	})
	had, current := make([]string, len(all)), make([]string, len(all))
	for i, n := range all {
		had[i] = fmt.Sprintf("service %q's cert binding on %s", n.service, n.host)
		current[i] = n.current
	}
	list := strings.Join(had[:len(had)-1], ", ") + " and " + had[len(had)-1]
	return cfgstore.CertBinding{}, false, fmt.Errorf("cert binding %q is ambiguous: an older release gave that name to %s — use one of their current names: %s",
		name, list, strings.Join(current, ", "))
}

// bindingResolver builds the typed resolver for one file's bindings. What it fills into the file is
// bounded (boundedResolver), and an env that couldn't be built (envError) fails every env or secret
// binding with its reason.
func (s *Server) bindingResolver(app *monitor.App, env compose.Env, bindings []cfgfile.Binding, certByName certBindingLookup, runDir string) cfgfile.Resolver {
	byKey := map[string]cfgfile.Binding{}
	for _, b := range bindings {
		byKey[b.Key] = b
	}
	return boundedResolver(func(key string) (string, bool, error) {
		b, ok := byKey[key]
		if !ok {
			return "", false, cfgfile.ErrUnknownBinding
		}
		kind, arg, err := cfgfile.ParseSource(b.Source)
		if err != nil {
			return "", false, err
		}
		if kind == "env" || kind == "secret" {
			if err := envError(env); err != nil {
				return "", false, err
			}
		}
		switch kind {
		case "env":
			v, ok := env[arg]
			if !ok {
				return "", false, fmt.Errorf("env key %q not set", arg)
			}
			return v, false, nil // an empty literal is a legitimate value
		case "secret":
			v, ok := env[arg]
			if !ok || v == "" {
				// A missing OR empty secret fails closed — never silently emit an
				// empty value that could disable auth in the config (review #2).
				return "", false, fmt.Errorf("secret %q is not set (or empty)", arg)
			}
			return v, true, nil // marks the file secret-bearing
		case "app":
			switch arg {
			case "slug":
				return app.Project, false, nil
			default:
				return "", false, fmt.Errorf("app field %q not available yet (edge fields land in M11)", arg)
			}
		case "cert":
			name, field, _ := strings.Cut(arg, ".")
			cb, ok, err := certByName.find(name)
			if err != nil {
				return "", false, err
			}
			if !ok {
				return "", false, fmt.Errorf("cert binding %q not defined", name)
			}
			fn := map[string]string{"crt": "tls.crt", "key": "tls.key", "ca": "tls.ca"}[field]
			return filepath.Join(runDir, cb.SyncDirRel, fn), false, nil
		}
		return "", false, cfgfile.ErrUnknownBinding
	})
}

// atomicWrite replaces dest, a path inside runDir, with a new file holding data, mode exactly mode:
// written to a temporary file in the same directory, synced, and renamed over dest. Missing parent
// directories are created 0755 (traversable: a cert_binding's directory is bind-mounted into a
// container whose non-root user must enter it; the 0700 run dir keeps other host users out). A
// symbolic link anywhere on the path — outside runDir or inside it, a parent or dest itself — fails the
// write naming the path; nothing is written through it (see internal/safefs).
func atomicWrite(dest string, data []byte, mode os.FileMode, runDir string) error {
	rel, err := runDirRel(dest, runDir)
	if err != nil {
		return err
	}
	// runDir itself is Mooring's own path: created if missing, as this always did.
	if err := os.MkdirAll(runDir, 0o755); err != nil { // #nosec G301 -- only creates a missing run dir (a deploy makes it 0700 first); other host users are kept out by the 0700 apps root above it
		return err
	}
	return safefs.WriteFile(filepath.Clean(runDir), rel, data, safefs.WriteOptions{Perm: mode, DirPerm: 0o755})
}

// runDirRel is dest relative to runDir, refused when dest is not lexically inside it (safefs then
// refuses any link on the way).
func runDirRel(dest, runDir string) (string, error) {
	rel, err := filepath.Rel(filepath.Clean(runDir), filepath.Clean(dest))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("destination directory escapes the app directory")
	}
	return rel, nil
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
