// Package cfgstore persists managed config files (templates + bindings) and cert
// bindings (plan §7.4/§7.5, M5b). Templates are AES-256-GCM at rest; bindings,
// secret-bearing flag, file mode, and rendered sha live alongside.
package cfgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// Mode constants (octal as decimal for storage).
const (
	mode0640 = 0o640
	mode0600 = 0o600
)

// ConfigFile is a managed config file record. Template is decrypted in memory.
type ConfigFile struct {
	Project        string
	Name           string
	RelPath        string
	Template       secret.Redacted
	Bindings       []cfgfile.Binding
	SecretBearing  bool
	Mode           int
	RenderedSHA256 string
}

// CertBinding wires an edge cert to an app.
type CertBinding struct {
	Project     string
	BindingName string
	Hostname    string
	SyncDirRel  string
	Required    bool
	CA          string // "" = default issuer; else a named CA from config.yaml edge.cas
}

// CertHost is a cert-only ACME subject (a cert binding's hostname) + its chosen issuer.
type CertHost struct {
	Hostname string
	CA       string
	Project  string // the app whose binding it is
}

// Store persists config files + cert bindings.
type Store struct {
	db     *store.DB
	cipher *secret.Cipher
}

// New builds a Store.
func New(db *store.DB, cipher *secret.Cipher) *Store { return &Store{db: db, cipher: cipher} }

// ErrInternal wraps cipher/DB errors so callers can keep them out of operator-
// facing messages (review #10). Validation errors are returned plain.
var ErrInternal = errors.New("cfgstore: internal error")

// SaveInput is an operator's config-file edit.
type SaveInput struct {
	Name     string
	RelPath  string
	Template string
	Bindings []cfgfile.Binding
}

// SaveConfigFile validates and upserts a config file. It rejects bad bindings,
// an unconfinable rel_path, and a literal secret in a non-secret-bearing body.
func (s *Store) SaveConfigFile(ctx context.Context, project string, in SaveInput) error {
	if strings.TrimSpace(in.Name) == "" {
		return errors.New("config file name is required")
	}
	if err := validateRelPath(in.RelPath); err != nil {
		return err
	}
	if err := cfgfile.ValidateBindings(in.Bindings); err != nil {
		return err
	}
	// Every {{hm.X}} in the template must have a binding (catch unknown at save,
	// not just at render — plan §7.4 "hard error at save AND render").
	if err := checkTemplateBindings([]byte(in.Template), in.Bindings); err != nil {
		return err
	}
	secretBearing := cfgfile.SecretBearing(in.Bindings)
	if !secretBearing {
		if reason, hit := cfgfile.LiteralSecretLint([]byte(in.Template)); hit {
			return fmt.Errorf("literal-secret lint: %s", reason)
		}
	}
	mode := mode0640
	if secretBearing {
		mode = mode0600
	}
	bj, err := json.Marshal(in.Bindings)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInternal, err)
	}
	tmplEnc, err := s.cipher.Seal([]byte(in.Template))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInternal, err)
	}
	sb := 0
	if secretBearing {
		sb = 1
	}
	if _, err = s.db.ExecContext(ctx,
		`INSERT INTO app_config_files(project, name, rel_path, template_enc, bindings_json, secret_bearing, mode_octal, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(project, name) DO UPDATE SET
		   rel_path=excluded.rel_path, template_enc=excluded.template_enc, bindings_json=excluded.bindings_json,
		   secret_bearing=excluded.secret_bearing, mode_octal=excluded.mode_octal, updated_at=excluded.updated_at`,
		project, strings.TrimSpace(in.Name), filepath.Clean(in.RelPath), tmplEnc, string(bj), sb, mode, time.Now().Unix()); err != nil {
		return fmt.Errorf("%w: %v", ErrInternal, err)
	}
	return nil
}

// ConfigFiles returns all config files for a project (templates decrypted).
func (s *Store) ConfigFiles(project string) ([]ConfigFile, error) {
	rows, err := s.db.Query(
		`SELECT name, rel_path, template_enc, bindings_json, secret_bearing, mode_octal, rendered_sha256
		 FROM app_config_files WHERE project = ? ORDER BY name`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConfigFile
	for rows.Next() {
		c := ConfigFile{Project: project}
		var enc []byte
		var bj string
		var sb int
		if err := rows.Scan(&c.Name, &c.RelPath, &enc, &bj, &sb, &c.Mode, &c.RenderedSHA256); err != nil {
			return nil, err
		}
		pt, derr := s.cipher.Open(enc)
		if derr != nil {
			return nil, derr
		}
		c.Template = secret.New(string(pt))
		if err := json.Unmarshal([]byte(bj), &c.Bindings); err != nil {
			return nil, fmt.Errorf("config file %q: corrupt bindings: %w", c.Name, err)
		}
		c.SecretBearing = sb == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteConfigFile removes a config file record.
func (s *Store) DeleteConfigFile(ctx context.Context, project, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM app_config_files WHERE project = ? AND name = ?`, project, name)
	return err
}

// DeleteApp removes ALL of an app's managed config files AND cert bindings. Used by
// the app-delete teardown. (Two statements; each runs on its own — no nested query.)
func (s *Store) DeleteApp(ctx context.Context, project string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM app_config_files WHERE project = ?`, project); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM app_cert_bindings WHERE project = ?`, project)
	return err
}

// SetRenderedSHA records the sha of the last materialized output (drift detection).
func (s *Store) SetRenderedSHA(ctx context.Context, project, name, sha string) {
	_, _ = s.db.ExecContext(ctx, `UPDATE app_config_files SET rendered_sha256 = ? WHERE project = ? AND name = ?`, sha, project, name)
}

// --- cert bindings ---

// CertBindings returns the cert bindings for a project.
func (s *Store) CertBindings(project string) ([]CertBinding, error) {
	rows, err := s.db.Query(`SELECT binding_name, hostname, sync_dir_rel, required, tls_ca FROM app_cert_bindings WHERE project = ? ORDER BY binding_name`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CertBinding
	for rows.Next() {
		c := CertBinding{Project: project}
		var req int
		if err := rows.Scan(&c.BindingName, &c.Hostname, &c.SyncDirRel, &req, &c.CA); err != nil {
			return nil, err
		}
		c.Required = req == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

// AllCertHosts returns the cert-only ACME subjects across all apps' cert bindings —
// each hostname + its chosen issuer (spec.cert_bindings) — for the managed edge to
// issue. Deduped by hostname (first CA wins if a hostname is bound twice).
func (s *Store) AllCertHosts() []CertHost {
	rows, err := s.db.Query(`SELECT hostname, tls_ca, project FROM app_cert_bindings ORDER BY hostname`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []CertHost
	seen := map[string]bool{}
	for rows.Next() {
		var h, ca, project string
		if err := rows.Scan(&h, &ca, &project); err != nil {
			return out
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, CertHost{Hostname: h, CA: ca, Project: project})
	}
	return out
}

// NormalHostname is the form cert-binding hostnames are stored and compared in: lower case, one
// trailing dot taken off, no surrounding space.
func NormalHostname(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

// CertBindingOwner returns an app other than exceptProject with a cert binding for hostname, the first
// by name when several have one. Both sides are compared as NormalHostname, so a row stored before
// hostnames were normalised (capitals, a trailing dot) still matches.
func (s *Store) CertBindingOwner(ctx context.Context, hostname, exceptProject string) (string, bool, error) {
	want := NormalHostname(hostname)
	if want == "" {
		return "", false, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT project, hostname FROM app_cert_bindings WHERE project <> ? ORDER BY project, binding_name`, exceptProject)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	for rows.Next() {
		var project, h string
		if err := rows.Scan(&project, &h); err != nil {
			return "", false, err
		}
		if NormalHostname(h) == want {
			return project, true, nil
		}
	}
	return "", false, rows.Err()
}

// CertBindingsUnder returns every cert binding of an app other than exceptProject on a hostname exactly
// one label below apex (a name a catch-all route `*.apex` serves): its app, its hostname as NormalHostname
// and its CA, by project and binding name. Both sides are compared as NormalHostname. The rows are closed
// before it returns.
func (s *Store) CertBindingsUnder(ctx context.Context, apex, exceptProject string) ([]CertHost, error) {
	want := NormalHostname(apex)
	if want == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT project, hostname, tls_ca FROM app_cert_bindings WHERE project <> ? ORDER BY project, binding_name`, exceptProject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CertHost
	for rows.Next() {
		var c CertHost
		if err := rows.Scan(&c.Project, &c.Hostname, &c.CA); err != nil {
			return nil, err
		}
		c.Hostname = NormalHostname(c.Hostname)
		if label, rest, ok := strings.Cut(c.Hostname, "."); ok && label != "" && rest == want {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// ErrInvalidCertBinding is what a binding SaveCertBinding refuses before writing anything matches (errors.Is):
// its name, hostname or sync dir. Any other error from SaveCertBinding is the database's.
var ErrInvalidCertBinding = errors.New("invalid cert binding")

// invalidCertBinding is a SaveCertBinding refusal; its text is the reason alone.
type invalidCertBinding struct{ reason error }

func (e invalidCertBinding) Error() string   { return e.reason.Error() }
func (e invalidCertBinding) Unwrap() []error { return []error{ErrInvalidCertBinding, e.reason} }

// SaveCertBinding upserts a cert binding (validating the sync dir is confinable). The hostname is
// stored as NormalHostname. A binding it refuses is an error matching ErrInvalidCertBinding.
func (s *Store) SaveCertBinding(ctx context.Context, project string, cb CertBinding) error {
	if !cfgfile.ValidKey(cb.BindingName) {
		return invalidCertBinding{errors.New("binding name must be a simple identifier")}
	}
	host := NormalHostname(cb.Hostname)
	if host == "" {
		return invalidCertBinding{errors.New("hostname is required")}
	}
	if err := validateRelPath(cb.SyncDirRel); err != nil {
		return invalidCertBinding{fmt.Errorf("sync dir: %w", err)}
	}
	req := 0
	if cb.Required {
		req = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO app_cert_bindings(project, binding_name, hostname, sync_dir_rel, required, tls_ca, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(project, binding_name) DO UPDATE SET
		   hostname=excluded.hostname, sync_dir_rel=excluded.sync_dir_rel, required=excluded.required, tls_ca=excluded.tls_ca, updated_at=excluded.updated_at`,
		project, cb.BindingName, host, filepath.Clean(cb.SyncDirRel), req, cb.CA, time.Now().Unix())
	return err
}

// DeleteCertBinding removes a cert binding.
func (s *Store) DeleteCertBinding(ctx context.Context, project, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM app_cert_bindings WHERE project = ? AND binding_name = ?`, project, name)
	return err
}

// PruneCertBindings removes the project's cert bindings that stale reports, in one transaction, and
// returns them. The rows are read first and the read is finished before the transaction starts (one
// connection); a row whose hostname or sync dir changed in between is kept.
func (s *Store) PruneCertBindings(ctx context.Context, project string, stale func(CertBinding) bool) ([]CertBinding, error) {
	all, err := s.CertBindings(project)
	if err != nil {
		return nil, err
	}
	var candidates []CertBinding
	for _, cb := range all {
		if stale(cb) {
			candidates = append(candidates, cb)
		}
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() // a no-op after Commit
	var gone []CertBinding
	for _, cb := range candidates {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM app_cert_bindings WHERE project = ? AND binding_name = ? AND hostname = ? AND sync_dir_rel = ?`,
			project, cb.BindingName, cb.Hostname, cb.SyncDirRel)
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err == nil && n > 0 {
			gone = append(gone, cb)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return gone, nil
}

// validateRelPath ensures a relative path stays under run_dir (no abs, no ..).
func validateRelPath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return errors.New("path is required")
	}
	if filepath.IsAbs(p) {
		return errors.New("path must be relative to the app directory")
	}
	clean := filepath.Clean(p)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return errors.New("path escapes the app directory")
	}
	return nil
}

// checkTemplateBindings ensures every {{hm.X}} in the template has a binding.
func checkTemplateBindings(tmpl []byte, bindings []cfgfile.Binding) error {
	known := map[string]bool{}
	for _, b := range bindings {
		known[b.Key] = true
	}
	_, _, err := cfgfile.Render(tmpl, func(key string) (string, bool, error) {
		if !known[key] {
			return "", false, fmt.Errorf("%w: %q has no binding", cfgfile.ErrUnknownBinding, key)
		}
		return "", false, nil // value irrelevant at save-time check
	})
	return err
}
