package web

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envimport"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/safefs"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/secretgen"
)

// envKeyForm validates an env var name typed in the dashboard.
var envKeyForm = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// envEntryView is a template-safe view of one env entry (no plaintext for secrets).
type envEntryView struct {
	Key    string
	Value  string // masked for secrets
	Secret bool
}

type fileSecretView struct {
	Name    string
	Path    string
	Present bool
	Mode    string
}

// envPage is env.html's model: the shell, the environment, and what only this page shows.
type envPage struct {
	tmplData
	// EnvFlagged is the keys of the plain variables whose values look like secrets (looksLikeSecret), for a
	// warning: such a value is stored and shown in clear.
	EnvFlagged []string
	// EnvImport is set on the answer to an import that would change existing secrets and was not confirmed.
	EnvImport *envImportConfirm
}

// envImportConfirm is the panel of an import that nothing was saved of because it would change existing secrets.
type envImportConfirm struct {
	Text string   // "This import would change these secrets: A, B (B stops being a secret). Nothing was saved."
	Keys []string // the secrets it would change (envimport.DiffResult.Rotations), sent back as confirm_keys
	// Changed: the import was confirmed, for another list (the environment changed after the panel was shown).
	Changed bool
}

func (s *Server) handleEnvGet(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	s.renderEnvPage(w, r, http.StatusOK, s.envPageFor(r.PathValue("project")))
}

// envPageFor reads project's environment for its page.
func (s *Server) envPageFor(project string) *envPage {
	entries, version, err := s.envStore.Current(project)
	p := &envPage{tmplData: tmplData{
		Title:      "Env — " + project,
		Project:    project,
		BackURL:    s.appBackURL(project),
		EnvVersion: version,
	}}
	data := &p.tmplData
	vs, _ := s.envStore.Versions(project)
	data.EnvVersions = vs
	if err != nil {
		// The page still lists the versions, whose rollback is the way out (a rollback reads only the version
		// it goes back to); env.html leaves out the editing forms, which all read the environment first.
		data.Error = "This app's environment can't be shown or changed: " + s.envStoreReadProblem(project, err) + "."
		if len(vs) > 0 {
			data.EnvVersion = vs[0].Version
		}
		return p
	}
	var literals []string
	for _, e := range entries {
		if e.Secret {
			data.EnvSecrets = append(data.EnvSecrets, envEntryView{Key: e.Key, Value: secret.Marker, Secret: true})
		} else {
			literals = append(literals, e.Key+"="+e.Value.Reveal())
			data.EnvLiterals = append(data.EnvLiterals, envEntryView{Key: e.Key, Value: e.Value.Reveal()})
			if looksLikeSecret(e.Key, e.Value.Reveal()) {
				p.EnvFlagged = append(p.EnvFlagged, e.Key)
			}
		}
	}
	sort.Strings(literals)
	sort.Strings(p.EnvFlagged)
	data.EnvLiteralText = strings.Join(literals, "\n")
	data.FileSecrets = s.fileSecretsForApp(project)
	return p
}

// renderEnvPage renders env.html with status.
func (s *Server) renderEnvPage(w http.ResponseWriter, r *http.Request, status int, p *envPage) {
	// Intentional: the same shell backfill as render (handlers.go), which only takes tmplData; this page
	// carries its own model beside it.
	p.CSRFToken = CSRFToken(r.Context())
	p.Username = sessionUser(r)
	p.EdgeMode = string(s.cfg.Edge.Mode)
	p.IdleTimeoutMs = s.Live().Session.IdleTimeout.D().Milliseconds()
	p.UpdateBanner = s.updateBanner()
	p.CanAdmin = s.canAdmin(p.Username)
	var buf bytes.Buffer
	if err := s.templates.ExecuteTemplate(&buf, "env.html", p); err != nil {
		if s.log != nil {
			s.log.Warn("env page: template failed", "err", err)
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// looksLikeSecret reports whether value, given as the plain variable key, is one the import refuses as a plain
// value (envimport.ValidateForIngest): the same rule as the single Add / update form (cfgfile.LiteralSecretLint).
func looksLikeSecret(key, value string) bool {
	return envimport.ValidateForIngest([]envimport.Entry{{Key: key, Value: secret.New(value)}}) != nil
}

// pastedSecretKeys is the keys of literals (the bulk edit's text) whose value is new or changed — not the
// plain value cur holds for that key — and looks like a secret, sorted.
// Intentional: a stored plain value left as it is in the text is not checked. It was saved before the check
// existed; refusing it would refuse every bulk edit until it moved, and the page lists it in a warning.
func pastedSecretKeys(cur []envstore.Entry, literals map[string]string) []string {
	plain := make(map[string]string, len(cur))
	for _, e := range cur {
		if !e.Secret {
			plain[e.Key] = e.Value.Reveal()
		}
	}
	var out []string
	for k, v := range literals {
		if old, ok := plain[k]; ok && old == v {
			continue
		}
		if looksLikeSecret(k, v) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Intentional: the refusals of a pasted (bulk edit) or uploaded (import) .env text name lines, never a key, not
// even one that is a variable name (owner's decision, 2026-12-22): a line that isn't NAME=value (a URL with a
// password in it, a token pasted on its own, which compose.ParseEnvFile splits at its first "=") would carry a
// secret into the answer as its "key". The single forms (Add, Secret) keep their own texts.

// pastedSecretText is the bulk edit's refusal of the values of keys, keys of the text whose lines are lines
// (envKeyLines): their lines, never a key or a value.
func pastedSecretText(keys []string, lines map[string]int) string {
	list, many := envLinesList(envLinesOfKeys(keys, lines))
	if !many {
		return "nothing saved: the value on " + list + " looks like a secret (a token, a key, or a URL with a password in it). Add it under Secrets instead, so it is stored encrypted and shown masked."
	}
	return "nothing saved: the values on " + list + " look like secrets (a token, a key, or a URL with a password in it). Add them under Secrets instead, so they are stored encrypted and shown masked."
}

// envLinesOfKeys is the lines (lines: envKeyLines) of keys, those that have one.
func envLinesOfKeys(keys []string, lines map[string]int) []int {
	var at []int
	for _, k := range keys {
		if n, ok := lines[k]; ok {
			at = append(at, n)
		}
	}
	return at
}

// envLinesShown is the most line numbers envLinesList lists.
const envLinesShown = 10

// envLinesList names the lines at (any order) for a refusal: "line 3", or "lines 3, 7" with the first
// envLinesShown and how many more ("lines 1, …, 10 and 15 more"); many when there is more than one. No line at
// all (never the case: every key of a text has one) is "a line".
func envLinesList(at []int) (text string, many bool) {
	at = slices.Clone(at)
	slices.Sort(at)
	at = slices.Compact(at)
	switch len(at) {
	case 0:
		return "a line", false
	case 1:
		return "line " + strconv.Itoa(at[0]), false
	}
	shown := make([]string, 0, min(len(at), envLinesShown))
	for _, n := range at[:min(len(at), envLinesShown)] {
		shown = append(shown, strconv.Itoa(n))
	}
	text = "lines " + strings.Join(shown, ", ")
	if more := len(at) - len(shown); more > 0 {
		text += " and " + strconv.Itoa(more) + " more"
	}
	return text, true
}

// envLinesText names the lines at for a refusal of their keys: "key on line 3 is" or "keys on lines 3, 7 are"
// (envLinesList).
func envLinesText(at []int) string {
	list, many := envLinesList(at)
	if many {
		return "keys on " + list + " are"
	}
	return "key on " + list + " is"
}

// envCredentialKeyText refuses the keys on the lines at that look like credentials (looksLikeCredentialKey).
func envCredentialKeyText(at []int) string {
	list, many := envLinesList(at)
	if many {
		return "the keys on " + list + " look like credentials, not variable names — write them as NAME=value"
	}
	return "the key on " + list + " looks like a credential, not a variable name — write it as NAME=value"
}

// envBadValueText refuses the values on the lines at that the store can't keep (envBadValueLines).
func envBadValueText(at []int) string {
	list, many := envLinesList(at)
	if many {
		return "the values on " + list + " must not contain NUL or newlines"
	}
	return "the value on " + list + " must not contain NUL or newlines"
}

// looksLikeCredentialKey reports whether key, the text of a .env line before its first "=", looks like a
// credential rather than a variable name: 24 characters or more with a lower-case letter, an upper-case letter
// and a digit and no underscore, 24 characters or more of base32 (capitals and the digits 2–7, at least one
// digit), or 32 hex digits or more. A base64 or base32 token pasted on a line of its own ends in "=", so its
// "key" can pass the name rule, and saved it would be shown in clear as a variable name.
// Intentional: a long CamelCase name with a digit and no underscore (S3BucketNameForUserUploads) is refused
// too, in the bulk edit and the import only: the owner's rule (2026-12-22); NAME_WITH_UNDERSCORES passes.
func looksLikeCredentialKey(key string) bool {
	hex, base32, lower, upper, digit := true, true, false, false, false
	for i := 0; i < len(key); i++ {
		switch c := key[i]; {
		case '0' <= c && c <= '9':
			digit = true
			base32 = base32 && '2' <= c && c <= '7'
		case 'a' <= c && c <= 'z':
			lower = true
			hex = hex && c <= 'f'
			base32 = false
		case 'A' <= c && c <= 'Z':
			upper = true
			hex = hex && c <= 'F'
		case c == '_':
			return false
		default:
			hex, base32 = false, false
		}
	}
	return len(key) >= 32 && hex || len(key) >= 24 && (lower && upper && digit || base32 && digit)
}

// envKeyAt is a line of a .env text that sets a key: its number (counted from 1) and the key.
type envKeyAt struct {
	line int
	key  string
}

// envKeysAt is every line of a .env text that sets a key, in order, as compose.ParseEnvFile reads the text: the
// same lines, under the same rules and limits. A key set on several lines is on each.
func envKeysAt(text []byte) []envKeyAt {
	var out []envKeyAt
	sc := bufio.NewScanner(bytes.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(line[len("export "):])
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		out = append(out, envKeyAt{line: n, key: strings.TrimSpace(line[:eq])})
	}
	return out
}

// envKeyLines is the line (counted from 1) of each key of a .env text as compose.ParseEnvFile reads it, the
// last line that sets it (the value ParseEnvFile keeps).
func envKeyLines(text []byte) map[string]int {
	lines := map[string]int{}
	for _, k := range envKeysAt(text) {
		lines[k.key] = k.line
	}
	return lines
}

// envLinesWhere is the lines of at whose key refused reports, every line a key is set on.
func envLinesWhere(at []envKeyAt, refused func(key string) bool) []int {
	var out []int
	for _, k := range at {
		if refused(k.key) {
			out = append(out, k.line)
		}
	}
	return out
}

// envBadValueLines is the lines (lines: envKeyLines) of the values of env the store refuses (envstore.ErrBadValue:
// a NUL byte, a carriage return or a newline).
func envBadValueLines(env compose.Env, lines map[string]int) []int {
	var keys []string
	for k, v := range env {
		if strings.ContainsAny(v, "\x00\r\n") {
			keys = append(keys, k)
		}
	}
	return envLinesOfKeys(keys, lines)
}

// envPlainSecretLines is the lines (lines: envKeyLines) of the plain entries the import's hard stop refuses
// (envimport.ValidateForIngest): values that look like secrets.
func envPlainSecretLines(entries []envimport.Entry, lines map[string]int) []int {
	var keys []string
	for _, e := range entries {
		if envimport.ValidateForIngest([]envimport.Entry{e}) != nil {
			keys = append(keys, e.Key)
		}
	}
	at := envLinesOfKeys(keys, lines)
	slices.Sort(at)
	return at
}

// envPlainSecretText refuses the plain values on the lines at that look like secrets (envPlainSecretLines).
func envPlainSecretText(at []int) string {
	list, many := envLinesList(at)
	if many {
		return "the values on " + list + " look like secrets and cannot be stored as plain values — they must be secrets (this cannot be overridden)"
	}
	return "the value on " + list + " looks like a secret and cannot be stored as a plain value — it must be a secret (this cannot be overridden)"
}

// notEnvName reports whether key is not a variable name (the store's rule).
func notEnvName(key string) bool { return !envKeyRe.MatchString(key) }

// notImportName reports whether key is not a name the import takes (envimport.ValidKey).
func notImportName(key string) bool { return !envimport.ValidKey(key) }

// envSecretKeyText refuses the plain variables on the lines at whose keys are stored secrets'.
func envSecretKeyText(at []int) string {
	list, many := envLinesList(at)
	if many {
		return "the keys on " + list + " are already secrets — set them under Secrets, or remove the secrets first"
	}
	return "the key on " + list + " is already a secret — set it under Secrets, or remove the secret first"
}

// bulkEnvRefusal is why the bulk edit's text (keysAt, its parsed literals, their lines: envKeyLines) can't
// replace the plain variables of cur, the environment the save reads; "" when it can. In this order: a new key
// that looks like a credential, a key that isn't a variable name, a value the store can't keep, a new or changed
// value that looks like a secret, a stored secret's key. Each names every line it applies to, never a key. It
// runs in the store's transaction and runs no SQL.
// Intentional: a key already stored is not checked for looking like a credential (owner's decision,
// 2026-12-22): one saved before the check, or a long CamelCase name the rule takes for one, would otherwise
// refuse every bulk edit while the textarea shows it. The import checks every line: it always adds.
func bulkEnvRefusal(cur []envstore.Entry, keysAt []envKeyAt, literals compose.Env, lines map[string]int) string {
	stored := make(map[string]bool, len(cur))
	secrets := map[string]bool{}
	for _, e := range cur {
		stored[e.Key] = true
		if e.Secret {
			secrets[e.Key] = true
		}
	}
	if bad := envLinesWhere(keysAt, func(k string) bool { return !stored[k] && looksLikeCredentialKey(k) }); len(bad) > 0 {
		return "invalid env: " + envCredentialKeyText(bad)
	}
	if bad := envLinesWhere(keysAt, notEnvName); len(bad) > 0 {
		return "invalid env: the " + envLinesText(bad) + " invalid " + envKeyRule
	}
	// The store refuses these too, but its text names the key.
	if bad := envBadValueLines(literals, lines); len(bad) > 0 {
		return "invalid env: " + envBadValueText(bad)
	}
	if flagged := pastedSecretKeys(cur, literals); len(flagged) > 0 {
		return pastedSecretText(flagged, lines)
	}
	// The store refuses a plain variable beside the secret of its key (keepSecrets keeps them all), quoting the key.
	if bad := envLinesWhere(keysAt, func(k string) bool { return secrets[k] }); len(bad) > 0 {
		return "invalid env: " + envSecretKeyText(bad)
	}
	return ""
}

// handleEnvSaveLiterals replaces all NON-secret entries from a dotenv textarea,
// preserving existing secret entries. A new or changed value that looks like a secret refuses the
// whole edit (422, naming the lines): the single form and the import refuse it too. Every refusal
// names lines, never a key.
func (s *Server) handleEnvSaveLiterals(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	project := r.PathValue("project")
	text := []byte(r.PostFormValue("literals"))
	literals := compose.ParseEnvFile(text)
	keysAt := envKeysAt(text)
	lines := envKeyLines(text)
	var refusal string
	saved, ok := s.saveEnv(w, r, project, func(cur []envstore.Entry) ([]envstore.Entry, bool) {
		// Checked against the environment this save reads, so "stored" and "unchanged" mean so now.
		if refusal = bulkEnvRefusal(cur, keysAt, literals, lines); refusal != "" {
			return nil, false
		}
		// keep existing secrets; replace literals with the parsed textarea
		next := keepSecrets(cur)
		for k, v := range literals {
			next = append(next, envstore.Entry{Key: k, Value: secret.New(v), Secret: false})
		}
		return next, true
	})
	if !ok {
		return
	}
	if !saved {
		http.Error(w, refusal, http.StatusUnprocessableEntity)
		return
	}
	s.envChanged(w, r, project, "env_save_literals", "")
}

// withoutKey is entries less the one named key.
func withoutKey(entries []envstore.Entry, key string) []envstore.Entry {
	next := make([]envstore.Entry, 0, len(entries)+1)
	for _, e := range entries {
		if e.Key != key {
			next = append(next, e)
		}
	}
	return next
}

func (s *Server) handleEnvSetSecret(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	project := r.PathValue("project")
	key := strings.TrimSpace(r.PostFormValue("key"))
	val := r.PostFormValue("value")
	if key == "" || val == "" {
		http.Redirect(w, r, "/apps/"+project+"/env", http.StatusSeeOther)
		return
	}
	if !envKeyForm.MatchString(key) {
		http.Error(w, envKeyFormRefusal, http.StatusUnprocessableEntity) // never the key: it may be a pasted value
		return
	}
	entry := envstore.Entry{Key: key, Value: secret.New(val), Secret: true}
	s.changeEnv(w, r, project, "env_set_secret", func(cur []envstore.Entry) []envstore.Entry {
		return append(withoutKey(cur, key), entry) // upsert the secret entry
	})
}

func (s *Server) handleEnvRemoveSecret(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	key := strings.TrimSpace(r.PostFormValue("key"))
	s.changeEnv(w, r, project, "env_remove_secret", func(cur []envstore.Entry) []envstore.Entry {
		return withoutKey(cur, key)
	})
}

// handleEnvAddLiteral upserts ONE non-secret variable from key+value fields (the
// per-row editor), preserving every other entry. A value that trips the literal-
// secret lint is rejected with a pointer to the Secret field — a plain literal is
// stored in clear, so an obvious secret must not land here.
func (s *Server) handleEnvAddLiteral(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	project := r.PathValue("project")
	key := strings.TrimSpace(r.PostFormValue("key"))
	val := r.PostFormValue("value")
	if key == "" {
		http.Redirect(w, r, "/apps/"+project+"/env", http.StatusSeeOther)
		return
	}
	if !envKeyForm.MatchString(key) {
		http.Error(w, envKeyFormRefusal, http.StatusUnprocessableEntity)
		return
	}
	if reason, hit := cfgfile.LiteralSecretLint([]byte(val)); hit {
		http.Error(w, "that value "+reason+" — use the Secret field instead so it's stored masked", http.StatusUnprocessableEntity)
		return
	}
	entry := envstore.Entry{Key: key, Value: secret.New(val), Secret: false}
	s.changeEnv(w, r, project, "env_add_literal", func(cur []envstore.Entry) []envstore.Entry {
		return append(withoutKey(cur, key), entry)
	})
}

// handleEnvRemoveLiteral drops one non-secret variable by key.
func (s *Server) handleEnvRemoveLiteral(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	key := strings.TrimSpace(r.PostFormValue("key"))
	s.changeEnv(w, r, project, "env_remove_literal", func(cur []envstore.Entry) []envstore.Entry {
		return withoutKey(cur, key)
	})
}

// handleEnvImport ingests an uploaded .env file (pick-a-file): it is parsed,
// hygiene-checked, and CLASSIFIED (biased toward secret) by the same code path as
// `mooring secret import`, with the override-proof literal-secret HARD STOP — so an
// obvious secret in the file is stored masked, never as a clear literal. Parsed
// entries are upserted into the current set (existing keys updated, others kept).
//
// An import that would change an existing secret (another value, or the file gives it as a plain
// value: envimport.DiffResult.Rotations) saves nothing, not even its other entries, until it is
// confirmed: the answer is the Environment page (409) listing those secrets, with a "Confirm these
// changes" box and the file input again. A confirmed import is applied whole only when every such
// secret found in its transaction was among the confirmed keys (confirm_keys), so the confirmation
// holds for the list that was shown.
// Intentional: all or nothing, unlike `mooring secret import`, which applies the other entries and
// holds the secret changes back until --confirm-rotations (owner's decision, 2026-12-22).
func (s *Server) handleEnvImport(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	f, _, err := r.FormFile("envfile")
	if err != nil {
		http.Error(w, "choose a .env file to import", http.StatusBadRequest)
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 256<<10)) // bounded
	if err != nil {
		http.Error(w, "could not read the file", http.StatusBadRequest)
		return
	}
	// Refused here, by line, every line each rule refuses: envimport.Parse's and the store's refusals quote the
	// key, and a line that isn't NAME=value (a URL with a password in it) would carry a secret into the answer.
	// Parse reads the text as compose.ParseEnvFile does, as these checks do, so its own key and NUL refusals
	// can't be reached after them; the file is under its size limit (LimitReader above).
	keysAt := envKeysAt(raw)
	lines := envKeyLines(raw)
	if bad := envLinesWhere(keysAt, looksLikeCredentialKey); len(bad) > 0 {
		http.Error(w, "import rejected: "+envCredentialKeyText(bad), http.StatusUnprocessableEntity)
		return
	}
	if bad := envLinesWhere(keysAt, notImportName); len(bad) > 0 {
		http.Error(w, "import rejected: env "+envLinesText(bad)+" invalid (must match ^[A-Z_][A-Z0-9_]*$)", http.StatusUnprocessableEntity)
		return
	}
	if bad := envBadValueLines(compose.ParseEnvFile(raw), lines); len(bad) > 0 {
		http.Error(w, "import rejected: "+envBadValueText(bad), http.StatusUnprocessableEntity)
		return
	}
	entries, err := envimport.Parse(raw) // parse + hygiene + classify (biased secret)
	if err != nil {
		http.Error(w, "import rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := envimport.ValidateForIngest(entries); err != nil {
		// The literal-secret hard stop, by line: its own text names the key.
		http.Error(w, "import rejected: "+envPlainSecretText(envPlainSecretLines(entries, lines)), http.StatusUnprocessableEntity)
		return
	}
	// FormFile parsed the multipart form: its other fields are in PostForm.
	confirmed := r.PostFormValue("confirm") == "on"
	confirmKeys := map[string]bool{}
	for _, k := range r.PostForm["confirm_keys"] {
		confirmKeys[k] = true
	}
	var d envimport.DiffResult
	saved, ok := s.saveEnv(w, r, project, func(cur []envstore.Entry) ([]envstore.Entry, bool) {
		// The secrets the import would change are worked out from the environment this save reads (the
		// CLI's comparison: values compared here, only key names leave).
		curMap := make(map[string]envimport.Current, len(cur))
		for _, e := range cur {
			curMap[e.Key] = envimport.Current{Value: e.Value.Reveal(), Secret: e.Secret}
		}
		d = envimport.Diff(curMap, entries)
		if !rotationsConfirmed(d.Rotations, confirmed, confirmKeys) {
			return nil, false
		}
		merged := map[string]envstore.Entry{}
		for _, e := range cur {
			merged[e.Key] = e
		}
		for _, e := range entries {
			merged[e.Key] = envstore.Entry{Key: e.Key, Value: e.Value, Secret: e.Secret}
		}
		next := make([]envstore.Entry, 0, len(merged))
		for _, e := range merged {
			next = append(next, e)
		}
		return next, true
	})
	if !ok {
		return
	}
	if !saved {
		p := s.envPageFor(project)
		p.EnvImport = importConfirmPanel(d.Rotations, entries, confirmed)
		s.renderEnvPage(w, r, http.StatusConflict, p)
		return
	}
	// Counts only, as `mooring secret import` records them: neither values nor key names.
	detail := fmt.Sprintf("%d added, %d changed, %d unchanged, %d applied", len(d.Added), len(d.Changed), len(d.Unchanged), len(entries))
	if n := len(d.Rotations); n > 0 {
		detail += fmt.Sprintf("; %d rotations confirmed", n)
	}
	s.envChanged(w, r, project, "env_import_file", detail)
}

// rotationsConfirmed reports whether an import may change the secrets rotations names: none to
// change, or the import was confirmed and every one of them is among the confirmed keys.
func rotationsConfirmed(rotations []string, confirmed bool, keys map[string]bool) bool {
	if len(rotations) == 0 {
		return true
	}
	if !confirmed {
		return false
	}
	for _, k := range rotations {
		if !keys[k] {
			return false
		}
	}
	return true
}

// importConfirmPanel is the panel of an import refused because it would change the secrets rotations names
// (sorted); entries is the import, which says which of them it gives as plain values.
func importConfirmPanel(rotations []string, entries []envimport.Entry, confirmed bool) *envImportConfirm {
	plain := map[string]bool{}
	for _, e := range entries {
		if !e.Secret {
			plain[e.Key] = true
		}
	}
	var down []string
	for _, k := range rotations {
		if plain[k] {
			down = append(down, k)
		}
	}
	text := "This import would change these secrets: " + strings.Join(rotations, ", ")
	switch len(down) {
	case 0:
	case 1:
		text += " (" + down[0] + " stops being a secret)"
	default:
		text += " (" + strings.Join(down, ", ") + " stop being secrets)"
	}
	return &envImportConfirm{Text: text + ". Nothing was saved.", Keys: rotations, Changed: confirmed}
}

// handleEnvReveal returns one value as text/plain, no-store, audited (plan §5.5).
func (s *Server) handleEnvReveal(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	if !s.envEditable(w, project) {
		return
	}
	key := strings.TrimSpace(r.PostFormValue("key"))
	val, ok, err := s.envStore.Reveal(project, key)
	if err != nil {
		_ = s.audit.Log(r.Context(), audit.Event{
			Actor: sessionUser(r), IP: ClientIP(r.Context()).String(),
			Action: "env_reveal", Target: project + "/" + key, Outcome: audit.Error, Level: audit.Security,
			Detail: "the environment can't be read",
		})
		s.envStoreUnreadable(w, project, "not revealed: ", err)
		return
	}
	if !ok {
		// Audit failed/probing reveals too (review #4).
		_ = s.audit.Log(r.Context(), audit.Event{
			Actor: sessionUser(r), IP: ClientIP(r.Context()).String(),
			Action: "env_reveal", Target: project + "/" + key, Outcome: audit.Deny, Level: audit.Security,
			Detail: "not found",
		})
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: sessionUser(r), IP: ClientIP(r.Context()).String(),
		Action: "env_reveal", Target: project + "/" + key, Outcome: audit.OK, Level: audit.Security,
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(val))
}

func (s *Server) handleEnvRollback(w http.ResponseWriter, r *http.Request) {
	if s.envStore == nil {
		http.Error(w, "env store unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	if !s.envEditable(w, project) {
		return
	}
	version, verr := strconv.Atoi(r.PostFormValue("version"))
	if verr != nil || version < 1 || !s.envVersionKept(project, version) {
		http.Error(w, "rollback failed: "+envRollbackNoVersion, http.StatusBadRequest)
		return
	}
	if envRollbackHook != nil {
		envRollbackHook(project)
	}
	keep := s.rollbackKeepFor(project)
	_, err := s.envStore.Rollback(r.Context(), project, version, sessionUser(r), keep.change())
	if keep.curErr != nil && s.log != nil {
		s.log.Warn("env rollback: the current version can't be read, so no generated secret was kept", "app", project, "err", keep.curErr)
	}
	if err != nil {
		switch {
		case errors.Is(err, envstore.ErrVersionNotKept):
			// Deleted after envVersionKept looked (another save pruned the history meanwhile).
			http.Error(w, "rollback failed: "+envRollbackNoVersion, http.StatusBadRequest)
		case errors.Is(err, envstore.ErrTooLarge):
			// Its text names no key or value and says what to do (roll back to a smaller version).
			http.Error(w, "rollback failed: "+err.Error(), http.StatusUnprocessableEntity)
		case isEnvValidationErr(err):
			http.Error(w, "rollback failed: invalid env: "+envValidationText(err), http.StatusUnprocessableEntity)
		default:
			// A database, decryption or decoding error: its text is for the log, never the page.
			if s.log != nil {
				s.log.Error("env rollback failed", "app", project, "version", version, "err", err)
			}
			http.Error(w, "rollback failed: "+envRollbackFailed, http.StatusInternalServerError)
		}
		return
	}
	detail := "to v" + strconv.Itoa(version)
	if keep.note != "" {
		detail += "; " + keep.note
	}
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: sessionUser(r), IP: ClientIP(r.Context()).String(),
		Action: "env_rollback", Target: project, Outcome: audit.OK, Level: audit.Security,
		Detail: detail,
	})
	s.noteAppRulesAfterEnvChange(r.Context(), project)
	http.Redirect(w, r, "/apps/"+project+"/env", http.StatusSeeOther)
}

// envRollbackHook, when set (tests only), runs in every rollback after envVersionKept has checked the version
// and before the store reads it: where another save can delete it meanwhile.
var envRollbackHook func(project string)

// The texts of a refused rollback (handleEnvRollback).
const (
	envRollbackNoVersion = "that version of the app's environment is not kept; roll back to a version listed under History"
	envRollbackFailed    = "Mooring could not roll the app's environment back (the reason is in Mooring's log)"
)

// The notes a rollback adds to its version's actor text (the History list on the Env page) and its audit row
// when it keeps no generated secret.
const (
	rollbackKeptNoDefinition = "no generated secret kept: the deployed mooring.yaml can't be read"
	rollbackKeptNoCurrent    = "no generated secret kept: the current version can't be read"
)

// generatedSecret is one generate: entry of a definition: its name, and for a keypair the name of its public
// half (<name>_PUB; "" for any other generate: entry).
type generatedSecret struct{ name, pub string }

// generatedSecrets is def's generate: entries (none for a nil def).
func generatedSecrets(def *definition.Definition) []generatedSecret {
	if def == nil {
		return nil
	}
	var out []generatedSecret
	for _, sec := range def.Spec.Secrets {
		if sec.Generate == "" {
			continue
		}
		g := generatedSecret{name: sec.Name}
		if secretgen.IsKeypair(sec.Generate) {
			g.pub = sec.Name + secretgen.PubSuffix
		}
		out = append(out, g)
	}
	return out
}

// rollbackKeep is what a rollback keeps of the current version (owner's decision, 2026-12-21): the old
// version's values are restored, and every entry the current version has for a generate: secret of the app's
// deployed definition that the old version lacks is kept (keepGenerated), so the next deploy doesn't mint it
// again (a database set up with the first password would break). note says what was kept, once change has run.
type rollbackKeep struct {
	gen    []generatedSecret
	noDef  bool  // the deployed definition can't be read: nothing is kept
	curErr error // the current version couldn't be read (nothing kept): logged after the rollback
	note   string
}

// rollbackKeepFor reads project's deployed definition for a rollback (before the rollback's transaction: the
// definition store reads the database). One that can't be read keeps nothing, and the note says so.
func (s *Server) rollbackKeepFor(project string) *rollbackKeep {
	def, _, err := s.deployedDefinition(project)
	if err != nil {
		if s.log != nil {
			s.log.Warn("env rollback: the deployed definition can't be read, so no generated secret is kept", "app", project, "err", err)
		}
		return &rollbackKeep{noDef: true}
	}
	return &rollbackKeep{gen: generatedSecrets(def)}
}

// change is the rollback's envstore.RollbackChange: nil (the old version as it is, the current one never read)
// when the deployed definition has no generate: entry. It reads the current version only when the old one
// lacks one of their names. Pure but for that read, which the store makes in the rollback's transaction.
func (k *rollbackKeep) change() envstore.RollbackChange {
	if !k.noDef && len(k.gen) == 0 {
		return nil
	}
	return func(old []envstore.Entry, current func() ([]envstore.Entry, error)) ([]envstore.Entry, string) {
		switch {
		case k.noDef:
			k.note = rollbackKeptNoDefinition
		case lacksGenerated(old, k.gen):
			cur, err := current()
			if err != nil {
				// Intentional: the rollback still goes ahead. It is the way out of a current version too large to
				// read (or that doesn't decrypt), and the note says nothing was kept.
				k.curErr, k.note = err, rollbackKeptNoCurrent
				break
			}
			var kept []string
			old, kept = keepGenerated(old, cur, k.gen)
			k.note = keptNote(kept)
		}
		return old, k.note
	}
}

// lacksGenerated reports whether entries lack a name (or a keypair half) of gen.
func lacksGenerated(entries []envstore.Entry, gen []generatedSecret) bool {
	have := make(map[string]bool, len(entries))
	for _, e := range entries {
		have[e.Key] = true
	}
	for _, g := range gen {
		if !have[g.name] || (g.pub != "" && !have[g.pub]) {
			return true
		}
	}
	return false
}

// keepGenerated is old's entries plus cur's entries for the names of gen that old lacks, sorted by key, and the
// names it took from cur (sorted). A keypair is taken whole, never half of one key with half of another: both
// halves when old has neither; one half only when old holds the other half with cur's value (the same key).
// Intentional: an entry is taken whether it is a secret or a literal. A deploy mints a generate: name only when
// the environment has no entry of that name at all, so dropping a literal one would make it mint a new value
// in place of the one the app has been using.
func keepGenerated(old, cur []envstore.Entry, gen []generatedSecret) ([]envstore.Entry, []string) {
	oldBy := make(map[string]envstore.Entry, len(old))
	for _, e := range old {
		oldBy[e.Key] = e
	}
	curBy := make(map[string]envstore.Entry, len(cur))
	for _, e := range cur {
		curBy[e.Key] = e
	}
	next := append([]envstore.Entry(nil), old...)
	var kept []string
	take := func(name string) {
		if _, has := oldBy[name]; has {
			return
		}
		if e, ok := curBy[name]; ok {
			next = append(next, e)
			kept = append(kept, name)
			oldBy[name] = e // taken once, whatever else names it
		}
	}
	same := func(a envstore.Entry, name string) bool {
		b, ok := curBy[name]
		return ok && a.Enc == b.Enc && a.Value.Reveal() == b.Value.Reveal()
	}
	for _, g := range gen {
		if g.pub == "" {
			take(g.name)
			continue
		}
		priv, hasPriv := oldBy[g.name]
		pub, hasPub := oldBy[g.pub]
		switch {
		case !hasPriv && !hasPub:
			take(g.name)
			take(g.pub)
		case hasPriv && !hasPub && same(priv, g.name):
			take(g.pub)
		case hasPub && !hasPriv && same(pub, g.pub):
			take(g.name)
		}
	}
	sort.Slice(next, func(i, j int) bool { return next[i].Key < next[j].Key })
	sort.Strings(kept)
	return next, kept
}

// keptNamesShown is how many kept names a rollback's note lists.
const keptNamesShown = 20

// keptNote is the note of a rollback that kept the generated secrets named (sorted), "" for none. Names are not
// secret; values never appear.
func keptNote(kept []string) string {
	if len(kept) == 0 {
		return ""
	}
	shown := kept
	if len(shown) > keptNamesShown {
		shown = shown[:keptNamesShown]
	}
	note := fmt.Sprintf("kept %d generated secret(s) the old version didn't have: %s", len(kept), strings.Join(shown, ", "))
	if more := len(kept) - len(shown); more > 0 {
		note += fmt.Sprintf(" and %d more", more)
	}
	return note
}

// envVersionKept reports whether version is one the store keeps for project (listed under History). A
// store that can't list its versions answers true: the rollback then says why it fails.
func (s *Server) envVersionKept(project string, version int) bool {
	vs, err := s.envStore.Versions(project)
	if err != nil {
		return true
	}
	for _, v := range vs {
		if v.Version == version {
			return true
		}
	}
	return false
}

// noteAppRulesAfterEnvChange recomputes project's record of what keeps it from running or deploying
// (noteAppRules) after its environment changed: whether its .env is passed as a copy, or its store can be
// read, is part of the record. noteAppRules needs the deploy gate; while something else holds it the record
// is left as it is, with a log line: a deploy writes the record when it ends.
func (s *Server) noteAppRulesAfterEnvChange(ctx context.Context, project string) {
	if s.gitDeploy == nil {
		return
	}
	if !s.gitDeploy.TryAcquire() {
		if s.log != nil {
			s.log.Info("app rules: not updated after the environment change: a deploy or another app change holds the deploy gate, and a deploy updates them when it ends", "app", project)
		}
		return
	}
	defer s.gitDeploy.Release()
	// The change is saved and audited; a panic here is logged, never the handler's (its answer stays the same).
	defer func() {
		if rec := recover(); rec != nil {
			s.logDeployPanic("app rules record after an environment change", project, rec)
		}
	}()
	nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	s.noteAppRules(nctx, project)
}

// envChangeHook, when set (tests only), runs inside every Env page change's transaction, once the store has
// read the app's environment and before the change is saved: where a save made by anything else (a deploy's
// minting) would be lost to a change worked out from an earlier read.
var envChangeHook func(project string)

// changeEnv saves change's result over project's current environment as a new version and redirects to the
// Env page. The environment is read and the result saved in one transaction (envstore.Update), so a save made
// meanwhile (a deploy minting its generate: secrets, a setup capture, another change) is kept, never
// overwritten. change gets the current entries and returns the new ones; it runs while the store holds the
// database's only connection, so it must be pure computation: the handler parses and validates its input
// before. An environment that can't be read is refused as envStoreUnreadable says; validation errors are shown
// to the operator; internal errors are kept generic (no raw-error leak, review #9).
func (s *Server) changeEnv(w http.ResponseWriter, r *http.Request, project, action string, change func(cur []envstore.Entry) []envstore.Entry) {
	_, ok := s.saveEnv(w, r, project, func(cur []envstore.Entry) ([]envstore.Entry, bool) {
		// Intentional: always saved, as every change was before Update, even one that leaves the entries as they
		// were (the removal of a key that isn't there): a new version and an audit row for each change.
		return change(cur), true
	})
	if ok {
		s.envChanged(w, r, project, action, "")
	}
}

// saveEnv is changeEnv's save without what follows it: change runs in the store's transaction (the same rules as
// changeEnv's) and returns false to save nothing. ok=false: the change was refused and the answer written (as
// changeEnv answers); saved says whether a version was saved.
func (s *Server) saveEnv(w http.ResponseWriter, r *http.Request, project string, change func(cur []envstore.Entry) ([]envstore.Entry, bool)) (saved, ok bool) {
	if !s.envEditable(w, project) {
		return false, false
	}
	_, err := s.envStore.Update(r.Context(), project, sessionUser(r), func(cur []envstore.Entry) ([]envstore.Entry, bool) {
		if envChangeHook != nil {
			envChangeHook(project)
		}
		next, save := change(cur)
		saved = save
		return next, save
	})
	if err != nil {
		saved = false
		var re *envstore.ReadError
		switch {
		case errors.As(err, &re):
			s.envStoreUnreadable(w, project, "env not changed: ", re.Err)
		case errors.Is(err, envstore.ErrTooLarge):
			http.Error(w, "env not saved: "+err.Error(), http.StatusUnprocessableEntity)
		case isEnvValidationErr(err):
			http.Error(w, "invalid env: "+envValidationText(err), http.StatusUnprocessableEntity)
		default:
			if s.log != nil {
				s.log.Error("env save failed", "app", project, "err", err)
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return false, false
	}
	return saved, true
}

// envChanged finishes a saved change of project's environment: the audit row (detail: counts, never a key or a
// value), the app rules record, and the redirect to the Env page.
func (s *Server) envChanged(w http.ResponseWriter, r *http.Request, project, action, detail string) {
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: sessionUser(r), IP: ClientIP(r.Context()).String(),
		Action: action, Target: project, Outcome: audit.OK, Level: audit.Security, Detail: detail,
	})
	s.noteAppRulesAfterEnvChange(r.Context(), project)
	http.Redirect(w, r, "/apps/"+project+"/env", http.StatusSeeOther)
}

// isEnvValidationErr reports whether err is an operator-facing env validation
// error (safe to echo) vs an internal error (kept generic). saveEnv shows the store's size
// refusal (envstore.ErrTooLarge) on its own: its text names no key or value and says what to do.
func isEnvValidationErr(err error) bool {
	return errors.Is(err, envstore.ErrBadKey) ||
		errors.Is(err, envstore.ErrBadValue) ||
		strings.Contains(err.Error(), "duplicate key")
}

// envValidationText is an env validation error (isEnvValidationErr) as an answer shows it: the store's text,
// which quotes the key, but without the key when it is not a variable name (envstore.ErrBadKey): it may be a
// line pasted by mistake, a password in it. The handlers refuse such keys first, by line; this is the backstop.
// The other errors' keys passed the name rule.
func envValidationText(err error) string {
	if errors.Is(err, envstore.ErrBadKey) {
		return envstore.ErrBadKey.Error()
	}
	return err.Error()
}

// envKeyRule is the variable name rule as the bulk edit's refusal states it (envstore.ErrBadKey's words).
const envKeyRule = "(use letters, digits, underscore; not starting with a digit)"

// envKeyFormRefusal refuses a key typed in a single form (Add, Secret) that is not a variable name. It never
// shows the key.
const envKeyFormRefusal = "invalid key: must match [A-Za-z_][A-Za-z0-9_]*"

// envStoreUnreadableText is why the app's environment can't be read, for any cause but its size (a database
// or decryption error): the cause goes to Mooring's log, never to a page or a compose call's output.
const envStoreUnreadableText = "Mooring could not read the app's environment from its store (the reason is in Mooring's log)"

// envStoreReadProblem is why project's environment can't be read (err, from the store), as a page, a refused
// change or a refused compose call says it: the store's own text for one too large to read (ErrTooLarge names
// no key or value and says what to do: roll back to a smaller version), envStoreUnreadableText otherwise.
func (s *Server) envStoreReadProblem(project string, err error) string {
	if errors.Is(err, envstore.ErrTooLarge) {
		return err.Error()
	}
	if s.log != nil {
		s.log.Error("env store: the app's environment can't be read", "app", project, "err", err)
	}
	return envStoreUnreadableText
}

// envStoreUnreadable answers a change (or a reveal) of an environment the store can't read: 409 with the
// reason when it is too large to read (rolling back is the way out), 500 otherwise.
func (s *Server) envStoreUnreadable(w http.ResponseWriter, project, prefix string, err error) {
	code := http.StatusInternalServerError
	if errors.Is(err, envstore.ErrTooLarge) {
		code = http.StatusConflict
	}
	http.Error(w, prefix+s.envStoreReadProblem(project, err), code)
}

// envEditable reports whether a project's env may be changed/revealed. Protected
// projects (the edge / socket-proxy) are off-limits, mirroring lifecycle (#7/#11).
func (s *Server) envEditable(w http.ResponseWriter, project string) bool {
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "this is a protected project; its environment is not editable", http.StatusForbidden)
		return false
	}
	return true
}

func keepSecrets(entries []envstore.Entry) []envstore.Entry {
	var out []envstore.Entry
	for _, e := range entries {
		if e.Secret {
			out = append(out, e)
		}
	}
	return out
}

// fileSecretsForApp reads the app's compose top-level file secrets and stats them
// (present/missing + mode) WITHOUT reading their contents (plan §7).
func (s *Server) fileSecretsForApp(project string) []fileSecretView {
	var app *monitor.App
	if snap := s.snapshot(); snap != nil {
		app = snap.AppByProject(project)
	}
	if app == nil || len(app.ConfigFiles) == 0 {
		return nil
	}
	env := s.composeEnv(app)
	var out []fileSecretView
	seen := map[string]bool{}
	for _, f := range app.ConfigFiles {
		data, err := os.ReadFile(f) // #nosec G304 -- the compose files Docker reports the app's containers were started from; only parsed for the secret names and paths, never shown
		if err != nil {
			continue
		}
		rd := filepath.Clean(app.WorkingDir)
		for _, fs := range compose.FileSecrets(data, env) {
			dedup := fs.Name + "\x00" + fs.Path // dedupe by name+path (review #8)
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			v := fileSecretView{Name: fs.Name, Path: fs.Path}
			p := fs.Path
			if !filepath.IsAbs(p) && app.WorkingDir != "" {
				p = filepath.Join(app.WorkingDir, p)
			}
			p = filepath.Clean(p)
			// Confine the stat under run_dir (review #3): never disclose the
			// presence/mode of an arbitrary host path (e.g. /etc/shadow).
			if app.WorkingDir == "" || !pathUnder(p, rd) {
				v.Mode = "(outside app directory)"
			} else if fi, err := os.Stat(p); err == nil {
				v.Present = true
				v.Mode = fi.Mode().Perm().String()
			}
			out = append(out, v)
		}
	}
	return out
}

// runDirReadCap bounds Mooring's reads of an app directory's .env and .dockerignore.
const runDirReadCap = 1 << 20

// errDotEnvUnsafe marks renderEnvFile's refusal of an env it can't hand to docker compose: a run-dir .env
// that is a link, not a regular file or too large, or a .env whose values are too large once filled in.
var errDotEnvUnsafe = errors.New("the app directory's .env can't be handed to docker compose")

// The bounds of a .env's values once their variables are filled in (mergeEnv). Each reference inserts a
// whole value, so a few hundred bytes of lines that each name the line before twice would fill gigabytes.
// A container's environment string can't be longer than 128 KiB anyway (Linux's limit for one exec
// argument), and the file itself is at most 1 MiB.
const (
	maxEnvValue = 1 << 20 // one value
	maxEnvTotal = 4 << 20 // every .env value together
)

// envErrorKey is the one key of a compose.Env that carries an error instead of a value: mergeEnv returns
// an env holding it (with the store's values, and nothing from .env) when .env's values can't be built,
// and renderEnvFile refuses that env with the message it holds (envError).
// Intentional: the error rides in the map because mergeEnv and composeEnv keep their one-value signatures
// for their many callers. No reference can look the key up — a variable name can't hold "}" (`${…}` ends
// at the first one and a bare `$NAME` stops at it) — and envFileBody writes only keys that are variable
// names, so the key never reaches the validator's view of a value or an env file.
const envErrorKey = "}env-error"

// envStoreErrorKey is the key of a compose.Env that carries why the app's env store can't be read: storeEnv
// returns a map holding only it, and mergeEnv then an env holding only it (neither the store's values nor
// .env's), which envError returns as an envStoreRefusal. Like envErrorKey it can't be referenced or written
// to an env file, and resolveEnv never takes either key from a .env.
// Intentional: carried in the map, not returned, for the reason envErrorKey is.
const envStoreErrorKey = "}env-store-error"

// carriesEnvError reports whether k is one of the keys that carry an error in an env.
func carriesEnvError(k string) bool { return k == envErrorKey || k == envStoreErrorKey }

// errEnvStoreUnreadable marks the refusal of an env whose store values can't be read (envStoreRefusal).
var errEnvStoreUnreadable = errors.New("the app's environment can't be read from Mooring's store")

// envStoreRefusal is the refusal of an env whose store can't be read (errors.Is(err, errEnvStoreUnreadable)).
// Its text is envStoreReadProblem's.
type envStoreRefusal struct{ msg string }

func (e *envStoreRefusal) Error() string        { return e.msg }
func (e *envStoreRefusal) Is(target error) bool { return target == errEnvStoreUnreadable }

// envError is the error env carries (see envErrorKey and envStoreErrorKey), or nil.
func envError(env compose.Env) error {
	if msg, ok := env[envStoreErrorKey]; ok {
		return &envStoreRefusal{msg}
	}
	if msg, ok := env[envErrorKey]; ok {
		return &dotEnvRefusal{msg}
	}
	return nil
}

// composeEnv builds the env used for BOTH §5.6 validation and the deploy
// --env-file, so validate == deploy. The store overlays the project .env (M5);
// after env-import (M17) the store becomes authoritative. Values that can't be built (too large once
// filled in) make it an env that renderEnvFile refuses (envErrorKey).
func (s *Server) composeEnv(app *monitor.App) compose.Env {
	file := compose.Env{}
	if app.WorkingDir != "" {
		// .env can be a writable bind source, so a container can grow it: capped, no link followed, and
		// only a regular file is opened.
		data, err := safefs.ReadFileLimit(app.WorkingDir, ".env", runDirReadCap)
		switch {
		case err == nil:
			file = compose.ParseEnvFile(data)
		case !errors.Is(err, fs.ErrNotExist) && s.log != nil:
			s.log.Warn("the app directory's .env is not used: none of its values are passed on", "app", app.Project, "reason", err.Error())
		}
	}
	return mergeEnv(file, s.storeEnv(app.Project))
}

// storeEnv is the app's encrypted env store as key → value (nil when there is no store). One that can't be
// read is a map holding only envStoreErrorKey, with why: mergeEnv turns it into an env every compose call
// refuses (renderEnvFile), so nothing runs with the .env values alone, without the app's stored variables.
func (s *Server) storeEnv(project string) map[string]string {
	env, _ := s.storeEnvEntries(project)
	return env
}

// storeEnvEntries is storeEnv and the stored entries it was rendered from, from one read of the store: nil
// entries when the store can't be read or has none.
func (s *Server) storeEnvEntries(project string) (map[string]string, []envstore.Entry) {
	if s.envStore == nil {
		return nil, nil
	}
	entries, _, err := s.envStore.Current(project)
	if err != nil {
		return map[string]string{envStoreErrorKey: s.envStoreReadProblem(project, err)}, nil
	}
	// As envstore.Render renders them.
	rendered := make(map[string]string, len(entries))
	for _, e := range entries {
		rendered[e.Key] = e.Value.Reveal()
	}
	if len(entries) == 0 {
		entries = nil
	}
	return rendered, entries
}

// mergeEnv builds the env compose interpolates the generated compose with — what the validator
// sees and what renderEnvFile writes. Store values are literal: never expanded, and a reference to
// one inserts its exact bytes (a stored `pa$$word` stays `pa$$word`). Values from the app's .env
// file keep compose syntax: `${VAR}` / `$VAR` resolve once against the store and the file's other
// values (any order; a cycle resolves to ""), and `$$` is a literal `$`. A store key overrides the
// same .env key.
//
// Each .env value's length is worked out before it is built: a value over maxEnvValue, or .env values
// over maxEnvTotal together, stop the resolution, and the env returned then holds the store's values and
// the refusal (envErrorKey) instead of any .env value. A store that couldn't be read (storeEnv) makes the env
// its refusal alone (envStoreErrorKey).
func mergeEnv(file compose.Env, store map[string]string) compose.Env {
	if msg, ok := store[envStoreErrorKey]; ok {
		return compose.Env{envStoreErrorKey: msg}
	}
	env, err := resolveEnv(file, store)
	if err != nil {
		out := make(compose.Env, len(store)+1)
		for k, v := range store {
			out[k] = v
		}
		out[envErrorKey] = err.Error()
		return out
	}
	return env
}

// resolveEnv is mergeEnv's resolution, with its refusal as an error.
func resolveEnv(file compose.Env, store map[string]string) (compose.Env, error) {
	out := make(compose.Env, len(file)+len(store))
	const (
		unseen = iota
		visiting
		done
	)
	state := make(map[string]int, len(file))
	total := 0
	var failed error
	var resolve func(k string) string
	// lookup is a reference's value: the store's, else the file's (resolved first); a key being resolved
	// further up (a cycle) is unset.
	lookup := func(name string) (string, bool) {
		if v, ok := store[name]; ok {
			return v, true
		}
		if _, ok := file[name]; !ok || carriesEnvError(name) || state[name] == visiting || failed != nil {
			return "", false
		}
		v := resolve(name)
		return v, failed == nil
	}
	resolve = func(k string) string {
		if state[k] == done {
			return out[k]
		}
		state[k] = visiting
		// One substitution pass: a substituted value is inserted as-is, never re-scanned.
		v, ok := compose.InterpolateLimit(file[k], lookup, maxEnvValue)
		switch {
		case failed != nil: // a value this one refers to was refused
			return ""
		case !ok:
			//lint:ignore ST1005 shown to the operator as whole sentences; the text is pinned by docs/config-files-and-secrets.md and env_bound_test.go
			failed = fmt.Errorf("the .env value %s is larger than %d MiB once its variables are filled in; Mooring refuses a value that large. Make it smaller, or make it refer to fewer or smaller variables.", envKeyText(k), maxEnvValue>>20)
			return ""
		}
		if total += len(v); total > maxEnvTotal {
			//lint:ignore ST1005 shown to the operator as whole sentences; the text is pinned by docs/config-files-and-secrets.md and env_bound_test.go
			failed = fmt.Errorf("the .env values come to more than %d MiB together once their variables are filled in (the limit is passed at %s); Mooring refuses that much. Make them smaller, or make them refer to fewer or smaller variables.", maxEnvTotal>>20, envKeyText(k))
			return ""
		}
		out[k] = v
		state[k] = done
		return v
	}
	keys := make([]string, 0, len(file))
	for k := range file {
		keys = append(keys, k)
	}
	sort.Strings(keys) // a cycle resolves the same way every time
	for _, k := range keys {
		if _, ok := store[k]; !ok && !carriesEnvError(k) {
			if resolve(k); failed != nil {
				return nil, failed
			}
		}
	}
	for k, v := range store {
		out[k] = v
	}
	return out, nil
}

// envKeyText is a .env key as a message shows it: as is when it is a variable name of reasonable length,
// otherwise quoted and cut (a key from a repository or a container could carry anything but a newline).
func envKeyText(k string) string {
	if len(k) <= 128 && envKeyRe.MatchString(k) {
		return k
	}
	if len(k) > 128 {
		n := 128
		for n > 0 && !utf8.RuneStart(k[n]) {
			n--
		}
		return strconv.Quote(k[:n]) + "…"
	}
	return strconv.Quote(k)
}

// errEnvValueNUL: a NUL byte can't be carried by an env file (or a process environment).
var errEnvValueNUL = errors.New("the value contains a NUL byte, which an env file can't carry")

// encodeEnvFileValue quotes v so Docker Compose's env-file parser (compose-go dotenv, Compose v2.20
// through v5) reads back exactly v: no variable expansion, no escape processing, no comment
// stripping, no trimming. Verified against `docker compose config` (envfile_encode_test.go):
//   - single quotes when v has no `'`, `\`, LF or CR — the parser takes those bytes literally;
//   - otherwise double quotes with `\` → `\\`, `"` → `\"`, `$` → `$$`, LF → `\n`, CR → `\r`.
//
// Single quotes can't hold a `'`, and the parser turns `\'` into `'`, so a value with either goes
// in double quotes. A NUL byte has no representation: it is an error, never dropped.
func encodeEnvFileValue(v string) (string, error) {
	if strings.IndexByte(v, 0) >= 0 {
		return "", errEnvValueNUL
	}
	if !strings.ContainsAny(v, "'\\\n\r") {
		return "'" + v + "'", nil
	}
	var b strings.Builder
	b.Grow(len(v) + 8)
	b.WriteByte('"')
	for i := 0; i < len(v); i++ {
		switch c := v[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '$':
			b.WriteString(`$$`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String(), nil
}

// envFileBody renders env as compose --env-file lines (sorted by key, values encoded by
// encodeEnvFileValue). It returns the compose control keys it left out; a value it can't encode
// is an error naming the key only, never the value.
func envFileBody(env compose.Env) (string, []string, error) {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	var dropped []string
	for _, k := range keys {
		// Sanitize against env-file injection on the .env-merge path (review #5/#10): the store
		// validates keys on save, but .env keys from disk do not go through it. A key that isn't a
		// plain variable name is left out rather than emitted as a broken line.
		if !envKeyRe.MatchString(k) {
			continue
		}
		// This file is compose's --env-file (interpolation only — container env comes from the
		// generated `environment:` entries). Compose also reads its own control variables from it, so
		// an app env key like COMPOSE_PROFILES=mooring-scheduled would start scheduled services on every
		// `up`, COMPOSE_PROJECT_NAME / COMPOSE_FILE / COMPOSE_COMPATIBILITY would change what a compose
		// command acts on, and DOCKER_DEFAULT_PLATFORM would force a foreign build platform. Mooring owns
		// all of that: those keys are never passed through. Other COMPOSE_-prefixed names (an app's own
		// COMPOSE_TOKEN, say) are ordinary variables and still render. (dockerexec's minimalEnv also pins
		// the dangerous ones in the process environment, which covers the repo's own .env when no
		// --env-file is passed.)
		if composeControlKeys[k] {
			dropped = append(dropped, k)
			continue
		}
		q, err := encodeEnvFileValue(env[k])
		if err != nil {
			return "", nil, fmt.Errorf("env %s: %w", k, err)
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(q)
		b.WriteByte('\n')
	}
	return b.String(), dropped, nil
}

// renderEnvFile writes the env docker compose gets to a 0600 Mooring-owned file and returns its path +
// cleanup. When the store holds entries Mooring owns the live env: the file is the merged env, each value
// encoded so compose reads it literally. Otherwise the file is a copy of the run dir's .env, its bytes
// unchanged, so compose reads the values with its own dotenv rules as it did before the env store existed;
// compose is handed the copy, never the run dir's file, so a container that writes .env can't change what
// compose reads after Mooring has read it (dotEnvCopy). No .env: emptyEnvFile, so compose reads none of
// its own either. An env whose values can't be built (mergeEnv) is refused, whichever case it is.
func (s *Server) renderEnvFile(app *monitor.App, env compose.Env) (string, func(), error) {
	noop := func() {}
	body, none, dropped, err := s.envFileContent(app, env)
	if err != nil {
		if s.log != nil {
			s.log.Warn("env file not written", "app", app.Project, "reason", err.Error()) // names a key, never a value
		}
		return "", noop, err
	}
	if none {
		return emptyEnvFile, noop, nil
	}
	path, cleanup, err := s.writeEnvFile(app.Project, body)
	if err != nil {
		return "", noop, err
	}
	if len(dropped) > 0 && s.log != nil {
		// Key names only — never values.
		s.log.Warn("env file: ignored compose control variables (Mooring sets these itself)", "app", app.Project, "keys", strings.Join(dropped, ","))
	}
	return path, cleanup, nil
}

// envFileContent is what renderEnvFile hands docker compose for app, without writing it: the env file's bytes,
// or none (no .env to copy: emptyEnvFile), or why there can be no env file. dropped is the compose control
// keys left out of the merged env. The record of what keeps an app from starting asks it too
// (envRefusedRecord).
func (s *Server) envFileContent(app *monitor.App, env compose.Env) (body []byte, none bool, dropped []string, err error) {
	if err := envError(env); err != nil {
		return nil, false, nil, err
	}
	if s.envStore != nil {
		entries, _, err := s.envStore.Current(app.Project)
		if err != nil {
			// Never a copy of .env instead: compose would start the app's containers without its stored variables.
			return nil, false, nil, &envStoreRefusal{s.envStoreReadProblem(app.Project, err)}
		}
		if len(entries) > 0 {
			text, dropped, err := envFileBody(env)
			if err != nil {
				return nil, false, nil, err
			}
			return []byte(text), false, dropped, nil
		}
	}
	data, ok, err := s.dotEnvCopy(app)
	return data, err == nil && !ok, nil, err
}

// writeEnvFile writes body to a new 0600 file under data_dir/envfiles and returns its path and the
// function that removes it.
func (s *Server) writeEnvFile(project string, body []byte) (string, func(), error) {
	noop := func() {}
	dir := s.envFilesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", noop, err
	}
	// A UNIQUE, freshly-created 0600 file per deploy (review #1/#6): CreateTemp's
	// random suffix means distinct/colliding project names never share a file
	// (no cross-app secret leak), concurrent deploys never race on it, and the
	// O_EXCL create can't follow a pre-existing symlink.
	f, err := os.CreateTemp(dir, sanitizeProject(project)+"-*.env")
	if err != nil {
		return "", noop, err
	}
	path := f.Name()
	cleanup := func() { _ = os.Remove(path) }
	_ = f.Chmod(0o600)

	if _, err := f.Write(body); err != nil {
		_ = f.Close() // best effort: the file is removed next and the write error is returned
		cleanup()
		return "", noop, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", noop, err
	}
	return path, cleanup, nil
}

// dotEnvRefusal is renderEnvFile's refusal of the run dir's .env (errors.Is(err, errDotEnvUnsafe)).
type dotEnvRefusal struct{ msg string }

func (e *dotEnvRefusal) Error() string        { return e.msg }
func (e *dotEnvRefusal) Is(target error) bool { return target == errDotEnvUnsafe }

// dotEnvCopy is envFileContent for an app with no stored variables: app's run-dir .env read once (at most
// runDirReadCap bytes, never through a link, only a regular file, so a FIFO can't block the call that holds
// the one docker slot), to be written unchanged to Mooring's own env file. ok is false when there is no .env
// (or no run dir). A .env whose values can be too large once filled in is refused: compose fills them in
// itself, in a process that shares the service's memory limit, and Mooring bounds them both as it reads
// .env (resolveEnv, what the validator sees) and as compose reads it (compose.DotEnvBound), and bounds what
// they come to in the app's compose file (compose.InterpolationWithin): the validator judged that file with
// the values as Mooring reads them, which can be far smaller.
func (s *Server) dotEnvCopy(app *monitor.App) (data []byte, ok bool, err error) {
	if app == nil || app.WorkingDir == "" {
		return nil, false, nil
	}
	data, err = safefs.ReadFileLimit(app.WorkingDir, ".env", runDirReadCap)
	b, cerr := s.readOwnComposeFile(app.Project)
	if cerr != nil {
		b = nil
	}
	return dotEnvCopyChecked(data, err, b)
}

// dotEnvCopyChecked is dotEnvCopy's judgement of a .env read for a copy: data and err are what reading it gave
// (safefs.ReadFileLimit: fs.ErrNotExist is no .env), composeFile the compose file docker compose reads with
// the copy (nil: none to bound).
func dotEnvCopyChecked(data []byte, err error, composeFile []byte) ([]byte, bool, error) {
	// With variables on the Environment page, .env is never passed as a file: composeEnv reads it under the
	// same rules and leaves out one it can't read, so adding them is the other way out of each refusal.
	const rule = " Mooring passes .env to docker compose only as a regular file of at most 1 MiB."
	const alt = ", or add the app's variables on the Environment page."
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case errors.Is(err, safefs.ErrSymlink):
		return nil, false, &dotEnvRefusal{".env in the app directory is a symbolic link." + rule + " Remove the link" + alt}
	case errors.Is(err, safefs.ErrNotRegular):
		return nil, false, &dotEnvRefusal{".env in the app directory is not a regular file." + rule + " Remove it (a service that mounts .env must mount a file)" + alt}
	case errors.Is(err, safefs.ErrTooLarge):
		return nil, false, &dotEnvRefusal{err.Error() + "." + rule + " Make it smaller (if a service writes to it, mount it read-only)" + alt}
	case err != nil:
		return nil, false, &dotEnvRefusal{err.Error() + ". Mooring could not read .env to pass a copy of it to docker compose."}
	}
	if _, err := resolveEnv(compose.ParseEnvFile(data), nil); err != nil {
		return nil, false, &dotEnvRefusal{err.Error()}
	}
	outside := compose.ProcessEnvValueMax()
	sizes, ex := compose.DotEnvBound(data, outside, maxEnvValue, maxEnvTotal)
	if ex != nil {
		return nil, false, &dotEnvRefusal{composeBoundRefusal(ex)}
	}
	if composeFile != nil {
		size := func(name string) int { return max(outside, sizes[name]) }
		if _, ex := compose.InterpolationExcess(composeFile, size); ex != compose.FillWithin {
			return nil, false, &dotEnvRefusal{composeFileRefusal(ex)}
		}
	}
	return data, true, nil
}

// refsWithOperator names the references whose filling in costs docker compose a read of the rest of their
// line (compose.MaxRescan), for the refusals below.
const refsWithOperator = "references with a default, an alternative or a check (${NAME:-…}, ${NAME-…}, ${NAME:+…}, ${NAME+…}, ${NAME:?…}, ${NAME?…})"

// dollarCharge is how the work limit counts every match of docker compose's pattern (compose.RescanPerDollar).
var dollarCharge = fmt.Sprintf("each $ that starts a variable, a $$ or a ${ counts %d bytes too", compose.RescanPerDollar)

// dotEnvDollarCharge is dollarCharge for a .env file, whose double-quoted values' escapes count too.
var dotEnvDollarCharge = fmt.Sprintf("each $ that starts a variable, a $$ or a ${, and each escape in a double-quoted value (\\n, \\0, \\\\, \\$ …), counts %d bytes too", compose.RescanPerDollar)

// composeFileRefusal is the refusal of a .env copy whose values the app's compose file refers to more than
// docker compose may fill in (compose.InterpolationExcess). It names no key and no value.
func composeFileRefusal(ex compose.FillExcess) string {
	switch ex {
	case compose.FillRescan:
		return fmt.Sprintf("the app's compose file makes docker compose read more than %d MiB of its text again while it fills in its variables: each of its %s reads the rest of its line again, and %s (mooring.yaml writes each $ of a value as $$); Mooring refuses that much. Write fewer of them in mooring.yaml.", compose.MaxRescan>>20, refsWithOperator, dollarCharge)
	case compose.FillRecopy:
		return fmt.Sprintf("the app's compose file makes docker compose copy more than %d MiB once it fills in the .env values it refers to: each of its %s copies what the rest of its line fills in to; Mooring refuses that much. Make those .env values smaller, or refer to them fewer times in mooring.yaml.", compose.MaxRecopy>>20, refsWithOperator)
	}
	return fmt.Sprintf("the app's compose file can come to more than %d MiB once docker compose fills in the .env values it refers to; Mooring refuses that much. Make those .env values smaller, or refer to them fewer times in mooring.yaml.", compose.MaxInterpolated>>20)
}

// composeBoundRefusal is the refusal of a .env whose values, as docker compose reads them, can be too large
// or cost compose too much to fill in (compose.DotEnvBound). It names the key when compose's own reading of
// the file names it, never a value.
func composeBoundRefusal(ex *compose.DotEnvExcess) string {
	const fix = " Make them smaller, or make them refer to fewer or smaller variables."
	if ex.Comments {
		return fmt.Sprintf("the .env file has more than %d comment lines in a row (blank lines between them don't end the run): docker compose reads each one a step deeper; Mooring refuses that many. Remove some, or put a value between them.", compose.MaxDotEnvCommentRun)
	}
	if ex.Other {
		// Intentional: no key. The bound is passed only in a reading other than compose's own (line by line, or
		// past a line compose refuses), which can take a line inside a value, a certificate's say, for KEY=.
		const how = "read line by line (as a parser that doesn't know quoted values reads it) or past a line docker compose refuses"
		switch {
		case ex.Work:
			return fmt.Sprintf("the .env file's %s can make docker compose read more than %d MiB of it again, or copy more than %d MiB, while it fills them in, %s, and %s; Mooring refuses that much. Write fewer of them on long lines or before references to large values.", refsWithOperator, compose.MaxRescan>>20, compose.MaxRecopy>>20, how, dotEnvDollarCharge)
		case ex.Total:
			return fmt.Sprintf("the .env values can come to more than %d MiB together once their variables are filled in, %s; Mooring refuses that much."+fix, maxEnvTotal>>20, how)
		}
		return fmt.Sprintf("a .env value can be larger than %d MiB once its variables are filled in, %s; Mooring refuses a value that large."+fix, maxEnvValue>>20, how)
	}
	key := "with no name"
	if ex.Key != "" {
		key = envKeyText(ex.Key)
	}
	switch {
	case ex.Work:
		return fmt.Sprintf("the .env file's %s make docker compose read more than %d MiB of it again, or copy more than %d MiB, as it reads the file and fills them in (the limit is passed at %s): each reads the rest of its line again and copies what that rest fills in to, and %s; Mooring refuses that much. Write fewer of them on long lines or before references to large values.", refsWithOperator, compose.MaxRescan>>20, compose.MaxRecopy>>20, key, dotEnvDollarCharge)
	case ex.Total:
		return fmt.Sprintf("the .env values can come to more than %d MiB together as docker compose reads the file and fills in their variables (the limit is passed at %s); Mooring refuses that much."+fix, maxEnvTotal>>20, key)
	}
	return fmt.Sprintf("the .env value %s can be larger than %d MiB as docker compose reads the file and fills in its variables; Mooring refuses a value that large. Make it smaller, or make it refer to fewer or smaller variables.", key, maxEnvValue>>20)
}

// envFileRefusal is why renderEnvFile would refuse to hand docker compose an env file for project once
// composeFile is the app's compose file and readDotEnv reads the .env a copy would be made from (nil: none
// to read), or nil: envFileContent's checks, without writing anything. A deploy runs it before it stops,
// extracts or writes anything; renderEnvFile checks again, on the files as they are then.
func (s *Server) envFileRefusal(project string, env compose.Env, readDotEnv func() ([]byte, error), composeFile []byte) error {
	if err := envError(env); err != nil {
		return err
	}
	if s.envStore != nil {
		entries, _, err := s.envStore.Current(project)
		if err != nil {
			return &envStoreRefusal{s.envStoreReadProblem(project, err)}
		}
		if len(entries) > 0 {
			_, _, err := envFileBody(env)
			return err
		}
	}
	if readDotEnv == nil {
		return nil
	}
	data, err := readDotEnv()
	_, _, err = dotEnvCopyChecked(data, err, composeFile)
	return err
}

// runDirDotEnv reads app's run-dir .env as dotEnvCopy does.
func runDirDotEnv(app *monitor.App) func() ([]byte, error) {
	return func() ([]byte, error) {
		if app == nil || app.WorkingDir == "" {
			return nil, fs.ErrNotExist
		}
		return safefs.ReadFileLimit(app.WorkingDir, ".env", runDirReadCap)
	}
}

// deployDotEnv reads, for the early check of a git deploy of commit sha into the run dir rd (envFileRefusal),
// the .env the deploy's copy will be made from: the commit's own, which the checkout writes into the run dir,
// or, when the commit has none, the run dir's as it is. None to check (nil reader) when the commit has a .env
// cat-file can't read (a link, more than 1 MiB: the checkout writes it as it is, and renderEnvFile refuses it
// there), or when the commit has none and the deployed one has one: the checkout's prune removes that file.
func deployDotEnv(ctx context.Context, repo *git.Repo, sha, rd string) func() ([]byte, error) {
	if repo.FileExists(ctx, sha, ".env") {
		b, err := repo.CatFile(ctx, sha, ".env")
		if err != nil {
			return nil
		}
		return func() ([]byte, error) { return b, nil }
	}
	if prev := repo.RefSha(ctx, git.DeployedRef); prev != "" && prev != sha && repo.FileExists(ctx, prev, ".env") {
		return nil
	}
	return runDirDotEnv(&monitor.App{WorkingDir: rd})
}

// envFilesDir holds the env files Mooring hands docker compose, each for one call.
func (s *Server) envFilesDir() string { return filepath.Join(s.cfg.DataDir, "envfiles") }

// envFileNameRe is the name writeEnvFile gives an env file: the sanitized app name, '-', CreateTemp's decimal
// suffix, ".env".
var envFileNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+-[0-9]+\.env$`)

// SweepEnvFiles removes the env files a stopped Mooring left under data_dir/envfiles: each is removed after
// its compose call, but not after a crash, an OOM kill or a SIGKILL, and each holds an app's variables (its
// secrets, or a copy of its .env). Only regular files named as writeEnvFile names them go, no link is followed,
// and a directory that is itself a link is left alone. Call it at start, before anything can run compose:
// a call's file removed while compose reads it would fail that call.
func (s *Server) SweepEnvFiles() {
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	dir := s.envFilesDir()
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return
	case err != nil:
		s.log.Warn("env files: could not check the directory for left-over env files", "dir", dir, "err", err)
		return
	case !fi.IsDir():
		s.log.Warn("env files: not a directory; left-over env files are not removed", "dir", dir)
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		s.log.Warn("env files: could not list left-over env files", "dir", dir, "err", err)
		return
	}
	removed := 0
	for _, e := range entries {
		if !e.Type().IsRegular() || !envFileNameRe.MatchString(e.Name()) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn("env files: could not remove a left-over env file", "file", e.Name(), "err", err)
			continue
		}
		removed++
	}
	if removed > 0 {
		s.log.Info("env files: removed the env files a previous run left", "count", removed)
	}
}

// envKeyRe mirrors envstore.keyRe for the .env-merge sanitization path.
// composeControlKeys are Docker Compose's own settings (its documented pre-defined environment
// variables) plus the build-platform override. Compose reads them from an env file; Mooring sets them.
var composeControlKeys = map[string]bool{
	"COMPOSE_PROJECT_NAME": true, "COMPOSE_FILE": true, "COMPOSE_PROFILES": true, "COMPOSE_PATH_SEPARATOR": true,
	"COMPOSE_COMPATIBILITY": true, "COMPOSE_IGNORE_ORPHANS": true, "COMPOSE_REMOVE_ORPHANS": true,
	"COMPOSE_CONVERT_WINDOWS_PATHS": true, "COMPOSE_PARALLEL_LIMIT": true, "COMPOSE_ENV_FILES": true,
	"COMPOSE_DISABLE_ENV_FILE": true, "COMPOSE_BAKE": true, "COMPOSE_MENU": true, "COMPOSE_EXPERIMENTAL": true,
	"COMPOSE_ANSI": true, "COMPOSE_STATUS_STDOUT": true, "COMPOSE_PROGRESS": true, "COMPOSE_HTTP_TIMEOUT": true,
	"COMPOSE_TLS_VERSION": true, "DOCKER_DEFAULT_PLATFORM": true,
}

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// pathUnder reports whether p is within dir (p == dir or a descendant).
func pathUnder(p, dir string) bool {
	if dir == "" {
		return false
	}
	if p == dir {
		return true
	}
	return strings.HasPrefix(p, dir+string(filepath.Separator))
}

func sanitizeProject(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "app"
	}
	return b.String()
}
