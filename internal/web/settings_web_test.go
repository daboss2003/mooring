package web

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// The dashboard Settings page (v0.37.0), driven through the full middleware chain with a real
// config.yaml on disk, real SQLite and a real settings store.

const webCSRF = "web-settings-csrf-token"

type webSetOpts struct {
	totp      bool   // the owner has 2FA
	edge      string // extra lines inside edge: (two-space indented)
	top       string // extra top-level config.yaml lines
	doc       string // a stored settings document (version 1) before the service starts
	noStore   bool
	noRestart bool
	tampered  bool // Deps.Settings.Tampered
	// signedByLeaked is Deps.Settings.SignedByLeaked (nil: not set).
	signedByLeaked func(ctx context.Context, id int64) (leaked, unfinished bool, err error)
}

type webSetEnv struct {
	*testEnv
	path         string
	raw          []byte
	store        *settingsstore.Store
	secret       string
	restarts     []string
	restartErr   error
	restartNotes []string // Restart's notes
	applied      []*config.Config
}

func webSetup(t *testing.T, o webSetOpts) *webSetEnv {
	t.Helper()
	t.Setenv(config.DevInsecurePermsEnv, "1")
	hash, err := crypto.HashPassword([]byte(testPassword), crypto.DefaultArgon2Params)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	w := &webSetEnv{}
	if o.totp {
		if w.secret, err = crypto.GenerateTOTPSecret(); err != nil {
			t.Fatal(err)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "bind_addr: \"127.0.0.1:9000\"\n")
	fmt.Fprintf(&b, "encryption_key: %q\n", base64.StdEncoding.EncodeToString(key))
	fmt.Fprintf(&b, "ip_allowlist:\n  - \"127.0.0.1/32\"\n")
	fmt.Fprintf(&b, "auth:\n  username: \"operator\"\n  password_hash: %q\n", hash)
	if w.secret != "" {
		fmt.Fprintf(&b, "  totp_secret: %q\n", w.secret)
	}
	fmt.Fprintf(&b, "users:\n  - username: dep\n    password_hash: %q\n    role: deployer\n  - username: vie\n    password_hash: %q\n    role: viewer\n", hash, hash)
	fmt.Fprintf(&b, "edge:\n  mode: \"managed\"\n  acme_email: \"ops@example.com\"\n  acme_ca: \"https://acme.example/directory\"\n%s", o.edge)
	fmt.Fprintf(&b, "data_dir: %q\n%s", t.TempDir(), o.top)
	w.raw = []byte(b.String())
	w.path = filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(w.path, w.raw, 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	if w.store, err = settingsstore.New(db, key, nil); err != nil {
		t.Fatal(err)
	}
	var doc []byte
	if o.doc != "" {
		doc = []byte(o.doc)
		if _, err := w.store.Append(ctx, doc, "root", settingsstore.SourceCLI, "", 0); err != nil {
			t.Fatalf("initial settings: %v", err)
		}
	}
	cfg, src, err := config.Effective(w.raw, doc, w.path)
	if err != nil {
		t.Fatalf("test config invalid: %v", err)
	}
	cipher, err := secret.NewCipher(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	deps := SettingsDeps{Store: w.store, Sources: src, Tampered: o.tampered, SignedByLeaked: o.signedByLeaked,
		ApplyLive: func(c *config.Config) { w.applied = append(w.applied, c) },
		Restart: func(_ context.Context, actor string) ([]string, error) {
			if w.restartErr != nil {
				return nil, w.restartErr
			}
			w.restarts = append(w.restarts, actor)
			return w.restartNotes, nil
		},
	}
	if o.noStore {
		deps.Store = nil
	}
	if o.noRestart {
		deps.Restart = nil
	}
	srv, err := New(cfg, Deps{DB: db, ConfigPath: w.path, AlertStore: alertstore.New(db, cipher), EdgeRoutes: edge.NewRouteStore(db), Settings: deps})
	if err != nil {
		t.Fatal(err)
	}
	w.testEnv = &testEnv{srv: srv}
	return w
}

func (w *webSetEnv) session(t *testing.T, user string) *http.Cookie {
	t.Helper()
	raw, err := w.srv.sessions.Create(context.Background(), user, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: w.srv.cookieName(), Value: raw}
}

func (w *webSetEnv) post(t *testing.T, path string, sess *http.Cookie, form url.Values) (*http.Response, string) {
	t.Helper()
	form.Set("csrf_token", webCSRF)
	resp := w.req(t, "POST", path, secPeer, map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, {Name: w.srv.csrfCookieName(), Value: webCSRF}}, form)
	return resp, readBody(resp)
}

// code is a fresh 2FA code for the owner; the single-use watermark is cleared first, so one test
// may re-authenticate more than once within a 30 s step.
func (w *webSetEnv) code(t *testing.T) string {
	t.Helper()
	if _, err := w.srv.db.Exec(`DELETE FROM settings WHERE key = ?`, totpLastStepKey+":operator"); err != nil {
		t.Fatal(err)
	}
	c, err := crypto.GenerateTOTPCode(w.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *webSetEnv) versions(t *testing.T) int {
	t.Helper()
	var n int
	if err := w.srv.db.QueryRow(`SELECT COUNT(*) FROM settings_versions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (w *webSetEnv) latest(t *testing.T) *settingsstore.Version {
	t.Helper()
	v, err := w.store.Latest(context.Background())
	if err != nil || v == nil {
		t.Fatalf("latest version: %v %v", v, err)
	}
	return v
}

func (w *webSetEnv) failures(t *testing.T) int {
	t.Helper()
	var n int
	_ = w.srv.db.QueryRow(`SELECT COALESCE(SUM(failures), 0) FROM login_attempts WHERE scope = 'user' AND key = 'operator'`).Scan(&n)
	return n
}

func (w *webSetEnv) alerts(t *testing.T, kind string) []string {
	t.Helper()
	rows, err := w.srv.db.Query(`SELECT summary FROM alert_outbox WHERE kind = ? ORDER BY id`, kind)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func webForm(version int64, kv ...string) url.Values {
	f := url.Values{"version": {fmt.Sprint(version)}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Add(kv[i], kv[i+1])
	}
	return f
}

// Every Settings route is the owner's: a deployer and a viewer are refused, a client outside
// ip_allowlist gets nothing, an anonymous one is sent to sign in.
func TestWebSettingsRoutesOwnerOnly(t *testing.T) {
	w := webSetup(t, webSetOpts{})
	gets := []string{"/settings", "/settings/history", "/settings/export.yaml"}
	posts := map[string]url.Values{
		"/settings/upkeep":  webForm(0, "v.server.build_concurrency", "serial"),
		"/settings/restore": webForm(0, "id", "1"),
		"/settings/restart": webForm(0, "password", testPassword),
	}
	for _, user := range []string{"dep", "vie"} {
		sess := w.session(t, user)
		for _, p := range gets {
			if resp, _ := w.get(t, p, sess); resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s GET %s = %d, want 403", user, p, resp.StatusCode)
			}
		}
		for p, f := range posts {
			if resp, _ := w.post(t, p, sess, f); resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s POST %s = %d, want 403", user, p, resp.StatusCode)
			}
		}
	}
	owner := w.session(t, "operator")
	for _, p := range gets {
		if resp := w.req(t, "GET", p, "9.9.9.9:1", nil, []*http.Cookie{owner}, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("outside ip_allowlist GET %s = %d, want 404", p, resp.StatusCode)
		}
		if resp := w.req(t, "GET", p, secPeer, nil, nil, nil); resp.StatusCode < 300 || resp.StatusCode >= 400 {
			t.Errorf("anonymous GET %s = %d, want a redirect to sign in", p, resp.StatusCode)
		}
	}
	if n := w.versions(t); n != 0 {
		t.Errorf("%d versions stored by refused requests", n)
	}
	if resp, _ := w.get(t, "/settings", owner); resp.StatusCode != http.StatusOK {
		t.Errorf("owner GET /settings = %d", resp.StatusCode)
	}
}

// A save without the CSRF token is refused and stores nothing.
func TestWebSettingsSaveNeedsCSRF(t *testing.T) {
	w := webSetup(t, webSetOpts{})
	owner := w.session(t, "operator")
	form := webForm(0, "v.server.build_concurrency", "serial")
	resp := w.req(t, "POST", "/settings/upkeep", secPeer, map[string]string{"Origin": "https://example.com"}, []*http.Cookie{owner}, form)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("save without CSRF = %d, want 403", resp.StatusCode)
	}
	if n := w.versions(t); n != 0 {
		t.Errorf("%d versions stored without CSRF", n)
	}
}

// An owner-tier save: one new version, an audit row naming the path (never the value), the live
// key in force for the next deploy at once while a restart key waits for the restart.
func TestWebSettingsOwnerSaveAppliesLiveKeys(t *testing.T) {
	w := webSetup(t, webSetOpts{})
	owner := w.session(t, "operator")
	if w.srv.buildsOneAtATime(8) {
		t.Fatal("precondition: auto builds in parallel on 8 CPUs")
	}
	resp, body := w.post(t, "/settings/upkeep", owner, webForm(0,
		"v.server.build_concurrency", "serial", "v.server.disk_gc_threshold", "80"))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save = %d: %s", resp.StatusCode, body)
	}
	if loc := resp.Header.Get("Location"); loc != "/settings?saved=1#upkeep" {
		t.Errorf("redirect = %q", loc)
	}
	v := w.latest(t)
	if v.ID != 1 || v.Source != settingsstore.SourceDashboard || v.Actor != "operator" {
		t.Errorf("version = %+v", v)
	}
	if got, ok, _ := config.DocumentGet(v.Doc, "server.build_concurrency"); !ok || got != "serial" {
		t.Errorf("stored build_concurrency = %q %v", got, ok)
	}
	if !w.srv.buildsOneAtATime(8) {
		t.Error("the live key build_concurrency is not seen by the next deploy-path read")
	}
	if got := w.srv.cfg.Server.DiskGCThreshold; got != 0 {
		t.Errorf("the restart key disk_gc_threshold changed the running config: %d", got)
	}
	if len(w.applied) != 1 || w.applied[0].Server.BuildConcurrency != "serial" {
		t.Errorf("ApplyLive calls = %d", len(w.applied))
	}
	rows := secAuditRows(t, w.testEnv, settingsstore.AuditSave)
	if len(rows) != 1 || rows[0].Outcome != "ok" || rows[0].Level != "info" ||
		!strings.Contains(rows[0].Detail, "server.build_concurrency") || strings.Contains(rows[0].Detail, "serial") || strings.Contains(rows[0].Detail, "80") {
		t.Errorf("audit = %+v", rows)
	}
	if a := w.alerts(t, settingsstore.AlertChanged); len(a) != 0 {
		t.Errorf("an owner-tier save raised %q", a)
	}
	_, page := w.get(t, "/settings?saved=1", owner)
	for _, want := range []string{"Saved as version 1.", `<span class="mono">serial</span>`, "In force now: server.build_concurrency", "Applies at the next restart: server.disk_gc_threshold", "Waiting for a restart", "running 75 until then"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Saving the same values again stores nothing.
	resp, _ = w.post(t, "/settings/upkeep", owner, webForm(1, "v.server.build_concurrency", "serial", "v.server.disk_gc_threshold", "80"))
	if loc := resp.Header.Get("Location"); loc != "/settings?unchanged=1#upkeep" || w.versions(t) != 1 {
		t.Errorf("unchanged save: %q, %d versions", loc, w.versions(t))
	}
	// Clearing a field puts the key back to its default.
	_, _ = w.post(t, "/settings/upkeep", owner, webForm(1, "v.server.build_concurrency", ""))
	if _, ok, _ := config.DocumentGet(w.latest(t).Doc, "server.build_concurrency"); ok || w.srv.buildsOneAtATime(8) {
		t.Error("a cleared field did not unset the key")
	}
}

// A security-tier save while the owner has no 2FA is refused and stores nothing.
func TestWebSettingsSecuritySaveRefusedWithout2FA(t *testing.T) {
	w := webSetup(t, webSetOpts{})
	owner := w.session(t, "operator")
	resp, body := w.post(t, "/settings/alerts", owner, webForm(0, "v.alerting.enabled", "true", "password", testPassword))
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "Set up two-factor sign-in to change security settings") {
		t.Errorf("save = %d", resp.StatusCode)
	}
	if n := w.versions(t); n != 0 {
		t.Errorf("%d versions stored", n)
	}
	if rows := secAuditRows(t, w.testEnv, settingsstore.AuditSave); len(rows) != 1 || rows[0].Outcome != "deny" || rows[0].Detail != "2FA not set up" {
		t.Errorf("audit = %+v", rows)
	}
	if _, page := w.get(t, "/settings", owner); !strings.Contains(page, "Set up two-factor sign-in to change security settings") {
		t.Error("the page doesn't say why security settings can't be saved")
	}
}

// A security-tier save: a wrong password is refused and counted toward the lockout; the right
// password and code store it, audit it at security level, raise settings_changed and apply the
// session idle timeout at once.
func TestWebSettingsSecuritySaveReauth(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true})
	owner := w.session(t, "operator")
	form := func(pw, code string) url.Values {
		return webForm(0, "v.session.idle_timeout", "30m", "password", pw, "totp", code)
	}
	resp, _ := w.post(t, "/settings/general", owner, form("wrong-password-x", w.code(t)))
	if resp.StatusCode != http.StatusForbidden || w.versions(t) != 0 || w.failures(t) != 1 {
		t.Fatalf("wrong password: %d, %d versions, %d failures", resp.StatusCode, w.versions(t), w.failures(t))
	}
	resp, _ = w.post(t, "/settings/general", owner, form(testPassword, "000000"))
	if resp.StatusCode != http.StatusForbidden || w.versions(t) != 0 || w.failures(t) != 2 {
		t.Fatalf("wrong code: %d, %d versions, %d failures", resp.StatusCode, w.versions(t), w.failures(t))
	}
	resp, _ = w.post(t, "/settings/general", owner, form("", ""))
	if resp.StatusCode != http.StatusUnprocessableEntity || w.versions(t) != 0 || w.failures(t) != 2 {
		t.Fatalf("no password: %d, %d versions, %d failures", resp.StatusCode, w.versions(t), w.failures(t))
	}
	resp, body := w.post(t, "/settings/general", owner, form(testPassword, w.code(t)))
	if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 1 {
		t.Fatalf("right password: %d %s", resp.StatusCode, body)
	}
	if got := w.srv.sessions.IdleTimeout(); got != 30*time.Minute {
		t.Errorf("session idle timeout = %v, want 30m at once", got)
	}
	var ok []secAuditRow
	for _, r := range secAuditRows(t, w.testEnv, settingsstore.AuditSave) {
		if r.Outcome == "ok" {
			ok = append(ok, r)
		}
	}
	if len(ok) != 1 || ok[0].Level != "security" || !strings.Contains(ok[0].Detail, "session.idle_timeout") || strings.Contains(ok[0].Detail, "30m") {
		t.Errorf("audit = %+v", ok)
	}
	if a := w.alerts(t, settingsstore.AlertChanged); len(a) != 1 || !strings.Contains(a[0], "session.idle_timeout") || !strings.Contains(a[0], "operator") || strings.Contains(a[0], "30m") {
		t.Errorf("alerts = %q", a)
	}
}

// A key config.yaml sets can't be changed from the dashboard: the row has no field, and a forged
// field is refused.
func TestWebSettingsFileSetKeyRefused(t *testing.T) {
	w := webSetup(t, webSetOpts{top: "server:\n  build_concurrency: parallel\n"})
	owner := w.session(t, "operator")
	_, page := w.get(t, "/settings", owner)
	if strings.Contains(page, `name="v.server.build_concurrency"`) || !strings.Contains(page, "Set in config.yaml, line") {
		t.Error("a file-set key is editable on the page")
	}
	resp, _ := w.post(t, "/settings/upkeep", owner, webForm(0, "v.server.build_concurrency", "serial"))
	if resp.StatusCode != http.StatusForbidden || w.versions(t) != 0 {
		t.Errorf("forged field: %d, %d versions", resp.StatusCode, w.versions(t))
	}
	if w.srv.buildsOneAtATime(1) {
		t.Error("the live config changed: config.yaml's parallel is no longer in force")
	}
}

// settings_lock is enforced on the server, not only in the page.
func TestWebSettingsLock(t *testing.T) {
	t.Run("security", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true, top: "settings_lock: security\n"})
		owner := w.session(t, "operator")
		resp, _ := w.post(t, "/settings/general", owner, webForm(0, "v.session.idle_timeout", "30m", "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusForbidden || w.versions(t) != 0 {
			t.Errorf("security save under lock: %d, %d versions", resp.StatusCode, w.versions(t))
		}
		resp, _ = w.post(t, "/settings/upkeep", owner, webForm(0, "v.server.build_concurrency", "serial"))
		if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 1 {
			t.Errorf("owner-tier save under lock security: %d", resp.StatusCode)
		}
	})
	t.Run("all", func(t *testing.T) {
		w := webSetup(t, webSetOpts{top: "settings_lock: all\n"})
		owner := w.session(t, "operator")
		resp, _ := w.post(t, "/settings/upkeep", owner, webForm(0, "v.server.build_concurrency", "serial"))
		if resp.StatusCode == http.StatusSeeOther || w.versions(t) != 0 {
			t.Errorf("save under lock all: %d, %d versions", resp.StatusCode, w.versions(t))
		}
		if _, page := w.get(t, "/settings", owner); strings.Contains(page, `name="v.server.build_concurrency"`) {
			t.Error("lock all: a field is still offered")
		}
	})
}

// A save the effective config refuses stores nothing, shows the problem next to the field and never
// echoes the value sent.
func TestWebSettingsEffectiveRefusalNoEcho(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true})
	owner := w.session(t, "operator")
	marker := "ftp://MARKER" + "-7f3a9.example/" + "hook"
	resp, body := w.post(t, "/settings/alerts", owner, webForm(0, "v.alerting.dead_mans_url", marker, "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusUnprocessableEntity || w.versions(t) != 0 {
		t.Fatalf("refused save: %d, %d versions", resp.StatusCode, w.versions(t))
	}
	if strings.Contains(body, "MARKER") {
		t.Error("the refusal echoes the value sent")
	}
	if !strings.Contains(body, "Nothing was saved") || !strings.Contains(body, `class="error small"`) {
		t.Error("the refusal shows no message next to the field")
	}
	if w.failures(t) != 0 {
		t.Error("a refused value counted as a failed sign-in")
	}
	// A value the field can't take at all: refused the same way.
	resp, body = w.post(t, "/settings/upkeep", owner, webForm(0, "v.server.disk_gc_threshold", "MARKER"))
	if resp.StatusCode != http.StatusUnprocessableEntity || strings.Contains(body, "MARKER") || !strings.Contains(body, "must be a whole number") {
		t.Errorf("bad number: %d", resp.StatusCode)
	}
}

// A form rendered from an older version is refused: nothing stored.
func TestWebSettingsConflict(t *testing.T) {
	w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n"})
	owner := w.session(t, "operator")
	resp, body := w.post(t, "/settings/upkeep", owner, webForm(0, "v.server.build_concurrency", "parallel"))
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "The settings changed since you opened the page") || w.versions(t) != 1 {
		t.Errorf("stale form: %d, %d versions", resp.StatusCode, w.versions(t))
	}
}

// Tampered settings: a banner, and every save, restore and export refused.
func TestWebSettingsTamperedRefusesChanges(t *testing.T) {
	w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n"})
	owner := w.session(t, "operator")
	if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: parallel\n"), "root", settingsstore.SourceCLI, "", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	_, page := w.get(t, "/settings", owner)
	if !strings.Contains(page, "fail their integrity check") || strings.Contains(page, `name="v.server.build_concurrency"`) {
		t.Error("tampered: no banner, or fields still offered")
	}
	if resp, _ := w.post(t, "/settings/upkeep", owner, webForm(2, "v.server.build_concurrency", "auto")); resp.StatusCode != http.StatusConflict {
		t.Errorf("save = %d, want 409", resp.StatusCode)
	}
	if resp, _ := w.post(t, "/settings/restore", owner, webForm(2, "id", "1")); resp.StatusCode != http.StatusConflict {
		t.Errorf("restore = %d, want 409", resp.StatusCode)
	}
	if resp, _ := w.get(t, "/settings/export.yaml", owner); resp.StatusCode != http.StatusConflict {
		t.Errorf("export = %d, want 409", resp.StatusCode)
	}
	if n := w.versions(t); n != 2 {
		t.Errorf("%d versions", n)
	}
	// Tampered only when the service started: TestWebSettingsTamperedAtStartOnly.
}

// A restore stores the older document as a new version (source restore); an invalid version is
// refused.
func TestWebSettingsRestore(t *testing.T) {
	w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n"})
	owner := w.session(t, "operator")
	if resp, _ := w.post(t, "/settings/upkeep", owner, webForm(1, "v.server.build_concurrency", "parallel")); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("save failed")
	}
	_, hist := w.get(t, "/settings/history", owner)
	if !strings.Contains(hist, "Restore version 1") || !strings.Contains(hist, "server.build_concurrency") {
		t.Error("history lacks the restore form or the changed paths")
	}
	resp, body := w.post(t, "/settings/restore", owner, webForm(2, "id", "1"))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("restore = %d %s", resp.StatusCode, body)
	}
	v := w.latest(t)
	if v.ID != 3 || v.Source != settingsstore.SourceRestore || v.Note != "restored from version 1" || string(v.Doc) != "server:\n  build_concurrency: serial\n" {
		t.Errorf("restored version = %+v %q", v, v.Doc)
	}
	if !w.srv.buildsOneAtATime(8) {
		t.Error("the restored live key is not in force")
	}
	if rows := secAuditRows(t, w.testEnv, settingsstore.AuditRestore); len(rows) != 1 || !strings.Contains(rows[0].Detail, "restored from version 1") {
		t.Errorf("audit = %+v", rows)
	}
	if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	resp, body = w.post(t, "/settings/restore", owner, webForm(3, "id", "2"))
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "fails its integrity check") || w.versions(t) != 3 {
		t.Errorf("restore of an invalid version = %d", resp.StatusCode)
	}
}

// The export is the stored document as YAML: a credential's name, never its token.
func TestWebSettingsExportHasNoToken(t *testing.T) {
	token := "cf-" + "tok" + "en-" + "9d2e7b"
	w := webSetup(t, webSetOpts{
		edge: "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: \"" + token + "\"\n",
		doc:  "edge:\n  base_domain: apps.example.com\n  dns01:\n    credential: cf\n",
	})
	owner := w.session(t, "operator")
	resp, body := w.get(t, "/settings/export.yaml", owner)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/yaml") ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("export = %d %q", resp.StatusCode, resp.Header)
	}
	if strings.Contains(body, token) || !strings.Contains(body, "credential: cf") {
		t.Errorf("export = %q", body)
	}
	_, page := w.get(t, "/settings", owner)
	if strings.Contains(page, token) || !strings.Contains(page, "credential cf") {
		t.Error("the page shows the token, or not the credential's name")
	}
}

// Restart Mooring: refused without 2FA, while work runs (naming it) and when Restart fails; audited
// when it goes ahead. No Restart: no button and no route.
func TestWebSettingsRestart(t *testing.T) {
	t.Run("no restart func", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true, noRestart: true})
		owner := w.session(t, "operator")
		if _, page := w.get(t, "/settings", owner); strings.Contains(page, `action="/settings/restart"`) {
			t.Error("a Restart button without Deps.Settings.Restart")
		}
		if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", w.code(t))); resp.StatusCode != http.StatusNotFound {
			t.Errorf("restart = %d, want 404", resp.StatusCode)
		}
	})
	t.Run("no 2FA", func(t *testing.T) {
		w := webSetup(t, webSetOpts{})
		resp, body := w.post(t, "/settings/restart", w.session(t, "operator"), webForm(0, "password", testPassword))
		if resp.StatusCode != http.StatusForbidden || len(w.restarts) != 0 || !strings.Contains(body, "two-factor") {
			t.Errorf("restart without 2FA = %d, %d restarts", resp.StatusCode, len(w.restarts))
		}
	})
	t.Run("busy", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		w.srv.holdDown("shop", deployMarkID)
		resp, body := w.post(t, "/settings/restart", w.session(t, "operator"), webForm(0, "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "a deploy of shop is running") || len(w.restarts) != 0 {
			t.Errorf("busy restart = %d, %d restarts", resp.StatusCode, len(w.restarts))
		}
		w.srv.endHoldDown("shop", []string{deployMarkID})
		w.srv.leaseMu.Lock()
		w.srv.leaseHolders = map[string]int{"shop": 1} // what leaseExpectedDown counts (it needs the self-heal store)
		w.srv.leaseMu.Unlock()
		if b := w.srv.restartBlockers(); len(b) != 1 || !strings.Contains(b[0], "shop") {
			t.Errorf("blockers with a lease = %q", b)
		}
		w.srv.leaseMu.Lock()
		w.srv.leaseHolders = nil
		w.srv.leaseMu.Unlock()
		w.srv.markDelete("shop")
		if b := w.srv.restartBlockers(); len(b) != 1 || b[0] != "the delete of shop" {
			t.Errorf("blockers with a delete = %q", b)
		}
		w.srv.endDeleteMark("shop")
		if !w.srv.gitDeploy.TryAcquire() {
			t.Fatal("deploy slot busy")
		}
		if b := w.srv.restartBlockers(); len(b) != 1 {
			t.Errorf("blockers with the deploy slot held = %q", b)
		}
		w.srv.gitDeploy.Release()
		w.srv.settingsMu.Lock()
		if b := w.srv.restartBlockers(); len(b) != 1 || b[0] != "a settings save or restore" {
			t.Errorf("blockers during a save = %q", b)
		}
		w.srv.settingsMu.Unlock()
		if b := w.srv.restartBlockers(); len(b) != 0 {
			t.Errorf("blockers when idle = %q", b)
		}
	})
	t.Run("refused by Restart", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		w.restartErr = errors.New("the service would not start with config.yaml and the dashboard settings")
		resp, body := w.post(t, "/settings/restart", w.session(t, "operator"), webForm(0, "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "would not start") {
			t.Errorf("refused restart = %d", resp.StatusCode)
		}
		if rows := secAuditRows(t, w.testEnv, settingsstore.AuditRestart); len(rows) != 1 || rows[0].Outcome != "error" {
			t.Errorf("audit = %+v", rows)
		}
	})
	t.Run("restarts", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		owner := w.session(t, "operator")
		if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", "wrong-password-x", "totp", w.code(t))); resp.StatusCode != http.StatusForbidden || len(w.restarts) != 0 {
			t.Errorf("wrong password: %d", resp.StatusCode)
		}
		resp, body := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusOK || len(w.restarts) != 1 || w.restarts[0] != "operator" {
			t.Fatalf("restart = %d, %q", resp.StatusCode, w.restarts)
		}
		if !strings.Contains(body, `http-equiv="refresh" content="10; url=/settings"`) || !strings.Contains(body, "Mooring is restarting") {
			t.Error("the restarting page doesn't reload itself")
		}
		var ok []secAuditRow
		for _, r := range secAuditRows(t, w.testEnv, settingsstore.AuditRestart) {
			if r.Outcome == "ok" {
				ok = append(ok, r)
			}
		}
		if len(ok) != 1 || ok[0].Level != "security" || ok[0].Actor != "operator" {
			t.Errorf("audit = %+v", ok)
		}
	})
}

// The Behind Cloudflare switch is offered only while config.yaml sets neither edge.trusted_proxies
// nor edge.client_ip_header.
func TestWebSettingsCloudflareSwitch(t *testing.T) {
	const box = `name="v.edge.trusted_proxies" value="on"`
	w := webSetup(t, webSetOpts{totp: true})
	owner := w.session(t, "operator")
	if _, page := w.get(t, "/settings", owner); !strings.Contains(page, box) || !strings.Contains(page, "CF-Connecting-IP") {
		t.Fatal("the switch is not offered")
	}
	resp, body := w.post(t, "/settings/edge", owner, webForm(0, "v.edge.trusted_proxies", "off", "v.edge.trusted_proxies", "on", "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("turn on = %d %s", resp.StatusCode, body)
	}
	if got, ok, _ := config.DocumentGet(w.latest(t).Doc, "edge.trusted_proxies"); !ok || got != "[cloudflare]" {
		t.Errorf("stored = %q %v", got, ok)
	}
	// config.yaml sets client_ip_header (the trusted proxy comes from the dashboard) or trusted_proxies.
	for _, c := range []struct{ edge, doc, send string }{
		{"  client_ip_header: X-Real-IP\n", "edge:\n  trusted_proxies: [cloudflare]\n", "off"},
		{"  trusted_proxies: [cloudflare]\n", "", "on"},
	} {
		w := webSetup(t, webSetOpts{totp: true, edge: c.edge, doc: c.doc})
		owner := w.session(t, "operator")
		if _, page := w.get(t, "/settings", owner); strings.Contains(page, box) {
			t.Errorf("file sets %q: the switch is offered", strings.TrimSpace(c.edge))
		}
		before := w.versions(t)
		resp, _ := w.post(t, "/settings/edge", owner, webForm(int64(before), "v.edge.trusted_proxies", c.send, "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusForbidden || w.versions(t) != before {
			t.Errorf("file sets %q: forged switch = %d", strings.TrimSpace(c.edge), resp.StatusCode)
		}
	}
}

// A base_domain change that moves the dashboard must be confirmed by typing the new address, which
// must resolve to this server.
func TestWebSettingsBaseDomainMoveConfirm(t *testing.T) {
	setup := func(t *testing.T, found map[string][]netip.Addr) (*webSetEnv, *http.Cookie) {
		w := webSetup(t, webSetOpts{totp: true, top: "admin:\n  subdomain: admin\n", doc: "edge:\n  base_domain: old.example.com\n"})
		w.srv.settingsResolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			if a, ok := found[host]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		}
		w.srv.settingsLocalAddrs = func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fe80::1")}, nil
		}
		return w, w.session(t, "operator")
	}
	save := func(t *testing.T, w *webSetEnv, owner *http.Cookie, typed string) (*http.Response, string) {
		return w.post(t, "/settings/edge", owner, webForm(1, "v.edge.base_domain", "new.example.com", "confirm_host", typed, "password", testPassword, "totp", w.code(t)))
	}
	t.Run("wrong address typed", func(t *testing.T) {
		w, owner := setup(t, map[string][]netip.Addr{"admin.new.example.com": {netip.MustParseAddr("192.0.2.10")}})
		if _, page := w.get(t, "/settings", owner); !strings.Contains(page, `name="confirm_host"`) {
			t.Error("no confirm field")
		}
		resp, body := save(t, w, owner, "admin.old.example.com")
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "admin.new.example.com") || w.versions(t) != 1 || w.failures(t) != 0 {
			t.Errorf("wrong confirm = %d", resp.StatusCode)
		}
	})
	t.Run("does not resolve", func(t *testing.T) {
		w, owner := setup(t, nil)
		resp, body := save(t, w, owner, "admin.new.example.com")
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "does not resolve") || w.versions(t) != 1 {
			t.Errorf("unresolvable = %d", resp.StatusCode)
		}
	})
	t.Run("resolves elsewhere", func(t *testing.T) {
		w, owner := setup(t, map[string][]netip.Addr{"admin.new.example.com": {netip.MustParseAddr("203.0.113.9")}})
		resp, body := save(t, w, owner, "admin.new.example.com")
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "203.0.113.9") || !strings.Contains(body, "192.0.2.10") ||
			strings.Contains(body, "fe80::1") || w.versions(t) != 1 {
			t.Errorf("elsewhere = %d", resp.StatusCode)
		}
	})
	t.Run("local address", func(t *testing.T) {
		w, owner := setup(t, map[string][]netip.Addr{"admin.new.example.com": {netip.MustParseAddr("192.0.2.10")}})
		resp, body := save(t, w, owner, "Admin.New.Example.com.")
		if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 2 {
			t.Errorf("local = %d %s", resp.StatusCode, body)
		}
	})
	t.Run("current dashboard address", func(t *testing.T) {
		nat := netip.MustParseAddr("198.51.100.7")
		w, owner := setup(t, map[string][]netip.Addr{"admin.new.example.com": {nat}, "admin.old.example.com": {nat}})
		if resp, body := save(t, w, owner, "admin.new.example.com"); resp.StatusCode != http.StatusSeeOther || w.versions(t) != 2 {
			t.Errorf("behind NAT = %d %s", resp.StatusCode, body)
		}
	})
}

// A catch-all consent turned off in a save takes effect at once; one turned on only at the next start.
func TestWebSettingsCatchAllConsentRevokedLive(t *testing.T) {
	token := "cf-" + "tok" + "en-" + "41c0aa"
	domains := func(catchAll bool) string {
		return fmt.Sprintf("- name: apps\n  domain: apps.example.com\n  dns01:\n    credential: cf\n  catch_all: %v\n", catchAll)
	}
	w := webSetup(t, webSetOpts{totp: true,
		edge: "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: \"" + token + "\"\n",
		doc:  "edge:\n  base_domains:\n    - name: apps\n      domain: apps.example.com\n      dns01:\n        credential: cf\n      catch_all: true\n",
	})
	owner := w.session(t, "operator")
	mkDef := func() *definition.Definition {
		d := &definition.Definition{}
		d.Spec.Edge.Routes = []definition.Route{{Hostname: "*.apps.example.com", Service: "web", Port: 8080}}
		return d
	}
	ctx := context.Background()
	if err := w.srv.applyRoutes(ctx, "shop", mkDef()); err != nil {
		t.Fatalf("catch-all with consent: %v", err)
	}
	resp, body := w.post(t, "/settings/edge", owner, webForm(1, "v.edge.base_domains", domains(false), "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save = %d %s", resp.StatusCode, body)
	}
	if err := w.srv.applyRoutes(ctx, "shop", mkDef()); err == nil || !strings.Contains(err.Error(), "operator consent") {
		t.Errorf("the gate still allows the catch-all after consent was turned off: %v", err)
	}
	if len(w.applied) != 1 {
		t.Errorf("ApplyLive calls = %d", len(w.applied))
	}
	// Turned on again: the running service started with consent, so it is back...
	resp, _ = w.post(t, "/settings/edge", owner, webForm(2, "v.edge.base_domains", domains(true), "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther || !w.srv.catchAllConsent("apps.example.com") {
		t.Errorf("consent turned on again = %d", resp.StatusCode)
	}
	// ...but a service that started without it waits for the next start.
	w.srv.cfg.Edge.BaseDomains[0].CatchAll = false
	if w.srv.catchAllConsent("apps.example.com") {
		t.Error("a consent turned on in the dashboard applied before a restart")
	}
}

// The page renders every section and every state it has.
func TestWebSettingsPageStates(t *testing.T) {
	w := webSetup(t, webSetOpts{})
	owner := w.session(t, "operator")
	resp, page := w.get(t, "/settings", owner)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /settings = %d", resp.StatusCode)
	}
	for _, sec := range config.Sections {
		if !strings.Contains(page, `id="`+string(sec)+`"`) || !strings.Contains(page, `action="/settings/`+string(sec)+`"`) {
			t.Errorf("section %s missing", sec)
		}
	}
	if !strings.Contains(page, `href="/settings" data-nav`) {
		t.Error("no Settings link in the navigation")
	}
	if _, hist := w.get(t, "/settings/history", owner); !strings.Contains(hist, "No settings have been saved from the dashboard yet") {
		t.Error("history: no empty state")
	}
	if _, exp := w.get(t, "/settings/export.yaml", owner); !strings.Contains(exp, "No dashboard settings are stored") {
		t.Errorf("empty export = %q", exp)
	}
	if _, viewer := w.get(t, "/", w.session(t, "vie")); strings.Contains(viewer, `href="/settings" data-nav`) {
		t.Error("a viewer sees the Settings link")
	}

	w2 := webSetup(t, webSetOpts{noStore: true})
	if _, page := w2.get(t, "/settings", w2.session(t, "operator")); !strings.Contains(page, "not available in this service") {
		t.Error("no store: the page doesn't say so")
	}
	if resp, _ := w2.post(t, "/settings/upkeep", w2.session(t, "operator"), webForm(0, "v.server.build_concurrency", "serial")); resp.StatusCode != http.StatusConflict {
		t.Errorf("save without a store = %d", resp.StatusCode)
	}
}

// Every key the dashboard may set has a label and a way to be edited.
func TestWebSettingsEveryMovableKeyEditable(t *testing.T) {
	for _, k := range config.Movable {
		if settingsLabels[k.Path] == "" {
			t.Errorf("%s: no label", k.Path)
		}
		if settingsKindOf(k.Path) == "" {
			t.Errorf("%s: no field kind", k.Path)
		}
		if _, ok := settingsSectionTitles[k.Section]; !ok {
			t.Errorf("%s: section %q has no title", k.Path, k.Section)
		}
	}
	for _, sec := range config.Sections {
		if settingsSectionTitles[sec] == "" {
			t.Errorf("section %s: no title", sec)
		}
	}
}

// A stored value shown in its field and sent back unchanged is the same value: every field kind
// round-trips through the form.
func TestWebSettingsFieldRoundTrip(t *testing.T) {
	values := map[string]string{
		"session.idle_timeout":          "30m",
		"alerting.enabled":              "true",
		"alerting.quiet_start_hour":     "22",
		"alerting.dead_mans_url":        "https://hc.example/ping",
		"backups.helper_image":          "busybox:1.36",
		"server.build_cache_keep":       "10GB",
		"security_logs.pii.hash_fields": "[user_email, device_id]",
		"edge.dns01":                    "{credential: cf}",
		"edge.trusted_proxies":          "[cloudflare]",
		"edge.base_domains":             "- name: apps\n  domain: apps.example.com\n  dns01:\n    credential: cf\n  catch_all: true\n",
	}
	var doc []byte
	for p, v := range values {
		var err error
		if doc, err = config.DocumentSet(doc, p, v); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	var rebuilt []byte
	for p := range values {
		kind := settingsKindOf(p)
		shown := settingsInputValue(doc, p, kind)
		if shown == "" {
			t.Errorf("%s: the field shows nothing", p)
			continue
		}
		y, unset, msg := settingsFormYAML(kind, shown, []string{"cf"})
		if unset || msg != "" {
			t.Errorf("%s: %q sent back: unset=%v msg=%q", p, shown, unset, msg)
			continue
		}
		var err error
		if rebuilt, err = config.DocumentSet(rebuilt, p, y); err != nil {
			t.Errorf("%s: %q: %v", p, y, err)
		}
	}
	if changed, err := config.DocumentChanged(doc, rebuilt); err != nil || len(changed) != 0 {
		t.Errorf("changed after a round trip: %v %v", changed, err)
	}
}
