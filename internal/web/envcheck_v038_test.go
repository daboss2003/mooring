package web

import (
	"bytes"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// Values that trip the pasted-secret check (a URL with a password in it) without being a credential of anything.
const (
	envFakeURL    = "postgres://app:example-pass@db.example.com/app"
	envFakeURLTwo = "amqp://app:another-example@mq.example.com/"
)

type envCheckEnv struct {
	*testEnv
	cookies []*http.Cookie
	csrf    string
}

func newEnvCheckEnv(t *testing.T, es ...envstore.Entry) *envCheckEnv {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if len(es) > 0 {
		saveEntries(t, e, "shop", es...)
	}
	sess, csrf := e.authed(t)
	return &envCheckEnv{testEnv: e, cookies: []*http.Cookie{sess, csrf}, csrf: csrf.Value}
}

func (ce *envCheckEnv) bulk(t *testing.T, text string) (*http.Response, string) {
	t.Helper()
	resp := ce.req(t, "POST", "/apps/shop/env", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"}, ce.cookies,
		url.Values{"literals": {text}, "csrf_token": {ce.csrf}})
	return resp, readBody(resp)
}

func (ce *envCheckEnv) page(t *testing.T) string {
	t.Helper()
	return html.UnescapeString(readBody(ce.req(t, "GET", "/apps/shop/env", "127.0.0.1:1", nil, ce.cookies, nil)))
}

// importFile uploads content as the .env file with the extra form fields (confirm, confirm_keys).
func (ce *envCheckEnv) importFile(t *testing.T, content string, fields url.Values) (*http.Response, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, vs := range fields {
		for _, v := range vs {
			if err := mw.WriteField(k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	fw, err := mw.CreateFormFile("envfile", ".env")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte(content))
	_ = mw.Close()
	r := httptest.NewRequest("POST", "/apps/shop/env/import", &buf)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("Origin", "https://example.com")
	r.Header.Set("X-CSRF-Token", ce.csrf)
	for _, c := range ce.cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	ce.srv.Handler().ServeHTTP(rec, r)
	resp := rec.Result()
	return resp, html.UnescapeString(readBody(resp))
}

func (ce *envCheckEnv) version(t *testing.T) int {
	t.Helper()
	_, v, err := ce.srv.envStore.Current("shop")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (ce *envCheckEnv) auditRows(t *testing.T, action string) []secAuditRow {
	t.Helper()
	return secAuditRows(t, ce.testEnv, action)
}

// The bulk edit runs the check the single form and the import run on every new or changed value: a value that
// looks like a secret is refused with 422 naming its line (never the key or the value: owner's decision,
// 2026-12-22), nothing is saved and nothing is audited.
func TestEnvBulkReplaceRefusesPastedSecret(t *testing.T) {
	ce := newEnvCheckEnv(t,
		envstore.Entry{Key: "LOG_LEVEL", Value: secret.New("info")},
		envstore.Entry{Key: "CALLBACK", Value: secret.New("https://example.com/cb")},
		envstore.Entry{Key: "S", Value: secret.New("stored-secret"), Secret: true})
	for name, c := range map[string]struct {
		text  string
		lines string
		keys  []string
	}{
		"new key":     {"LOG_LEVEL=debug\nCALLBACK=https://example.com/cb\nDATABASE_URL=" + envFakeURL, "the value on line 3 looks", []string{"DATABASE_URL"}},
		"changed key": {"LOG_LEVEL=info\nCALLBACK=" + envFakeURL, "the value on line 2 looks", []string{"CALLBACK"}},
		"two keys":    {"QUEUE_URL=" + envFakeURLTwo + "\nDATABASE_URL=" + envFakeURL, "the values on lines 1, 2 look", []string{"DATABASE_URL", "QUEUE_URL"}},
	} {
		resp, body := ce.bulk(t, c.text)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d %q, want 422", name, resp.StatusCode, body)
			continue
		}
		if !strings.Contains(body, c.lines) || !strings.Contains(body, "nothing saved") || !strings.Contains(body, "Secrets") {
			t.Errorf("%s: body %q, want %q and the way out", name, body, c.lines)
		}
		for _, k := range c.keys {
			if strings.Contains(body, k) {
				t.Errorf("%s: the body names the key %s: %q", name, k, body)
			}
		}
		if strings.Contains(body, "example-pass") || strings.Contains(body, "another-example") {
			t.Errorf("%s: the body echoes a value: %q", name, body)
		}
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("a refused bulk edit was saved: version %d", v)
	}
	if rows := ce.auditRows(t, "env_save_literals"); len(rows) != 0 {
		t.Errorf("a refused bulk edit was audited: %+v", rows)
	}
	// A plain edit still saves.
	if resp, body := ce.bulk(t, "LOG_LEVEL=debug"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("plain bulk edit: %d %q", resp.StatusCode, body)
	}
}

// A plain value that looks like a secret and is already stored (saved before the check existed) is not
// refused when the bulk edit leaves it as it is, so the textarea can still be saved; the page lists it in a
// warning, by key only, so the operator moves it to Secrets.
func TestEnvBulkReplaceKeepsExistingFlaggedValue(t *testing.T) {
	ce := newEnvCheckEnv(t,
		envstore.Entry{Key: "LEGACY_URL", Value: secret.New(envFakeURL)},
		envstore.Entry{Key: "LOG_LEVEL", Value: secret.New("info")})
	const warn = "These variables look like secrets but are stored as plain values"
	page := ce.page(t)
	if !strings.Contains(page, warn) || !strings.Contains(page, "<code>LEGACY_URL</code>") {
		t.Fatalf("the page does not warn about LEGACY_URL:\n%s", page)
	}
	if strings.Contains(page[strings.Index(page, warn):strings.Index(page, warn)+400], "LOG_LEVEL") {
		t.Errorf("the warning lists LOG_LEVEL")
	}
	if resp, body := ce.bulk(t, "LEGACY_URL="+envFakeURL+"\nLOG_LEVEL=debug\nWORKERS=4"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("bulk edit keeping the stored value: %d %q", resp.StatusCode, body)
	}
	got := storedEnv(t, ce.testEnv, "shop")
	if got["LEGACY_URL"] != (envValue{envFakeURL, false}) || got["LOG_LEVEL"] != (envValue{"debug", false}) || got["WORKERS"] != (envValue{"4", false}) {
		t.Errorf("environment after the edit: %v", got)
	}
	if page := ce.page(t); !strings.Contains(page, warn) || !strings.Contains(page, "<code>LEGACY_URL</code>") {
		t.Errorf("the warning is gone after the edit")
	}
	// Moved to Secrets: no warning.
	resp := ce.req(t, "POST", "/apps/shop/env/secret", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"}, ce.cookies,
		url.Values{"key": {"LEGACY_URL"}, "value": {envFakeURL}, "csrf_token": {ce.csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("set secret: %d", resp.StatusCode)
	}
	if page := ce.page(t); strings.Contains(page, warn) {
		t.Errorf("the warning stays after LEGACY_URL moved to Secrets")
	}
}

// envConfirmPanel is the 409 page's sentence for an import that would change these secrets.
func checkEnvConfirmPanel(t *testing.T, resp *http.Response, body, sentence string, keys ...string) {
	t.Helper()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status %d, want 409\n%s", resp.StatusCode, body)
	}
	for _, want := range []string{sentence, `name="confirm" value="on"`, "Confirm these changes", `type="file" name="envfile"`, `action="/apps/shop/env/import"`, `enctype="multipart/form-data"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, k := range keys {
		if !strings.Contains(body, `<input type="hidden" name="confirm_keys" value="`+k+`">`) {
			t.Errorf("no confirm_keys field for %s", k)
		}
	}
	if strings.Count(body, `name="confirm_keys"`) != len(keys) {
		t.Errorf("%d confirm_keys fields, want %d", strings.Count(body, `name="confirm_keys"`), len(keys))
	}
}

// An import that would give an existing secret another value saves nothing, not even its new keys, and answers
// 409 with a page that lists the secrets and asks for confirmation (the file is chosen again).
func TestEnvImportSecretRotationNeedsConfirm(t *testing.T) {
	ce := newEnvCheckEnv(t,
		envstore.Entry{Key: "API_TOKEN", Value: secret.New("old-token-value"), Secret: true},
		envstore.Entry{Key: "A", Value: secret.New("1")})
	resp, body := ce.importFile(t, "API_TOKEN=new-token-value\nNEW_VAR=2\n", nil)
	checkEnvConfirmPanel(t, resp, body, "This import would change these secrets: API_TOKEN. Nothing was saved.", "API_TOKEN")
	if strings.Contains(body, "new-token-value") || strings.Contains(body, "old-token-value") {
		t.Errorf("the page shows a secret value")
	}
	if v := ce.version(t); v != 1 {
		t.Errorf("an unconfirmed import was saved: version %d", v)
	}
	if _, ok := storedEnv(t, ce.testEnv, "shop")["NEW_VAR"]; ok {
		t.Errorf("an unconfirmed import saved its new key")
	}
	if rows := ce.auditRows(t, "env_import_file"); len(rows) != 0 {
		t.Errorf("an unconfirmed import was audited: %+v", rows)
	}
}

// A secret the file gives as a plain value is a change too (it would stop being a secret), even with the same value.
func TestEnvImportSecretDowngradeNeedsConfirm(t *testing.T) {
	ce := newEnvCheckEnv(t,
		envstore.Entry{Key: "LOG_FORMAT", Value: secret.New("json"), Secret: true},
		envstore.Entry{Key: "API_TOKEN", Value: secret.New("old-token-value"), Secret: true})
	resp, body := ce.importFile(t, "LOG_FORMAT=json\nAPI_TOKEN=new-token-value\n", nil)
	checkEnvConfirmPanel(t, resp, body, "This import would change these secrets: API_TOKEN, LOG_FORMAT (LOG_FORMAT stops being a secret). Nothing was saved.", "API_TOKEN", "LOG_FORMAT")
	if got := storedEnv(t, ce.testEnv, "shop")["LOG_FORMAT"]; got != (envValue{"json", true}) {
		t.Errorf("LOG_FORMAT = %+v, want still a secret", got)
	}
}

// Confirmed (the box ticked, and the listed keys sent back): every entry of the file is applied, and the audit
// row has counts only.
func TestEnvImportConfirmedAppliesAll(t *testing.T) {
	ce := newEnvCheckEnv(t,
		envstore.Entry{Key: "API_TOKEN", Value: secret.New("old-token-value"), Secret: true},
		envstore.Entry{Key: "LOG_FORMAT", Value: secret.New("json"), Secret: true},
		envstore.Entry{Key: "A", Value: secret.New("1")})
	resp, body := ce.importFile(t, "API_TOKEN=new-token-value\nLOG_FORMAT=json\nNEW_VAR=2\nA=1\n",
		url.Values{"confirm": {"on"}, "confirm_keys": {"API_TOKEN", "LOG_FORMAT"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirmed import: %d\n%s", resp.StatusCode, body)
	}
	got := storedEnv(t, ce.testEnv, "shop")
	want := map[string]envValue{"API_TOKEN": {"new-token-value", true}, "LOG_FORMAT": {"json", false}, "NEW_VAR": {"2", false}, "A": {"1", false}}
	if len(got) != len(want) {
		t.Errorf("environment = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %+v, want %+v", k, got[k], v)
		}
	}
	rows := ce.auditRows(t, "env_import_file")
	if len(rows) != 1 || rows[0].Outcome != "ok" || rows[0].Detail != "1 added, 0 changed, 1 unchanged, 4 applied; 2 rotations confirmed" {
		t.Errorf("audit rows = %+v", rows)
	}
}

// The confirmation is bound to the list shown: a box ticked for other keys (the secrets changed meanwhile), or
// keys sent back without the box, saves nothing and shows the panel again with the list as it is now.
func TestEnvImportConfirmMustMatchListedKeys(t *testing.T) {
	ce := newEnvCheckEnv(t,
		envstore.Entry{Key: "API_TOKEN", Value: secret.New("old-token-value"), Secret: true},
		envstore.Entry{Key: "DB_PASSWORD", Value: secret.New("old-db-value"), Secret: true})
	file := "API_TOKEN=new-token-value\nDB_PASSWORD=new-db-value\nNEW_VAR=2\n"
	const sentence = "This import would change these secrets: API_TOKEN, DB_PASSWORD. Nothing was saved."
	resp, body := ce.importFile(t, file, url.Values{"confirm": {"on"}, "confirm_keys": {"API_TOKEN"}})
	checkEnvConfirmPanel(t, resp, body, sentence, "API_TOKEN", "DB_PASSWORD")
	if !strings.Contains(body, "not the ones you confirmed") {
		t.Errorf("the page does not say the list changed")
	}
	resp, body = ce.importFile(t, file, url.Values{"confirm_keys": {"API_TOKEN", "DB_PASSWORD"}})
	checkEnvConfirmPanel(t, resp, body, sentence, "API_TOKEN", "DB_PASSWORD")
	if v := ce.version(t); v != 1 {
		t.Errorf("saved: version %d", v)
	}
	// Extra keys confirmed beyond the list are fine: every change found was confirmed.
	resp, body = ce.importFile(t, file, url.Values{"confirm": {"on"}, "confirm_keys": {"API_TOKEN", "DB_PASSWORD", "OTHER"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirmed with every listed key: %d\n%s", resp.StatusCode, body)
	}
}

// A secret the file gives with the value it already has is unchanged: no confirmation.
func TestEnvImportSameSecretValueNoConfirm(t *testing.T) {
	ce := newEnvCheckEnv(t, envstore.Entry{Key: "API_TOKEN", Value: secret.New("same-token-value"), Secret: true})
	resp, body := ce.importFile(t, "API_TOKEN=same-token-value\nB=2\n", nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d, want 303\n%s", resp.StatusCode, body)
	}
	if got := storedEnv(t, ce.testEnv, "shop"); got["B"] != (envValue{"2", false}) || got["API_TOKEN"] != (envValue{"same-token-value", true}) {
		t.Errorf("environment = %v", got)
	}
}
