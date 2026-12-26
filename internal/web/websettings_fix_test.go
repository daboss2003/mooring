package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// Fixes from the v0.37.0 review of the Settings page (codes W1–W7 in the review notes).

// W1: the base_domain move's DNS check runs only after the password and 2FA code passed: a request
// without them, or with a wrong one, makes no lookup and learns none of this server's addresses.
// Every address the new host resolves to must be this server's; loopback addresses never count.
func TestWebSettingsMoveCheckRunsAfterReauth(t *testing.T) {
	var lookups atomic.Int32
	setup := func(t *testing.T, found map[string][]netip.Addr) (*webSetEnv, *http.Cookie) {
		lookups.Store(0)
		w := webSetup(t, webSetOpts{totp: true, top: "admin:\n  subdomain: admin\n", doc: "edge:\n  base_domain: old.example.com\n"})
		w.srv.settingsResolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			lookups.Add(1)
			if a, ok := found[host]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		}
		w.srv.settingsLocalAddrs = func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("127.0.0.1")}, nil
		}
		return w, w.session(t, "operator")
	}
	foreign := map[string][]netip.Addr{"admin.new.example.com": {netip.MustParseAddr("203.0.113.9")}}
	save := func(t *testing.T, w *webSetEnv, owner *http.Cookie, typed, pw, code string) (*http.Response, string) {
		return w.post(t, "/settings/edge", owner, webForm(1, "v.edge.base_domain", "new.example.com", "confirm_host", typed, "password", pw, "totp", code))
	}
	t.Run("wrong address typed and wrong password", func(t *testing.T) {
		w, owner := setup(t, foreign)
		resp, body := save(t, w, owner, "admin.old.example.com", "wrong-password-x", w.code(t))
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "Type admin.new.example.com in the confirm field") {
			t.Errorf("save = %d, want the confirm refusal", resp.StatusCode)
		}
		if n := lookups.Load(); n != 0 || w.failures(t) != 0 || w.versions(t) != 1 {
			t.Errorf("%d lookups, %d failures, %d versions", n, w.failures(t), w.versions(t))
		}
	})
	t.Run("no password", func(t *testing.T) {
		w, owner := setup(t, foreign)
		resp, body := save(t, w, owner, "admin.new.example.com", "", "")
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "needs your password and 2FA code") {
			t.Errorf("save = %d, want the password refusal", resp.StatusCode)
		}
		if n := lookups.Load(); n != 0 || strings.Contains(body, "10.0.0.5") || strings.Contains(body, "203.0.113.9") {
			t.Errorf("%d lookups before the password check, or addresses in the refusal", n)
		}
	})
	t.Run("wrong password", func(t *testing.T) {
		w, owner := setup(t, foreign)
		resp, body := save(t, w, owner, "admin.new.example.com", "wrong-password-x", w.code(t))
		if resp.StatusCode != http.StatusForbidden || w.failures(t) != 1 {
			t.Errorf("save = %d, %d failures", resp.StatusCode, w.failures(t))
		}
		if n := lookups.Load(); n != 0 || strings.Contains(body, "10.0.0.5") {
			t.Errorf("%d lookups before the password check, or addresses in the refusal", n)
		}
	})
	t.Run("resolves elsewhere after the password check", func(t *testing.T) {
		w, owner := setup(t, foreign)
		resp, body := save(t, w, owner, "admin.new.example.com", testPassword, w.code(t))
		if resp.StatusCode != http.StatusUnprocessableEntity || lookups.Load() == 0 || w.versions(t) != 1 {
			t.Fatalf("save = %d, %d lookups, %d versions", resp.StatusCode, lookups.Load(), w.versions(t))
		}
		for _, want := range []string{"203.0.113.9", "10.0.0.5", "Wait for the next 2FA code"} {
			if !strings.Contains(body, want) {
				t.Errorf("refusal lacks %q", want)
			}
		}
		if strings.Contains(body, "127.0.0.1") {
			t.Error("the refusal counts a loopback address as this server's")
		}
	})
	t.Run("one address of several elsewhere", func(t *testing.T) {
		w, owner := setup(t, map[string][]netip.Addr{"admin.new.example.com": {netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("203.0.113.9")}})
		if resp, _ := save(t, w, owner, "admin.new.example.com", testPassword, w.code(t)); resp.StatusCode != http.StatusUnprocessableEntity || w.versions(t) != 1 {
			t.Errorf("a host with one foreign address = %d, %d versions", resp.StatusCode, w.versions(t))
		}
	})
	t.Run("loopback never counts", func(t *testing.T) {
		// Debian maps the host's own name to 127.0.1.1 in /etc/hosts.
		lo := netip.MustParseAddr("127.0.1.1")
		w, owner := setup(t, map[string][]netip.Addr{"admin.new.example.com": {lo}, "admin.old.example.com": {lo}})
		if resp, _ := save(t, w, owner, "admin.new.example.com", testPassword, w.code(t)); resp.StatusCode != http.StatusUnprocessableEntity || w.versions(t) != 1 {
			t.Errorf("a host on a loopback address = %d, %d versions", resp.StatusCode, w.versions(t))
		}
	})
	t.Run("this server", func(t *testing.T) {
		w, owner := setup(t, map[string][]netip.Addr{"admin.new.example.com": {netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("2001:db8::5")}})
		if resp, body := save(t, w, owner, "admin.new.example.com", testPassword, w.code(t)); resp.StatusCode != http.StatusSeeOther || w.versions(t) != 2 {
			t.Errorf("save = %d %s", resp.StatusCode, body)
		}
	})
}

// W1: Docker's bridge interfaces are not this server's addresses, nor are loopback, link-local and
// unspecified ones.
func TestWebSettingsServerAddrsSkipBridges(t *testing.T) {
	a := netip.MustParseAddr
	got := settingsIfaceAddrs([]settingsIface{
		{"eth0", []netip.Addr{a("10.0.0.5"), a("fe80::1"), a("2001:db8::5")}},
		{"docker0", []netip.Addr{a("172.17.0.1")}},
		{"br-1a2b3c", []netip.Addr{a("172.18.0.1")}},
		{"veth9f8e", []netip.Addr{a("fe80::2"), a("172.19.0.1")}},
		{"lo", []netip.Addr{a("127.0.0.1"), a("::1")}},
		{"ens3", []netip.Addr{a("::ffff:198.51.100.7"), a("0.0.0.0")}},
	})
	want := []netip.Addr{a("10.0.0.5"), a("2001:db8::5"), a("198.51.100.7")}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("addresses = %v, want %v", got, want)
	}
}

// W2: a base_domain change waiting for the restart does not take the running namespace's catch-all
// away when another live key is saved; catch_all turned off does, at once.
func TestWebSettingsPendingBaseDomainKeepsCatchAll(t *testing.T) {
	token := "cf-" + "tok" + "en-" + "41c0aa"
	w := webSetup(t, webSetOpts{totp: true,
		edge: "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: \"" + token + "\"\n",
		doc:  "edge:\n  base_domain: old.example.com\n  dns01:\n    credential: cf\n  catch_all: true\n",
	})
	owner := w.session(t, "operator")
	mkDef := func() *definition.Definition {
		d := &definition.Definition{}
		d.Spec.Edge.Routes = []definition.Route{{Hostname: "*.old.example.com", Service: "web", Port: 8080}}
		return d
	}
	ctx := context.Background()
	if err := w.srv.applyRoutes(ctx, "shop", mkDef()); err != nil {
		t.Fatalf("catch-all refused at start: %v", err)
	}
	if resp, body := w.post(t, "/settings/edge", owner, webForm(1, "v.edge.base_domain", "new.example.com", "password", testPassword, "totp", w.code(t))); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("base_domain save = %d %s", resp.StatusCode, body)
	}
	if resp, body := w.post(t, "/settings/upkeep", owner, webForm(2, "v.server.build_concurrency", "serial")); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("build_concurrency save = %d %s", resp.StatusCode, body)
	}
	if !w.srv.catchAllConsent("old.example.com") {
		t.Error("a base_domain change waiting for the restart took the running catch-all's consent away")
	}
	if err := w.srv.applyRoutes(ctx, "shop", mkDef()); err != nil {
		t.Errorf("catch-all refused after an unrelated live save: %v", err)
	}
	if resp, body := w.post(t, "/settings/edge", owner, webForm(3, "v.edge.catch_all", "false", "password", testPassword, "totp", w.code(t))); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("catch_all off = %d %s", resp.StatusCode, body)
	}
	if w.srv.catchAllConsent("old.example.com") {
		t.Error("catch_all turned off did not take the consent away at once")
	}
}

// W4: a stored edge.trusted_proxies: [] (the CLI may write it) reads as the switch turned off, so an
// Edge save that leaves the switch alone is not a security change.
func TestWebSettingsStoredEmptyProxiesIsSwitchOff(t *testing.T) {
	for _, has2FA := range []bool{true, false} {
		w := webSetup(t, webSetOpts{totp: has2FA, doc: "edge:\n  trusted_proxies: []\n"})
		owner := w.session(t, "operator")
		resp, body := w.post(t, "/settings/edge", owner, webForm(1, "v.edge.trusted_proxies", "off", "v.edge.apply_probe_window", "45s"))
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("2FA=%v: owner-tier edge save = %d %s", has2FA, resp.StatusCode, body)
		}
		v := w.latest(t)
		if got, ok, _ := config.DocumentGet(v.Doc, "edge.apply_probe_window"); !ok || got != "45s" {
			t.Errorf("2FA=%v: apply_probe_window = %q %v", has2FA, got, ok)
		}
		if got, ok, _ := config.DocumentGet(v.Doc, "edge.trusted_proxies"); !ok || got != "[]" {
			t.Errorf("2FA=%v: trusted_proxies changed to %q %v", has2FA, got, ok)
		}
		if !has2FA {
			continue
		}
		// Turning the switch on is still a change (security tier).
		resp, body = w.post(t, "/settings/edge", owner, webForm(2, "v.edge.trusted_proxies", "off", "v.edge.trusted_proxies", "on", "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("turn on = %d %s", resp.StatusCode, body)
		}
		if got, _, _ := config.DocumentGet(w.latest(t).Doc, "edge.trusted_proxies"); got != "[cloudflare]" {
			t.Errorf("turned on: stored %q", got)
		}
	}
}

// webPostRaw is w.post for a goroutine: no *testing.T.
func webPostRaw(w *webSetEnv, path string, sess *http.Cookie, form url.Values) *http.Response {
	form.Set("csrf_token", webCSRF)
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.RemoteAddr = secPeer
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://example.com")
	r.AddCookie(sess)
	r.AddCookie(&http.Cookie{Name: w.srv.csrfCookieName(), Value: webCSRF})
	rec := httptest.NewRecorder()
	w.srv.Handler().ServeHTTP(rec, r)
	return rec.Result()
}

// W6: once a restart was requested, another Restart Mooring request is answered "Mooring is
// restarting." before the password check: a double submit (the same 2FA code twice) is not counted
// as a failed sign-in.
func TestWebSettingsRestartDoubleSubmit(t *testing.T) {
	t.Run("one after the other", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		owner := w.session(t, "operator")
		code := w.code(t)
		r1, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code))
		r2, body := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code))
		r3, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", "wrong-password-x", "totp", "000000"))
		if r1.StatusCode != http.StatusOK || r2.StatusCode != http.StatusConflict || r3.StatusCode != http.StatusConflict {
			t.Errorf("statuses = %d, %d, %d; want 200, 409, 409", r1.StatusCode, r2.StatusCode, r3.StatusCode)
		}
		if !strings.Contains(body, "Mooring is restarting.") {
			t.Error("the second request doesn't say Mooring is restarting")
		}
		if len(w.restarts) != 1 || w.failures(t) != 0 {
			t.Errorf("%d restarts, %d failures; want 1, 0", len(w.restarts), w.failures(t))
		}
		for _, r := range secAuditRows(t, w.testEnv, settingsstore.AuditRestart) {
			if r.Outcome == "deny" {
				t.Errorf("a refused double submit was audited as a failed re-auth: %+v", r)
			}
		}
	})
	t.Run("at the same time", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		owner := w.session(t, "operator")
		code := w.code(t)
		statuses := make([]int, 2)
		var wg sync.WaitGroup
		for i := range statuses {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp := webPostRaw(w, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code))
				_ = readBody(resp)
				statuses[i] = resp.StatusCode
			}()
		}
		wg.Wait()
		ok, refused := 0, 0
		for _, s := range statuses {
			switch s {
			case http.StatusOK:
				ok++
			case http.StatusConflict:
				refused++
			}
		}
		if ok != 1 || refused != 1 || len(w.restarts) != 1 || w.failures(t) != 0 {
			t.Errorf("statuses %v, %d restarts, %d failures; want one 200 and one 409, 1 restart, 0 failures", statuses, len(w.restarts), w.failures(t))
		}
	})
	t.Run("a refused restart can be tried again", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		owner := w.session(t, "operator")
		w.restartErr = errors.New("the service would not start")
		if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", w.code(t))); resp.StatusCode != http.StatusConflict {
			t.Fatalf("refused restart = %d", resp.StatusCode)
		}
		w.restartErr = nil
		if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", w.code(t))); resp.StatusCode != http.StatusOK || len(w.restarts) != 1 {
			t.Errorf("retry after a refused restart = %d, %d restarts", resp.StatusCode, len(w.restarts))
		}
	})
}

// W7: a base_domains entry written the config.yaml way (provider and api_token inline) is refused
// with the document's explanation next to the field, never the token.
func TestWebSettingsDomainsInlineTokenMessage(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true, edge: "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: \"x\"\n"})
	owner := w.session(t, "operator")
	secretTok := "SECRET" + "TOKEN" + "123"
	v := "- name: apps\n  domain: apps.example.com\n  dns01:\n    provider: cloudflare\n    api_token: " + secretTok + "\n"
	resp, body := w.post(t, "/settings/edge", owner, webForm(0, "v.edge.base_domains", v, "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusUnprocessableEntity || w.versions(t) != 0 {
		t.Fatalf("save = %d, %d versions", resp.StatusCode, w.versions(t))
	}
	row := body[strings.Index(body, `id="row-edge.base_domains"`):]
	row = row[:strings.Index(row, "</tr>")]
	if !strings.Contains(row, "[0].dns01: in the dashboard settings a dns01 block holds only credential: NAME") || strings.Contains(row, "is not a valid value") {
		t.Errorf("field message = %q", row)
	}
	if strings.Contains(body, secretTok) {
		t.Error("the refusal echoes the token")
	}
}

func TestWebSettingsDocMessage(t *testing.T) {
	for _, c := range []struct{ err, path, want string }{
		{"config: settings document: edge.dns01: x y", "edge.dns01", "x y"},
		{"config: settings document: edge.base_domains[2].dns01: holds only credential: NAME", "edge.base_domains", "[2].dns01: holds only credential: NAME"},
		{"config: settings document: edge.base_domains.x: odd", "edge.base_domains", ".x: odd"},
		{"config: settings document: edge.dns01_credentials: no", "edge.dns01", "is not a valid value"},
		{"config: settings document: the value is not valid YAML", "edge.acme_ca", "is not a valid value"},
	} {
		if got := settingsDocMessage(errors.New(c.err), c.path); got != c.want {
			t.Errorf("settingsDocMessage(%q, %s) = %q, want %q", c.err, c.path, got, c.want)
		}
	}
}

// A restore that changes edge.trusted_proxies while config.yaml sets edge.client_ip_header (and not
// edge.trusted_proxies) is refused like the same change from the Edge section.
func TestWebSettingsRestoreClientIPHeaderGuard(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true,
		edge: "  client_ip_header: X-Real-IP\n",
		doc:  "edge:\n  trusted_proxies: [cloudflare]\n",
	})
	owner := w.session(t, "operator")
	if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: serial\n"), "root", settingsstore.SourceCLI, "", 1); err != nil {
		t.Fatal(err)
	}
	resp, body := w.post(t, "/settings/restore", owner, webForm(2, "id", "1", "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusForbidden || w.versions(t) != 2 {
		t.Errorf("restore = %d, %d versions", resp.StatusCode, w.versions(t))
	}
	if !strings.Contains(body, "config.yaml sets edge.client_ip_header, so Behind Cloudflare can&#39;t be changed here. Nothing was saved.") {
		t.Error("the restore refusal differs from the save path's")
	}
}

// The response mode's label names exactly the values config.yaml takes.
func TestWebSettingsResponseModeLabel(t *testing.T) {
	label := settingsLabels["security_logs.response.mode"]
	if label != "Automated responses (off, recommend, block or enforce)" {
		t.Errorf("label = %q", label)
	}
	w := webSetup(t, webSetOpts{})
	for mode, ok := range map[string]bool{"off": true, "recommend": true, "block": true, "enforce": true, "suggest": false, "auto": false} {
		doc, err := config.DocumentSet(nil, "security_logs.response.mode", mode)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = config.Effective(w.raw, doc, w.path)
		if (err == nil) != ok {
			t.Errorf("mode %q: accepted = %v, want %v (%v)", mode, err == nil, ok, err)
		}
		if ok && !strings.Contains(label, mode) {
			t.Errorf("the label doesn't name %q", mode)
		}
	}
}

// D3: the saved message puts edge.catch_all and edge.base_domains under "In force now" only when the
// change turns a catch-all off; any other change to them applies at the next restart.
func TestWebSettingsFlashRevokeLiveKeys(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true,
		edge: "  dns01_credentials:\n    - name: cf\n      provider: cloudflare\n      api_token: \"x\"\n",
		doc:  "edge:\n  base_domain: old.example.com\n  dns01:\n    credential: cf\n  catch_all: true\n  base_domains:\n    - name: apps\n      domain: apps.example.com\n      dns01:\n        credential: cf\n      catch_all: true\n",
	})
	owner := w.session(t, "operator")
	domains := func(domain string, catchAll bool) string {
		return fmt.Sprintf("- name: apps\n  domain: %s\n  dns01:\n    credential: cf\n  catch_all: %v\n", domain, catchAll)
	}
	version := int64(1)
	flash := func(t *testing.T, kv ...string) string {
		t.Helper()
		resp, body := w.post(t, "/settings/edge", owner, webForm(version, append(kv, "password", testPassword, "totp", w.code(t))...))
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("save %v = %d %s", kv, resp.StatusCode, body)
		}
		version++
		_, page := w.get(t, fmt.Sprintf("/settings?saved=%d", version), owner)
		i := strings.Index(page, `id="settings-flash">`)
		if i < 0 {
			t.Fatalf("no saved message")
		}
		return page[i : i+strings.Index(page[i:], "</div>")]
	}
	for _, c := range []struct {
		name       string
		kv         []string
		now, later string
	}{
		{"catch_all off", []string{"v.edge.catch_all", "false"}, "edge.catch_all", ""},
		{"catch_all on", []string{"v.edge.catch_all", "true"}, "", "edge.catch_all"},
		{"a domain changed", []string{"v.edge.base_domains", domains("apps2.example.com", true)}, "", "edge.base_domains"},
		{"an entry's catch_all off", []string{"v.edge.base_domains", domains("apps2.example.com", false)}, "edge.base_domains", ""},
		{"an entry's catch_all on", []string{"v.edge.base_domains", domains("apps2.example.com", true)}, "", "edge.base_domains"},
		{"catch_all off and a domain changed", []string{"v.edge.base_domains", domains("apps3.example.com", false)}, "edge.base_domains", "edge.base_domains"},
	} {
		got := flash(t, c.kv...)
		if c.now != "" && !strings.Contains(got, "In force now: "+c.now) || c.now == "" && strings.Contains(got, "In force now") {
			t.Errorf("%s: %q", c.name, got)
		}
		if c.later != "" && !strings.Contains(got, "Applies at the next restart: "+c.later) || c.later == "" && strings.Contains(got, "Applies at the next restart") {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

// The heartbeat URL often carries its token in the path: the dashboard shows scheme and host only,
// never the full URL — not on the page (value in force, the value running until a restart, the
// field), not in the history, not in the export. An empty field keeps the stored value.
func TestWebSettingsDeadMansURLMasked(t *testing.T) {
	tok := "hb" + "Tok" + strings.Repeat("9f3a", 6)
	tok2 := "hb" + "Tok" + strings.Repeat("c71e", 6)
	full := "https://hc.example/ping/" + tok
	full2 := "https://hc2.example/x/" + tok2 + "?k=" + tok2
	noLeak := func(t *testing.T, where, body string) {
		t.Helper()
		for _, s := range []string{tok, tok2} {
			if strings.Contains(body, s) {
				t.Errorf("%s shows the heartbeat URL in full", where)
			}
		}
	}
	w := webSetup(t, webSetOpts{totp: true, doc: "alerting:\n  dead_mans_url: " + full + "\n"})
	owner := w.session(t, "operator")
	_, page := w.get(t, "/settings", owner)
	noLeak(t, "the page", page)
	for _, want := range []string{"https://hc.example/…", `name="unset" value="alerting.dead_mans_url"`, "Leave it empty to keep the stored URL."} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	// A new URL: the page shows the new one and the one running until the restart, both masked.
	resp, body := w.post(t, "/settings/alerts", owner, webForm(1, "v.alerting.dead_mans_url", full2, "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save = %d %s", resp.StatusCode, body)
	}
	if got, _, _ := config.DocumentGet(w.latest(t).Doc, "alerting.dead_mans_url"); !strings.Contains(got, tok2) {
		t.Fatalf("stored %q", got)
	}
	_, page = w.get(t, "/settings?saved=2", owner)
	noLeak(t, "the page after a save", page)
	if !strings.Contains(page, "https://hc2.example/…") || !strings.Contains(page, "running https://hc.example/… until then") {
		t.Error("the page doesn't show the new and the running URL masked")
	}
	_, hist := w.get(t, "/settings/history", owner)
	noLeak(t, "the history", hist)
	_, exp := w.get(t, "/settings/export.yaml", owner)
	noLeak(t, "the export", exp)
	if strings.Contains(exp, "dead_mans_url:") || !strings.Contains(exp, "# alerting.dead_mans_url is set (left out here): sudo mooring settings get alerting.dead_mans_url shows it.") ||
		strings.Contains(exp, "No dashboard settings are stored") {
		t.Errorf("export = %q", exp)
	}

	// The field sent empty, with another change: the stored URL stays; not a security change.
	resp, body = w.post(t, "/settings/alerts", owner, webForm(2, "v.alerting.dead_mans_url", "", "v.alerting.dead_mans_interval", "10m"))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("empty field = %d %s", resp.StatusCode, body)
	}
	if got, _, _ := config.DocumentGet(w.latest(t).Doc, "alerting.dead_mans_url"); !strings.Contains(got, tok2) {
		t.Errorf("an empty field changed the stored URL to %q", got)
	}
	// Only the empty field: nothing changed.
	resp, _ = w.post(t, "/settings/alerts", owner, webForm(3, "v.alerting.dead_mans_url", ""))
	if loc := resp.Header.Get("Location"); loc != "/settings?unchanged=1#alerts" {
		t.Errorf("empty field alone = %q", loc)
	}

	// A refused save never shows what was sent.
	tok3 := "hb" + "Tok" + strings.Repeat("0b5d", 6)
	_, body = w.post(t, "/settings/alerts", owner, webForm(3, "v.alerting.dead_mans_url", "https://hc3.example/"+tok3, "password", "wrong-password-x", "totp", w.code(t)))
	noLeak(t, "a refused save", body)
	if strings.Contains(body, tok3) {
		t.Error("a refused save shows the URL sent")
	}

	// Remove the dashboard value.
	resp, body = w.post(t, "/settings/alerts", owner, webForm(3, "unset", "alerting.dead_mans_url", "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unset = %d %s", resp.StatusCode, body)
	}
	if _, ok, _ := config.DocumentGet(w.latest(t).Doc, "alerting.dead_mans_url"); ok {
		t.Error("Remove the dashboard value kept the URL")
	}

	// Set in config.yaml: masked too.
	w2 := webSetup(t, webSetOpts{top: "alerting:\n  dead_mans_url: " + full + "\n"})
	_, page = w2.get(t, "/settings", w2.session(t, "operator"))
	noLeak(t, "the page (config.yaml)", page)
	if !strings.Contains(page, "https://hc.example/…") {
		t.Error("the page doesn't show the config.yaml URL masked")
	}
	// Stored alone: the export still says it is set.
	w3 := webSetup(t, webSetOpts{doc: "alerting:\n  dead_mans_url: " + full + "\n"})
	_, exp = w3.get(t, "/settings/export.yaml", w3.session(t, "operator"))
	noLeak(t, "the export (only the URL stored)", exp)
	if strings.Contains(exp, "No dashboard settings are stored") || !strings.Contains(exp, "# alerting.dead_mans_url is set") {
		t.Errorf("export = %q", exp)
	}
}

func TestWebSettingsMaskURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://hc.example/ping/abc":    "https://hc.example/…",
		"http://hc.example:8080/a?b=c#d": "http://hc.example:8080/…",
		"https://hc.example":             "https://hc.example/…",
		"not set":                        "not set",
		"":                               "",
		"::not a url":                    "set (hidden)",
		"hc.example/ping/abc":            "set (hidden)",
	} {
		if got := settingsMaskURL(in); got != want {
			t.Errorf("settingsMaskURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// The service started while the newest stored settings failed their integrity check, and they verify
// now (sudo mooring settings restore since): a notice, not the integrity banner, and saves work. Once
// the newest version fails its check again: the banner, and saves are refused.
func TestWebSettingsTamperedAtStartOnly(t *testing.T) {
	const notice = "Mooring started while the stored settings failed their integrity check. Settings that apply at a restart come from config.yaml and the defaults until the next restart; audit retention, app backup pruning and security-log retention stay paused until then."
	w := webSetup(t, webSetOpts{tampered: true, doc: "server:\n  build_concurrency: serial\n"})
	owner := w.session(t, "operator")
	_, page := w.get(t, "/settings", owner)
	if strings.Contains(page, `id="settings-tampered"`) || !strings.Contains(page, notice) {
		t.Error("verified now: the page shows the integrity banner, or not the notice")
	}
	if !strings.Contains(page, `name="v.server.build_concurrency"`) {
		t.Error("verified now: no fields offered")
	}
	resp, body := w.post(t, "/settings/upkeep", owner, webForm(1, "v.server.build_concurrency", "parallel"))
	if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 2 {
		t.Fatalf("owner-tier save = %d, %d versions: %s", resp.StatusCode, w.versions(t), body)
	}
	if _, hist := w.get(t, "/settings/history", owner); strings.Contains(hist, `id="settings-tampered"`) {
		t.Error("verified now: the history shows the integrity banner")
	}
	if resp, _ := w.get(t, "/settings/export.yaml", owner); resp.StatusCode != http.StatusOK {
		t.Errorf("verified now: export = %d", resp.StatusCode)
	}

	if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	_, page = w.get(t, "/settings", owner)
	if !strings.Contains(page, `id="settings-tampered"`) || strings.Contains(page, notice) {
		t.Error("tampered now: no integrity banner, or the notice beside it")
	}
	if resp, _ := w.post(t, "/settings/upkeep", owner, webForm(2, "v.server.build_concurrency", "auto")); resp.StatusCode != http.StatusConflict || w.versions(t) != 2 {
		t.Errorf("tampered now: save = %d, %d versions", resp.StatusCode, w.versions(t))
	}
}

// alerting.eval_interval and alerting.notify_min_interval are security settings: password and 2FA.
func TestWebSettingsAlertIntervalsNeedReauth(t *testing.T) {
	for _, p := range []string{"alerting.eval_interval", "alerting.notify_min_interval"} {
		w := webSetup(t, webSetOpts{totp: true})
		owner := w.session(t, "operator")
		if resp, _ := w.post(t, "/settings/alerts", owner, webForm(0, "v."+p, "2m")); resp.StatusCode != http.StatusUnprocessableEntity || w.versions(t) != 0 {
			t.Errorf("%s without a password = %d, %d versions", p, resp.StatusCode, w.versions(t))
		}
		if resp, body := w.post(t, "/settings/alerts", owner, webForm(0, "v."+p, "2m", "password", testPassword, "totp", w.code(t))); resp.StatusCode != http.StatusSeeOther {
			t.Errorf("%s with the password = %d %s", p, resp.StatusCode, body)
		}
	}
}
