package web

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// Fixes from the second review of the v0.37.0 Settings page.

const webFix2ProxiesRefusal = "config.yaml sets edge.client_ip_header, so Behind Cloudflare can&#39;t be changed here. Nothing was saved."

// The Behind Cloudflare check refuses a change of edge.trusted_proxies only while the stored value is
// in force: config.yaml sets edge.client_ip_header and not edge.trusted_proxies. When config.yaml sets
// both, the stored value is overridden, and removing or restoring it changes nothing in force.
func TestWebFix2ProxiesGuardOnlyWhenInForce(t *testing.T) {
	const both = "  client_ip_header: X-Real-IP\n  trusted_proxies: [\"10.0.0.0/8\"]\n"
	const stored = "edge:\n  trusted_proxies: [cloudflare]\n"
	t.Run("file sets both: remove the overridden value", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true, edge: both, doc: stored})
		owner := w.session(t, "operator")
		if _, page := w.get(t, "/settings", owner); !strings.Contains(page, `name="unset" value="edge.trusted_proxies"`) {
			t.Fatal("the overridden value can't be removed on the page")
		}
		resp, body := w.post(t, "/settings/edge", owner, webForm(1, "unset", "edge.trusted_proxies", "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 2 {
			t.Fatalf("remove = %d, %d versions: %s", resp.StatusCode, w.versions(t), body)
		}
		if _, ok, _ := config.DocumentGet(w.latest(t).Doc, "edge.trusted_proxies"); ok {
			t.Error("the overridden value is still stored")
		}
	})
	t.Run("file sets both: restore", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true, edge: both, doc: stored})
		owner := w.session(t, "operator")
		if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: serial\n"), "root", settingsstore.SourceCLI, "", 1); err != nil {
			t.Fatal(err)
		}
		resp, body := w.post(t, "/settings/restore", owner, webForm(2, "id", "1", "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 3 {
			t.Fatalf("restore = %d, %d versions: %s", resp.StatusCode, w.versions(t), body)
		}
		if v := w.latest(t); string(v.Doc) != stored {
			t.Errorf("restored %q", v.Doc)
		}
	})
	t.Run("file sets only client_ip_header: save", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true, edge: "  client_ip_header: X-Real-IP\n", doc: stored})
		owner := w.session(t, "operator")
		resp, body := w.post(t, "/settings/edge", owner, webForm(1, "v.edge.trusted_proxies", "off", "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusForbidden || w.versions(t) != 1 || !strings.Contains(body, webFix2ProxiesRefusal) {
			t.Errorf("switch turned off = %d, %d versions", resp.StatusCode, w.versions(t))
		}
	})
	t.Run("file sets only client_ip_header: restore", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true, edge: "  client_ip_header: X-Real-IP\n", doc: stored})
		owner := w.session(t, "operator")
		if _, err := w.store.Append(context.Background(), []byte("edge:\n  trusted_proxies: []\n"), "root", settingsstore.SourceCLI, "", 1); err != nil {
			t.Fatal(err)
		}
		resp, body := w.post(t, "/settings/restore", owner, webForm(2, "id", "1", "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusForbidden || w.versions(t) != 2 || !strings.Contains(body, webFix2ProxiesRefusal) {
			t.Errorf("restore = %d, %d versions", resp.StatusCode, w.versions(t))
		}
	})
}

// The page shows the heartbeat URL's field empty, so a non-empty value sent is a change, also when it
// equals the stored URL: without the password and 2FA code the exact URL is refused like a wrong
// guess, and no request tells the two apart.
func TestWebFix2MaskedURLNoEqualityOracle(t *testing.T) {
	full := "https://hc.example/ping/" + "s3cr" + "et-123"
	w := webSetup(t, webSetOpts{totp: true, doc: "alerting:\n  dead_mans_url: " + full + "\n"})
	owner := w.session(t, "operator")
	for _, guess := range []string{full, full + "4"} {
		for _, extra := range [][]string{nil, {"v.alerting.dead_mans_interval", "10m"}} {
			resp, body := w.post(t, "/settings/alerts", owner, webForm(1, append([]string{"v.alerting.dead_mans_url", guess}, extra...)...))
			if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "Changing a security setting needs your password and 2FA code. Nothing was saved.") {
				t.Errorf("guess (exact=%v, other field=%v) without a password = %d %q", guess == full, extra != nil, resp.StatusCode, resp.Header.Get("Location"))
			}
		}
	}
	if w.versions(t) != 1 || w.failures(t) != 0 {
		t.Errorf("%d versions, %d failures", w.versions(t), w.failures(t))
	}
	// With the password and code the same URL is saved (a change, as for any other URL).
	resp, body := w.post(t, "/settings/alerts", owner, webForm(1, "v.alerting.dead_mans_url", full, "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 2 {
		t.Fatalf("save with the password = %d, %d versions: %s", resp.StatusCode, w.versions(t), body)
	}
	if got, _, _ := config.DocumentGet(w.latest(t).Doc, "alerting.dead_mans_url"); got != full {
		t.Errorf("stored %q", got)
	}
	// The field left empty still keeps the stored URL and asks for nothing.
	resp, _ = w.post(t, "/settings/alerts", owner, webForm(2, "v.alerting.dead_mans_url", " "))
	if loc := resp.Header.Get("Location"); loc != "/settings?unchanged=1#alerts" {
		t.Errorf("empty field = %d %q", resp.StatusCode, loc)
	}
}

const webFix2CodeUsed = "This 2FA code was already used. Enter the next code."

// A form sent again after a refusal that came after the password and 2FA code passed (the browser's
// resubmit) carries the code the same session just used: refused as a used code, not counted as a
// failed sign-in and never accepted. The same code from another session, or with a wrong password,
// counts as before.
func TestWebFix2ReauthCodeReusedBySameSession(t *testing.T) {
	t.Run("restart", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		owner := w.session(t, "operator")
		code := w.code(t)
		w.restartErr = errors.New("the service would not start")
		form := func(pw string) url.Values { return webForm(0, "password", pw, "totp", code) }
		if resp, body := w.post(t, "/settings/restart", owner, form(testPassword)); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "would not start") {
			t.Fatalf("refused restart = %d", resp.StatusCode)
		}
		w.restartErr = nil
		resp, body := w.post(t, "/settings/restart", owner, form(testPassword))
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, webFix2CodeUsed+" Mooring was not restarted.") {
			t.Errorf("resubmit = %d, want 422 with the used-code message", resp.StatusCode)
		}
		if len(w.restarts) != 0 || w.failures(t) != 0 {
			t.Errorf("%d restarts, %d failures; want 0, 0", len(w.restarts), w.failures(t))
		}
		var reused, failed int
		for _, r := range secAuditRows(t, w.testEnv, settingsstore.AuditRestart) {
			switch {
			case r.Outcome == "deny" && r.Detail == "2FA code already used by this session" && r.Level == "security":
				reused++
			case r.Detail == "re-auth failed":
				failed++
			}
		}
		if reused != 1 || failed != 0 {
			t.Errorf("audit: %d used-code rows, %d failed re-auth rows; want 1, 0", reused, failed)
		}

		// Another session of the same user with that code: a failed sign-in, as before.
		other := w.session(t, "operator")
		if resp, body := w.post(t, "/settings/restart", other, form(testPassword)); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "The password or 2FA code is incorrect. Mooring was not restarted.") {
			t.Errorf("other session = %d", resp.StatusCode)
		}
		if w.failures(t) != 1 {
			t.Errorf("other session: %d failures, want 1", w.failures(t))
		}
		// The same session with a wrong password: a failed sign-in.
		if resp, _ := w.post(t, "/settings/restart", owner, form("wrong-password-x")); resp.StatusCode != http.StatusForbidden || w.failures(t) != 2 {
			t.Errorf("wrong password = %d, %d failures; want 403, 2", resp.StatusCode, w.failures(t))
		}
		// And the same session again: still the used code, still not counted, still not restarted.
		if resp, _ := w.post(t, "/settings/restart", owner, form(testPassword)); resp.StatusCode != http.StatusUnprocessableEntity || w.failures(t) != 2 || len(w.restarts) != 0 {
			t.Errorf("third submit = %d, %d failures, %d restarts", resp.StatusCode, w.failures(t), len(w.restarts))
		}
		// A new code works.
		if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", w.code(t))); resp.StatusCode != http.StatusOK || len(w.restarts) != 1 {
			t.Errorf("new code = %d, %d restarts", resp.StatusCode, len(w.restarts))
		}
	})
	t.Run("an older code from the same session", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		owner := w.session(t, "operator")
		_ = w.code(t) // clears the single-use watermark
		now := time.Now()
		code, err := crypto.GenerateTOTPCode(w.secret, now)
		if err != nil {
			t.Fatal(err)
		}
		older, err := crypto.GenerateTOTPCode(w.secret, now.Add(-30*time.Second))
		if err != nil || older == code {
			t.Skipf("the two steps' codes are the same (%v)", err)
		}
		w.restartErr = errors.New("the service would not start")
		if resp, _ := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code)); resp.StatusCode != http.StatusConflict {
			t.Fatalf("refused restart = %d", resp.StatusCode)
		}
		resp, body := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", older))
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "The password or 2FA code is incorrect.") || w.failures(t) != 1 {
			t.Errorf("older code = %d, %d failures; want 403, 1", resp.StatusCode, w.failures(t))
		}
	})
	t.Run("security save", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true, top: "admin:\n  subdomain: admin\n", doc: "edge:\n  base_domain: old.example.com\n"})
		w.srv.settingsResolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "admin.new.example.com" {
				return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
			}
			return nil, errors.New("no such host")
		}
		w.srv.settingsLocalAddrs = func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil }
		owner := w.session(t, "operator")
		code := w.code(t)
		form := webForm(1, "v.edge.base_domain", "new.example.com", "confirm_host", "admin.new.example.com", "password", testPassword, "totp", code)
		if resp, body := w.post(t, "/settings/edge", owner, form); resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "Wait for the next 2FA code") {
			t.Fatalf("refused after the password check = %d", resp.StatusCode)
		}
		form = webForm(1, "v.edge.base_domain", "new.example.com", "confirm_host", "admin.new.example.com", "password", testPassword, "totp", code)
		resp, body := w.post(t, "/settings/edge", owner, form)
		if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, webFix2CodeUsed+" Nothing was saved.") {
			t.Errorf("resubmit = %d, want 422 with the used-code message", resp.StatusCode)
		}
		if w.versions(t) != 1 || w.failures(t) != 0 {
			t.Errorf("%d versions, %d failures; want 1, 0", w.versions(t), w.failures(t))
		}
	})
}

// A raised session idle timeout that can't be applied (the cleanup of idled-out sessions fails)
// leaves the old timeout in force: Live and every page's logout watchdog show that one, not the
// value that could not be applied; the other live keys apply.
func TestWebFix2SetLiveKeepsTheIdleTimeoutInForce(t *testing.T) {
	w := webSetup(t, webSetOpts{})
	before := w.srv.sessions.IdleTimeout()
	if _, err := w.srv.db.Exec(`ALTER TABLE sessions RENAME TO sessions_off`); err != nil {
		t.Fatal(err)
	}
	next := *w.srv.Live()
	next.Session.IdleTimeout = config.Duration(before + time.Hour)
	next.Server.BuildConcurrency = "serial"
	w.srv.SetLive(&next)
	if _, err := w.srv.db.Exec(`ALTER TABLE sessions_off RENAME TO sessions`); err != nil {
		t.Fatal(err)
	}
	if got := w.srv.sessions.IdleTimeout(); got != before {
		t.Fatalf("precondition: the raise applied (%v); the cleanup did not fail", got)
	}
	if got := w.srv.Live().Session.IdleTimeout.D(); got != before {
		t.Errorf("Live idle timeout = %v, want %v (the one in force)", got, before)
	}
	if !w.srv.buildsOneAtATime(8) {
		t.Error("the other live keys were not applied")
	}
	if next.Session.IdleTimeout.D() != before+time.Hour {
		t.Error("SetLive changed the config it was given")
	}
	_, page := w.get(t, "/settings", w.session(t, "operator"))
	if want := `data-idle-ms="` + strconv.FormatInt(before.Milliseconds(), 10) + `"`; !strings.Contains(page, want) {
		t.Errorf("the page's watchdog does not use the timeout in force (%s)", want)
	}
	// A raise that applies shows the new value.
	w.srv.SetLive(&next)
	if got := w.srv.Live().Session.IdleTimeout.D(); got != before+time.Hour || w.srv.sessions.IdleTimeout() != before+time.Hour {
		t.Errorf("after a raise that applies: Live %v, sessions %v", got, w.srv.sessions.IdleTimeout())
	}
}
