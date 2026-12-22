package web

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// A setting that applies at once (config.SettingLive) but is not in force yet: its Settings page row
// says what the service runs until a reload (v0.37.1).

const webFix6NotApplied = `<span class="pill pill-warn">not applied</span>`

// webFix6Row is the Settings page row of path.
func webFix6Row(t *testing.T, page, path string) string {
	t.Helper()
	i := strings.Index(page, `<tr id="row-`+path+`">`)
	if i < 0 {
		t.Fatalf("no row for %s on the page", path)
	}
	row := page[i:]
	return row[:strings.Index(row, "</tr>")]
}

// webFix6Reload is what a reload (SIGHUP) applies: config.yaml and the newest stored settings.
func (w *webSetEnv) webFix6Reload(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(w.path)
	if err != nil {
		t.Fatal(err)
	}
	eff, _, err := config.Effective(raw, w.latest(t).Doc, w.path)
	if err != nil {
		t.Fatalf("effective config: %v", err)
	}
	w.srv.SetLive(eff)
}

// A raised session idle timeout that could not be applied (the cleanup of the sessions already idled
// out failed) keeps the old timeout in force: the row says so, with the old value, until a raise
// that applies.
func TestWebFix6FailedIdleRaiseNotApplied(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true})
	owner := w.session(t, "operator")
	// A session idled out under the 10m default, and a trigger that refuses its removal: the raise
	// can't run its cleanup.
	w.session(t, "vie")
	if _, err := w.srv.db.Exec(`UPDATE sessions SET last_seen_at = ? WHERE username = 'vie'`, time.Now().Add(-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.srv.db.Exec(`CREATE TRIGGER webfix6_keep BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'webfix6: delete refused'); END`); err != nil {
		t.Fatal(err)
	}
	resp, body := w.post(t, "/settings/general", owner, webForm(0, "v.session.idle_timeout", "2h", "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 1 {
		t.Fatalf("save = %d, %d versions\n%s", resp.StatusCode, w.versions(t), body)
	}
	if got := w.srv.sessions.IdleTimeout(); got != 10*time.Minute {
		t.Fatalf("precondition: the raise applied (%v)", got)
	}
	_, page := w.get(t, "/settings", owner)
	row := webFix6Row(t, page, "session.idle_timeout")
	if !strings.Contains(row, `<span class="mono">2h</span>`) {
		t.Errorf("the row does not show the stored 2h:\n%s", row)
	}
	if !strings.Contains(row, webFix6NotApplied) || !strings.Contains(row, "running 10m until a reload (sudo systemctl reload mooring)") {
		t.Errorf("the row does not say the old 10m is in force:\n%s", row)
	}

	// The cleanup works again and a reload applies the raise: the line is gone.
	if _, err := w.srv.db.Exec(`DROP TRIGGER webfix6_keep`); err != nil {
		t.Fatal(err)
	}
	w.webFix6Reload(t)
	if got := w.srv.sessions.IdleTimeout(); got != 2*time.Hour {
		t.Fatalf("after the reload the idle timeout is %v", got)
	}
	_, page = w.get(t, "/settings", owner)
	if row := webFix6Row(t, page, "session.idle_timeout"); strings.Contains(row, "not applied") {
		t.Errorf("the raise applied, the row still says not applied:\n%s", row)
	}
}

// A live key stored with the root CLI (no SetLive) or changed in config.yaml by hand is in force only
// after a reload: until then the row says what runs.
func TestWebFix6CLIStoredLiveKeyNotApplied(t *testing.T) {
	w := webSetup(t, webSetOpts{})
	owner := w.session(t, "operator")
	if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: serial\n"), "root", settingsstore.SourceCLI, "", 0); err != nil {
		t.Fatal(err)
	}
	_, page := w.get(t, "/settings", owner)
	row := webFix6Row(t, page, "server.build_concurrency")
	if !strings.Contains(row, `<span class="mono">serial</span>`) || !strings.Contains(row, webFix6NotApplied) || !strings.Contains(row, "running auto until a reload") {
		t.Errorf("CLI-stored serial, service runs auto:\n%s", row)
	}
	if strings.Contains(row, `pill-warn">restart<`) || strings.Contains(page, "Waiting for a restart") {
		t.Error("a live key is listed as waiting for a restart")
	}

	w.webFix6Reload(t)
	_, page = w.get(t, "/settings", owner)
	if strings.Contains(page, "not applied") {
		t.Errorf("after the reload the page still says not applied:\n%s", webFix6Row(t, page, "server.build_concurrency"))
	}

	// config.yaml edited by hand: the file wins, and runs after the next reload.
	raw := append(append([]byte(nil), w.raw...), "server:\n  build_concurrency: parallel\n"...)
	if err := os.WriteFile(w.path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, page = w.get(t, "/settings", owner)
	row = webFix6Row(t, page, "server.build_concurrency")
	if !strings.Contains(row, `<span class="mono">parallel</span>`) || !strings.Contains(row, webFix6NotApplied) || !strings.Contains(row, "running serial until a reload") {
		t.Errorf("config.yaml parallel, service runs serial:\n%s", row)
	}
	w.webFix6Reload(t)
	if _, page = w.get(t, "/settings", owner); strings.Contains(page, "not applied") {
		t.Error("after the reload the page still says not applied")
	}
}

// A stored value equal to the one in force, written another way (a duration spelled differently, an
// explicit default), is not "not applied".
func TestWebFix6EqualValuesApplied(t *testing.T) {
	w := webSetup(t, webSetOpts{})
	owner := w.session(t, "operator")
	doc := "session:\n  idle_timeout: 0h10m0s\nserver:\n  build_cache_keep_enabled: true\n  build_concurrency: auto\n  start_gate:\n    enabled: true\n"
	if _, err := w.store.Append(context.Background(), []byte(doc), "root", settingsstore.SourceCLI, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, page := w.get(t, "/settings", owner); strings.Contains(page, "not applied") {
		t.Errorf("values equal to the ones in force are shown as not applied:\n%s", page)
	}
}

// Only live keys get the line, and never while the page says the stored settings are not in use.
func TestWebFix6NoLine(t *testing.T) {
	t.Run("restart key", func(t *testing.T) {
		w := webSetup(t, webSetOpts{})
		owner := w.session(t, "operator")
		doc := "monitor:\n  poll_interval: 1m\nserver:\n  build_concurrency: serial\nedge:\n  base_domains:\n    - name: staging\n      domain: staging.example.com\n"
		if _, err := w.store.Append(context.Background(), []byte(doc), "root", settingsstore.SourceCLI, "", 0); err != nil {
			t.Fatal(err)
		}
		_, page := w.get(t, "/settings", owner)
		if row := webFix6Row(t, page, "server.build_concurrency"); !strings.Contains(row, webFix6NotApplied) {
			t.Errorf("the live key changed alongside has no line:\n%s", row)
		}
		row := webFix6Row(t, page, "monitor.poll_interval")
		if !strings.Contains(row, `pill-warn">restart<`) || !strings.Contains(row, "running 10s until then") {
			t.Errorf("the restart key lost its restart line:\n%s", row)
		}
		if strings.Contains(row, "not applied") {
			t.Errorf("a restart key says not applied:\n%s", row)
		}
		// A SettingRevokeLive key: a namespace added waits for the restart.
		row = webFix6Row(t, page, "edge.base_domains")
		if !strings.Contains(row, `pill-warn">restart<`) || strings.Contains(row, "not applied") {
			t.Errorf("edge.base_domains:\n%s", row)
		}
	})

	// The newest stored settings make no valid config: the page shows the values in force (and the
	// problems), so there is nothing to compare.
	t.Run("refused", func(t *testing.T) {
		w := webSetup(t, webSetOpts{})
		owner := w.session(t, "operator")
		if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: serial\n"), "root", settingsstore.SourceCLI, "", 0); err != nil {
			t.Fatal(err)
		}
		_, page := w.get(t, "/settings", owner)
		if row := webFix6Row(t, page, "server.build_concurrency"); !strings.Contains(row, webFix6NotApplied) {
			t.Fatalf("before: no line:\n%s", row)
		}
		if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: serial\nsession:\n  idle_timeout: 1s\n"), "root", settingsstore.SourceCLI, "", 1); err != nil {
			t.Fatal(err)
		}
		_, page = w.get(t, "/settings", owner)
		if !strings.Contains(webFix6Row(t, page, "session.idle_timeout"), `class="error small"`) {
			t.Fatal("precondition: the settings are not refused")
		}
		if strings.Contains(page, "not applied") {
			t.Errorf("refused: a row says not applied:\n%s", webFix6Row(t, page, "server.build_concurrency"))
		}
	})

	// Version 1 (serial) runs; version 2 (parallel) is stored by the CLI, then fails its check or
	// can't be read. The page runs config.yaml alone for its values then (auto): no row compares it
	// with what runs.
	for _, c := range []struct {
		name, banner string
		breakIt      string
	}{
		{"tampered", "fail their integrity check", `UPDATE settings_versions SET mac = X'00' WHERE id = 2`},
		{"unreadable", "could not be read", `ALTER TABLE settings_versions RENAME TO settings_versions_off`},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n"})
			owner := w.session(t, "operator")
			if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: parallel\n"), "root", settingsstore.SourceCLI, "", 1); err != nil {
				t.Fatal(err)
			}
			_, page := w.get(t, "/settings", owner)
			if row := webFix6Row(t, page, "server.build_concurrency"); !strings.Contains(row, webFix6NotApplied) || !strings.Contains(row, "running serial until a reload") {
				t.Fatalf("before: no line:\n%s", row)
			}
			if _, err := w.srv.db.Exec(c.breakIt); err != nil {
				t.Fatal(err)
			}
			_, page = w.get(t, "/settings", owner)
			if !strings.Contains(page, c.banner) {
				t.Fatalf("precondition: no %q banner", c.banner)
			}
			if strings.Contains(page, "not applied") {
				t.Errorf("%s: a row says not applied:\n%s", c.name, webFix6Row(t, page, "server.build_concurrency"))
			}
		})
	}
}

// A masked key's running value is masked like its value (no live key is masked today: one is made
// so for this test).
func TestWebFix6NotAppliedMasked(t *testing.T) {
	saved := settingsMaskedPaths
	settingsMaskedPaths = append([]string{"server.build_cache_keep"}, saved...)
	t.Cleanup(func() { settingsMaskedPaths = saved })
	w := webSetup(t, webSetOpts{})
	owner := w.session(t, "operator")
	if _, err := w.store.Append(context.Background(), []byte("server:\n  build_cache_keep: 7GB\n"), "root", settingsstore.SourceCLI, "", 0); err != nil {
		t.Fatal(err)
	}
	_, page := w.get(t, "/settings", owner)
	row := webFix6Row(t, page, "server.build_cache_keep")
	if !strings.Contains(row, webFix6NotApplied) || !strings.Contains(row, "running set (hidden) until a reload") || strings.Contains(row, "5GB") || strings.Contains(row, "7GB") {
		t.Errorf("masked key:\n%s", row)
	}
}
