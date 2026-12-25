package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

// Review round 2 of the key change after a leak, the dashboard: the Restarting page shows what the
// check before the restart found; the words about a version signed with a key declared leaked follow an
// unfinished key change; a refusal doesn't repeat the banner; a failing SignedByLeaked is logged once per
// page view.

const restartRefresh = `http-equiv="refresh"`

// With notes the Restarting page lists them, escaped, and stays open; a double submit (the answer the
// browser shows) lists them again. Without notes it reloads by itself, as before.
func TestWebSettingsRestartNotes(t *testing.T) {
	t.Run("notes", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		w.restartNotes = []string{
			"the newest stored dashboard settings fail their integrity check; the service starts on config.yaml and the defaults alone",
			"after the restart Mooring refuses to run its Caddy build (<b>/srv/x</b>): sudo mooring setup --yes",
		}
		owner := w.session(t, "operator")
		code := w.code(t)
		resp, body := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code))
		if resp.StatusCode != http.StatusOK || len(w.restarts) != 1 {
			t.Fatalf("restart = %d, %q", resp.StatusCode, w.restarts)
		}
		checkNotes := func(what, body string) {
			t.Helper()
			for _, want := range []string{
				"Mooring is restarting.",
				`id="settings-restart-notes"`,
				"The newest stored dashboard settings fail their integrity check; the service starts on config.yaml and the defaults alone",
				"After the restart Mooring refuses to run its Caddy build (&lt;b&gt;/srv/x&lt;/b&gt;): sudo mooring setup --yes",
				`href="/settings">Open the settings</a>`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("%s: the page lacks %q", what, want)
				}
			}
			if strings.Contains(body, restartRefresh) || strings.Contains(body, "<b>/srv/x</b>") || strings.Contains(body, "in about 10 seconds") {
				t.Errorf("%s: the page reloads by itself, or a note is not escaped", what)
			}
		}
		checkNotes("restart", body)
		resp, body = w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code))
		if resp.StatusCode != http.StatusConflict || len(w.restarts) != 1 {
			t.Fatalf("double submit = %d, %q", resp.StatusCode, w.restarts)
		}
		checkNotes("double submit", body)
	})
	t.Run("no notes", func(t *testing.T) {
		w := webSetup(t, webSetOpts{totp: true})
		owner := w.session(t, "operator")
		code := w.code(t)
		for i, want := range []int{http.StatusOK, http.StatusConflict} {
			resp, body := w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code))
			if resp.StatusCode != want || !strings.Contains(body, restartRefresh) || !strings.Contains(body, "in about 10 seconds") ||
				strings.Contains(body, `id="settings-restart-notes"`) {
				t.Errorf("submit %d = %d: want the page that reloads itself, without notes", i+1, resp.StatusCode)
			}
		}
	})
}

// leakedTwo stores a second version and makes both fail their check: the history then has a version
// signed with the leaked key besides the newest.
func leakedTwo(t *testing.T, w *webSetEnv) {
	t.Helper()
	if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: parallel\n"), "root", "cli", "", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00'`); err != nil {
		t.Fatal(err)
	}
}

// While the key change is unfinished every settings restore is refused (the CLI's), so the banner, the
// history, a refused restore and the export say to set the keys in config.yaml first, and never offer
// the restore as the way out now.
func TestWebSettingsLeakedUnfinished(t *testing.T) {
	const doc = "server:\n  build_concurrency: serial\n"
	for _, unfinished := range []bool{true, false} {
		name := map[bool]string{true: "unfinished", false: "complete"}[unfinished]
		t.Run(name, func(t *testing.T) {
			w := webSetup(t, webSetOpts{doc: doc, signedByLeaked: func(context.Context, int64) (bool, bool, error) { return true, unfinished, nil }})
			owner := w.session(t, "operator")
			leakedTwo(t, w)
			const unfinishedBanner = "The key change is not complete, so <code>sudo mooring settings restore</code> is refused until it is: set the keys in config.yaml, then <code>sudo systemctl restart mooring</code>. After that, review them with <code>sudo mooring settings show 2</code> and accept them with <code>sudo mooring settings restore 2 --unverified --yes</code>."
			const finishedBanner = "until they are reviewed and accepted: <code>sudo mooring settings show 2</code>, then <code>sudo mooring settings restore 2 --unverified --yes</code>"
			const unfinishedRow = "Review it with sudo mooring settings show 1. The key change is not complete, so sudo mooring settings restore is refused until it is; after that, accept it with sudo mooring settings restore 1 --unverified --yes"
			const finishedRow = "Review it with sudo mooring settings show 1; accept it with sudo mooring settings restore 1 --unverified --yes"
			const unfinishedText = "The key change is not complete, so sudo mooring settings restore is refused until it is: set the keys in config.yaml, then restart Mooring (sudo systemctl restart mooring). After that, review them (sudo mooring settings show 2) and accept them (sudo mooring settings restore 2 --unverified --yes)."
			banner, row, text := finishedBanner, finishedRow, "Mooring runs on config.yaml and the defaults until they are reviewed (sudo mooring settings show 2) and accepted"
			notBanner, notRow, notText := unfinishedBanner, unfinishedRow, unfinishedText
			if unfinished {
				banner, row, text, notBanner, notRow, notText = notBanner, notRow, notText, banner, row, text
			}
			_, page := w.get(t, "/settings", owner)
			if !strings.Contains(page, `id="settings-leaked"`) || !strings.Contains(page, banner) || strings.Contains(page, notBanner) {
				t.Errorf("settings banner:\n%s", page)
			}
			_, hist := w.get(t, "/settings/history", owner)
			if !strings.Contains(hist, banner) || strings.Contains(hist, notBanner) || !strings.Contains(hist, row) || strings.Contains(hist, notRow) {
				t.Errorf("history:\n%s", hist)
			}
			if resp, body := w.get(t, "/settings/export.yaml", owner); resp.StatusCode != http.StatusConflict || !strings.Contains(body, text) || strings.Contains(body, notText) {
				t.Errorf("export = %d: %s", resp.StatusCode, body)
			}
		})
	}

	// An older version signed with the leaked key, the newest one verifies: its refused restore.
	for _, unfinished := range []bool{true, false} {
		w := webSetup(t, webSetOpts{doc: doc, signedByLeaked: func(_ context.Context, id int64) (bool, bool, error) { return id == 1, unfinished, nil }})
		owner := w.session(t, "operator")
		if resp, _ := w.post(t, "/settings/upkeep", owner, webForm(1, "v.server.build_concurrency", "parallel")); resp.StatusCode != http.StatusSeeOther {
			t.Fatal("save failed")
		}
		if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00' WHERE id = 1`); err != nil {
			t.Fatal(err)
		}
		const unfinishedMsg = "Version 1 is signed with encryption_key_previous, which is declared leaked, so it can&#39;t be restored here. Review it with sudo mooring settings show 1. The key change is not complete, so sudo mooring settings restore is refused until it is; after that, accept it with sudo mooring settings restore 1 --unverified --yes."
		const finishedMsg = "Version 1 is signed with encryption_key_previous, which is declared leaked, so it can&#39;t be restored here. Review it with sudo mooring settings show 1; accept it with sudo mooring settings restore 1 --unverified --yes."
		want, not := finishedMsg, unfinishedMsg
		if unfinished {
			want, not = not, want
		}
		resp, body := w.post(t, "/settings/restore", owner, webForm(2, "id", "1"))
		if resp.StatusCode != http.StatusConflict || !strings.Contains(body, want) || strings.Contains(body, not) || w.versions(t) != 2 {
			t.Errorf("unfinished %v: restore = %d: %s", unfinished, resp.StatusCode, body)
		}
	}
}

// A save or restore refused because the newest version fails its check (a form opened before) says
// what was not done; the banner says why, once.
func TestWebSettingsRefusalShownOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		leaked bool
		why    string // in the banner, and nowhere else
	}{
		{"declared leaked", true, "which is declared leaked"},
		{"integrity check", false, "The stored settings fail their integrity check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n", signedByLeaked: func(context.Context, int64) (bool, bool, error) { return tc.leaked, false, nil }})
			owner := w.session(t, "operator")
			leakedTwo(t, w)
			resp, body := w.post(t, "/settings/restore", owner, webForm(2, "id", "1"))
			if resp.StatusCode != http.StatusConflict || !strings.Contains(body, `id="settings-error">Nothing was restored.</div>`) || strings.Count(body, tc.why) != 1 {
				t.Errorf("restore = %d:\n%s", resp.StatusCode, body)
			}
			resp, body = w.post(t, "/settings/upkeep", owner, webForm(2, "v.server.build_concurrency", "auto"))
			if resp.StatusCode != http.StatusConflict || !strings.Contains(body, `id="settings-error">Nothing was saved.</div>`) || strings.Count(body, tc.why) != 1 {
				t.Errorf("save = %d:\n%s", resp.StatusCode, body)
			}
			if w.versions(t) != 2 {
				t.Error("a refused save or restore stored a version")
			}
		})
	}
	// Refused for another reason (settings_lock: all): the reason is the message.
	w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n", top: "settings_lock: all\n"})
	owner := w.session(t, "operator")
	if resp, body := w.post(t, "/settings/upkeep", owner, webForm(1, "v.server.build_concurrency", "auto")); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(body, `id="settings-error">settings_lock: all is set in config.yaml`) {
		t.Errorf("locked save = %d:\n%s", resp.StatusCode, body)
	}
}

// A SignedByLeaked that fails is logged once per page view, however many versions fail their check, and
// a page view asks about each version once.
func TestWebSettingsLeakWarnOncePerView(t *testing.T) {
	asked := map[int64]int{}
	w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n", signedByLeaked: func(_ context.Context, id int64) (bool, bool, error) {
		asked[id]++
		return false, false, errors.New("database is locked")
	}})
	owner := w.session(t, "operator")
	for _, d := range []string{"server:\n  build_concurrency: parallel\n", "server:\n  build_concurrency: auto\n"} {
		v := w.latest(t)
		if _, err := w.store.Append(context.Background(), []byte(d), "root", "cli", "", v.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00'`); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w.srv.log = slog.New(slog.NewTextHandler(&buf, nil))
	warns := func() int {
		n := strings.Count(buf.String(), "can't tell which key signed a stored version")
		buf.Reset()
		return n
	}
	if _, hist := w.get(t, "/settings/history", owner); strings.Count(hist, "integrity check failed") != 3 {
		t.Fatalf("history:\n%s", hist)
	}
	if n := warns(); n != 1 {
		t.Errorf("history: %d WARN lines, want 1", n)
	}
	if len(asked) != 3 || asked[1] != 1 || asked[2] != 1 || asked[3] != 1 {
		t.Errorf("history asked %v, want each version once", asked)
	}
	// A refused restore reads the settings again before it shows the history.
	if resp, _ := w.post(t, "/settings/restore", owner, webForm(3, "id", "1")); resp.StatusCode != http.StatusConflict {
		t.Fatalf("restore = %d", resp.StatusCode)
	}
	if n := warns(); n != 1 {
		t.Errorf("refused restore: %d WARN lines, want 1", n)
	}
	w.get(t, "/settings", owner)
	if n := warns(); n != 1 {
		t.Errorf("settings: %d WARN lines, want 1", n)
	}
}
