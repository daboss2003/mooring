package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Key change after a leak: when the newest stored version is signed with encryption_key_previous,
// declared leaked (SettingsDeps.SignedByLeaked), the Settings page and its history say so and how to
// accept it, instead of the integrity failure's words. Saves stay refused either way.
func TestWebSettingsLeakedBanner(t *testing.T) {
	const doc = "server:\n  build_concurrency: serial\n"
	asked := map[int64]int{}
	leakedIDs := map[int64]bool{1: true, 2: true}
	signedByLeaked := func(_ context.Context, id int64) (bool, bool, error) {
		asked[id]++
		return leakedIDs[id], false, nil
	}
	w := webSetup(t, webSetOpts{doc: doc, signedByLeaked: signedByLeaked})
	owner := w.session(t, "operator")
	if _, err := w.store.Append(context.Background(), []byte("server:\n  build_concurrency: parallel\n"), "root", "cli", "", 1); err != nil {
		t.Fatal(err)
	}
	// Both versions fail their check under the store's keys (signed, say, with the leaked key).
	if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00'`); err != nil {
		t.Fatal(err)
	}

	_, page := w.get(t, "/settings", owner)
	for _, want := range []string{`id="settings-leaked"`, "version 2", "declared leaked", "sudo mooring settings show 2", "sudo mooring settings restore 2 --unverified --yes"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, `id="settings-tampered"`) {
		t.Error("the page shows the integrity banner for a version signed with a leaked key")
	}
	_, hist := w.get(t, "/settings/history", owner)
	if !strings.Contains(hist, `id="settings-leaked"`) || strings.Contains(hist, `id="settings-tampered"`) ||
		strings.Count(hist, "signed with a key declared leaked") != 2 || strings.Contains(hist, "integrity check failed") {
		t.Errorf("history:\n%s", hist)
	}
	resp, body := w.post(t, "/settings/upkeep", owner, webForm(2, "v.server.build_concurrency", "auto"))
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "declared leaked") || w.versions(t) != 2 {
		t.Errorf("save = %d, %d versions: %s", resp.StatusCode, w.versions(t), body)
	}
	if resp, body := w.get(t, "/settings/export.yaml", owner); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "declared leaked") {
		t.Errorf("export = %d: %s", resp.StatusCode, body)
	}

	// Version 1 changed in the database (not signed with the leaked key): its row says so.
	leakedIDs[1] = false
	_, hist = w.get(t, "/settings/history", owner)
	if strings.Count(hist, "signed with a key declared leaked") != 1 || !strings.Contains(hist, "integrity check failed") {
		t.Errorf("history with one leaked version:\n%s", hist)
	}

	// The newest is not signed with the leaked key: the integrity banner.
	leakedIDs[2] = false
	if _, page := w.get(t, "/settings", owner); !strings.Contains(page, `id="settings-tampered"`) || strings.Contains(page, `id="settings-leaked"`) {
		t.Error("a version that fails its check: no integrity banner, or the leak banner")
	}
	if asked[2] == 0 {
		t.Error("SignedByLeaked was never asked")
	}
}

// Without SignedByLeaked (or when it fails) the page keeps the integrity failure's words.
func TestWebSettingsLeakedBannerUnset(t *testing.T) {
	for _, fn := range []func(context.Context, int64) (bool, bool, error){
		nil,
		func(context.Context, int64) (bool, bool, error) { return true, true, errors.New("read failed") },
	} {
		w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n", signedByLeaked: fn})
		owner := w.session(t, "operator")
		if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00'`); err != nil {
			t.Fatal(err)
		}
		_, page := w.get(t, "/settings", owner)
		if !strings.Contains(page, `id="settings-tampered"`) || strings.Contains(page, "declared leaked") {
			t.Errorf("set %v: want the integrity banner", fn != nil)
		}
	}
}

// Restoring an older version signed with the leaked key is refused with how to accept it from the CLI;
// one that fails its check keeps the integrity failure's words.
func TestWebSettingsRestoreLeakedVersion(t *testing.T) {
	leakedIDs := map[int64]bool{1: true}
	w := webSetup(t, webSetOpts{doc: "server:\n  build_concurrency: serial\n", signedByLeaked: func(_ context.Context, id int64) (bool, bool, error) {
		return leakedIDs[id], false, nil
	}})
	owner := w.session(t, "operator")
	if resp, _ := w.post(t, "/settings/upkeep", owner, webForm(1, "v.server.build_concurrency", "parallel")); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("save failed")
	}
	if _, err := w.srv.db.Exec(`UPDATE settings_versions SET mac = X'00' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	resp, body := w.post(t, "/settings/restore", owner, webForm(2, "id", "1"))
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "Version 1 is signed with encryption_key_previous, which is declared leaked, so it can&#39;t be restored here.") ||
		strings.Contains(body, "Version 1 fails its integrity check") || w.versions(t) != 2 {
		t.Errorf("restore of a version signed with the leaked key = %d: %s", resp.StatusCode, body)
	}
	leakedIDs[1] = false
	resp, body = w.post(t, "/settings/restore", owner, webForm(2, "id", "1"))
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "Version 1 fails its integrity check, so it can&#39;t be restored.") || strings.Contains(body, "Version 1 is signed with") {
		t.Errorf("restore of a changed version = %d: %s", resp.StatusCode, body)
	}
}
