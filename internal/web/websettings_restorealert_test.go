package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/settingsstore"
)

// The settings_changed alert of a dashboard restore names the version it came from once.
func TestWebSettingsRestoreAlertText(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true})
	owner := w.session(t, "operator")
	for i, v := range []string{"30m", "45m"} {
		resp, body := w.post(t, "/settings/general", owner, webForm(int64(i), "v.session.idle_timeout", v, "password", testPassword, "totp", w.code(t)))
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("save %s: %d %s", v, resp.StatusCode, body)
		}
	}
	resp, body := w.post(t, "/settings/restore", owner, webForm(2, "id", "1", "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("restore: %d %s", resp.StatusCode, body)
	}
	a := w.alerts(t, settingsstore.AlertChanged)
	if len(a) != 3 || !strings.Contains(a[2], "Security settings restored from version 1 in the dashboard by operator") || strings.Contains(a[2], "restored (restored") {
		t.Errorf("alerts = %q", a)
	}
}
