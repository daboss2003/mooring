package web

import (
	"net/http"
	"strings"
	"testing"
)

// An empty `mode:` in config.yaml leaves security_logs.response.mode to the dashboard (owner,
// v0.42.0): the page offers the field and a save stores it.
func TestWebSettingsEmptyResponseModeIsTheDashboards(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true, top: "security_logs:\n  response:\n    mode:\n"})
	owner := w.session(t, "operator")
	if _, page := w.get(t, "/settings", owner); !strings.Contains(page, `name="v.security_logs.response.mode"`) {
		t.Error("an empty mode: is not editable on the page")
	}
	resp, body := w.post(t, "/settings/security_logs", owner, webForm(0, "v.security_logs.response.mode", "off", "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 1 {
		t.Errorf("save: %d, %d versions\n%s", resp.StatusCode, w.versions(t), body)
	}
}
