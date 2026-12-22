package web

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// Two stored values config.yaml overrides break a rule: "Remove the dashboard value" on each in turn
// is stored (owner decision: removals always allowed), and the settings then pass Effective. A save
// that sets a key meanwhile stays refused.
func TestWebFix4RemoveOneOfTwoOverriddenValues(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true,
		edge: "  trusted_proxies: [\"10.0.0.0/8\"]\n  client_ip_header: X-Real-IP\n",
		top:  "backups:\n  enabled: false\n  s3:\n    bucket: b\n"})
	if _, err := w.store.Append(context.Background(), []byte("edge:\n  trusted_proxies: []\nbackups:\n  enabled: true\n"), "root", settingsstore.SourceCLI, "", 0); err != nil {
		t.Fatal(err)
	}
	owner := w.session(t, "operator")

	// A save that sets something is refused while the broken values are stored.
	resp, _ := w.post(t, "/settings/general", owner, webForm(1, "v.monitor.poll_interval", "1m"))
	if resp.StatusCode == http.StatusSeeOther || w.versions(t) != 1 {
		t.Fatalf("a setting save was stored: %d, versions %d", resp.StatusCode, w.versions(t))
	}

	resp, body := w.post(t, "/settings/edge", owner, webForm(1, "unset", "edge.trusted_proxies", "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 2 {
		t.Fatalf("remove edge.trusted_proxies: %d, versions %d\n%s", resp.StatusCode, w.versions(t), body)
	}
	resp, body = w.post(t, "/settings/backups", owner, webForm(2, "unset", "backups.enabled", "password", testPassword, "totp", w.code(t)))
	if resp.StatusCode != http.StatusSeeOther || w.versions(t) != 3 {
		t.Fatalf("remove backups.enabled: %d, versions %d\n%s", resp.StatusCode, w.versions(t), body)
	}
	raw, err := os.ReadFile(w.srv.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.Effective(raw, w.latest(t).Doc, w.srv.configPath); err != nil {
		t.Fatalf("after both removals the settings are still refused: %v", err)
	}
}
