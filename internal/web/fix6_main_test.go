package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The ops settings of a protected project (Mooring's own infrastructure) can't be saved, as its queue actions
// can't be run: 403, audited, nothing stored.
func TestFix6OpsConfigRefusesAProtectedProject(t *testing.T) {
	e, _, cs := opsConfigEnv(t, appOpsSpec+appOpsCompose)
	e.srv.cfg.ProtectedProjects = []string{"shop"}
	resp, body := postOpsConfig(t, e, url.Values{"enabled": {"on"}, "base_url": {"http://elsewhere:8081"}, "secret_header": {"X-Ops-Secret"}, "ops_mode": {"auto"}, "base_path": {"/ops"}})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "protected project") {
		t.Errorf("status %d body %.200q, want 403 protected project", resp.StatusCode, strings.TrimSpace(body))
	}
	cfg, _, err := cs.Get("shop")
	if err != nil || cfg.BaseURL != "http://api:8080" {
		t.Errorf("the stored ops settings changed: %+v %v", cfg, err)
	}
	var found bool
	for _, r := range secAuditRows(t, e, "ops_config_set") {
		if r.Outcome == "deny" && r.Detail == "protected project" {
			found = true
		}
	}
	if !found {
		t.Errorf("no ops_config_set deny audit entry: %+v", secAuditRows(t, e, "ops_config_set"))
	}
}
