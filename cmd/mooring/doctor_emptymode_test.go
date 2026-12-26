package main

import (
	"context"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/siem"
)

// security_logs.response.mode written empty in config.yaml counts as unset (owner, v0.42.0): doctor
// and `config check` run on the dashboard value, which config.yaml doesn't override, and with none
// on the default block, which is not a mode the operator set (an old Caddy is a warning, not a fail).
func TestDoctorEmptyResponseMode(t *testing.T) {
	ctx := context.Background()
	const key = "security_logs.response.mode"
	for _, empty := range []string{"    mode:\n", "    mode: \"\"\n", "    mode: ~\n"} {
		file := docAppendTo(false, "security_logs:\n  enabled: true\n  response:\n"+empty)

		t.Run("dashboard off: "+strings.TrimSpace(empty), func(t *testing.T) {
			cfgPath, dataDir := docHost(t, file)
			docAppend(t, dataDir, "security_logs:\n  response:\n    mode: \"off\"\n")
			cfg, src, lines := doctorLoad(ctx, cfgPath)
			if cfg == nil || cfg.SecurityResponseMode() != siem.ResponseModeOff || src[key].Kind != config.SourceDashboard || src[key].Overridden {
				t.Fatalf("mode %q from %+v, want off from the dashboard settings", modeOf(cfg), src[key])
			}
			if s := docMustLine(t, lines, "settings"); s.detail != "1 key set in the dashboard settings (version 1)" {
				t.Errorf("settings line %+v", s)
			}
			if caddyMinDefault(cfg) || len(caddyMinNeeds(cfg)) != 0 {
				t.Errorf("mode off: needs %v, default %v", caddyMinNeeds(cfg), caddyMinDefault(cfg))
			}
			rep := docCheckJSON(t, cfgPath)
			if len(rep.Settings.Overridden) != 0 || strings.Contains(rep.Settings.text(), "overrides") {
				t.Errorf("config check: %+v", rep.Settings)
			}
		})

		t.Run("no dashboard value: "+strings.TrimSpace(empty), func(t *testing.T) {
			cfgPath, _ := docHost(t, file)
			cfg, src, _ := doctorLoad(ctx, cfgPath)
			if cfg == nil || !cfg.SecurityResponseModeDefault() || src[key].Kind != config.SourceDefault {
				t.Fatalf("mode %q from %+v, want the default", modeOf(cfg), src[key])
			}
			if !caddyMinDefault(cfg) || len(caddyMinNeeds(cfg)) != 0 {
				t.Errorf("the default: needs %v, default %v", caddyMinNeeds(cfg), caddyMinDefault(cfg))
			}
		})
	}

	// A named mode in config.yaml is set there and wins over the dashboard's.
	cfgPath, dataDir := docHost(t, docAppendTo(false, "security_logs:\n  enabled: true\n  response:\n    mode: block\n"))
	docAppend(t, dataDir, "security_logs:\n  response:\n    mode: \"off\"\n")
	cfg, src, _ := doctorLoad(ctx, cfgPath)
	if cfg == nil || cfg.SecurityResponseMode() != siem.ResponseModeBlock || src[key].Kind != config.SourceFile || !src[key].Overridden {
		t.Fatalf("mode %q from %+v, want block from config.yaml", modeOf(cfg), src[key])
	}
	if got := caddyMinNeeds(cfg); len(got) != 1 || got[0] != "security_logs.response" {
		t.Errorf("a set block: needs %v", got)
	}
}

func modeOf(cfg *config.Config) string {
	if cfg == nil {
		return "<no config>"
	}
	return cfg.SecurityResponseMode()
}
