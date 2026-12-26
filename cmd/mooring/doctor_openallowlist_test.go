package main

import (
	"context"
	"strings"
	"testing"
)

// An ip_allowlist of 0.0.0.0/0 under the default mode (block, unset) is warned about once, as for a
// mode that is set: `config check` passes with one warning line (none with --errors-only) and doctor
// has one warn line that sends the owner to config.yaml.
func TestOpenAllowlistWarnsUnderTheDefault(t *testing.T) {
	const warning = "ip_allowlist contains 0.0.0.0/0: every address is protected, so no automatic block can be placed"
	open := func(s string) string {
		return strings.Replace(s, "\"127.0.0.1/32\"", "\"0.0.0.0/0\"", 1) + "security_logs:\n  enabled: true\n"
	}
	cfgPath, _ := docHost(t, open)

	code, out, errOut := docCheck(t, "--config", cfgPath)
	if code != 0 || strings.Count(out, "warning: "+warning+"\n") != 1 || strings.Count(out, "ip_allowlist") != 1 {
		t.Errorf("config check: exit %d\n%s%s", code, out, errOut)
	}
	if code, out, errOut := docCheck(t, "--errors-only", "--config", cfgPath); code != 0 || out != "" || errOut != "" {
		t.Errorf("config check --errors-only: exit %d %q %q", code, out, errOut)
	}

	cfg, src, lines := doctorLoad(context.Background(), cfgPath)
	if cfg == nil || !cfg.SecurityResponseModeDefault() {
		t.Fatalf("fixture: not the default mode: %+v", lines)
	}
	var got []result
	for _, x := range configWarnings(cfg, src) {
		if strings.Contains(x.detail, "ip_allowlist") {
			got = append(got, x)
		}
	}
	if len(got) != 1 || got[0].state != "warn" || got[0].detail != warning || !strings.Contains(got[0].fix, "/etc/mooring/config.yaml") {
		t.Errorf("doctor: %+v", got)
	}

	// Automated response off: nothing to warn about.
	cfgPath, _ = docHost(t, func(s string) string { return open(s) + "  response:\n    mode: \"off\"\n" })
	if _, out, _ := docCheck(t, "--config", cfgPath); strings.Contains(out, "ip_allowlist") {
		t.Errorf("mode off: %s", out)
	}
}
