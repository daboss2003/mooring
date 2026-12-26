package main

import (
	"os"
	"strings"
	"testing"
)

// An empty `mode:` in config.yaml leaves security_logs.response.mode to the dashboard settings (owner,
// v0.42.0), so `settings set` stores it instead of refusing it as set in config.yaml.
func TestSettingsSetEmptyResponseMode(t *testing.T) {
	cfgPath, dataDir := cliSettingsHost(t)
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("security_logs:\n  response:\n    mode:\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	out, errOut, code := cliSettingsRun(t, "set", "security_logs.response.mode", "off", "--config", cfgPath)
	if code != 0 || strings.Contains(errOut, "set in config.yaml") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if vs := cliSettingsVersions(t, dataDir, effTestKey(t)); len(vs) != 1 {
		t.Errorf("%d versions stored", len(vs))
	}
}
