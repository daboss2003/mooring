package main

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// adopt skips a value the dashboard settings would refuse (config.yaml breaks a rule new in v0.37.0
// with it, and gets a load warning); the reason it prints says so, not "written without a value".
func TestCliSettingsSkipReasonOfARefusedValue(t *testing.T) {
	file := &config.Config{LoadWarnings: []string{"monitor.poll_interval: must be at most 10m; using 10m"}}
	if got := cliSettingsSkipReason(file, "monitor.poll_interval"); !strings.Contains(got, "fix the value in config.yaml, then adopt it") {
		t.Errorf("refused value: %q", got)
	}
	if got := cliSettingsSkipReason(file, "git.poll_interval"); got != "it is written without a value" {
		t.Errorf("key without a value: %q", got)
	}
}
