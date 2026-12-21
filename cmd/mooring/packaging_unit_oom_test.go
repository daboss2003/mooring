package main

import (
	"os"
	"strings"
	"testing"
)

// shippedUnitService returns the [Service] settings of the shipped unit: each key's values in order,
// comments and blank lines left out.
func shippedUnitService(t *testing.T) map[string][]string {
	t.Helper()
	b, err := os.ReadFile("../../deploy/systemd/mooring.service")
	if err != nil {
		t.Fatal(err)
	}
	props := map[string][]string{}
	section := ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "["):
			section = line
		case section == "[Service]":
			if k, v, ok := strings.Cut(line, "="); ok {
				props[k] = append(props[k], v)
			}
		}
	}
	return props
}

// MemoryMax covers Mooring, the Caddy and nginx it supervises, and every docker compose, git and
// journalctl child. When a child fills it (docker compose expanding a hostile .env, a build), the kernel
// kills that child; with systemd's default OOMPolicy=stop the whole unit, edge included, would be stopped
// for it. The unit keeps running (continue), and Mooring itself killed is a failure Restart= restarts.
func TestShippedUnitSurvivesAChildKilledForMemory(t *testing.T) {
	props := shippedUnitService(t)
	if got := props["OOMPolicy"]; len(got) != 1 || got[0] != "continue" {
		t.Errorf("OOMPolicy = %q, want exactly continue", got)
	}
	if got := props["Restart"]; len(got) != 1 || got[0] != "on-failure" {
		t.Errorf("Restart = %q, want on-failure (a killed main process is restarted)", got)
	}
	if got := props["MemoryMax"]; len(got) != 1 {
		t.Errorf("MemoryMax = %q", got)
	}
	// KillMode stays the default (control-group): when Mooring's own process ends, systemd stops the Caddy
	// and nginx it supervised before starting the unit again, so no orphan holds :80/:443.
	if got := props["KillMode"]; len(got) != 0 && got[len(got)-1] != "control-group" {
		t.Errorf("KillMode = %q", got)
	}
}
