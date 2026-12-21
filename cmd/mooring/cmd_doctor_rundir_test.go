package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// Before the first start /run/mooring does not exist yet: systemd creates it from the unit's
// RuntimeDirectory= when the service starts. doctor is run before that (the install guide and the
// package's first-run text say so), so a missing directory the unit will create is no failure.
func TestRunDirBeforeTheFirstStart(t *testing.T) {
	orig := systemctlShow
	t.Cleanup(func() { systemctlShow = orig })
	missing := filepath.Join("/run", "mooring-test-"+filepath.Base(t.TempDir()))
	cfg := &config.Config{}
	cfg.Admin.Listen = "unix/" + missing + "/caddy-admin.sock"

	for _, c := range []struct {
		name, runtimeDir string
		known            bool
		want             string
	}{
		{"the unit creates it at start", filepath.Base(missing), true, "ok"},
		{"the unit has no RuntimeDirectory", "", true, "fail"},
		{"another RuntimeDirectory", "other", true, "fail"},
		{"the unit can't be read", "", false, "fail"},
	} {
		systemctlShow = func(prop string) (string, bool) {
			if prop == "RuntimeDirectory" {
				return c.runtimeDir, c.known
			}
			return "", false
		}
		got := checkRunDir(cfg)
		if got.state != c.want {
			t.Errorf("%s: state %q, want %q (%s)", c.name, got.state, c.want, got.detail)
		}
		if c.want == "ok" && !strings.Contains(got.detail, "when the service starts") {
			t.Errorf("%s: the detail must say when the directory appears: %q", c.name, got.detail)
		}
	}
}
