package main

import (
	"context"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/siem"
	"github.com/daboss2003/mooring/internal/siem/detect"
	"github.com/daboss2003/mooring/internal/siem/respond"
	"github.com/daboss2003/mooring/internal/store"
)

// v0.42.0: security_logs.response needs Caddy 2.11 only when config.yaml (or the dashboard
// settings) sets the mode; the default block mode only warns.
func TestCaddyMinNeedsResponseModeSet(t *testing.T) {
	off := false
	cases := []struct {
		name      string
		set       func(*config.Config)
		needs     bool
		byDefault bool
	}{
		{"unset", func(*config.Config) {}, false, true},
		{"block", func(c *config.Config) { c.SecurityLogs.Response.Mode = "block" }, true, false},
		{"enforce", func(c *config.Config) { c.SecurityLogs.Response.Mode = "enforce" }, true, false},
		{"recommend", func(c *config.Config) { c.SecurityLogs.Response.Mode = "recommend" }, true, false},
		{"off", func(c *config.Config) { c.SecurityLogs.Response.Mode = "off" }, false, false},
		{"block, detection off", func(c *config.Config) {
			c.SecurityLogs.Response.Mode = "block"
			c.SecurityLogs.Detection.Enabled = &off
		}, false, false},
		{"unset, security logs off", func(c *config.Config) { c.SecurityLogs.Enabled = &off }, false, false},
		{"unset, external edge", func(c *config.Config) { c.Edge.Mode = config.EdgeExternal }, false, false},
		{"block, external edge", func(c *config.Config) {
			c.Edge.Mode = config.EdgeExternal
			c.SecurityLogs.Response.Mode = "block"
		}, false, false},
	}
	for _, c := range cases {
		cfg := &config.Config{Edge: config.EdgeConfig{Mode: config.EdgeManaged}}
		c.set(cfg)
		if got := slices.Contains(caddyMinNeeds(cfg), "security_logs.response"); got != c.needs {
			t.Errorf("%s: caddyMinNeeds = %v, want security_logs.response %v", c.name, caddyMinNeeds(cfg), c.needs)
		}
		if got := caddyMinDefault(cfg); got != c.byDefault {
			t.Errorf("%s: caddyMinDefault = %v, want %v", c.name, got, c.byDefault)
		}
	}
	if caddyMinDefault(nil) {
		t.Error("no config: not the default mode")
	}
}

func TestCheckCaddyDefaultResponseMode(t *testing.T) {
	off := false
	const blocksRefused = "automatic blocks are refused until the edge runs Caddy 2.11.0 or newer (security_logs.response.mode is block by default)"
	for _, c := range []struct {
		name   string
		set    func(*config.Config)
		state  string
		detail string
	}{
		{"default mode", func(*config.Config) {}, "warn", blocksRefused},
		{"block set", func(c *config.Config) { c.SecurityLogs.Response.Mode = "block" }, "fail", "needed by the configured security_logs.response"},
		{"enforce set", func(c *config.Config) { c.SecurityLogs.Response.Mode = "enforce" }, "fail", "needed by the configured security_logs.response"},
		{"off set", func(c *config.Config) { c.SecurityLogs.Response.Mode = "off" }, "warn", "nothing configured needs it"},
		{"default mode, detection off", func(c *config.Config) { c.SecurityLogs.Detection.Enabled = &off }, "warn", "nothing configured needs it"},
		{"default mode and trusted_proxies", func(c *config.Config) { c.Edge.TrustedProxies = []string{"cloudflare"} }, "fail", "needed by the configured edge.trusted_proxies"},
	} {
		dir, cfg := caddyHost(t)
		fakeCaddy(t, filepath.Join(dir, "caddy"), "2.6.2")
		c.set(cfg)
		r := checkCaddy(cfg)
		if r.state != c.state || !strings.Contains(r.detail, c.detail) || !strings.Contains(r.detail, "v2.6.2 at "+filepath.Join(dir, "caddy")) {
			t.Errorf("%s: %+v, want %s with %q", c.name, r, c.state, c.detail)
		}
		if r.fix != systemCaddyUpgradeFix {
			t.Errorf("%s: fix = %q", c.name, r.fix)
		}
		if c.state == "warn" && c.detail != blocksRefused && strings.Contains(r.detail, "automatic blocks") {
			t.Errorf("%s: the default-mode text without the default mode: %q", c.name, r.detail)
		}
	}

	// An old Mooring-owned build: setup replaces it for the default mode too.
	_, cfg := caddyHost(t)
	owned := edge.OwnedCaddyPath(cfg.DataDir)
	fakeCaddy(t, owned, "2.6.2")
	r := checkCaddy(cfg)
	if r.state != "warn" || !strings.Contains(r.detail, blocksRefused) || r.fix != "sudo mooring setup --yes (installs a current Caddy as "+owned+")" {
		t.Errorf("old owned build, default mode: %+v", r)
	}
	cfg.SecurityLogs.Response.Mode = "off"
	if r := checkCaddy(cfg); r.state != "warn" || !strings.HasPrefix(r.fix, "if config.yaml or the dashboard settings set one of those: ") {
		t.Errorf("old owned build, mode off: %+v", r)
	}

	dir, cfg := caddyHost(t)
	fakeCaddy(t, filepath.Join(dir, "caddy"), "v2.11.2 h1:x")
	if r := checkCaddy(cfg); r.state != "ok" {
		t.Errorf("current caddy, default mode: %+v", r)
	}
}

// setup plans the Caddy the default block mode needs, as it does for a set mode.
func TestPlanDefaultResponseModeCaddy(t *testing.T) {
	for _, c := range []struct {
		name          string
		system, owned string
		mode          string
		want          []string
	}{
		{"distro 2.6.2, default mode: an owned build only if it is still old", "2.6.2", "", "",
			[]string{descRepo, descAptUpdate, descUpgradeDistro, descOwnedIfOld, descDisableCaddy}},
		{"distro 2.6.2, mode off: upgraded only", "2.6.2", "", "off",
			[]string{descRepo, descAptUpdate, descUpgradeDistro, descDisableCaddy}},
		{"old owned build, default mode: rebuilt", "v2.11.2 h1:x", "2.6.2", "", []string{descOwnedPlain}},
		{"old owned build, mode off: kept", "v2.11.2 h1:x", "2.6.2", "off", nil},
		{"current caddy, default mode: nothing", "v2.11.2 h1:x", "", "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, cfg := caddyHost(t)
			fakeCaddy(t, filepath.Join(dir, "caddy"), c.system)
			if c.owned != "" {
				fakeCaddy(t, edge.OwnedCaddyPath(cfg.DataDir), c.owned)
			}
			cfg.SecurityLogs.Response.Mode = c.mode
			stubUnits(t)
			calls := stubRunCmd(t, nil)
			got := edgeSteps(plan(false, false, false, cfg, setupEdgeModeOf(cfg, true)))
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("plan:\n got %q\nwant %q", got, c.want)
			}
			if len(*calls) != 0 {
				t.Errorf("planning ran commands: %v", *calls)
			}
		})
	}
}

// The rule engine gets the responder whenever the mode in force isn't off: the default (unset, so
// block) included; an explicit off, and detection off, give it none.
func TestWithResponderDefaultMode(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r, err := respond.Open(context.Background(), respond.Options{DB: db, Mode: siem.ResponseModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	off := false
	for _, c := range []struct {
		name string
		set  func(*config.Config)
		want bool
	}{
		{"unset", func(*config.Config) {}, true},
		{"block", func(c *config.Config) { c.SecurityLogs.Response.Mode = "block" }, true},
		{"enforce", func(c *config.Config) { c.SecurityLogs.Response.Mode = "enforce" }, true},
		{"off", func(c *config.Config) { c.SecurityLogs.Response.Mode = "off" }, false},
		{"unset, detection off", func(c *config.Config) { c.SecurityLogs.Detection.Enabled = &off }, false},
	} {
		cfg := &config.Config{}
		c.set(cfg)
		opts := withResponder(cfg, r)
		if (len(opts) == 1) != c.want {
			t.Errorf("%s: %d options, want responder %v", c.name, len(opts), c.want)
			continue
		}
		if c.want {
			var o detect.Options
			opts[0](&o)
			if o.Responder != r {
				t.Errorf("%s: the option doesn't set the responder", c.name)
			}
		}
	}
	if withResponder(&config.Config{}, nil) != nil {
		t.Error("no responder: no option")
	}
}

// Only mode off is the reason the edge doesn't refuse 0-RTT; in block mode the Caddy version is.
func TestSet0RTTBlockMode(t *testing.T) {
	var l lateBound
	l.set0RTT(false, siem.ResponseModeBlock)
	if ok, why := l.caddyOK(); ok || why != "the edge hasn't started" {
		t.Errorf("block mode: %v %q", ok, why)
	}
	l.set0RTT(false, siem.ResponseModeOff)
	if ok, why := l.caddyOK(); ok || !strings.Contains(why, "while automated response is off") {
		t.Errorf("mode off: %v %q", ok, why)
	}
	l.set0RTT(true, siem.ResponseModeBlock)
	if ok, why := l.caddyOK(); !ok || why != "" {
		t.Errorf("refused: %v %q", ok, why)
	}
}
