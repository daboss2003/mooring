package web

import (
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/siem"
)

// Block mode (v0.42.0): the Responses page names it, says what it does, offers both pauses, and
// marks the mode as the default when config.yaml leaves it unset.
func TestResponsesPageBlockMode(t *testing.T) {
	block := siem.ResponseStatus{Mode: siem.ResponseModeBlock, Effective: siem.ResponseModeBlock, MaxBlocksPerHour: 60, MaxRevokesPerHour: 3, Revoker: true}
	for _, c := range []struct {
		name  string
		raw   string // security_logs.response.mode in the running config
		st    siem.ResponseStatus
		want  []string
		never []string
	}{
		{"default", "", block,
			[]string{`<span class="pill pill-ok">Block</span>`, "Automatic blocks are applied within the hourly cap.",
				"Sign-outs, and recommend-only blocks such as those for addresses an app reported, wait for you below.",
				`<div class="stat-value sec-stat-value">Block<small> (default)</small></div>`, "<code>security_logs.response.mode</code> not set",
				"Block mode recommends sign-outs only",
				`name="level" value="recommend"`, `name="level" value="off"`, ">Pause to recommend only<", ">Pause all responses<"},
			[]string{`name="level" value=""`, "Automatic responses are applied"}},
		{"set in config.yaml", "block", block,
			[]string{`<div class="stat-value sec-stat-value">Block</div>`, ">Pause to recommend only<"},
			[]string{"(default)", "not set"}},
		{"paused to recommend", "", siem.ResponseStatus{Mode: siem.ResponseModeBlock, Paused: siem.ResponseModeRecommend, PausedBy: "ann",
			Effective: siem.ResponseModeRecommend, Revoker: true},
			[]string{"recorded as recommendations", "Paused to recommend only by ann", "the configured mode is <strong>Block</strong>",
				`name="level" value=""`, `name="level" value="off"`},
			[]string{`name="level" value="recommend"`, "Block mode recommends sign-outs only"}},
		{"paused off", "", siem.ResponseStatus{Mode: siem.ResponseModeBlock, Paused: siem.ResponseModeOff, PausedBy: "ann", Effective: siem.ResponseModeOff, Revoker: true},
			[]string{"Lift the pause to go back to <strong>Block</strong>", `name="level" value=""`},
			[]string{`name="level" value="off"`, `name="level" value="recommend"`}},
		{"enforce: unchanged", "enforce", siem.ResponseStatus{Mode: siem.ResponseModeEnforce, Effective: siem.ResponseModeEnforce, Revoker: true},
			[]string{"Automatic responses are applied within the hourly caps", ">Pause to recommend only<"},
			[]string{"(default)", "Block mode"}},
		{"configured off", "off", siem.ResponseStatus{Mode: siem.ResponseModeOff, Effective: siem.ResponseModeOff, Revoker: true},
			[]string{"Automated response is off: <code>security_logs.response.mode</code> is <code>off</code>",
				"set <code>security_logs.response.mode</code> to <code>block</code> (the default when it is not set), <code>recommend</code> or <code>enforce</code>",
				"mode: block   # or recommend, enforce"},
			[]string{`name="level"`, "(default)"}},
	} {
		f := &respFake{status: c.st}
		e := respEnv(t, f, nil)
		e.srv.cfg.SecurityLogs.Response.Mode = c.raw
		sess := e.loginAs(t, "operator")
		_, body := e.get(t, "/security/responses", sess)
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: missing %q", c.name, w)
			}
		}
		for _, w := range c.never {
			if strings.Contains(body, w) {
				t.Errorf("%s: has %q", c.name, w)
			}
		}
	}
	if modeLabel(siem.ResponseModeBlock) != "Block" {
		t.Errorf("block's label = %q", modeLabel(siem.ResponseModeBlock))
	}
}

// Automated response not running (it didn't start, though detection runs): the panel says so and
// points at the startup log; it doesn't send the owner to change the mode, which is not the cause.
func TestResponsesOffPanelSaysItDidNotStart(t *testing.T) {
	e := respEnv(t, nil, nil)
	sess := e.loginAs(t, "operator")
	_, body := e.get(t, "/security/responses", sess)
	for _, w := range []string{"Automated response is not running", "Automated response didn't start on this host",
		"detections are recorded, but nothing is blocked or signed out automatically", "Mooring's startup log says why",
		"fix the cause, then restart Mooring", `href="/security/blocks"`} {
		if !strings.Contains(body, w) {
			t.Errorf("off panel missing %q", w)
		}
	}
	for _, w := range []string{"mode: block", "If detection is on", "<code>security_logs.response.mode</code> sets"} {
		if strings.Contains(body, w) {
			t.Errorf("off panel has %q", w)
		}
	}
}

// Automated response off in the configuration: the page says which setting turns it off (security
// logs, detection or the mode) and where to change it: config.yaml when the file sets it, the
// dashboard settings when they do, else either (the Settings page only while settings_lock leaves
// it editable there; config.yaml only without dashboard settings).
func TestResponsesConfiguredOffSaysTheCause(t *testing.T) {
	no := false
	off := siem.ResponseStatus{Mode: siem.ResponseModeOff, Effective: siem.ResponseModeOff, Revoker: true}
	const (
		fileText = "in <code>/etc/mooring/config.yaml</code>, then restart Mooring"
		dashText = "in the dashboard settings, where it is set now ("
		eitherIn = "in <code>/etc/mooring/config.yaml</code> or in the dashboard settings ("
	)
	type src = config.Sources
	for _, c := range []struct {
		name  string
		set   func(*config.Config)
		store bool
		src   src
		lock  config.SettingsLock
		want  []string
		never []string
	}{
		{"security logs off in config.yaml", func(c *config.Config) { c.SecurityLogs.Enabled = &no }, true,
			src{"security_logs.enabled": {Kind: config.SourceFile, Line: 9}},
			"", []string{"Automated response is off because security logs are off", "nothing is collected or detected",
				"set <code>security_logs.enabled</code> to <code>true</code> " + fileText, "security_logs:\n  enabled: true"},
			[]string{"detections are recorded", "response.mode</code> to", "dashboard settings", `href="/settings#row-`, "mooring settings set"}},
		{"detection off in the dashboard settings", func(c *config.Config) { c.SecurityLogs.Detection.Enabled = &no }, true,
			src{"security_logs.detection.enabled": {Kind: config.SourceDashboard}},
			"", []string{"Automated response is off because detection is off", "no detection is made",
				"set <code>security_logs.detection.enabled</code> to <code>true</code> " + dashText,
				`<a href="/settings#row-security_logs.detection.enabled">Settings page</a>`,
				"<code>sudo mooring settings set security_logs.detection.enabled true</code>), then restart Mooring"},
			[]string{"/etc/mooring/config.yaml", "<pre", "security logs are off", "response.mode</code> to"}},
		{"mode off in config.yaml", func(c *config.Config) { c.SecurityLogs.Response.Mode = "off" }, true,
			src{"security_logs.response.mode": {Kind: config.SourceFile, Line: 12}},
			"", []string{"Automated response is off: <code>security_logs.response.mode</code> is <code>off</code>", "detections are recorded, but no block or sign-out is recommended or made",
				"set <code>security_logs.response.mode</code> to <code>block</code> (the default when it is not set), <code>recommend</code> or <code>enforce</code> " + fileText,
				"mode: block   # or recommend, enforce"},
			[]string{"dashboard settings", "mooring settings set", "security logs are off", "detection is off"}},
		{"mode off, where not known", func(c *config.Config) { c.SecurityLogs.Response.Mode = "off" }, true, nil,
			"", []string{eitherIn, `<a href="/settings#row-security_logs.response.mode">Settings page</a>`,
				"<code>sudo mooring settings set security_logs.response.mode block</code>), then restart Mooring", "mode: block   # or recommend, enforce"},
			nil},
		{"mode off in the dashboard settings, settings_lock security", func(c *config.Config) { c.SecurityLogs.Response.Mode = "off" }, true,
			src{"security_logs.response.mode": {Kind: config.SourceDashboard}},
			config.SettingsLockSecurity, []string{dashText + "<code>sudo mooring settings set security_logs.response.mode block</code>"},
			[]string{"/etc/mooring/config.yaml", "Settings page", "<pre"}},
		{"no dashboard settings in this service", func(c *config.Config) { c.SecurityLogs.Response.Mode = "off" }, false,
			src{"security_logs.response.mode": {Kind: config.SourceDashboard}},
			"", []string{"to <code>block</code> (the default when it is not set), <code>recommend</code> or <code>enforce</code> " + fileText},
			[]string{"dashboard settings", "mooring settings set"}},
	} {
		e := respEnv(t, &respFake{status: off}, nil)
		c.set(e.srv.cfg)
		e.srv.cfg.SettingsLock = c.lock
		e.srv.settings.Sources = c.src
		if c.store {
			e.srv.settings.Store = &settingsstore.Store{}
		}
		sess := e.loginAs(t, "operator")
		_, body := e.get(t, "/security/responses", sess)
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: missing %q", c.name, w)
			}
		}
		for _, w := range c.never {
			if strings.Contains(body, w) {
				t.Errorf("%s: has %q", c.name, w)
			}
		}
	}
}

// Block mode: a sign-out waiting for the owner is recommend only, never "Automatic"; an automatic
// block it applied is Automatic.
func TestResponsesBlockModeBadges(t *testing.T) {
	now := time.Now().UTC()
	f := &respFake{status: siem.ResponseStatus{Mode: siem.ResponseModeBlock, Effective: siem.ResponseModeBlock, Revoker: true},
		resps: []siem.Response{
			{ID: 2, Action: siem.ResponseRevoke, Target: "alice", State: siem.ResponseRecommended, RuleID: "mooring.login_tor", Created: now},
			{ID: 1, Action: siem.ResponseBlock, Target: "203.0.113.7/32", State: siem.ResponseApplied, Automatic: true, RuleID: "edge.scan", Duration: time.Hour, Created: now},
		}}
	e := respEnv(t, f, nil)
	sess := e.loginAs(t, "operator")
	_, body := e.get(t, "/security/responses", sess)
	signOut := `<strong class="sec-what">Sign out alice</strong> <span class="badge badge-muted">Recommend only</span>`
	block := `<strong class="sec-what">Block 203.0.113.7/32 for 1 hour</strong> <span class="badge badge-muted">Automatic</span>`
	if strings.Count(body, signOut) != 2 || strings.Count(body, block) != 1 {
		t.Errorf("badges: sign-out %d (want 2: recommended and history), block %d", strings.Count(body, signOut), strings.Count(body, block))
	}
	if strings.Contains(body, `Sign out alice</strong> <span class="badge badge-muted">Automatic`) {
		t.Error("a block-mode sign-out says Automatic")
	}
}

// The rule form's response section says what each mode does with the rule's response.
func TestRuleEditResponseNamesBlockMode(t *testing.T) {
	det := &detResponder{detFakeService: &detFakeService{rules: respRules()}, byRule: map[string][]string{"edge.scan": {siem.ResponseBlock}}}
	e := detEnv(t, det.detFakeService, nil)
	e.srv.detections = det
	sess, _ := e.detLogin(t, "operator")
	_, body := e.get(t, "/security/rules/edit?id=edge.scan", sess)
	for _, w := range []string{"by <code>security_logs.response.mode</code>",
		"<code>block</code> (the default) makes a block and records a sign-out for you to apply on the Responses page",
		"<code>enforce</code> makes both", "<code>recommend</code> records both for you to apply"} {
		if !strings.Contains(body, w) {
			t.Errorf("the rule form doesn't say %q", w)
		}
	}
}

// The Settings page names block among the values and shows it as the value in force when unset.
func TestSettingsResponseModeBlock(t *testing.T) {
	if l := settingsLabels["security_logs.response.mode"]; l != "Automated responses (off, recommend, block or enforce)" {
		t.Errorf("label = %q", l)
	}
	cfg := &config.Config{}
	if got := settingsShown(cfg, "security_logs.response.mode"); got != "block" {
		t.Errorf("unset mode shown as %q, want block", got)
	}
	cfg.SecurityLogs.Response.Mode = "off"
	if got := settingsShown(cfg, "security_logs.response.mode"); got != "off" {
		t.Errorf("explicit off shown as %q", got)
	}
}
