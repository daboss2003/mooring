package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// nftListed is `nft list table ip mooring_loopback_guard` after loading the shipped rules, as nft 1.0.2
// (Ubuntu 22.04), 1.0.6 (Debian 12) and 1.0.9 (Ubuntu 24.04) print it.
const nftListed = `table ip mooring_loopback_guard {
	chain prerouting {
		type filter hook prerouting priority raw - 1; policy accept;
		iifname != "lo" ip daddr 127.0.0.0/8 counter packets 0 bytes 0 drop
	}
}
`

// guardHost is the host the loopback guard's doctor line and setup step read.
type guardHost struct {
	unit     *guardUnit // nil: systemctl is unavailable
	root     bool
	nft      bool   // /usr/sbin/nft exists
	listed   string // `nft list table ...` output
	listErr  error
	localnet map[string]string // interface → route_localnet
	ran      bool              // the journal has an entry for the unit this boot
}

// stubGuardHost stands in for systemctl, nft, the journal, the effective uid and
// /proc/sys/net/ipv4/conf. It returns the recorded `nft list` calls.
func stubGuardHost(t *testing.T, h guardHost) *int {
	t.Helper()
	origUnit, origList, origEUID, origNft, origProc, origRan := guardUnitState, nftListGuard, euid, nftInstalled, procIPv4Conf, guardRanThisBoot
	t.Cleanup(func() {
		guardUnitState, nftListGuard, euid, nftInstalled, procIPv4Conf, guardRanThisBoot = origUnit, origList, origEUID, origNft, origProc, origRan
	})
	guardRanThisBoot = func() bool { return h.ran }
	guardUnitState = func() (guardUnit, bool) {
		if h.unit == nil {
			return guardUnit{}, false
		}
		return *h.unit, true
	}
	lists := 0
	nftListGuard = func() (string, error) { lists++; return h.listed, h.listErr }
	euid = func() int {
		if h.root {
			return 0
		}
		return 1000
	}
	nftInstalled = func() bool { return h.nft }
	dir := t.TempDir()
	for name, v := range h.localnet {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "route_localnet"), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	procIPv4Conf = dir
	return &lists
}

var (
	guardOn       = &guardUnit{load: "loaded", active: "active", file: "enabled"}
	guardDisabled = &guardUnit{load: "loaded", active: "inactive", file: "disabled"}
	guardMissing  = &guardUnit{load: "not-found", active: "inactive", file: ""}
	guardMasked   = &guardUnit{load: "masked", active: "inactive", file: "masked"}
)

// The unit, the rules file and the package contents agree with each other and with the names the
// setup step and doctor use.
func TestLoopbackGuardShippedFiles(t *testing.T) {
	unit, err := os.ReadFile("../../deploy/systemd/mooring-loopback-guard.service")
	if err != nil {
		t.Fatal(err)
	}
	directives := map[string][]string{}
	for _, line := range strings.Split(string(unit), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("unit line %q is not key=value", line)
		}
		directives[k] = append(directives[k], v)
	}
	want := map[string]string{
		"Type":                "oneshot",
		"RemainAfterExit":     "yes",
		"ExecStart":           nftBin + " -f " + loopbackGuardRules,
		"ExecReload":          nftBin + " -f " + loopbackGuardRules,
		"ExecStop":            "-" + nftBin + " delete table ip " + loopbackGuardTable,
		"WantedBy":            "sysinit.target nftables.service",
		"DefaultDependencies": "no",
	}
	for k, v := range want {
		if got := directives[k]; !reflect.DeepEqual(got, []string{v}) {
			t.Errorf("%s=%q, want %q", k, got, v)
		}
	}
	if before := strings.Join(directives["Before"], " "); !strings.Contains(before, "docker.service") || !strings.Contains(before, "mooring.service") {
		t.Errorf("Before=%q: the rule must be loaded before Docker starts containers", before)
	}
	// The rule must be loaded in the host's network namespace.
	for _, k := range []string{"PrivateNetwork", "NetworkNamespacePath", "JoinsNamespaceOf"} {
		if _, ok := directives[k]; ok {
			t.Errorf("the unit sets %s: nft would load the rule into another network namespace", k)
		}
	}

	rules, err := os.ReadFile("../../deploy/systemd/mooring-loopback-guard.nft")
	if err != nil {
		t.Fatal(err)
	}
	var stmts []string
	for _, line := range strings.Split(string(rules), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			stmts = append(stmts, strings.Join(strings.Fields(line), " "))
		}
	}
	wantStmts := []string{
		"add table ip " + loopbackGuardTable,
		"delete table ip " + loopbackGuardTable,
		"table ip " + loopbackGuardTable + " {",
		"chain prerouting {",
		"type filter hook prerouting priority -301; policy accept;",
		`iifname != "lo" ip daddr 127.0.0.0/8 counter drop`,
		"}",
		"}",
	}
	if !reflect.DeepEqual(stmts, wantStmts) {
		t.Errorf("loopback-guard.nft statements:\n got %q\nwant %q", stmts, wantStmts)
	}

	var gr struct {
		Archives []struct {
			Files []string `yaml:"files"`
		} `yaml:"archives"`
		Nfpms []struct {
			Contents []struct {
				Src string `yaml:"src"`
				Dst string `yaml:"dst"`
			} `yaml:"contents"`
		} `yaml:"nfpms"`
	}
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, &gr); err != nil {
		t.Fatal(err)
	}
	if len(gr.Nfpms) != 1 {
		t.Fatalf("%d nfpms entries, want 1", len(gr.Nfpms))
	}
	shipped := map[string]string{}
	for _, c := range gr.Nfpms[0].Contents {
		shipped[c.Src] = c.Dst
	}
	for src, dst := range map[string]string{
		"deploy/systemd/mooring-loopback-guard.service": "/usr/lib/systemd/system/" + loopbackGuardUnit,
		"deploy/systemd/mooring-loopback-guard.nft":     loopbackGuardRules,
	} {
		if shipped[src] != dst {
			t.Errorf("the packages ship %s at %q, want %q", src, shipped[src], dst)
		}
	}
}

// guardRuleLoaded accepts what nft prints for the shipped rules and nothing that doesn't drop
// non-lo packets for all of 127.0.0.0/8 before the raw table.
func TestGuardRuleLoaded(t *testing.T) {
	swap := func(old, new string) string { return strings.Replace(nftListed, old, new, 1) }
	for _, c := range []struct {
		name string
		out  string
		want bool
	}{
		{"as nft prints it", nftListed, true},
		{"priority as a number", swap("priority raw - 1;", "priority -301;"), true},
		{"no counter", swap(" counter packets 0 bytes 0", ""), true},
		{"counter with traffic", swap("packets 0 bytes 0", "packets 12 bytes 720"), true},
		{"empty", "", false},
		{"no rule", swap(`		iifname != "lo" ip daddr 127.0.0.0/8 counter packets 0 bytes 0 drop`+"\n", ""), false},
		{"accept, not drop", swap("bytes 0 drop", "bytes 0 accept"), false},
		{"one address only", swap("127.0.0.0/8", "127.0.0.1"), false},
		{"lo too", swap(`iifname != "lo" `, ""), false},
		{"input hook", swap("hook prerouting", "hook input"), false},
		{"after conntrack", swap("priority raw - 1;", "priority 0;"), false},
		{"policy drop", swap("policy accept;", "policy drop;"), false},
		{"another table", swap("table ip mooring_loopback_guard", "table ip other"), false},
	} {
		if got := guardRuleLoaded(c.out); got != c.want {
			t.Errorf("%s: guardRuleLoaded = %v, want %v\n%s", c.name, got, c.want, c.out)
		}
	}
}

func TestCheckLoopbackGuard(t *testing.T) {
	docker := map[string]string{"docker0": "1", "br-1a2b": "1", "eth0": "0", "lo": "1", "all": "0", "default": "0"}
	quiet := map[string]string{"docker0": "0", "eth0": "0", "lo": "1", "all": "0", "default": "0"}
	const restore, setupFix = "sudo systemctl restart mooring-loopback-guard", "sudo mooring setup --yes"
	for _, c := range []struct {
		name                  string
		h                     guardHost
		state                 string
		detail, fix, notInFix []string
		lists                 int
	}{
		{name: "systemd not running", h: guardHost{root: true, nft: true, listed: nftListed}, state: "skip", detail: []string{"systemd isn't running here"}},
		{name: "loaded and enabled", h: guardHost{unit: guardOn, root: true, nft: true, listed: nftListed, localnet: docker}, state: "ok",
			detail: []string{"127.0.0.0/8", "route_localnet=1 on br-1a2b, docker0 (Docker's userland proxy is off)"}, lists: 1},
		{name: "loaded, no route_localnet", h: guardHost{unit: guardOn, root: true, nft: true, listed: nftListed, localnet: quiet}, state: "ok",
			detail: []string{"no interface has route_localnet=1"}, lists: 1},
		{name: "loaded by hand, unit not enabled", h: guardHost{unit: guardDisabled, root: true, nft: true, listed: nftListed}, state: "warn",
			detail: []string{"reboot"}, fix: []string{setupFix}, lists: 1},
		{name: "unit active, rule gone", h: guardHost{unit: guardOn, root: true, nft: true, listErr: errors.New("exit status 1"), localnet: docker}, state: "fail",
			detail: []string{"isn't loaded", "route_localnet=1 on br-1a2b, docker0 (Docker's userland proxy is off)"}, fix: []string{restore}, lists: 1},
		{name: "unit active, another rule", h: guardHost{unit: guardOn, root: true, nft: true, listed: strings.Replace(nftListed, "drop", "accept", 1), localnet: docker}, state: "fail",
			detail: []string{"isn't loaded"}, fix: []string{restore}, lists: 1},
		{name: "never set up", h: guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1"), localnet: docker}, state: "fail",
			detail: []string{"isn't loaded"}, fix: []string{setupFix}, notInFix: []string{restore}, lists: 1},
		// No interface has route_localnet on, so nothing is exposed: a warning (TestCheckLoopbackGuardNothingExposed).
		{name: "never set up, nothing exposed", h: guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1"), localnet: quiet}, state: "warn",
			detail: []string{"isn't loaded", "so nothing is exposed now"}, fix: []string{setupFix}, notInFix: []string{restore}, lists: 1},
		{name: "nft missing", h: guardHost{unit: guardDisabled, root: true, localnet: docker}, state: "fail", detail: []string{"/usr/sbin/nft"}, fix: []string{"nftables"}},
		{name: "unit not installed", h: guardHost{unit: guardMissing, root: true, nft: true, localnet: docker}, state: "fail",
			detail: []string{loopbackGuardUnit + " isn't installed"}, fix: []string{"package"}},
		{name: "masked", h: guardHost{unit: guardMasked, root: true, nft: true}, state: "warn",
			detail: []string{"masked"}, fix: []string{"systemctl unmask mooring-loopback-guard"}},
		{name: "not root, unit on", h: guardHost{unit: guardOn, nft: true, localnet: quiet}, state: "skip",
			detail: []string{"needs root"}, fix: []string{"sudo mooring doctor"}},
		{name: "not root, unit on, route_localnet seen", h: guardHost{unit: guardOn, nft: true, localnet: docker}, state: "warn",
			detail: []string{"needs root", "route_localnet=1 on br-1a2b, docker0 (Docker's userland proxy is off)"}, fix: []string{"sudo mooring doctor"}},
		{name: "not root, unit off", h: guardHost{unit: guardDisabled, nft: true, localnet: docker}, state: "fail",
			detail: []string{"inactive"}, fix: []string{setupFix}},
	} {
		t.Run(c.name, func(t *testing.T) {
			lists := stubGuardHost(t, c.h)
			got := checkLoopbackGuard()
			if got.name != "loopback guard" || got.state != c.state {
				t.Errorf("got %q %q, want %q\n%+v", got.name, got.state, c.state, got)
			}
			for _, s := range c.detail {
				if !strings.Contains(got.detail, s) {
					t.Errorf("detail %q lacks %q", got.detail, s)
				}
			}
			for _, s := range c.fix {
				if !strings.Contains(got.fix, s) {
					t.Errorf("fix %q lacks %q", got.fix, s)
				}
			}
			for _, s := range c.notInFix {
				if strings.Contains(got.fix, s) {
					t.Errorf("fix %q has %q", got.fix, s)
				}
			}
			if got.state != "ok" && got.state != "skip" && got.fix == "" {
				t.Errorf("a %s line needs a fix", got.state)
			}
			if *lists != c.lists {
				t.Errorf("nft list ran %d times, want %d (only as root, with nft and the unit installed)", *lists, c.lists)
			}
		})
	}
}

// guardSteps returns the descs of the plan's loopback guard steps.
func guardSteps(steps []step) []string {
	var out []string
	for _, s := range steps {
		if s.desc == loopbackGuardStepDesc || s.desc == nftablesStepDesc {
			out = append(out, s.desc)
		}
	}
	return out
}

func TestLoopbackGuardSetupPlan(t *testing.T) {
	both, guardOnly := []string{nftablesStepDesc, loopbackGuardStepDesc}, []string{loopbackGuardStepDesc}
	for _, c := range []struct {
		name string
		h    guardHost
		apt  bool
		want []string
	}{
		{"in place", guardHost{unit: guardOn, root: true, nft: true, listed: nftListed}, true, nil},
		{"in place, not root (dry run)", guardHost{unit: guardOn, nft: true}, true, nil},
		{"fresh host", guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1")}, true, guardOnly},
		{"fresh host without nft", guardHost{unit: guardDisabled, root: true}, true, both},
		{"fresh host without nft or apt", guardHost{unit: guardDisabled, root: true}, false, guardOnly},
		{"unit enabled, rule gone", guardHost{unit: guardOn, root: true, nft: true, listErr: errors.New("exit status 1")}, true, guardOnly},
		{"rule loaded by hand, unit not enabled", guardHost{unit: guardDisabled, root: true, nft: true, listed: nftListed}, true, guardOnly},
		{"not root, unit off", guardHost{unit: guardDisabled, nft: true}, true, guardOnly},
		{"unit not installed (applying says how)", guardHost{unit: guardMissing, root: true, nft: true}, true, guardOnly},
		{"masked by the operator", guardHost{unit: guardMasked, root: true, nft: true}, true, nil},
		{"no systemctl", guardHost{root: true, nft: true}, true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubGuardHost(t, c.h)
			if got := guardSteps(loopbackGuardSteps(false, c.apt)); !reflect.DeepEqual(got, c.want) {
				t.Errorf("planned %q, want %q", got, c.want)
			}
		})
	}

	// In the full plan: after the edge steps, before Docker is restarted and before the mooring
	// service is enabled or restarted.
	stubGuardHost(t, guardHost{unit: guardDisabled, root: true, listErr: errors.New("exit status 1")})
	stubSIEMHost(t, siemHost{unit: map[string]string{"UnitFileState": "disabled"}})
	stubUnits(t)
	_, cfg := caddyHost(t)
	steps := plan(false, false, true, cfg, setupEdgeManaged)
	nft, guard := stepIndex(steps, nftablesStepDesc), stepIndex(steps, loopbackGuardStepDesc)
	caddy, enable, restart := stepIndex(steps, caddyInstallStepDesc), stepIndex(steps, "enable the mooring service (start on boot)"), stepIndex(steps, "restart the mooring service")
	if nft < 0 || guard != nft+1 || caddy < 0 || caddy > nft || enable < guard || restart < guard {
		t.Errorf("order: caddy %d, nftables %d, guard %d, enable %d, restart %d", caddy, nft, guard, enable, restart)
	}
	if i := stepIndex(steps, "restart docker to apply the log cap — BOUNCES running containers (run setup before deploying apps)"); i >= 0 && i < guard {
		t.Errorf("docker restarts containers (step %d) before the guard is loaded (step %d)", i, guard)
	}
	if got := edgeOnly(steps); len(guardSteps(got)) != 0 {
		t.Errorf("edgeOnly keeps the host-dependent guard steps: %q", guardSteps(got))
	}
}

func TestLoopbackGuardSetupStep(t *testing.T) {
	guard := func(t *testing.T, apt bool) step {
		t.Helper()
		steps := loopbackGuardSteps(true, apt)
		i := stepIndex(steps, loopbackGuardStepDesc)
		if i < 0 {
			t.Fatalf("no guard step in %q", guardSteps(steps))
		}
		return steps[i]
	}
	wantCmds := []string{"systemctl enable " + loopbackGuardUnit, "systemctl reload-or-restart " + loopbackGuardUnit}

	t.Run("dry run prints the commands and runs nothing", func(t *testing.T) {
		lists := stubGuardHost(t, guardHost{unit: guardDisabled, nft: true})
		calls := stubRunCmd(t, nil)
		steps := loopbackGuardSteps(false, true)
		out := captureStdout(t, func() {
			if err := steps[stepIndex(steps, loopbackGuardStepDesc)].do(); err != nil {
				t.Errorf("dry run: %v", err)
			}
		})
		for _, c := range wantCmds {
			if !strings.Contains(out, "$ "+c+"\n") {
				t.Errorf("dry run printed %q, want %q", out, c)
			}
		}
		if len(*calls) != 0 || *lists != 0 {
			t.Errorf("dry run ran %q and listed the rules %d times", joined(*calls), *lists)
		}
	})

	t.Run("applied: enabled, (re)loaded, checked; again: the same commands", func(t *testing.T) {
		h := guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1")}
		stubGuardHost(t, h)
		s := guard(t, true)
		// The unit loaded the rule.
		lists := stubGuardHost(t, guardHost{unit: guardOn, root: true, nft: true, listed: nftListed})
		calls := stubRunCmd(t, nil)
		for range 2 {
			if out := captureStdout(t, func() {
				if err := s.do(); err != nil {
					t.Errorf("do() = %v", err)
				}
			}); !strings.Contains(out, "loaded") {
				t.Errorf("printed %q", out)
			}
		}
		if got := joined(*calls); !reflect.DeepEqual(got, append(slices.Clone(wantCmds), wantCmds...)) {
			t.Errorf("ran %q, want %q twice (never nft itself: the unit loads the file)", got, wantCmds)
		}
		if *lists != 2 {
			t.Errorf("the rule was checked %d times, want once per run", *lists)
		}
	})

	t.Run("rule missing after the unit ran", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1")})
		s := guard(t, true)
		stubRunCmd(t, nil)
		var err error
		captureStdout(t, func() { err = s.do() })
		var warn stepWarning
		if !errors.As(err, &warn) || !strings.Contains(warn.hint, "journalctl -u mooring-loopback-guard") {
			t.Errorf("do() = %v, want a warning whose hint names the unit's journal", err)
		}
	})

	t.Run("systemctl fails", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1")})
		s := guard(t, true)
		calls := stubRunCmd(t, func(argv []string) error { return errors.New("exit status 1") })
		var err error
		captureStdout(t, func() { err = s.do() })
		if err == nil || len(*calls) != 1 {
			t.Errorf("do() = %v after %q, want the first failure to stop the step", err, joined(*calls))
		}
	})

	for _, c := range []struct {
		name string
		h    guardHost
		want string
	}{
		{"unit not installed", guardHost{unit: guardMissing, root: true, nft: true}, "package"},
		{"no nft and no apt", guardHost{unit: guardDisabled, root: true}, "nftables"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubGuardHost(t, c.h)
			s := guard(t, false)
			calls := stubRunCmd(t, nil)
			var err error
			captureStdout(t, func() { err = s.do() })
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("do() = %v, want an error naming %q", err, c.want)
			}
			if len(*calls) != 0 {
				t.Errorf("ran %q", joined(*calls))
			}
		})
	}

	t.Run("nftables installed with apt", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardDisabled, root: true, listErr: errors.New("exit status 1")})
		steps := loopbackGuardSteps(true, true)
		calls := stubRunCmd(t, nil)
		captureStdout(t, func() {
			if err := steps[stepIndex(steps, nftablesStepDesc)].do(); err != nil {
				t.Errorf("do() = %v", err)
			}
		})
		if got := joined(*calls); !reflect.DeepEqual(got, []string{aptEnvPrefix + "apt-get install -y nftables"}) {
			t.Errorf("ran %q", got)
		}
	})
}

// Without apt-get, setup still loads the loopback guard; applying it needs root.
func TestSetupWithoutApt(t *testing.T) {
	t.Run("dry run", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardDisabled, nft: true})
		calls := stubRunCmd(t, nil)
		var err error
		out := captureStdout(t, func() { err = setupWithoutApt(false) })
		if err != nil || !strings.Contains(out, "1. "+loopbackGuardStepDesc) || !strings.Contains(out, "DRY RUN") || len(*calls) != 0 {
			t.Errorf("err=%v ran %q printed:\n%s", err, joined(*calls), out)
		}
	})
	t.Run("apply needs root", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardDisabled, nft: true})
		calls := stubRunCmd(t, nil)
		var err error
		captureStdout(t, func() { err = setupWithoutApt(true) })
		if err == nil || !strings.Contains(err.Error(), "sudo mooring setup --yes") || len(*calls) != 0 {
			t.Errorf("err=%v ran %q", err, joined(*calls))
		}
	})
	t.Run("apply", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1")})
		calls := stubRunCmd(t, func([]string) error {
			nftListGuard = func() (string, error) { return nftListed, nil } // the unit loaded it
			return nil
		})
		var err error
		out := captureStdout(t, func() { err = setupWithoutApt(true) })
		if err != nil || !reflect.DeepEqual(joined(*calls), []string{"systemctl enable " + loopbackGuardUnit, "systemctl reload-or-restart " + loopbackGuardUnit}) {
			t.Errorf("err=%v ran %q printed:\n%s", err, joined(*calls), out)
		}
	})
	t.Run("in place", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardOn, root: true, nft: true, listed: nftListed})
		calls := stubRunCmd(t, nil)
		var err error
		out := captureStdout(t, func() { err = setupWithoutApt(true) })
		if err != nil || len(*calls) != 0 || !strings.Contains(out, "loopback guard is in place") {
			t.Errorf("err=%v ran %q printed:\n%s", err, joined(*calls), out)
		}
	})
	// cmdSetup itself takes that path on a host without apt-get (setup runs on Linux only).
	t.Run("cmdSetup", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("setup runs on Linux only")
		}
		t.Setenv("PATH", t.TempDir()) // no apt-get
		stubGuardHost(t, guardHost{unit: guardDisabled, nft: true})
		calls := stubRunCmd(t, nil)
		var err error
		out := captureStdout(t, func() { err = cmdSetup(nil) })
		if err != nil || !strings.Contains(out, "1. "+loopbackGuardStepDesc) || len(*calls) != 0 {
			t.Errorf("err=%v ran %q printed:\n%s", err, joined(*calls), out)
		}
	})
}

// runPackageScript runs a copy of deploy/nfpm/<name> with arg, every command that changes the host
// stood in for by a stub that records its argv; present lists the stubs to provide (a command
// left out is missing from PATH). It returns the recorded calls.
func runPackageScript(t *testing.T, name, arg string, present ...string) []string {
	t.Helper()
	script, err := os.ReadFile("../../deploy/nfpm/" + name)
	if err != nil {
		t.Fatal(err)
	}
	// Not t.TempDir(): its path holds the subtest name, which the shell would read as syntax.
	dir, err := os.MkdirTemp("", "pkgscript")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	bin, logf := filepath.Join(dir, "bin"), filepath.Join(dir, "calls")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	// The marker and the config paths point into the temp dir: a fresh install, nothing written outside it.
	s := strings.ReplaceAll(string(script), "/etc/mooring/", dir+"/etc-mooring/")
	// systemd runs (the dir exists); the chroot case: TestPreremoveLoopbackGuardChroot.
	s = strings.ReplaceAll(s, "MOORING_SYSTEMD_RUN=/run/systemd/system\n", "MOORING_SYSTEMD_RUN='"+dir+"'\n")
	if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o700); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\necho \"$(basename \"$0\") $*\" >> " + logf + "\nexit 0\n"
	// The commands the scripts always find (stubs), and the ones the test is about (present). PATH holds
	// only this dir, so a host's real systemctl or nft is never run.
	for _, c := range append([]string{"groupadd", "useradd", "usermod", "install", "getent", "id", "runuser"}, present...) {
		if err := os.WriteFile(filepath.Join(bin, c), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []string{"cat", "basename"} { // the banner's heredoc, and the stub itself
		p, err := exec.LookPath(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p, filepath.Join(bin, c)); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("/bin/sh", filepath.Join(dir, name), arg)
	cmd.Env = []string{"PATH=" + bin}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %s failed: %v\n%s", name, arg, err, out)
	}
	b, _ := os.ReadFile(logf)
	var calls []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			calls = append(calls, l)
		}
	}
	return calls
}

// Removing the package stops the guard and deletes its table; an upgrade leaves both (postinstall:
// TestPostinstallLoopbackGuard).
func TestPackageScriptsLoopbackGuard(t *testing.T) {
	const disable, drop = "systemctl disable --now " + loopbackGuardUnit, "nft delete table ip " + loopbackGuardTable
	for _, arg := range []string{"remove", "purge", "0"} {
		calls := runPackageScript(t, "preremove.sh", arg, "systemctl", "nft")
		if !slices.Contains(calls, disable) || !slices.Contains(calls, drop) || !slices.Contains(calls, "systemctl disable --now mooring") {
			t.Errorf("preremove %s ran %q, want %q, %q and the mooring service disabled", arg, calls, disable, drop)
		}
		if slices.Index(calls, drop) < slices.Index(calls, disable) {
			t.Errorf("preremove %s ran %q: the table must go after the unit stopped (its ExecStop deletes it too)", arg, calls)
		}
	}
	for _, arg := range []string{"upgrade", "1", "deconfigure"} {
		if calls := runPackageScript(t, "preremove.sh", arg, "systemctl", "nft"); len(calls) != 0 {
			t.Errorf("preremove %s ran %q, want nothing", arg, calls)
		}
	}
	// No nft (a host where it was removed): removal still succeeds.
	if calls := runPackageScript(t, "preremove.sh", "remove", "systemctl"); !slices.Contains(calls, disable) {
		t.Errorf("preremove without nft ran %q", calls)
	}
	// No systemctl at all: nothing to stop, the table still goes.
	if calls := runPackageScript(t, "preremove.sh", "remove", "nft"); !reflect.DeepEqual(calls, []string{drop}) {
		t.Errorf("preremove without systemctl ran %q, want only %q", calls, drop)
	}
}
