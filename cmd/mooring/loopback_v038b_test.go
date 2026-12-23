package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	guardEnableCmd  = "systemctl enable " + loopbackGuardUnit
	guardReloadCmd  = "systemctl reload-or-restart " + loopbackGuardUnit
	guardDisableCmd = "systemctl disable --now " + loopbackGuardUnit
	guardMaskedLine = "skipped: mooring-loopback-guard is masked (turned off by the operator); unmask it to turn it on"
)

// failOn is a stubRunCmd function that fails exactly the commands given (as joined prints them).
func failOn(cmds ...string) func(argv []string) error {
	return func(argv []string) error {
		if slices.Contains(cmds, strings.Join(argv, " ")) {
			return errors.New("exit status 1")
		}
		return nil
	}
}

// guardCalls keeps the commands that act on the guard's unit.
func guardCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.Contains(c, loopbackGuardUnit) {
			out = append(out, c)
		}
	}
	return out
}

// applySetupPlan applies setup's plan (edge.mode external, --restart, the mooring unit disabled) on
// the stood-in host h, every command stood in for by fn. The Docker log-cap step is left out: it
// writes /etc/docker/daemon.json. It returns applySteps' error, the commands run and what was printed.
func applySetupPlan(t *testing.T, h guardHost, fn func(argv []string) error) ([]string, string, error) {
	t.Helper()
	stubGuardHost(t, h)
	stubSIEMHost(t, siemHost{unit: map[string]string{"UnitFileState": "disabled"}})
	stubUnits(t)
	_, cfg := caddyHost(t)
	calls := stubRunCmd(t, fn)
	var steps []step
	for _, s := range plan(true, false, true, cfg, setupEdgeExternal) {
		if !strings.HasPrefix(s.desc, "cap Docker") {
			steps = append(steps, s)
		}
	}
	var err error
	out := captureStdout(t, func() { _, err = applySteps(os.Stdout, steps) })
	return joined(*calls), out, err
}

// A guard that can't be installed or loaded is a warning: setup goes on to enable and restart mooring,
// and a unit it turned on (or found on) is left disabled so it doesn't fail at every boot.
func TestGuardFailureLetsSetupFinish(t *testing.T) {
	ruleGone := errors.New("exit status 1")
	for _, c := range []struct {
		name   string
		h      guardHost
		fn     func(argv []string) error
		reason string   // in the WARNING line
		guard  []string // the commands run on the guard's unit, in order
	}{
		{"raw binary: unit not installed", guardHost{unit: guardMissing, root: true, nft: true}, nil,
			loopbackGuardUnit + " isn't installed", nil},
		{"nft can't load the rule (LXC, no nf_tables)", guardHost{unit: guardDisabled, root: true, nft: true, listErr: ruleGone}, nil,
			"the rule isn't loaded after starting " + loopbackGuardUnit, []string{guardEnableCmd, guardReloadCmd, guardDisableCmd}},
		{"the unit fails to start", guardHost{unit: guardDisabled, root: true, nft: true, listErr: ruleGone}, failOn(guardReloadCmd),
			loopbackGuardUnit + " couldn't load its rule", []string{guardEnableCmd, guardReloadCmd, guardDisableCmd}},
		{"enable fails on a unit that was off", guardHost{unit: guardDisabled, root: true, nft: true, listErr: ruleGone}, failOn(guardEnableCmd),
			loopbackGuardUnit + " couldn't be enabled", []string{guardEnableCmd}},
		{"enable fails on a unit that was on (rule flushed)", guardHost{unit: guardOn, root: true, nft: true, listErr: ruleGone}, failOn(guardEnableCmd),
			loopbackGuardUnit + " couldn't be enabled", []string{guardEnableCmd, guardDisableCmd}},
		{"nft removed, the unit still enabled", guardHost{unit: guardOn, root: true}, nil,
			nftBin + " isn't installed", []string{guardDisableCmd}},
		{"apt can't install nftables", guardHost{unit: guardDisabled, root: true}, failOn(aptEnvPrefix + "apt-get install -y nftables"),
			"apt-get install nftables: exit status 1", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls, out, err := applySetupPlan(t, c.h, c.fn)
			if err != nil {
				t.Fatalf("setup stopped: %v\nran %q\n%s", err, calls, out)
			}
			enable, restart := slices.Index(calls, "systemctl enable mooring"), slices.Index(calls, "systemctl restart mooring")
			if enable < 0 || restart < 0 {
				t.Errorf("the mooring service wasn't enabled and restarted after the guard failed: ran %q", calls)
			}
			if got := guardCalls(calls); !reflect.DeepEqual(got, c.guard) {
				t.Errorf("guard commands %q, want %q", got, c.guard)
			}
			if !strings.Contains(out, "WARNING: "+c.reason) {
				t.Errorf("no warning naming %q:\n%s", c.reason, out)
			}
			if !strings.Contains(out, "       "+guardFailHint+"\n") {
				t.Errorf("no hint %q:\n%s", guardFailHint, out)
			}
		})
	}
	for _, s := range []string{"sudo journalctl -u mooring-loopback-guard", "sudo mooring doctor"} {
		if !strings.Contains(guardFailHint, s) {
			t.Errorf("the hint %q doesn't name %q", guardFailHint, s)
		}
	}
}

// A unit the operator masked is their opt-out: setup says it skipped it, touches nothing and goes on.
func TestGuardMaskedIsSkipped(t *testing.T) {
	t.Run("setup", func(t *testing.T) {
		calls, out, err := applySetupPlan(t, guardHost{unit: guardMasked, root: true, nft: true}, nil)
		if err != nil || !strings.Contains(out, "\n       "+guardMaskedLine+"\n") {
			t.Errorf("err=%v, want the skipped line:\n%s", err, out)
		}
		if g := guardCalls(calls); len(g) != 0 || !slices.Contains(calls, "systemctl enable mooring") {
			t.Errorf("ran %q", calls)
		}
	})
	t.Run("the plan says so", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardMasked, root: true, nft: false})
		steps := loopbackGuardSteps(false, true)
		if len(steps) != 1 || steps[0].desc != loopbackGuardMaskedDesc || !strings.Contains(steps[0].desc, "masked") {
			t.Errorf("planned %+v, want only %q", steps, loopbackGuardMaskedDesc)
		}
	})
	t.Run("masked between the plan and applying it", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1")})
		steps := loopbackGuardSteps(true, true)
		stubGuardHost(t, guardHost{unit: guardMasked, root: true, nft: true})
		calls := stubRunCmd(t, nil)
		var err error
		out := captureStdout(t, func() { _, err = applySteps(os.Stdout, steps) })
		if err != nil || !strings.Contains(out, guardMaskedLine) || len(*calls) != 0 {
			t.Errorf("err=%v ran %q printed:\n%s", err, joined(*calls), out)
		}
	})
	t.Run("without apt: exits 0", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: guardMasked, root: true, nft: true})
		calls := stubRunCmd(t, nil)
		var err error
		out := captureStdout(t, func() { err = setupWithoutApt(true) })
		if err != nil || !strings.Contains(out, guardMaskedLine) || len(*calls) != 0 {
			t.Errorf("err=%v ran %q printed:\n%s", err, joined(*calls), out)
		}
	})
}

// Without apt the guard is all setup does, so its failure is the command's (non-zero exit); the unit is
// left disabled there too.
func TestSetupWithoutAptGuardFailure(t *testing.T) {
	stubGuardHost(t, guardHost{unit: guardDisabled, root: true, nft: true, listErr: errors.New("exit status 1")})
	calls := stubRunCmd(t, nil)
	var err error
	out := captureStdout(t, func() { err = setupWithoutApt(true) })
	if err == nil || !strings.Contains(err.Error(), "the loopback guard isn't loaded") {
		t.Errorf("err = %v, want a failure", err)
	}
	if got := joined(*calls); !reflect.DeepEqual(got, []string{guardEnableCmd, guardReloadCmd, guardDisableCmd}) {
		t.Errorf("ran %q", got)
	}
	// Nothing else follows here, so the hint doesn't say the rest of setup goes on.
	if !strings.Contains(out, "WARNING: ") || !strings.Contains(out, "       "+guardOffHint+"\n") || strings.Contains(out, "rest of setup") || strings.Contains(out, "\nDone.") {
		t.Errorf("printed:\n%s", out)
	}
	for _, s := range []string{"sudo journalctl -u mooring-loopback-guard", "sudo mooring doctor"} {
		if !strings.Contains(guardOffHint, s) {
			t.Errorf("the hint %q doesn't name %q", guardOffHint, s)
		}
	}
}

// Doctor's line says why the rule isn't loaded.
func TestCheckLoopbackGuardSaysWhy(t *testing.T) {
	var (
		failedOff   = &guardUnit{load: "loaded", active: "failed", file: "disabled"}
		failedOn    = &guardUnit{load: "loaded", active: "failed", file: "enabled"}
		journal     = "sudo journalctl -u mooring-loopback-guard"
		setupFix    = "sudo mooring setup --yes"
		restartFix  = "sudo systemctl restart mooring-loopback-guard"
		unloaded    = errors.New("exit status 1")
		unitFailed  = loopbackGuardUnit + " failed, so the rule isn't loaded"
		unitOff     = loopbackGuardUnit + " is inactive and disabled, so the rule isn't loaded"
		nftNotThere = nftBin + " isn't installed"
		// An interface with route_localnet on: a rule that isn't loaded is a fail (without one, a warning:
		// TestCheckLoopbackGuardNothingExposed).
		exposed = map[string]string{"docker0": "1", "eth0": "0"}
	)
	for _, c := range []struct {
		name        string
		h           guardHost
		state       string
		detail, fix string
		notFix      string
		lists       int
	}{
		{name: "unit failed (setup turned it off), root", h: guardHost{unit: failedOff, root: true, nft: true, listErr: unloaded, localnet: exposed}, state: "fail", detail: unitFailed, fix: journal, lists: 1},
		{name: "unit failed, not root", h: guardHost{unit: failedOff, nft: true, localnet: exposed}, state: "fail", detail: unitFailed, fix: journal},
		{name: "unit failed and enabled (fails at boot), root", h: guardHost{unit: failedOn, root: true, nft: true, listErr: unloaded, localnet: exposed}, state: "fail", detail: unitFailed, fix: journal, lists: 1},
		{name: "rule loaded by hand, unit failed", h: guardHost{unit: failedOn, root: true, nft: true, listed: nftListed}, state: "warn", detail: "the rule is loaded, but " + loopbackGuardUnit + " failed", fix: journal, lists: 1},
		{name: "unit disabled, root", h: guardHost{unit: guardDisabled, root: true, nft: true, listErr: unloaded, localnet: exposed}, state: "fail", detail: unitOff, fix: setupFix, notFix: journal, lists: 1},
		{name: "unit disabled, not root", h: guardHost{unit: guardDisabled, nft: true, localnet: exposed}, state: "fail", detail: unitOff, fix: setupFix, notFix: journal},
		{name: "nft not installed, not root", h: guardHost{unit: guardDisabled, localnet: exposed}, state: "fail", detail: nftNotThere, fix: "nftables"},
		{name: "unit not installed, not root", h: guardHost{unit: guardMissing, nft: true, localnet: exposed}, state: "fail", detail: loopbackGuardUnit + " isn't installed", fix: "package"},
		{name: "masked", h: guardHost{unit: guardMasked, root: true, nft: true}, state: "warn", detail: "masked (turned off by the operator)", fix: "systemctl unmask mooring-loopback-guard"},
		{name: "unit on, rule removed", h: guardHost{unit: guardOn, root: true, nft: true, listErr: unloaded, localnet: exposed}, state: "fail", detail: "though " + loopbackGuardUnit + " is active", fix: restartFix, lists: 1},
		{name: "unit running but disabled, rule removed", h: guardHost{unit: &guardUnit{load: "loaded", active: "active", file: "disabled"}, root: true, nft: true, listErr: unloaded, localnet: exposed},
			state: "fail", detail: "though " + loopbackGuardUnit + " is active", fix: setupFix, notFix: restartFix, lists: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			lists := stubGuardHost(t, c.h)
			got := checkLoopbackGuard()
			if got.state != c.state || !strings.Contains(got.detail, c.detail) || !strings.Contains(got.fix, c.fix) {
				t.Errorf("got %s %q → %q, want %s with %q → %q", got.state, got.detail, got.fix, c.state, c.detail, c.fix)
			}
			if c.notFix != "" && strings.Contains(got.fix, c.notFix) {
				t.Errorf("fix %q has %q", got.fix, c.notFix)
			}
			if *lists != c.lists {
				t.Errorf("nft list ran %d times, want %d", *lists, c.lists)
			}
		})
	}
}

// --- the package: postinstall turns the guard on at install and upgrade ---

const (
	pkgGuardFailedMsg = "mooring: the loopback guard could not load its rule; see sudo mooring doctor"
	pkgGuardNoNftMsg  = "mooring: nftables is not installed; run sudo mooring setup --yes to install it and turn on the loopback guard"
)

// pkgHost is the host postinstall's guard block sees.
type pkgHost struct {
	noSystemd  bool   // /run/systemd/system is missing: systemd isn't running
	noUnit     bool   // the unit file isn't installed
	noNft      bool   // nft isn't on PATH
	isEnabled  string // what `systemctl is-enabled` prints ("" = disabled)
	enableRC   int
	restartRC  int
	disableRC  int
	isEnabledR int // its exit status
}

// pkgScriptDir lays out h in a temp dir: the stub commands (bin/, the only PATH entry), the systemd
// run dir and the unit file. It returns the dir, the replacements that point a script at it, and the
// calls log.
func pkgScriptDir(t *testing.T, h pkgHost) (dir string, repl map[string]string, logf string) {
	t.Helper()
	// Not t.TempDir(): its path holds the subtest name, which the shell would read as syntax.
	dir, err := os.MkdirTemp("", "pkgguard")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	bin, logf := filepath.Join(dir, "bin"), filepath.Join(dir, "calls")
	run, unit := filepath.Join(dir, "run-systemd"), filepath.Join(dir, "unit", loopbackGuardUnit)
	for _, d := range []string{bin, filepath.Dir(unit)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if !h.noSystemd {
		if err := os.Mkdir(run, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if !h.noUnit {
		if err := os.WriteFile(unit, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	state := h.isEnabled
	if state == "" {
		state = "disabled"
	}
	systemctl := "#!/bin/sh\necho \"systemctl $*\" >> '" + logf + "'\ncase \"$1\" in\n" +
		"is-enabled) echo '" + state + "'; exit " + strconv.Itoa(h.isEnabledR) + " ;;\n" +
		"enable) exit " + strconv.Itoa(h.enableRC) + " ;;\n" +
		"restart | reload-or-restart | try-reload-or-restart) exit " + strconv.Itoa(h.restartRC) + " ;;\n" +
		"disable) exit " + strconv.Itoa(h.disableRC) + " ;;\nesac\nexit 0\n"
	stub := "#!/bin/sh\necho \"$(basename \"$0\") $*\" >> '" + logf + "'\nexit 0\n"
	files := map[string]string{"systemctl": systemctl}
	for _, c := range []string{"groupadd", "useradd", "usermod", "install", "getent", "id", "runuser", "apt-get"} {
		files[c] = stub
	}
	if !h.noNft {
		files["nft"] = stub
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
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
	repl = map[string]string{
		"MOORING_GUARD_UNIT_FILE=/usr/lib/systemd/system/" + loopbackGuardUnit + "\n": "MOORING_GUARD_UNIT_FILE='" + unit + "'\n",
		"MOORING_SYSTEMD_RUN=/run/systemd/system\n":                                   "MOORING_SYSTEMD_RUN='" + run + "'\n",
	}
	return dir, repl, logf
}

// pkgRun runs script (written to dir) with /bin/sh and args, PATH holding only the stubs. It fails the
// test unless the script ran to its end with status 0, and returns the calls and the output.
func pkgRun(t *testing.T, dir, logf, script string, args ...string) ([]string, string) {
	t.Helper()
	path := filepath.Join(dir, "script.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", append([]string{path}, args...)...)
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin")}
	outB, err := cmd.CombinedOutput()
	out := string(outB)
	if err != nil || !strings.Contains(out, "REACHED-END") {
		t.Fatalf("the script must never fail the package: %v\n%s", err, out)
	}
	b, _ := os.ReadFile(logf)
	var calls []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			calls = append(calls, l)
		}
	}
	return calls, strings.ReplaceAll(out, "REACHED-END\n", "")
}

// postinstallGuardBlock is the loopback-guard block of postinstall.sh, with repl applied, under the
// script's own `set -e`.
func postinstallGuardBlock(t *testing.T, repl map[string]string) string {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/nfpm/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "\nset -e\n") {
		t.Fatal("postinstall.sh must run under set -e (the test assumes it)")
	}
	_, rest, ok := strings.Cut(s, "# loopback-guard: begin\n")
	block, _, ok2 := strings.Cut(rest, "# loopback-guard: end\n")
	if !ok || !ok2 {
		t.Fatal("postinstall.sh: loopback-guard markers not found")
	}
	for from, to := range repl {
		if !strings.Contains(block, from) {
			t.Fatalf("postinstall.sh: %q not found in the loopback-guard block", from)
		}
		block = strings.Replace(block, from, to, 1)
	}
	return "set -e\n" + block
}

func TestPostinstallLoopbackGuard(t *testing.T) {
	on := []string{"systemctl is-enabled " + loopbackGuardUnit, guardEnableCmd, guardReloadCmd}
	isEnabled := []string{"systemctl is-enabled " + loopbackGuardUnit}
	for _, c := range []struct {
		name  string
		h     pkgHost
		args  []string
		calls []string
		out   string
	}{
		{"deb install", pkgHost{}, []string{"configure", ""}, on, ""},
		{"deb upgrade", pkgHost{isEnabled: "enabled"}, []string{"configure", "0.37.0"}, on, ""},
		{"rpm install", pkgHost{}, []string{"1"}, on, ""},
		{"rpm upgrade", pkgHost{isEnabled: "enabled"}, []string{"2"}, on, ""},
		{"the rule can't be loaded", pkgHost{restartRC: 1}, []string{"configure"}, append(slices.Clone(on), guardDisableCmd), pkgGuardFailedMsg},
		{"enable fails", pkgHost{enableRC: 1}, []string{"configure"}, append(slices.Clone(isEnabled), guardEnableCmd, guardDisableCmd), pkgGuardFailedMsg},
		{"every systemctl call fails", pkgHost{isEnabledR: 1, enableRC: 1, restartRC: 1, disableRC: 1}, []string{"2"},
			append(slices.Clone(isEnabled), guardEnableCmd, guardDisableCmd), pkgGuardFailedMsg},
		{"nft missing", pkgHost{noNft: true}, []string{"configure"}, isEnabled, pkgGuardNoNftMsg},
		// nftables removed after the guard was on: disabled so it doesn't fail at every boot, as setup does.
		{"nft missing on upgrade", pkgHost{noNft: true, isEnabled: "enabled"}, []string{"2"}, append(slices.Clone(isEnabled), guardDisableCmd), pkgGuardNoNftMsg},
		{"masked", pkgHost{isEnabled: "masked", isEnabledR: 1}, []string{"configure"}, isEnabled, ""},
		{"masked, nft missing", pkgHost{isEnabled: "masked", isEnabledR: 1, noNft: true}, []string{"configure"}, isEnabled, ""},
		{"masked at runtime", pkgHost{isEnabled: "masked-runtime", isEnabledR: 1}, []string{"1"}, isEnabled, ""},
		{"systemd isn't running (a container, a chroot)", pkgHost{noSystemd: true, noNft: true}, []string{"configure"}, nil, ""},
		{"the unit file isn't installed", pkgHost{noUnit: true}, []string{"configure"}, nil, ""},
		{"deb abort-upgrade", pkgHost{}, []string{"abort-upgrade", "0.38.0"}, nil, ""},
		{"deb abort-remove", pkgHost{}, []string{"abort-remove"}, nil, ""},
		{"no argument", pkgHost{}, nil, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, repl, logf := pkgScriptDir(t, c.h)
			calls, out := pkgRun(t, dir, logf, postinstallGuardBlock(t, repl)+"echo REACHED-END\n", c.args...)
			if !reflect.DeepEqual(calls, c.calls) {
				t.Errorf("ran %q, want %q", calls, c.calls)
			}
			if got := strings.TrimSpace(out); got != c.out {
				t.Errorf("printed %q, want %q", got, c.out)
			}
		})
	}

	// The block is one function a script can source and run; called as it is, under set -e, it never
	// stops the script, even when every systemctl call fails.
	for _, c := range []struct {
		name  string
		h     pkgHost
		calls []string
		out   string
	}{
		{"sourced and called", pkgHost{}, on, ""},
		{"sourced and called, every systemctl call fails", pkgHost{isEnabledR: 1, enableRC: 1, restartRC: 1, disableRC: 1},
			append(slices.Clone(isEnabled), guardEnableCmd, guardDisableCmd), pkgGuardFailedMsg},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, repl, logf := pkgScriptDir(t, c.h)
			if err := os.WriteFile(filepath.Join(dir, "block.sh"), []byte(postinstallGuardBlock(t, repl)), 0o600); err != nil {
				t.Fatal(err)
			}
			calls, out := pkgRun(t, dir, logf, "set -e\n. '"+filepath.Join(dir, "block.sh")+"'\nmooring_loopback_guard_on\necho REACHED-END\n")
			if !reflect.DeepEqual(calls, c.calls) || strings.TrimSpace(out) != c.out {
				t.Errorf("ran %q printed %q, want %q and %q", calls, out, c.calls, c.out)
			}
		})
	}

	// In the whole script: after daemon-reload (the unit file is new on a first install), never with
	// try-reload-or-restart, and the script still runs to its end.
	for _, c := range []struct {
		name string
		h    pkgHost
		arg  string
		on   bool
	}{
		{"install", pkgHost{}, "configure", true},
		{"rpm upgrade", pkgHost{isEnabled: "enabled"}, "2", true},
		{"load fails", pkgHost{restartRC: 1, disableRC: 1}, "configure", true},
		{"abort-upgrade", pkgHost{}, "abort-upgrade", false},
	} {
		t.Run("whole script: "+c.name, func(t *testing.T) {
			dir, repl, logf := pkgScriptDir(t, c.h)
			raw, err := os.ReadFile("../../deploy/nfpm/postinstall.sh")
			if err != nil {
				t.Fatal(err)
			}
			s := strings.ReplaceAll(string(raw), "/etc/mooring/", dir+"/etc-mooring/")
			for from, to := range repl {
				if !strings.Contains(s, from) {
					t.Fatalf("postinstall.sh: %q not found", from)
				}
				s = strings.Replace(s, from, to, 1)
			}
			calls, _ := pkgRun(t, dir, logf, s+"\necho REACHED-END\n", c.arg)
			daemon, enable := slices.Index(calls, "systemctl daemon-reload"), slices.Index(calls, guardEnableCmd)
			if c.on != (enable >= 0) || c.on && (daemon < 0 || daemon > enable) {
				t.Errorf("ran %q: want the guard enabled (%v) after daemon-reload", calls, c.on)
			}
			for _, call := range calls {
				if strings.Contains(call, "try-reload-or-restart") {
					t.Errorf("ran %q: the block replaces try-reload-or-restart", call)
				}
			}
		})
	}
}
