package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The unit file names the opt-out that sticks: postinstall and setup turn a disabled unit on again,
// and leave a masked one off. A manual install puts the unit where `systemctl mask` can override it
// (mask refuses when the unit file itself is in /etc/systemd/system).
func TestGuardUnitFileSaysMask(t *testing.T) {
	b, err := os.ReadFile("../../deploy/systemd/mooring-loopback-guard.service")
	if err != nil {
		t.Fatal(err)
	}
	var comments []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "#") {
			comments = append(comments, strings.TrimSpace(strings.TrimPrefix(line, "#")))
		}
	}
	text := strings.Join(comments, " ")
	for _, s := range []string{
		"sudo systemctl mask --now mooring-loopback-guard",
		"sudo systemctl unmask mooring-loopback-guard && sudo mooring setup --yes",
		"install -D -m0644 mooring-loopback-guard.service " + guardRawUnitPath,
	} {
		if !strings.Contains(text, s) {
			t.Errorf("the unit file's comments don't say %q", s)
		}
	}
	if strings.Contains(text, "disable --now") {
		t.Errorf("the unit file still offers disable --now, which the next upgrade or setup undoes:\n%s", text)
	}
	for _, c := range comments {
		if strings.HasPrefix(c, "install ") && strings.Contains(c, "/etc/systemd/system") {
			t.Errorf("the unit file installs the unit in /etc/systemd/system, where mask refuses: %q", c)
		}
	}
}

// The fix doctor and setup give for a missing unit says where the raw binary's unit goes.
func TestGuardPackageFixSaysWhere(t *testing.T) {
	if guardRawUnitPath != "/usr/local/lib/systemd/system/"+loopbackGuardUnit {
		t.Errorf("guardRawUnitPath = %q", guardRawUnitPath)
	}
	for _, s := range []string{guardRawUnitPath, loopbackGuardRules, "docs/installation.md"} {
		if !strings.Contains(guardPackageFix, s) {
			t.Errorf("guardPackageFix %q doesn't name %q", guardPackageFix, s)
		}
	}
	if strings.Contains(guardPackageFix, "/etc/systemd/system") {
		t.Errorf("guardPackageFix %q names /etc/systemd/system", guardPackageFix)
	}
}

// journalStub puts a journalctl on PATH that records its argv in the returned file, prints out and
// exits with rc; body replaces all of that when set.
func journalStub(t *testing.T, out string, rc int, body string) string {
	t.Helper()
	dir := t.TempDir()
	args := filepath.Join(dir, "args")
	if body == "" {
		body = "echo \"$*\" > '" + args + "'\nprintf '%s' '" + out + "'\nexit " + strconv.Itoa(rc) + "\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return args
}

// guardRanThisBoot asks the journal whether the unit logged anything this boot: systemd forgets an
// inactive, disabled unit's start time when it unloads it, the journal doesn't.
func TestGuardRanThisBoot(t *testing.T) {
	const entry = "Dec 22 10:00:01 host systemd[1]: Stopped mooring-loopback-guard.service\n"
	for _, c := range []struct {
		name string
		out  string
		rc   int
		want bool
	}{
		{"an entry this boot", entry, 0, true},
		{"no entry", "", 0, false},
		{"journalctl fails", "", 1, false},
		{"an entry, then an error", entry, 1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			args := journalStub(t, c.out, c.rc, "")
			if got := guardRanThisBoot(); got != c.want {
				t.Errorf("guardRanThisBoot() = %v, want %v", got, c.want)
			}
			b, _ := os.ReadFile(args)
			if got, want := strings.TrimSpace(string(b)), "-u mooring-loopback-guard -b -q -n 1 --no-pager"; got != want {
				t.Errorf("journalctl ran with %q, want %q", got, want)
			}
		})
	}
	t.Run("no journalctl", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if guardRanThisBoot() {
			t.Error("ran without a journal")
		}
	})
	t.Run("a journal that hangs", func(t *testing.T) {
		orig := guardJournalTimeout
		t.Cleanup(func() { guardJournalTimeout = orig })
		guardJournalTimeout = 200 * time.Millisecond
		journalStub(t, "", 0, "exec /bin/sleep 30\n") // PATH holds only the stub: name sleep by its path
		start := time.Now()
		if guardRanThisBoot() {
			t.Error("a journal that never answered counts as an entry")
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("took %v: the journal read isn't bounded", d)
		}
	})
}

// After a failed reload or rule check, setup and postinstall leave the unit inactive (dead) and
// disabled, not failed. Doctor, as root, tells that apart from a unit that never ran by its journal,
// and points there; without root it doesn't read the journal.
func TestCheckLoopbackGuardStoppedAfterRun(t *testing.T) {
	var (
		exposed    = map[string]string{"docker0": "1", "eth0": "0"}
		stoppedOn  = &guardUnit{load: "loaded", active: "inactive", file: "enabled"}
		failed     = &guardUnit{load: "loaded", active: "failed", file: "disabled"}
		journal    = "sudo journalctl -u mooring-loopback-guard"
		stoppedWhy = loopbackGuardUnit + " stopped this boot and is disabled (setup and the package stop it when it can't load its rule; or it was disabled by hand), so the rule isn't loaded"
		unitOff    = loopbackGuardUnit + " is inactive and disabled, so the rule isn't loaded"
		gone       = os.ErrNotExist
	)
	for _, c := range []struct {
		name          string
		h             guardHost
		state, detail string
		fix, notFix   string
		reads         int // journal reads
	}{
		{"root", guardHost{unit: guardDisabled, ran: true, root: true, nft: true, listErr: gone, localnet: exposed}, "fail", stoppedWhy, journal, "", 1},
		{"root, never ran", guardHost{unit: guardDisabled, root: true, nft: true, listErr: gone, localnet: exposed}, "fail", unitOff, guardSetupFix, journal, 1},
		{"not root: the journal isn't read", guardHost{unit: guardDisabled, ran: true, nft: true, localnet: exposed}, "fail", unitOff, guardSetupFix, journal, 0},
		{"stopped by hand, still enabled", guardHost{unit: stoppedOn, ran: true, root: true, nft: true, listErr: gone, localnet: exposed}, "fail",
			loopbackGuardUnit + " is inactive and enabled, so the rule isn't loaded", guardSetupFix, journal, 0},
		{"failed", guardHost{unit: failed, ran: true, root: true, nft: true, listErr: gone, localnet: exposed}, "fail",
			loopbackGuardUnit + " failed, so the rule isn't loaded", journal, "", 0},
		{"table removed", guardHost{unit: guardOn, ran: true, root: true, nft: true, listErr: gone, localnet: exposed}, "fail",
			"though " + loopbackGuardUnit + " is active", guardRestartFix, "", 0},
		{"rule loaded by hand after it stopped", guardHost{unit: guardDisabled, ran: true, root: true, nft: true, listed: nftListed, localnet: exposed}, "warn",
			"the rule is loaded, but " + loopbackGuardUnit + " isn't enabled", guardSetupFix, journal, 0},
		{"loaded", guardHost{unit: guardOn, ran: true, root: true, nft: true, listed: nftListed, localnet: exposed}, "ok", "loaded: ", "", "", 0},
		{"nothing exposed", guardHost{unit: guardDisabled, ran: true, root: true, nft: true, listErr: gone}, "warn", stoppedWhy, journal, "", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubGuardHost(t, c.h)
			reads := 0
			guardRanThisBoot = func() bool { reads++; return c.h.ran }
			got := checkLoopbackGuard()
			if got.state != c.state || !strings.Contains(got.detail, c.detail) || !strings.Contains(got.fix, c.fix) {
				t.Errorf("got %s %q → %q, want %s with %q → %q", got.state, got.detail, got.fix, c.state, c.detail, c.fix)
			}
			if c.notFix != "" && strings.Contains(got.fix, c.notFix) {
				t.Errorf("fix %q has %q", got.fix, c.notFix)
			}
			if reads != c.reads {
				t.Errorf("the journal was read %d times, want %d", reads, c.reads)
			}
		})
	}
}

// While no interface has route_localnet on, the kernel drops packets for 127.0.0.0/8 from other
// interfaces itself: a rule that isn't loaded is a warning (doctor exits 0), and the line says
// nothing is exposed. Once an interface has it on, the same line is a fail again.
func TestCheckLoopbackGuardNothingExposed(t *testing.T) {
	var (
		quiet  = map[string]string{"docker0": "0", "eth0": "0", "lo": "1", "all": "0", "default": "0"}
		docker = map[string]string{"docker0": "1", "eth0": "0", "lo": "1"}
		all    = map[string]string{"all": "1", "eth0": "0"}
		failed = &guardUnit{load: "loaded", active: "failed", file: "disabled"}
		gone   = os.ErrNotExist
	)
	const nothing = "; no interface has route_localnet=1, so nothing is exposed now"
	for _, c := range []struct {
		name string
		h    guardHost
		why  string // the detail before the route_localnet part
		fix  string
	}{
		{"unit not installed (raw binary)", guardHost{unit: guardMissing, root: true, nft: true},
			loopbackGuardUnit + " isn't installed, so the rule isn't loaded", guardPackageFix},
		{"nft not installed (LXC, no nftables)", guardHost{unit: guardDisabled, root: true},
			nftBin + " isn't installed, so the unit can't load the rule", guardNftFix},
		{"unit failed", guardHost{unit: failed, root: true, nft: true, listErr: gone},
			loopbackGuardUnit + " failed, so the rule isn't loaded", guardJournalFix},
		{"unit failed, not root", guardHost{unit: failed, nft: true},
			loopbackGuardUnit + " failed, so the rule isn't loaded", guardJournalFix},
		{"never set up", guardHost{unit: guardDisabled, root: true, nft: true, listErr: gone},
			loopbackGuardUnit + " is inactive and disabled, so the rule isn't loaded", guardSetupFix},
		{"never set up, not root", guardHost{unit: guardDisabled, nft: true},
			loopbackGuardUnit + " is inactive and disabled, so the rule isn't loaded", guardSetupFix},
		{"stopped after it ran", guardHost{unit: guardDisabled, ran: true, root: true, nft: true, listErr: gone},
			loopbackGuardUnit + " stopped this boot and is disabled (setup and the package stop it when it can't load its rule; or it was disabled by hand), so the rule isn't loaded", guardJournalFix},
		{"table removed", guardHost{unit: guardOn, root: true, nft: true, listErr: gone},
			"the rule isn't loaded (table ip " + loopbackGuardTable + "), though " + loopbackGuardUnit +
				" is active: the table was removed or changed (starting nftables.service removes it)", guardRestartFix},
	} {
		t.Run(c.name+", nothing exposed", func(t *testing.T) {
			h := c.h
			h.localnet = quiet
			stubGuardHost(t, h)
			got := checkLoopbackGuard()
			if want := (result{"loopback guard", "warn", c.why + nothing, c.fix}); got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
		for lname, lnet := range map[string]map[string]string{"docker0": docker, "all": all} {
			t.Run(c.name+", route_localnet on "+lname, func(t *testing.T) {
				h := c.h
				h.localnet = lnet
				stubGuardHost(t, h)
				got := checkLoopbackGuard()
				if want := (result{"loopback guard", "fail", c.why + "; " + localnetText(routeLocalnetOn()), c.fix}); got != want {
					t.Errorf("got  %+v\nwant %+v", got, want)
				}
			})
		}
	}

	// Lines that aren't "the rule isn't loaded" keep their state and text.
	for _, c := range []struct {
		name  string
		h     guardHost
		state string
	}{
		{"loaded", guardHost{unit: guardOn, root: true, nft: true, listed: nftListed, localnet: quiet}, "ok"},
		{"masked", guardHost{unit: guardMasked, root: true, nft: true, localnet: quiet}, "warn"},
		{"not root, unit on", guardHost{unit: guardOn, nft: true, localnet: quiet}, "skip"},
		{"loaded by hand, not enabled", guardHost{unit: guardDisabled, root: true, nft: true, listed: nftListed, localnet: quiet}, "warn"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubGuardHost(t, c.h)
			got := checkLoopbackGuard()
			if got.state != c.state || !strings.HasSuffix(got.detail, "; no interface has route_localnet=1 now") || strings.Contains(got.detail, "nothing is exposed") {
				t.Errorf("got %s %q, want %s ending with the plain route_localnet text", got.state, got.detail, c.state)
			}
		})
	}

	// Doctor's exit: a warning alone doesn't fail it.
	stubGuardHost(t, guardHost{unit: guardMissing, root: true, nft: true, localnet: quiet})
	var rep report
	rep.add(checkLoopbackGuard())
	if rep.hasFail() {
		t.Errorf("doctor would exit 1 on a host where nothing is exposed: %+v", rep.results)
	}
}

// --- the package scripts ---

// When nftables was removed after the guard was turned on, postinstall disables the unit (as setup
// does) so it doesn't fail at every boot; a unit that is off, or masked, is left alone.
func TestPostinstallNftRemoved(t *testing.T) {
	isEnabled := "systemctl is-enabled " + loopbackGuardUnit
	for _, c := range []struct {
		name  string
		h     pkgHost
		args  []string
		calls []string
		out   string
	}{
		{"enabled, deb upgrade", pkgHost{noNft: true, isEnabled: "enabled"}, []string{"configure", "0.37.0"}, []string{isEnabled, guardDisableCmd}, pkgGuardNoNftMsg},
		{"enabled, rpm upgrade", pkgHost{noNft: true, isEnabled: "enabled"}, []string{"2"}, []string{isEnabled, guardDisableCmd}, pkgGuardNoNftMsg},
		{"enabled, disable fails", pkgHost{noNft: true, isEnabled: "enabled", disableRC: 1}, []string{"2"}, []string{isEnabled, guardDisableCmd}, pkgGuardNoNftMsg},
		{"disabled", pkgHost{noNft: true}, []string{"configure"}, []string{isEnabled}, pkgGuardNoNftMsg},
		{"masked", pkgHost{noNft: true, isEnabled: "masked", isEnabledR: 1}, []string{"2"}, []string{isEnabled}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, repl, logf := pkgScriptDir(t, c.h)
			calls, out := pkgRun(t, dir, logf, postinstallGuardBlock(t, repl)+"echo REACHED-END\n", c.args...)
			if !reflect.DeepEqual(calls, c.calls) || strings.TrimSpace(out) != c.out {
				t.Errorf("ran %q printed %q, want %q and %q", calls, out, c.calls, c.out)
			}
		})
	}
	t.Run("sourced and called under set -e, disable fails", func(t *testing.T) {
		dir, repl, logf := pkgScriptDir(t, pkgHost{noNft: true, isEnabled: "enabled", disableRC: 1})
		if err := os.WriteFile(filepath.Join(dir, "block.sh"), []byte(postinstallGuardBlock(t, repl)), 0o600); err != nil {
			t.Fatal(err)
		}
		calls, out := pkgRun(t, dir, logf, "set -e\n. '"+filepath.Join(dir, "block.sh")+"'\nmooring_loopback_guard_on\necho REACHED-END\n")
		if !reflect.DeepEqual(calls, []string{isEnabled, guardDisableCmd}) || strings.TrimSpace(out) != pkgGuardNoNftMsg {
			t.Errorf("ran %q printed %q", calls, out)
		}
	})
	t.Run("whole script", func(t *testing.T) {
		dir, repl, logf := pkgScriptDir(t, pkgHost{noNft: true, isEnabled: "enabled", disableRC: 1})
		raw, err := os.ReadFile("../../deploy/nfpm/postinstall.sh")
		if err != nil {
			t.Fatal(err)
		}
		s := strings.ReplaceAll(string(raw), "/etc/mooring/", dir+"/etc-mooring/")
		for from, to := range repl {
			s = strings.Replace(s, from, to, 1)
		}
		calls, out := pkgRun(t, dir, logf, s+"\necho REACHED-END\n", "2")
		if got := guardCalls(calls); !reflect.DeepEqual(got, []string{isEnabled, guardDisableCmd}) || !strings.Contains(out, pkgGuardNoNftMsg) {
			t.Errorf("ran %q printed:\n%s", got, out)
		}
	})
}

// preremoveRun runs deploy/nfpm/preremove.sh with arg on the stood-in host: systemd runs unless
// h.noSystemd, nft is there unless h.noNft, systemctl is there unless noSystemctl.
func preremoveRun(t *testing.T, h pkgHost, noSystemctl bool, arg string) []string {
	t.Helper()
	dir, repl, logf := pkgScriptDir(t, h)
	raw, err := os.ReadFile("../../deploy/nfpm/preremove.sh")
	if err != nil {
		t.Fatal(err)
	}
	const runLine = "MOORING_SYSTEMD_RUN=/run/systemd/system\n"
	s := string(raw)
	if !strings.Contains(s, runLine) {
		t.Fatalf("preremove.sh has no %q (the systemd gate the test points at its temp dir)", runLine)
	}
	s = strings.Replace(s, runLine, repl[runLine], 1)
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, "/run/systemd/system") {
			t.Fatalf("preremove.sh names /run/systemd/system outside MOORING_SYSTEMD_RUN: %q", line)
		}
	}
	if noSystemctl {
		if err := os.Remove(filepath.Join(dir, "bin", "systemctl")); err != nil {
			t.Fatal(err)
		}
	}
	calls, _ := pkgRun(t, dir, logf, s+"\necho REACHED-END\n", arg)
	return calls
}

// preremove deletes the guard's table only when systemd runs: inside a chroot that shares the host's
// network, `nft delete table` would delete the host's live table.
func TestPreremoveLoopbackGuardChroot(t *testing.T) {
	const drop = "nft delete table ip " + loopbackGuardTable
	stopAll := []string{"systemctl disable --now mooring", guardDisableCmd}
	for _, arg := range []string{"remove", "purge", "0"} {
		for _, c := range []struct {
			name        string
			h           pkgHost
			noSystemctl bool
			want        []string
		}{
			{"systemd runs", pkgHost{}, false, append(stopAll[:2:2], drop)},
			{"a chroot", pkgHost{noSystemd: true}, false, stopAll},
			{"systemd runs, systemctl fails", pkgHost{disableRC: 1}, false, append(stopAll[:2:2], drop)},
			{"systemd runs, no nft", pkgHost{noNft: true}, false, stopAll},
			{"systemd runs, no systemctl", pkgHost{}, true, []string{drop}},
			{"a chroot, no systemctl", pkgHost{noSystemd: true}, true, nil},
		} {
			t.Run(arg+": "+c.name, func(t *testing.T) {
				if got := preremoveRun(t, c.h, c.noSystemctl, arg); !reflect.DeepEqual(got, c.want) {
					t.Errorf("ran %q, want %q", got, c.want)
				}
			})
		}
	}
	for _, arg := range []string{"upgrade", "1", "failed-upgrade", "deconfigure"} {
		for _, h := range []pkgHost{{}, {noSystemd: true}} {
			if got := preremoveRun(t, h, false, arg); len(got) != 0 {
				t.Errorf("preremove %s (no systemd: %v) ran %q, want nothing", arg, h.noSystemd, got)
			}
		}
	}
}
