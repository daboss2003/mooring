package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The loopback guard is an nftables rule that drops IPv4 packets addressed to 127.0.0.0/8 that arrive
// on any interface but lo. With Docker's userland proxy off, Docker sets route_localnet=1 on its
// bridges, and a container running as root (or a build step) can then reach the host's 127.0.0.1
// services with hand-made packets. Without route_localnet the kernel drops those packets itself, so
// the rule changes nothing there. The packages ship the unit (deploy/systemd/mooring-loopback-guard.*)
// and turn it on at install and upgrade when nft is there (deploy/nfpm/postinstall.sh); setup enables
// and starts it too, doctor checks the rule is loaded. A unit the operator masked stays off.
const (
	loopbackGuardUnit  = "mooring-loopback-guard.service"
	loopbackGuardTable = "mooring_loopback_guard"
	loopbackGuardRules = "/usr/share/mooring/loopback-guard.nft"
	// nftBin is the nft the unit runs. /usr/sbin/nft on every distribution with nftables (where /usr/sbin
	// is merged into /usr/bin, through the link).
	nftBin = "/usr/sbin/nft"

	loopbackGuardStepDesc   = "load the loopback guard: drop packets for 127.0.0.0/8 that arrive on an interface other than lo (" + loopbackGuardUnit + ", at every boot)"
	loopbackGuardMaskedDesc = "load the loopback guard (" + loopbackGuardUnit + " is masked, so setup leaves it off)"
	nftablesStepDesc        = "install nftables (the loopback guard loads its rule with nft)"

	// guardMaskedWhy is what setup prints for a masked unit: the operator turned the guard off.
	guardMaskedWhy = "mooring-loopback-guard is masked (turned off by the operator); unmask it to turn it on"
	// guardFailHint follows every warning of the guard's setup steps; guardOffHint without apt, where
	// the guard is all setup does.
	guardOffHint  = "The loopback guard stays off (not enabled at boot). Its log: sudo journalctl -u mooring-loopback-guard; its state: sudo mooring doctor"
	guardFailHint = "The loopback guard stays off (not enabled at boot); the rest of setup goes on. Its log: sudo journalctl -u mooring-loopback-guard; its state: sudo mooring doctor"
)

// guardUnit is mooring-loopback-guard.service as systemd has it: LoadState ("not-found": not
// installed), ActiveState and UnitFileState. unread: systemd runs, but systemctl couldn't read the
// unit (the other fields are empty).
type guardUnit struct {
	load, active, file string
	unread             bool
}

func (u guardUnit) installed() bool { return u.load != "" && u.load != "not-found" }
func (u guardUnit) masked() bool {
	return u.load == "masked" || u.file == "masked" || u.file == "masked-runtime"
}
func (u guardUnit) enabled() bool { return u.file == "enabled" }

// on reports whether the unit starts at boot or runs now: what a failed setup step turns off.
func (u guardUnit) on() bool { return u.enabled() || u.active == "active" }

// systemdRunDir exists while systemd runs as init (sd_booted(3); postinstall.sh decides the same
// way). A var so tests can use a temp dir.
var systemdRunDir = "/run/systemd/system"

// guardUnitState reads the unit; ok=false when systemd isn't running. When it runs but systemctl
// fails (as a user other than root it needs D-Bus, which a minimal or LXC host may lack), the unit
// comes back unread. A var so tests can stand in for it.
var guardUnitState = func() (guardUnit, bool) {
	out, err := exec.Command("systemctl", "show", loopbackGuardUnit, "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState").Output() // #nosec G204 -- literal binary and argv, no shell (SEC-1)
	if err != nil {
		if fi, serr := os.Stat(systemdRunDir); serr == nil && fi.IsDir() {
			return guardUnit{unread: true}, true
		}
		return guardUnit{}, false
	}
	var u guardUnit
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "LoadState":
			u.load = v
		case "ActiveState":
			u.active = v
		case "UnitFileState":
			u.file = v
		}
	}
	return u, true
}

// nftListGuard prints the guard's table (`nft list table ip mooring_loopback_guard`); an error when
// it isn't loaded. Needs root. A var so tests can stand in for it.
var nftListGuard = func() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, nftBin, "list", "table", "ip", loopbackGuardTable).Output() // #nosec G204 -- literal binary and argv, no shell (SEC-1)
	return string(out), err
}

// guardJournalTimeout bounds guardRanThisBoot's journal read. A var so tests can shorten it.
var guardJournalTimeout = 10 * time.Second

// guardRanThisBoot reports whether the unit logged anything this boot (`journalctl -u
// mooring-loopback-guard -b -q -n 1`): systemd logs every start, reload and stop. Not the unit's own
// timestamps: systemd unloads an inactive unit nothing refers to (a disabled one) and forgets them.
// Reading the system journal needs root. A var so tests can stand in for it.
var guardRanThisBoot = func() bool {
	ctx, cancel := context.WithTimeout(context.Background(), guardJournalTimeout)
	defer cancel()
	// Intentional: the exit status is ignored. -q leaves out "-- No entries --", so any line on stdout is
	// an entry; no output (journalctl missing, failing or timing out first) means unknown, read as "no".
	out, _ := exec.CommandContext(ctx, "journalctl", "-u", "mooring-loopback-guard", "-b", "-q", "-n", "1", "--no-pager").Output() // #nosec G204 -- literal binary and argv, no shell (SEC-1)
	return strings.TrimSpace(string(out)) != ""
}

// guardRawUnitPath is where a raw-binary install puts the unit: on systemd's unit search path but not
// in /etc/systemd/system, so `systemctl mask` can put its link there (it refuses over a unit file).
const guardRawUnitPath = "/usr/local/lib/systemd/system/" + loopbackGuardUnit

// euid is the effective uid doctor and setup run with. A var so tests can stand in for root.
var euid = os.Geteuid

// nftInstalled reports whether the nft the unit runs is there. A var so tests can stand in for it.
var nftInstalled = func() bool {
	_, err := os.Stat(nftBin)
	return err == nil
}

// procIPv4Conf holds one directory per interface with its route_localnet. A var so tests can use a
// temp dir.
var procIPv4Conf = "/proc/sys/net/ipv4/conf"

var (
	guardHookRe = regexp.MustCompile(`^type filter hook prerouting priority (-301|raw - 1); policy accept;$`)
	guardRuleRe = regexp.MustCompile(`^iifname != "lo" ip daddr 127\.0\.0\.0/8 (counter packets [0-9]+ bytes [0-9]+ )?drop$`)
)

// guardRuleLoaded reports whether out, `nft list table ip mooring_loopback_guard`, holds the guard:
// a chain on the prerouting hook, before the raw table, whose first rule drops packets for
// 127.0.0.0/8 from interfaces other than lo. nft prints priority -301 as "raw - 1", and a base
// chain's hook line first in the chain. The rule in a chain without the hook, or after another rule
// (an accept or a jump can end the chain first), doesn't count.
func guardRuleLoaded(out string) bool {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			lines = append(lines, line)
		}
	}
	table := false
	for i, line := range lines {
		switch {
		case line == "table ip "+loopbackGuardTable+" {":
			table = true
		case table && strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, " {") && i+2 < len(lines):
			if guardHookRe.MatchString(lines[i+1]) && guardRuleRe.MatchString(lines[i+2]) {
				return true
			}
		}
	}
	return false
}

// routeLocalnetOn lists the interfaces (lo left out) with route_localnet=1 in procIPv4Conf, sorted.
// "all" set means every interface; "default" is what new interfaces get.
func routeLocalnetOn() []string {
	entries, err := os.ReadDir(procIPv4Conf)
	if err != nil {
		return nil
	}
	var on []string
	for _, e := range entries {
		if e.Name() == "lo" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procIPv4Conf, e.Name(), "route_localnet")) // #nosec G304 -- a file under /proc/sys/net/ipv4/conf, named by the kernel
		if err == nil && strings.TrimSpace(string(b)) == "1" {
			on = append(on, e.Name())
		}
	}
	sort.Strings(on)
	return on
}

// localnetText is the part of doctor's line about route_localnet.
func localnetText(on []string) string {
	if len(on) == 0 {
		return "no interface has route_localnet=1 now"
	}
	return "route_localnet=1 on " + strings.Join(on, ", ") + " (Docker's userland proxy is off): without the rule, a container can reach services on the host's 127.0.0.1"
}

const (
	guardSetupFix   = "sudo mooring setup --yes"
	guardRestartFix = "sudo systemctl restart mooring-loopback-guard   (or: sudo mooring setup --yes)"
	guardNftFix     = "install nftables (on Debian and Ubuntu sudo mooring setup --yes does), then sudo mooring setup --yes"
	guardPackageFix = "install the mooring package again (it ships the unit), then sudo mooring setup --yes; for the raw binary install deploy/systemd/mooring-loopback-guard.service from the release as " +
		guardRawUnitPath + " and deploy/systemd/mooring-loopback-guard.nft as " + loopbackGuardRules + " (see docs/installation.md)"
	guardJournalFix = "sudo journalctl -u mooring-loopback-guard shows why; then sudo mooring setup --yes"

	guardStoppedWhy = loopbackGuardUnit + " stopped this boot and is disabled (setup and the package stop it when it can't load its rule; or it was disabled by hand), so the rule isn't loaded"
	// guardNoSystemdWhy and guardNoSystemdFix are doctor's line without systemctl while an interface has
	// route_localnet on. The packages and the raw-binary install both put the rules file at
	// loopbackGuardRules.
	guardNoSystemdWhy = "systemd isn't running here, so " + loopbackGuardUnit + " can't load the rule (the guard needs systemd)"
	guardNoSystemdFix = "load the rule by hand, and again at every boot: sudo nft -f " + loopbackGuardRules +
		" (deploy/systemd/mooring-loopback-guard.nft in the release; it drops packets for 127.0.0.0/8 that arrive on an interface other than lo); then sudo mooring doctor shows it loaded"
	// guardNoSystemdNftFix is guardNoSystemdFix where nft isn't installed.
	guardNoSystemdNftFix = "install the nftables package, then " + guardNoSystemdFix
	// guardUnreadWhy is doctor's skip when systemd runs but systemctl couldn't read the unit.
	guardUnreadWhy  = "the state of " + loopbackGuardUnit + " couldn't be read: systemctl failed"
	guardLoadedText = "loaded: packets for 127.0.0.0/8 that arrive on an interface other than lo are dropped"
	// guardNothingExposed ends a "rule isn't loaded" line, in place of localnetText, while no interface
	// has route_localnet on.
	guardNothingExposed = "no interface has route_localnet=1, so nothing is exposed now"
)

// checkLoopbackGuard is doctor's line for the loopback guard: loaded, or why not (masked by the
// operator, unit or nft not installed, unit failed, not started or stopped after it ran, table
// removed), and which interfaces have route_localnet on. Reading the rule needs root; without root
// the line says what the unit's state shows.
func checkLoopbackGuard() result {
	u, ok := guardUnitState()
	on := routeLocalnetOn()
	if !ok {
		return guardWithoutSystemd(on)
	}
	r := guardCheck(u, on)
	if r.state == "fail" && len(on) == 0 {
		// Intentional: a warning, not a fail (doctor exits 1 on a fail), by the owner's decision. Without
		// route_localnet the kernel drops these packets itself, so a guard that isn't loaded exposes
		// nothing now: the raw binary without the unit, an LXC or OpenVZ container, a host without
		// nftables. Docker turns it on when it starts with its userland proxy off; the line fails from then.
		r.state = "warn"
		r.detail += "; " + guardNothingExposed
		return r
	}
	r.detail += "; " + localnetText(on)
	return r
}

// guardWithoutSystemd is checkLoopbackGuard's line when systemd isn't running (no systemdRunDir), so
// the unit can't load the rule: a skip while no interface has route_localnet on, a warning naming the
// rule to load by hand once one has.
func guardWithoutSystemd(on []string) result {
	const name = "loopback guard"
	if len(on) == 0 {
		return result{name, "skip", "systemd isn't running here, so the guard (" + loopbackGuardUnit + ") can't be checked", ""}
	}
	// Intentional: ok without systemd when root finds the rule loaded. guardNoSystemdFix has the operator
	// load it by hand at every boot, and doctor can't see their boot hook; a warning that stays after the
	// fix would never clear. A warning, not a fail, otherwise, by the owner's decision.
	if guardRuleLoadedNow() {
		return result{name, "ok", guardLoadedText + "; " + localnetText(on), ""}
	}
	fix := guardNoSystemdFix
	if !nftInstalled() {
		fix = guardNoSystemdNftFix
	}
	return result{name, "warn", guardNoSystemdWhy + "; " + localnetText(on), fix}
}

// guardCheck is checkLoopbackGuard's line before the route_localnet part: on lists the interfaces
// that have it on.
func guardCheck(u guardUnit, on []string) result {
	const name = "loopback guard"
	state := loopbackGuardUnit + " is " + u.active + " and " + orUnknown(u.file)
	switch {
	case u.unread:
		// Intentional: a skip without root, never a warning or a fail, by the owner's decision: the unit may
		// be running fine, and only root can read the rule. Root reads it (owner, 2026-12-23): ✓ when it is
		// loaded, a warning otherwise.
		if euid() != 0 {
			return result{name, "skip", guardUnreadWhy + " (without root it needs D-Bus)", "run: sudo mooring doctor"}
		}
		if guardRuleLoadedNow() {
			return result{name, "ok", guardLoadedText, ""}
		}
		fix := "sudo systemctl status mooring-loopback-guard shows why; then " + guardSetupFix
		if !nftInstalled() {
			fix = guardNftFix
		}
		return result{name, "warn", guardUnreadWhy + ", and the rule isn't loaded", fix}
	case u.masked():
		// A warning, not a fail: masking is how the operator turns the guard off.
		return result{name, "warn", loopbackGuardUnit + " is masked (turned off by the operator), so the rule isn't loaded at boot",
			"sudo systemctl unmask mooring-loopback-guard && sudo mooring setup --yes"}
	case !u.installed():
		return result{name, "fail", loopbackGuardUnit + " isn't installed, so the rule isn't loaded", guardPackageFix}
	case !nftInstalled():
		return result{name, "fail", nftBin + " isn't installed, so the unit can't load the rule", guardNftFix}
	case euid() != 0:
		switch {
		case u.active == "failed":
			return result{name, "fail", loopbackGuardUnit + " failed, so the rule isn't loaded", guardJournalFix}
		case u.active != "active":
			return result{name, "fail", state + ", so the rule isn't loaded", guardSetupFix}
		case !u.enabled():
			return result{name, "warn", state + ": the rule is gone after a reboot", guardSetupFix}
		case len(on) > 0:
			return result{name, "warn", state + "; reading the rule itself needs root", "run: sudo mooring doctor"}
		}
		return result{name, "skip", state + "; reading the rule itself needs root", "run: sudo mooring doctor"}
	}
	out, err := nftListGuard()
	loaded := err == nil && guardRuleLoaded(out)
	switch {
	case !loaded && u.active == "failed":
		return result{name, "fail", loopbackGuardUnit + " failed, so the rule isn't loaded", guardJournalFix}
	case !loaded && u.active == "inactive" && !u.enabled() && guardRanThisBoot():
		// What setup and postinstall leave after a reload or rule check failed: `disable --now` stops the
		// unit cleanly, so it isn't failed. Only as root, and only here, is the journal read.
		return result{name, "fail", guardStoppedWhy, guardJournalFix}
	case !loaded && u.active == "active":
		fix := guardSetupFix
		if u.enabled() {
			fix = guardRestartFix
		}
		return result{name, "fail", "the rule isn't loaded (table ip " + loopbackGuardTable + "), though " + loopbackGuardUnit +
			" is active: the table was removed or changed (starting nftables.service removes it)", fix}
	case !loaded:
		return result{name, "fail", state + ", so the rule isn't loaded", guardSetupFix}
	case u.active == "failed":
		return result{name, "warn", "the rule is loaded, but " + loopbackGuardUnit + " failed: it may be gone after a reboot", guardJournalFix}
	case !u.enabled():
		return result{name, "warn", "the rule is loaded, but " + loopbackGuardUnit + " isn't enabled: it is gone after a reboot", guardSetupFix}
	}
	return result{name, "ok", guardLoadedText, ""}
}

func orUnknown(s string) string {
	if s == "" {
		return "of unknown boot state"
	}
	return s
}

// guardLoadedForPlan reports whether the rule is loaded, as setup plans: root reads the rule, anyone
// else goes by the unit being active (the dry run).
func guardLoadedForPlan(u guardUnit) bool {
	if euid() != 0 {
		return u.active == "active"
	}
	return guardRuleLoadedNow()
}

// guardRuleLoadedNow reports whether root finds the rule loaded; false without root or nft.
func guardRuleLoadedNow() bool {
	if euid() != 0 || !nftInstalled() {
		return false
	}
	out, err := nftListGuard()
	return err == nil && guardRuleLoaded(out)
}

// loopbackGuardSteps plans the loopback guard: nothing when the unit is enabled and the rule loaded, or
// when systemd isn't running; a step that only says so when the operator masked the unit (doctor says
// how to put it back). aptHost: nftables can be installed with apt-get when nft is missing and the unit
// is installed (without it nft has nothing to load, and the guard step says how to install the unit);
// elsewhere the step says to install it. A unit systemctl couldn't read gets the guard step: the dry run
// shows what root runs, and applying it reads the unit again.
func loopbackGuardSteps(apply, aptHost bool) []step {
	steps, _ := guardPlan(apply, aptHost)
	return steps
}

// guardPlan is loopbackGuardSteps; noSystemd: nothing is planned because systemd isn't running.
func guardPlan(apply, aptHost bool) (_ []step, noSystemd bool) {
	u, ok := guardUnitState()
	switch {
	case !ok:
		return nil, true
	case u.masked():
		return []step{{loopbackGuardMaskedDesc, func() error { return stepSkipped{guardMaskedWhy} }}}, false
	case u.enabled() && guardLoadedForPlan(u):
		return nil, false
	}
	var steps []step
	if aptHost && u.installed() && !nftInstalled() {
		steps = append(steps, step{nftablesStepDesc, func() error {
			if err := aptGet(apply, "install", "-y", "nftables"); err != nil {
				return stepWarning{fmt.Errorf("apt-get install nftables: %w", err), guardFailHint}
			}
			return nil
		}})
	}
	return append(steps, step{loopbackGuardStepDesc, func() error { return loadLoopbackGuard(apply) }}), false
}

// loadLoopbackGuard enables the unit and loads its rule (a reload when it already runs, so a rule that
// was flushed comes back), then checks the rule is loaded. Running it again changes nothing: the unit's
// file replaces the table in one transaction.
//
// Intentional: every failure is a stepWarning, not an error. The guard is planned before the Docker log
// cap and before enabling and restarting mooring, and a host where it can't load (the raw binary without
// the unit, an LXC or OpenVZ VPS, a kernel without nf_tables) would otherwise never finish setup.
// A unit the step turned on, or found on, is disabled again so it doesn't fail at every boot; doctor
// says why the rule isn't loaded.
func loadLoopbackGuard(apply bool) error {
	var before guardUnit
	if apply {
		u, ok := guardUnitState()
		switch {
		case !ok:
			return guardFailed(apply, false, errors.New("systemd isn't running here, so "+loopbackGuardUnit+" can't load the rule"))
		case u.masked():
			return stepSkipped{guardMaskedWhy}
		case !u.unread && !u.installed():
			// Intentional: a unit systemctl couldn't read (u.unread) doesn't stop the step. systemctl enable
			// refuses a masked or missing unit itself, the rule is checked after, and an unread unit counts
			// as off, so a failure never turns off a unit this step didn't turn on.
			return guardFailed(apply, false, fmt.Errorf("%s isn't installed: %s", loopbackGuardUnit, guardPackageFix))
		case !nftInstalled():
			return guardFailed(apply, u.on(), fmt.Errorf("%s isn't installed: install the nftables package, then run sudo mooring setup --yes again", nftBin))
		}
		before = u
	}
	if err := run(apply, "systemctl", "enable", loopbackGuardUnit); err != nil {
		// A unit that was off stays off: there is nothing to undo.
		return guardFailed(apply, before.on(), fmt.Errorf("%s couldn't be enabled: %w", loopbackGuardUnit, err))
	}
	if err := run(apply, "systemctl", "reload-or-restart", loopbackGuardUnit); err != nil {
		return guardFailed(apply, true, fmt.Errorf("%s couldn't load its rule: %w", loopbackGuardUnit, err))
	}
	if !apply {
		return nil
	}
	if out, err := nftListGuard(); err != nil || !guardRuleLoaded(out) {
		return guardFailed(apply, true, errors.New("the rule isn't loaded after starting "+loopbackGuardUnit))
	}
	fmt.Printf("       loaded: table ip %s\n", loopbackGuardTable)
	return nil
}

// guardFailed is the guard step's failure: a stepWarning naming err, after `systemctl disable --now` of
// the unit when turnOff.
func guardFailed(apply, turnOff bool, err error) error {
	if turnOff {
		// Intentional: its own error is ignored: the warning names the failure that matters, and doctor
		// reports the unit's state either way.
		_ = run(apply, "systemctl", "disable", "--now", loopbackGuardUnit)
	}
	return stepWarning{err, guardFailHint}
}

// setupWithoutApt is setup on a host without apt-get: only the loopback guard.
func setupWithoutApt(yes bool) error {
	if yes && euid() != 0 {
		return fmt.Errorf("applying changes needs root — run: sudo mooring setup --yes")
	}
	steps, noSystemd := guardPlan(yes, false)
	switch {
	case noSystemd:
		fmt.Println("\nThe loopback guard needs systemd, which isn't running here, so setup can't load it. " +
			"sudo mooring doctor says whether this host needs the rule and how to load it by hand.")
		return nil
	case len(steps) == 0:
		fmt.Println("\nThe loopback guard is in place — nothing to do.")
		return nil
	}
	fmt.Printf("\nPlan — %d step(s):\n", len(steps))
	for i, s := range steps {
		fmt.Printf("  %d. %s\n", i+1, s.desc)
	}
	if !yes {
		fmt.Println("\nThis was a DRY RUN — nothing changed. Re-run as `sudo mooring setup --yes` to apply.")
		return nil
	}
	fmt.Println("\nApplying:")
	// Intentional: the guard's failures are stepWarnings (setup with apt goes on past them), but here the
	// guard is all setup does, so a warning makes the command fail.
	var failed error
	for i := range steps {
		do := steps[i].do
		steps[i].do = func() error {
			err := do()
			var warn stepWarning
			if errors.As(err, &warn) {
				failed = warn.err
				return stepWarning{warn.err, guardOffHint}
			}
			return err
		}
	}
	if _, err := applySteps(os.Stdout, steps); err != nil {
		return err
	}
	if failed != nil {
		return fmt.Errorf("the loopback guard isn't loaded: %w", failed)
	}
	fmt.Println("\nDone.")
	return nil
}
