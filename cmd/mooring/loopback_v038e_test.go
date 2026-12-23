package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fakeSystemctl puts a systemctl that prints lines and exits with rc on PATH (the only command
// there; none when lines is nil and rc < 0), and points systemdRunDir at a dir that exists when
// running.
func fakeSystemctl(t *testing.T, lines []string, rc int, running bool) {
	t.Helper()
	bin := t.TempDir()
	if rc >= 0 {
		body := "#!/bin/sh\n"
		for _, l := range lines {
			body += "echo '" + l + "'\n"
		}
		if rc != 0 {
			body += "echo 'Failed to connect to bus: No such file or directory' >&2\n"
		}
		body += "exit " + strconv.Itoa(rc) + "\n"
		if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	run := filepath.Join(t.TempDir(), "run-systemd")
	if running {
		if err := os.Mkdir(run, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	orig := systemdRunDir
	systemdRunDir = run
	t.Cleanup(func() { systemdRunDir = orig })
}

// systemctl failing means "no systemd" only when systemd isn't running (no /run/systemd/system, as
// postinstall.sh decides); while it runs (a user other than root without D-Bus), the unit's state
// is unread.
func TestGuardUnitStateNoDBus(t *testing.T) {
	state := []string{"LoadState=loaded", "ActiveState=active", "UnitFileState=enabled"}
	for _, c := range []struct {
		name    string
		lines   []string
		rc      int
		running bool
		want    guardUnit
		ok      bool
	}{
		{"systemctl answers", state, 0, true, guardUnit{load: "loaded", active: "active", file: "enabled"}, true},
		{"systemctl fails, systemd runs (no D-Bus)", nil, 1, true, guardUnit{unread: true}, true},
		{"systemctl missing, systemd runs", nil, -1, true, guardUnit{unread: true}, true},
		{"systemctl fails, no systemd (a container)", nil, 1, false, guardUnit{}, false},
		{"systemctl missing, no systemd", nil, -1, false, guardUnit{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeSystemctl(t, c.lines, c.rc, c.running)
			u, ok := guardUnitState()
			if u != c.want || ok != c.ok {
				t.Errorf("guardUnitState() = %+v, %v; want %+v, %v", u, ok, c.want, c.ok)
			}
		})
	}
}

// Doctor on a host where systemd runs but the unit's state can't be read: a skip saying so, never a
// warning or a fail, and never the "no systemd" line.
func TestCheckLoopbackGuardStateUnread(t *testing.T) {
	real := guardUnitState
	var (
		docker = map[string]string{"docker0": "1", "eth0": "0", "lo": "1"}
		quiet  = map[string]string{"docker0": "0", "eth0": "0", "lo": "1"}
	)
	const (
		unreadUser = "the state of mooring-loopback-guard.service couldn't be read: systemctl failed (without root it needs D-Bus)"
		userFix    = "run: sudo mooring doctor"
	)
	for _, c := range []struct {
		name    string
		h       guardHost
		running bool
		want    result // detail without the route_localnet part
	}{
		{"not root, docker0 on", guardHost{nft: true, localnet: docker}, true, result{"loopback guard", "skip", unreadUser, userFix}},
		{"not root, nothing exposed", guardHost{nft: true, localnet: quiet}, true, result{"loopback guard", "skip", unreadUser, userFix}},
		{"not root, nft missing", guardHost{localnet: docker}, true, result{"loopback guard", "skip", unreadUser, userFix}},
		{"no systemd, docker0 on: the warning stays", guardHost{nft: true, localnet: docker}, false, result{"loopback guard", "warn", guardNoSystemdWhy, guardNoSystemdFix}},
	} {
		t.Run(c.name, func(t *testing.T) {
			lists := stubGuardHost(t, c.h)
			guardUnitState = real
			fakeSystemctl(t, nil, 1, c.running)
			want := c.want
			want.detail += "; " + localnetText(routeLocalnetOn())
			got := checkLoopbackGuard()
			if got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
			if *lists != 0 {
				t.Errorf("nft list ran %d times, want none", *lists)
			}
			var rep report
			rep.add(got)
			if rep.hasFail() {
				t.Errorf("doctor would exit 1: %+v", got)
			}
		})
	}
}

// Setup where systemd runs but the unit's state can't be read: the guard step is planned (the dry
// run shows what root runs); applied, it goes ahead without the state (systemctl enable refuses a
// masked or missing unit itself, and the rule is checked after), never turns off a unit it didn't
// turn on, and installs no nftables (whether the unit is installed isn't known).
func TestGuardSetupStateUnread(t *testing.T) {
	unread := &guardUnit{unread: true}
	for _, h := range []guardHost{
		{unit: unread, nft: true}, {unit: unread}, {unit: unread, root: true, nft: true}, {unit: unread, root: true},
	} {
		stubGuardHost(t, h)
		for _, apply := range []bool{false, true} {
			for _, apt := range []bool{false, true} {
				if got := guardSteps(loopbackGuardSteps(apply, apt)); !reflect.DeepEqual(got, []string{loopbackGuardStepDesc}) {
					t.Errorf("root=%v nft=%v apply=%v apt=%v: planned %q, want only the guard step", h.root, h.nft, apply, apt, got)
				}
			}
		}
	}

	t.Run("dry run without apt, not root", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: unread, nft: true})
		calls := stubRunCmd(t, nil)
		var err error
		out := captureStdout(t, func() { err = setupWithoutApt(false) })
		if err != nil || !strings.Contains(out, "1. "+loopbackGuardStepDesc) || !strings.Contains(out, "DRY RUN") ||
			strings.Contains(out, "nothing to do") || len(*calls) != 0 {
			t.Errorf("err=%v ran %q printed:\n%s", err, joined(*calls), out)
		}
	})
	t.Run("applied: loaded and checked", func(t *testing.T) {
		stubGuardHost(t, guardHost{unit: unread, root: true, nft: true, listErr: errors.New("exit status 1")})
		calls := stubRunCmd(t, func([]string) error {
			nftListGuard = func() (string, error) { return nftListed, nil } // the unit loaded it
			return nil
		})
		var err error
		out := captureStdout(t, func() { err = setupWithoutApt(true) })
		if err != nil || !reflect.DeepEqual(joined(*calls), []string{guardEnableCmd, guardReloadCmd}) || !strings.Contains(out, "loaded: table ip "+loopbackGuardTable) {
			t.Errorf("err=%v ran %q printed:\n%s", err, joined(*calls), out)
		}
	})
	t.Run("applied: enable refused, the unit left as it was", func(t *testing.T) {
		calls, out, err := applySetupPlan(t, guardHost{unit: unread, root: true, nft: true, listErr: errors.New("exit status 1")}, failOn(guardEnableCmd))
		if err != nil {
			t.Fatalf("setup stopped: %v\n%s", err, out)
		}
		if g := guardCalls(calls); !reflect.DeepEqual(g, []string{guardEnableCmd}) {
			t.Errorf("guard commands %q, want only %q", g, guardEnableCmd)
		}
		if !strings.Contains(out, "WARNING: "+loopbackGuardUnit+" couldn't be enabled") || !slices.Contains(calls, "systemctl enable mooring") {
			t.Errorf("ran %q printed:\n%s", calls, out)
		}
	})
	t.Run("applied: nft missing, no apt-get, nothing turned off", func(t *testing.T) {
		calls, out, err := applySetupPlan(t, guardHost{unit: unread, root: true}, nil)
		if err != nil {
			t.Fatalf("setup stopped: %v\n%s", err, out)
		}
		if slices.Contains(calls, aptEnvPrefix+"apt-get install -y nftables") || len(guardCalls(calls)) != 0 {
			t.Errorf("ran %q", calls)
		}
		if !strings.Contains(out, "WARNING: "+nftBin+" isn't installed") {
			t.Errorf("printed:\n%s", out)
		}
	})
}

// Setup without apt-get on a host without systemd doesn't say the guard is in place: it needs
// systemd, and doctor says whether the rule is needed and how to load it by hand.
func TestSetupWithoutAptNoSystemd(t *testing.T) {
	const (
		noSystemd = "\nThe loopback guard needs systemd, which isn't running here, so setup can't load it. " +
			"sudo mooring doctor says whether this host needs the rule and how to load it by hand.\n"
		inPlace = "\nThe loopback guard is in place — nothing to do.\n"
	)
	for _, c := range []struct {
		name  string
		h     guardHost
		yes   bool
		want  string
		other string
	}{
		{"no systemd, root", guardHost{root: true, nft: true}, true, noSystemd, inPlace},
		{"no systemd, dry run", guardHost{nft: true}, false, noSystemd, inPlace},
		{"no systemd, rule loaded by hand", guardHost{root: true, nft: true, listed: nftListed, localnet: map[string]string{"docker0": "1"}}, true, noSystemd, inPlace},
		{"in place", guardHost{unit: guardOn, root: true, nft: true, listed: nftListed}, true, inPlace, noSystemd},
		{"in place, dry run", guardHost{unit: guardOn, nft: true}, false, inPlace, noSystemd},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubGuardHost(t, c.h)
			calls := stubRunCmd(t, nil)
			var err error
			out := captureStdout(t, func() { err = setupWithoutApt(c.yes) })
			if err != nil || len(*calls) != 0 {
				t.Errorf("err=%v ran %q", err, joined(*calls))
			}
			if !strings.Contains(out, c.want) || strings.Contains(out, c.other) || strings.Contains(out, "systemctl isn't available") {
				t.Errorf("printed %q, want %q", out, c.want)
			}
		})
	}
}

// listedFromShipped is `nft list table` for the shipped rules file: nft prints priority -301 as
// "raw - 1", and a counter with its packets and bytes.
func listedFromShipped(t *testing.T) string {
	t.Helper()
	rules, err := os.ReadFile("../../deploy/systemd/mooring-loopback-guard.nft")
	if err != nil {
		t.Fatal(err)
	}
	head := "table ip " + loopbackGuardTable + " {"
	_, block, ok := strings.Cut(string(rules), "\n"+head+"\n")
	if !ok {
		t.Fatalf("no %q block in the rules file", head)
	}
	listed := head + "\n" + block
	for from, to := range map[string]string{"priority -301;": "priority raw - 1;", " counter drop": " counter packets 0 bytes 0 drop"} {
		if !strings.Contains(listed, from) {
			t.Fatalf("the rules file has no %q", from)
		}
		listed = strings.Replace(listed, from, to, 1)
	}
	return listed
}

// The guard counts as loaded only when a chain on the prerouting hook (before the raw table) starts
// with the drop rule: a drop rule in a chain without the hook, or after a rule that can end the chain
// first, drops nothing.
func TestGuardRuleLoadedStrict(t *testing.T) {
	shipped := listedFromShipped(t)
	norm := func(s string) []string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if l = strings.Join(strings.Fields(l), " "); l != "" {
				out = append(out, l)
			}
		}
		return out
	}
	if !reflect.DeepEqual(norm(shipped), norm(nftListed)) {
		t.Errorf("the fixture isn't what nft lists for the shipped file:\n%s\nvs\n%s", nftListed, shipped)
	}
	const (
		head = "table ip mooring_loopback_guard {\n"
		hook = "\t\ttype filter hook prerouting priority raw - 1; policy accept;\n"
		drop = "\t\tiifname != \"lo\" ip daddr 127.0.0.0/8 counter packets 0 bytes 0 drop\n"
	)
	for _, c := range []struct {
		name string
		out  string
		want bool
	}{
		{"the shipped file, as listed", shipped, true},
		{"the shipped file, priority as a number", strings.Replace(shipped, "raw - 1", "-301", 1), true},
		{"the fixture", nftListed, true},
		{"the hooked chain after another chain", head + "\tchain other {\n\t\tcounter packets 0 bytes 0 accept\n\t}\n\tchain prerouting {\n" + hook + drop + "\t}\n}\n", true},
		{"a rule after the drop", head + "\tchain prerouting {\n" + hook + drop + "\t\taccept\n\t}\n}\n", true},
		// The two tables the round-4 re-review found counted as loaded.
		{"the rule in a chain without the hook", head + "\tchain prerouting {\n" + hook + "\t}\n\tchain other {\n" + drop + "\t}\n}\n", false},
		{"accept before the drop", head + "\tchain prerouting {\n" + hook + "\t\taccept\n" + drop + "\t}\n}\n", false},
		{"a jump before the drop", head + "\tchain prerouting {\n" + hook + "\t\tjump other\n" + drop + "\t}\n\tchain other {\n\t\taccept\n\t}\n}\n", false},
		{"the drop above the hook line", head + "\tchain prerouting {\n" + drop + hook + "\t}\n}\n", false},
		{"two hooked chains, the drop in the one after conntrack", head + "\tchain prerouting {\n" + hook + "\t}\n\tchain late {\n" +
			"\t\ttype filter hook prerouting priority 0; policy accept;\n" + drop + "\t}\n}\n", false},
		{"the hooked chain empty", head + "\tchain prerouting {\n" + hook + "\t}\n}\n", false},
		{"no table line", "\tchain prerouting {\n" + hook + drop + "\t}\n", false},
	} {
		if got := guardRuleLoaded(c.out); got != c.want {
			t.Errorf("%s: guardRuleLoaded = %v, want %v\n%s", c.name, got, c.want, c.out)
		}
	}
}

// Without systemd and without nft, the fix says to install nftables before loading the rule by hand.
func TestGuardNoSystemdNftMissing(t *testing.T) {
	docker := map[string]string{"docker0": "1", "eth0": "0"}
	const (
		byHand = "load the rule by hand, and again at every boot: sudo nft -f /usr/share/mooring/loopback-guard.nft " +
			"(deploy/systemd/mooring-loopback-guard.nft in the release; it drops packets for 127.0.0.0/8 that arrive on an interface other than lo); " +
			"then sudo mooring doctor shows it loaded"
		installFirst = "install the nftables package, then " + byHand
	)
	for _, c := range []struct {
		name string
		h    guardHost
		fix  string
	}{
		{"root, nft missing", guardHost{root: true, localnet: docker}, installFirst},
		{"not root, nft missing", guardHost{localnet: docker}, installFirst},
		{"root, nft there, no rule", guardHost{root: true, nft: true, listErr: errors.New("exit status 1"), localnet: docker}, byHand},
		{"not root, nft there", guardHost{nft: true, localnet: docker}, byHand},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubGuardHost(t, c.h)
			want := result{"loopback guard", "warn", guardNoSystemdWhy + "; " + localnetText([]string{"docker0"}), c.fix}
			if got := checkLoopbackGuard(); got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// postinstallPath is the script TestPostinstallNoNftText runs (a var so a mutant can point it at a
// changed copy).
var postinstallPath = "../../deploy/nfpm/postinstall.sh"

// Without nft, postinstall says setup installs nftables only where setup can (apt-get is there);
// elsewhere it says to install the package first. Never fails the package.
func TestPostinstallNoNftText(t *testing.T) {
	const (
		aptMsg   = "mooring: nftables is not installed; run sudo mooring setup --yes to install it and turn on the loopback guard"
		noAptMsg = "mooring: nftables is not installed; install the nftables package, then run sudo mooring setup --yes to turn on the loopback guard"
	)
	raw, err := os.ReadFile(postinstallPath)
	if err != nil {
		t.Fatal(err)
	}
	isEnabled := "systemctl is-enabled " + loopbackGuardUnit
	// script is the whole postinstall (whole) or its guard block, pointed at dir.
	script := func(t *testing.T, dir string, repl map[string]string, whole bool) string {
		t.Helper()
		s := string(raw)
		if !whole {
			_, rest, ok := strings.Cut(s, "# loopback-guard: begin\n")
			block, _, ok2 := strings.Cut(rest, "# loopback-guard: end\n")
			if !ok || !ok2 {
				t.Fatal("postinstall.sh: loopback-guard markers not found")
			}
			s = "set -e\n" + block
		}
		s = strings.ReplaceAll(s, "/etc/mooring/", dir+"/etc-mooring/")
		for from, to := range repl {
			if !strings.Contains(s, from) {
				t.Fatalf("postinstall.sh: %q not found", from)
			}
			s = strings.Replace(s, from, to, 1)
		}
		return s + "\necho REACHED-END\n"
	}
	for _, c := range []struct {
		name  string
		h     pkgHost
		apt   bool
		whole bool
		args  []string
		calls []string
		out   string
	}{
		{"deb install, apt-get", pkgHost{noNft: true}, true, false, []string{"configure"}, []string{isEnabled}, aptMsg},
		{"deb upgrade, apt-get, unit enabled", pkgHost{noNft: true, isEnabled: "enabled"}, true, false, []string{"configure", "0.37.0"}, []string{isEnabled, guardDisableCmd}, aptMsg},
		{"rpm install, no apt-get", pkgHost{noNft: true}, false, false, []string{"1"}, []string{isEnabled}, noAptMsg},
		{"rpm upgrade, no apt-get, unit enabled", pkgHost{noNft: true, isEnabled: "enabled"}, false, false, []string{"2"}, []string{isEnabled, guardDisableCmd}, noAptMsg},
		{"rpm upgrade, no apt-get, disable fails", pkgHost{noNft: true, isEnabled: "enabled", disableRC: 1}, false, false, []string{"2"}, []string{isEnabled, guardDisableCmd}, noAptMsg},
		{"rpm upgrade, apt-get there", pkgHost{noNft: true}, true, false, []string{"2"}, []string{isEnabled}, aptMsg},
		{"nft there: no message", pkgHost{}, false, false, []string{"1"}, []string{isEnabled, guardEnableCmd, guardReloadCmd}, ""},
		{"whole script, rpm upgrade, no apt-get", pkgHost{noNft: true, isEnabled: "enabled", disableRC: 1}, false, true, []string{"2"}, []string{isEnabled, guardDisableCmd}, noAptMsg},
		{"whole script, deb upgrade, apt-get", pkgHost{noNft: true, isEnabled: "enabled"}, true, true, []string{"configure", "0.37.0"}, []string{isEnabled, guardDisableCmd}, aptMsg},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, repl, logf := pkgScriptDir(t, c.h)
			apt := filepath.Join(dir, "bin", "apt-get")
			if c.apt {
				if err := os.WriteFile(apt, []byte("#!/bin/sh\necho \"apt-get $*\" >> '"+logf+"'\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(apt); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			calls, out := pkgRun(t, dir, logf, script(t, dir, repl, c.whole), c.args...)
			for _, call := range calls {
				if strings.HasPrefix(call, "apt-get") {
					t.Errorf("ran %q: the package never installs packages", call)
				}
			}
			if c.whole {
				calls = guardCalls(calls)
				if !strings.Contains(out, c.out+"\n") || strings.Contains(out, map[bool]string{true: noAptMsg, false: aptMsg}[c.apt]) {
					t.Errorf("printed:\n%s\nwant %q", out, c.out)
				}
			} else if got := strings.TrimSpace(out); got != c.out {
				t.Errorf("printed %q, want %q", got, c.out)
			}
			if !reflect.DeepEqual(calls, c.calls) {
				t.Errorf("ran %q, want %q (never apt-get itself)", calls, c.calls)
			}
		})
	}
}
