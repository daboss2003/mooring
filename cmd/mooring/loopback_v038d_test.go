package main

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Without systemd nothing loads the guard's rule at boot. While an interface has route_localnet on
// that is a warning naming the rule to load by hand; as root, a rule loaded by hand counts. With no
// interface exposed the line stays a skip.
func TestCheckLoopbackGuardWithoutSystemd(t *testing.T) {
	var (
		quiet  = map[string]string{"docker0": "0", "eth0": "0", "lo": "1", "all": "0", "default": "0"}
		docker = map[string]string{"docker0": "1", "br-1a2b": "1", "eth0": "0", "lo": "1"}
		all    = map[string]string{"all": "1", "eth0": "0"}
		gone   = errors.New("exit status 1")
	)
	const (
		skipText = "systemd isn't running here, so the guard (mooring-loopback-guard.service) can't be checked"
		why      = "systemd isn't running here, so mooring-loopback-guard.service can't load the rule (the guard needs systemd)"
		fix      = "load the rule by hand, and again at every boot: sudo nft -f /usr/share/mooring/loopback-guard.nft " +
			"(deploy/systemd/mooring-loopback-guard.nft in the release; it drops packets for 127.0.0.0/8 that arrive on an interface other than lo); " +
			"then sudo mooring doctor shows it loaded"
		loaded = "loaded: packets for 127.0.0.0/8 that arrive on an interface other than lo are dropped"
	)
	for _, c := range []struct {
		name  string
		h     guardHost
		want  result // detail without the route_localnet part when on is set
		on    bool   // the detail ends with "; " + localnetText
		lists int
	}{
		{"nothing exposed, root, rule loaded", guardHost{root: true, nft: true, listed: nftListed, localnet: quiet}, result{"loopback guard", "skip", skipText, ""}, false, 0},
		{"nothing exposed, root, no rule", guardHost{root: true, nft: true, listErr: gone, localnet: quiet}, result{"loopback guard", "skip", skipText, ""}, false, 0},
		{"nothing exposed, not root", guardHost{nft: true, localnet: quiet}, result{"loopback guard", "skip", skipText, ""}, false, 0},
		{"no /proc entries", guardHost{root: true, nft: true}, result{"loopback guard", "skip", skipText, ""}, false, 0},
		{"docker0 on, root, no rule", guardHost{root: true, nft: true, listErr: gone, localnet: docker}, result{"loopback guard", "warn", why, fix}, true, 1},
		{"docker0 on, root, another rule", guardHost{root: true, nft: true, listed: strings.Replace(nftListed, "drop", "accept", 1), localnet: docker},
			result{"loopback guard", "warn", why, fix}, true, 1},
		{"docker0 on, root, nft missing", guardHost{root: true, localnet: docker}, result{"loopback guard", "warn", why, "install the nftables package, then " + fix}, true, 0},
		{"docker0 on, not root", guardHost{nft: true, listed: nftListed, localnet: docker}, result{"loopback guard", "warn", why, fix}, true, 0},
		{"all on, root, no rule", guardHost{root: true, nft: true, listErr: gone, localnet: all}, result{"loopback guard", "warn", why, fix}, true, 1},
		{"docker0 on, root, rule loaded by hand", guardHost{root: true, nft: true, listed: nftListed, localnet: docker}, result{"loopback guard", "ok", loaded, ""}, true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			lists := stubGuardHost(t, c.h)
			want := c.want
			if c.on {
				want.detail += "; " + localnetText(routeLocalnetOn())
			}
			if got := checkLoopbackGuard(); got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
			if *lists != c.lists {
				t.Errorf("nft list ran %d times, want %d (only as root, with nft, with route_localnet on)", *lists, c.lists)
			}
		})
	}

	// The warning doesn't make doctor exit 1.
	stubGuardHost(t, guardHost{root: true, nft: true, listErr: gone, localnet: docker})
	var rep report
	rep.add(checkLoopbackGuard())
	if rep.hasFail() || rep.results[0].state != "warn" {
		t.Errorf("want a warning that doesn't fail doctor: %+v", rep.results)
	}

	// The file the fix names is the one the packages install (and the raw-binary install copies to
	// the same place), and the release archive carries it under the name the fix gives.
	if !strings.Contains(fix, "sudo nft -f "+loopbackGuardRules+" ") {
		t.Errorf("the fix doesn't load %s", loopbackGuardRules)
	}
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var gr struct {
		Archives []struct {
			Files []string `yaml:"files"`
		} `yaml:"archives"`
	}
	if err := yaml.Unmarshal(b, &gr); err != nil {
		t.Fatal(err)
	}
	if len(gr.Archives) != 1 || !slices.Contains(gr.Archives[0].Files, "deploy/systemd/mooring-loopback-guard.nft") {
		t.Errorf("the release archive doesn't carry deploy/systemd/mooring-loopback-guard.nft: %+v", gr.Archives)
	}
}

// The "stopped this boot" line doesn't say who stopped the unit: setup and the package do when the
// rule can't load, and so does an operator's `systemctl disable --now`.
func TestGuardStoppedTextNeutral(t *testing.T) {
	const want = "mooring-loopback-guard.service stopped this boot and is disabled (setup and the package stop it when it can't load its rule; " +
		"or it was disabled by hand), so the rule isn't loaded"
	stubGuardHost(t, guardHost{unit: guardDisabled, ran: true, root: true, nft: true, listErr: os.ErrNotExist,
		localnet: map[string]string{"docker0": "1"}})
	got := checkLoopbackGuard()
	if wantR := (result{"loopback guard", "fail", want + "; " + localnetText([]string{"docker0"}), guardJournalFix}); got != wantR {
		t.Errorf("got  %+v\nwant %+v", got, wantR)
	}
}

// Setup installs nftables only for a guard unit that is installed: without the unit nft has nothing to
// load, and the guard step's warning says how to install the unit.
func TestGuardNftablesStepNeedsUnit(t *testing.T) {
	both, guardOnly := []string{nftablesStepDesc, loopbackGuardStepDesc}, []string{loopbackGuardStepDesc}
	for _, c := range []struct {
		name string
		h    guardHost
		apt  bool
		want []string
	}{
		{"unit missing, nft missing, root", guardHost{unit: guardMissing, root: true}, true, guardOnly},
		{"unit missing, nft missing, not root (dry run)", guardHost{unit: guardMissing}, true, guardOnly},
		{"unit of unknown load state, nft missing", guardHost{unit: &guardUnit{}, root: true}, true, guardOnly},
		{"unit missing, nft missing, no apt", guardHost{unit: guardMissing, root: true}, false, guardOnly},
		{"unit present, nft missing", guardHost{unit: guardDisabled, root: true}, true, both},
		{"unit enabled, nft missing", guardHost{unit: guardOn, root: true}, true, both},
		{"unit present, nft missing, not root (dry run)", guardHost{unit: guardDisabled}, true, both},
	} {
		t.Run("plan: "+c.name, func(t *testing.T) {
			stubGuardHost(t, c.h)
			for _, apply := range []bool{false, true} {
				if got := guardSteps(loopbackGuardSteps(apply, c.apt)); !reflect.DeepEqual(got, c.want) {
					t.Errorf("apply=%v: planned %q, want %q", apply, got, c.want)
				}
			}
		})
	}

	const aptNft = aptEnvPrefix + "apt-get install -y nftables"
	t.Run("applied, unit missing: no apt-get, the warning says how to install the unit", func(t *testing.T) {
		calls, out, err := applySetupPlan(t, guardHost{unit: guardMissing, root: true}, nil)
		if err != nil {
			t.Fatalf("setup stopped: %v\n%s", err, out)
		}
		if slices.Contains(calls, aptNft) {
			t.Errorf("installed nftables for a guard whose unit isn't installed: ran %q", calls)
		}
		if g := guardCalls(calls); len(g) != 0 {
			t.Errorf("guard commands %q, want none", g)
		}
		if want := "WARNING: " + loopbackGuardUnit + " isn't installed: " + guardPackageFix + "\n"; !strings.Contains(out, want) {
			t.Errorf("no warning %q:\n%s", want, out)
		}
		if !strings.Contains(out, "       "+guardFailHint+"\n") || !slices.Contains(calls, "systemctl enable mooring") {
			t.Errorf("setup didn't go on past the warning: ran %q\n%s", calls, out)
		}
	})
	t.Run("applied, unit present: nftables installed first", func(t *testing.T) {
		calls, out, err := applySetupPlan(t, guardHost{unit: guardDisabled, root: true}, nil)
		if err != nil {
			t.Fatalf("setup stopped: %v\n%s", err, out)
		}
		// nft is still missing after the stood-in apt-get, so the guard step then warns without enabling.
		if !slices.Contains(calls, aptNft) || !strings.Contains(out, "WARNING: "+nftBin+" isn't installed") {
			t.Errorf("want %q, then the guard's nft warning: ran %q\n%s", aptNft, calls, out)
		}
	})
}
