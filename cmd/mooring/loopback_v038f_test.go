package main

import (
	"strings"
	"testing"
)

// As root, a unit whose state systemctl can't read doesn't hide the rule: doctor reads it itself, ✓
// when it is loaded and a warning (never a fail) when it isn't.
func TestGuardUnreadRootReadsTheRule(t *testing.T) {
	var (
		unread = &guardUnit{unread: true}
		docker = map[string]string{"docker0": "1", "eth0": "0", "lo": "1"}
		quiet  = map[string]string{"docker0": "0", "eth0": "0", "lo": "1"}
	)
	const (
		notLoaded = "the state of mooring-loopback-guard.service couldn't be read: systemctl failed, and the rule isn't loaded"
		fix       = "sudo systemctl status mooring-loopback-guard shows why; then sudo mooring setup --yes"
	)
	for _, c := range []struct {
		name  string
		h     guardHost
		want  result // detail without the route_localnet part
		lists int
	}{
		{"loaded, docker0 on", guardHost{unit: unread, root: true, nft: true, listed: nftListed, localnet: docker},
			result{"loopback guard", "ok", guardLoadedText, ""}, 1},
		{"loaded, nothing exposed", guardHost{unit: unread, root: true, nft: true, listed: nftListed, localnet: quiet},
			result{"loopback guard", "ok", guardLoadedText, ""}, 1},
		{"not loaded, docker0 on", guardHost{unit: unread, root: true, nft: true, localnet: docker},
			result{"loopback guard", "warn", notLoaded, fix}, 1},
		{"not loaded, nothing exposed", guardHost{unit: unread, root: true, nft: true, localnet: quiet},
			result{"loopback guard", "warn", notLoaded, fix}, 1},
		{"nft missing", guardHost{unit: unread, root: true, localnet: docker},
			result{"loopback guard", "warn", notLoaded, guardNftFix}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			lists := stubGuardHost(t, c.h)
			want := c.want
			want.detail += "; " + localnetText(routeLocalnetOn())
			got := checkLoopbackGuard()
			if got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
			if *lists != c.lists {
				t.Errorf("nft list ran %d times, want %d", *lists, c.lists)
			}
			var rep report
			rep.add(got)
			if rep.hasFail() {
				t.Errorf("doctor would exit 1: %+v", got)
			}
		})
	}
}

// Without systemd, doctor's lines say systemd isn't running, as setup's do: systemctl may well be
// installed (WSL2, a container).
func TestGuardNoSystemdTextsNameSystemd(t *testing.T) {
	stubGuardHost(t, guardHost{nft: true, localnet: map[string]string{"docker0": "1", "lo": "1"}})
	warn := checkLoopbackGuard()
	stubGuardHost(t, guardHost{nft: true, localnet: map[string]string{"docker0": "0", "lo": "1"}})
	skip := checkLoopbackGuard()
	for _, r := range []result{warn, skip} {
		if !strings.Contains(r.detail, "systemd isn't running here") || strings.Contains(r.detail, "systemctl isn't available") {
			t.Errorf("%s line: %q", r.state, r.detail)
		}
	}
	if warn.state != "warn" || skip.state != "skip" {
		t.Errorf("states %q and %q, want warn and skip", warn.state, skip.state)
	}
}
