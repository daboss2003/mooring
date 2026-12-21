package web

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// withMountTimes sets, for one test, how long finishMountStops waits for the docker slot and how long each of
// its docker calls may take.
func withMountTimes(t *testing.T, wait, call time.Duration) {
	t.Helper()
	ow, oc := mountSlotWait, mountCallTimeout
	mountSlotWait, mountCallTimeout = wait, call
	t.Cleanup(func() { mountSlotWait, mountCallTimeout = ow, oc })
}

// holdSlotFor takes the server's docker slot now and gives it up after d, as another app's long self-heal or
// an operator's action would.
func holdSlotFor(t *testing.T, m *mountDeploy, d time.Duration) {
	t.Helper()
	sem := m.e.srv.runner.Semaphore()
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		time.Sleep(d)
		sem.Release()
		close(done)
	}()
	t.Cleanup(func() { <-done })
}

// mountSlotCase is one way a deploy's end uses the docker slot for what its stop step stopped: setup puts the
// app's containers in place and returns the stop record; done is the line once the slot was had, busy the line
// when the slot stayed busy past mountSlotWait (%s: the wait).
type mountSlotCase struct {
	name       string
	setup      func(m *mountDeploy) *mountStops
	done, busy string
}

func slotWeb(state, restart string, mounts ...fakeMount) *fakeCtr {
	return &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: state, Restart: restart, Mounts: mounts}
}

var slotUser = mountUser{id: webID, name: "shop-web-1"}

var mountSlotCases = []mountSlotCase{
	{"start again", func(m *mountDeploy) *mountStops {
		m.engine.ctrs = []*fakeCtr{slotWeb("exited", "", m.bind("data", true))}
		return &mountStops{slug: "shop", stopped: []mountUser{slotUser}}
	},
		"started shop-web-1 again: the deploy ended before it started the new release",
		"shop-web-1 stays stopped: it was not started again (not checked against this app's other containers: the docker slot stayed busy for %s: another docker action held it all that time)"},
	{"remove what may not start again", func(m *mountDeploy) *mountStops {
		writer := &fakeCtr{ID: otherID, Name: "shop-x-1", Project: "shop", Service: "x", State: "running", Mounts: []fakeMount{m.bind("data", true)}}
		m.engine.ctrs = []*fakeCtr{slotWeb("exited", "always", m.bind("data/sub", false)), writer}
		return &mountStops{slug: "shop", dormant: []mountUser{slotUser}}
	},
		"removed shop-web-1 rather than leave it stopped: container shop-x-1 of this app can write data, which contains data/sub that it mounts; the deploy ended before it started the new release",
		"shop-web-1 was left as it was (stopped): the deploy ended before it started the new release (not checked against this app's other containers: the docker slot stayed busy for %s: another docker action held it all that time)"},
	{"remove once the new release started", func(m *mountDeploy) *mountStops {
		m.engine.ctrs = []*fakeCtr{slotWeb("exited", "always", m.bind("data", true))}
		return &mountStops{slug: "shop", stopped: []mountUser{slotUser}, started: true}
	},
		"removed shop-web-1: it was stopped before writing the new release, and the deploy had started the new release when it failed",
		"shop-web-1 was not removed and stays stopped: the docker slot stayed busy for %s: another docker action held it all that time"},
}

// The re-audit's finding (round 7, L1): another app's self-heal or an operator's action can hold the docker slot
// for minutes. A deploy's end waits for the slot on a bound of its own, much longer than one of its docker calls
// may take (mountCallTimeout), so a container the deploy stopped is still started again or removed, not left
// unchecked next to a conflicting one, while the slot stays busy for longer than one call's timeout.
func TestFinishMountStopsWaitsForTheSlotLongerThanOneCall(t *testing.T) {
	for _, tc := range mountSlotCases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMountDeploy(t)
			ms := tc.setup(m)
			withMountTimes(t, 30*time.Second, 1500*time.Millisecond)
			holdSlotFor(t, m, 2*time.Second)
			var lines []string
			m.e.srv.finishMountStops(ms, true, func(l string) { lines = append(lines, l) })
			if got := strings.Join(lines, "\n"); got != tc.done {
				t.Fatalf("lines:\n%s\nwant:\n%s", got, tc.done)
			}
		})
	}
}

// When the slot stays busy past even that bound, the deploy log says of each container that it was left
// unchecked, and why, and Mooring's log says so with the app and the containers; nothing is started or
// removed.
func TestFinishMountStopsSaysWhenTheSlotStaysBusy(t *testing.T) {
	for _, tc := range mountSlotCases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMountDeploy(t)
			ms := tc.setup(m)
			var logs bytes.Buffer
			m.e.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
			withMountTimes(t, 300*time.Millisecond, time.Minute)
			holdSlotFor(t, m, 1200*time.Millisecond)
			var lines []string
			m.e.srv.finishMountStops(ms, true, func(l string) { lines = append(lines, l) })
			want := strings.ReplaceAll(tc.busy, "%s", "300ms")
			if got := strings.Join(lines, "\n"); got != want {
				t.Fatalf("lines:\n%s\nwant:\n%s", got, want)
			}
			if calls := m.docker.calls(); len(calls) != 0 {
				t.Fatalf("nothing may be started or removed: %q", calls)
			}
			l := logs.String()
			if !strings.Contains(l, "level=WARN") || !strings.Contains(l, "the docker slot stayed busy") || !strings.Contains(l, "app=shop") || !strings.Contains(l, "shop-web-1") {
				t.Fatalf("Mooring's log must say it, with the app and the container:\n%s", l)
			}
		})
	}
}
