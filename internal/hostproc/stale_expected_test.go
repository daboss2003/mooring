package hostproc

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// expectedHold is a check error that holds the restart back as expected (StaleExpected).
type expectedHold struct{ expected bool }

func (e expectedHold) Error() string       { return "held until Mooring restarts" }
func (e expectedHold) StaleAdvice() string { return "restart Mooring" }
func (e expectedHold) StaleExpected() bool { return e.expected }

// A check that holds the restart back as expected keeps the old process, logs one line per pid and
// raises no edge_child_stale; one that is not expected alerts as before.
func TestWatcherExpectedHoldIsNotAlerted(t *testing.T) {
	c := &fakeChild{pid: 100, stale: map[int][]string{100: {"/var/lib/mooring/bin/caddy"}}, validateErr: expectedHold{true}}
	r := newRig(map[string]*fakeChild{"caddy": c})
	t0 := r.now
	for i := 0; i < 5; i++ {
		r.at(t0, time.Duration(i)*time.Minute)
	}
	if c.restarts != 0 || len(r.out.kinds()) != 0 {
		t.Fatalf("restarts=%d alerts=%v; want the old process kept and no alert", c.restarts, r.out.kinds())
	}
	if n := strings.Count(r.log.String(), "not restarting it yet"); n != 1 || strings.Contains(r.log.String(), "level=WARN") {
		t.Errorf("want one info line for the pid, got %d:\n%s", n, r.log.String())
	}
	c.validateErr = expectedHold{false}
	r.at(t0, 6*time.Minute)
	if k := r.out.kinds(); len(k) != 1 || k[0] != KindStale {
		t.Errorf("alerts = %v; a hold that is not expected alerts", k)
	}
	c.validateErr = errors.Join(errors.New("wrapped"), expectedHold{true})
	c.pid = 101
	c.stale[101] = c.stale[100]
	r.at(t0, 7*time.Minute)
	r.at(t0, 10*time.Minute)
	if k := r.out.kinds(); len(k) != 1 {
		t.Errorf("alerts = %v; a wrapped expected hold is not alerted either", k)
	}
}
