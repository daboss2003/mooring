package monitor

import (
	"testing"

	"github.com/daboss2003/mooring/internal/docker"
)

// Each copy carries compose's container number from its list entry; 0 without a usable label.
func TestPollCarriesTheComposeNumber(t *testing.T) {
	withNumber := func(id, n string) docker.Container {
		c := running(id)
		if n != "" {
			c.Labels[docker.LabelNumber] = n
		}
		return c
	}
	e := &scriptedEngine{list: []docker.Container{withNumber("c1", "3"), withNumber("c2", ""), withNumber("c3", "x"), withNumber("c4", "-2")}}
	m := newScriptedMonitor(t, e)
	snap, _ := e.poll(m)
	for id, want := range map[string]int{"c1": 3, "c2": 0, "c3": 0, "c4": 0} {
		if got := statusOf(t, snap, id).Number; got != want {
			t.Errorf("%s: number %d, want %d", id, got, want)
		}
	}
}
