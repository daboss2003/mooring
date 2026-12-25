package alertstore

import (
	"context"
	"sort"
	"testing"

	"github.com/daboss2003/mooring/internal/alert"
)

// DeleteApp removes the state and outbox rows of the app's own targets only: a '_' or '%' in its name is a literal
// character, not a LIKE wildcard, so a project that differs from it there keeps its rows. A rule's row under the
// bare name is kept: a rule's target is "<app>/<name>" or the host-level "host" (deleteapp_kinds_test.go).
func TestDeleteAppMatchesTheNameLiterally(t *testing.T) {
	for _, tc := range []struct {
		slug       string
		gone, kept []string
	}{
		{"my_app", []string{"my_app/web"}, []string{"my_app", "myxapp", "myxapp/web", "my-app/web"}},
		{"a%b", []string{"a%b/web"}, []string{"axyzb/web", "ab/web"}},
		{`a\b`, []string{`a\b/web`}, []string{"ab/web", `a\\b/web`}},
	} {
		s := newStore(t)
		ctx := context.Background()
		var states []alert.State
		var outbox []alert.Outbox
		for _, target := range append(append([]string{}, tc.gone...), tc.kept...) {
			states = append(states, alert.State{RuleID: 1, Target: target, Phase: alert.PhaseFiring, Since: 100, Level: "warning"})
			outbox = append(outbox, alert.Outbox{RuleID: 1, Target: target, Kind: "container_down", Level: "warning", Transition: "firing", Summary: "down"})
		}
		if err := s.SaveStates(ctx, states); err != nil {
			t.Fatal(err)
		}
		if err := s.EnqueueOutbox(ctx, outbox); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteApp(ctx, tc.slug); err != nil {
			t.Fatal(err)
		}
		loaded, err := s.LoadStates()
		if err != nil {
			t.Fatal(err)
		}
		var stateTargets []string
		for _, st := range loaded {
			stateTargets = append(stateTargets, st.Target)
		}
		pending, err := s.PendingOutbox(100)
		if err != nil {
			t.Fatal(err)
		}
		var outboxTargets []string
		for _, p := range pending {
			outboxTargets = append(outboxTargets, p.Target)
		}
		want := append([]string{}, tc.kept...)
		sort.Strings(want)
		sort.Strings(stateTargets)
		sort.Strings(outboxTargets)
		if !equalStrings(stateTargets, want) {
			t.Errorf("DeleteApp(%q): states left %q, want %q", tc.slug, stateTargets, want)
		}
		if !equalStrings(outboxTargets, want) {
			t.Errorf("DeleteApp(%q): outbox left %q, want %q", tc.slug, outboxTargets, want)
		}
	}
}

// An app named "host" (a valid app name) is deleted without the host-level alerts' rows: those use the target
// "host" too, and are not the app's. Its own "host/<service>" rows go.
func TestDeleteAppNamedHostKeepsTheHostAlerts(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	var states []alert.State
	var outbox []alert.Outbox
	for _, target := range []string{"host", "host/web", "shop/web"} {
		states = append(states, alert.State{RuleID: 1, Target: target, Phase: alert.PhaseFiring, Since: 100, Level: "warning", Acked: true})
		outbox = append(outbox, alert.Outbox{RuleID: 1, Target: target, Kind: "host_cpu", Level: "warning", Transition: "firing", Summary: "hot"})
	}
	if err := s.SaveStates(ctx, states); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueOutbox(ctx, outbox); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteApp(ctx, "host"); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.LoadStates()
	if err != nil {
		t.Fatal(err)
	}
	var stateTargets []string
	for _, st := range loaded {
		stateTargets = append(stateTargets, st.Target)
		if st.Target == "host" && !st.Acked {
			t.Error("the host alert lost its acknowledgement")
		}
	}
	pending, err := s.PendingOutbox(100)
	if err != nil {
		t.Fatal(err)
	}
	var outboxTargets []string
	for _, p := range pending {
		outboxTargets = append(outboxTargets, p.Target)
	}
	sort.Strings(stateTargets)
	sort.Strings(outboxTargets)
	want := []string{"host", "shop/web"}
	if !equalStrings(stateTargets, want) {
		t.Errorf("states left %q, want %q", stateTargets, want)
	}
	if !equalStrings(outboxTargets, want) {
		t.Errorf("outbox left %q, want %q", outboxTargets, want)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
