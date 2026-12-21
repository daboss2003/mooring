package compose

import "testing"

func TestResultRefused(t *testing.T) {
	soft := Result{Violations: []Violation{{Message: "a policy finding"}}}
	hard := Result{Violations: []Violation{{Message: "a policy finding"}, {Message: "over the fill limit", Hard: true}}}
	for _, c := range []struct {
		name   string
		r      Result
		review bool
		want   bool
	}{
		{"clean", Result{}, false, false},
		{"clean in review mode", Result{}, true, false},
		{"a finding", soft, false, true},
		{"review mode waives a policy finding", soft, true, false},
		{"review mode never waives a hard one", hard, true, true},
		{"a hard one outside review mode", hard, false, true},
	} {
		if got := c.r.Refused(c.review); got != c.want {
			t.Errorf("%s: Refused(%v) = %v, want %v", c.name, c.review, got, c.want)
		}
	}
}
