package compose

import "testing"

// Refusing lists what Refused refuses for: everything outside review mode, the Hard findings in it.
func TestResultRefusing(t *testing.T) {
	soft := Violation{Message: "a policy finding"}
	hard := Violation{Message: "over the fill limit", Hard: true}
	r := Result{Violations: []Violation{soft, hard, soft}}
	if got := r.Refusing(false); len(got) != 3 {
		t.Errorf("outside review mode: %v", got)
	}
	if got := r.Refusing(true); len(got) != 1 || got[0] != hard {
		t.Errorf("review mode: %v", got)
	}
	for _, r := range []Result{{}, {Violations: []Violation{soft}}, r} {
		for _, review := range []bool{false, true} {
			if r.Refused(review) != (len(r.Refusing(review)) > 0) {
				t.Errorf("%v, review %v: Refused and Refusing disagree", r.Violations, review)
			}
		}
	}
}
