package builder

import "testing"

// A build base that starts with '-' would be read as a flag; it is refused (imageRe needs a letter or digit
// first).
func TestBuildBaseMustNotStartWithADash(t *testing.T) {
	for _, ref := range []string{"-o", "--privileged:1"} {
		if err := validImage(ref); err == nil {
			t.Errorf("%q: err = %v", ref, err)
		}
	}
	if err := validImage("alpine:3"); err != nil {
		t.Errorf("alpine:3 refused: %v", err)
	}
}
