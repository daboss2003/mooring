package provision

import (
	"strings"
	"testing"
)

// An image reference that starts with '-' would be read as a flag by the tools Mooring hands it to
// (docker, Trivy): it is refused, with a message that says why.
func TestImageRefMustNotStartWithADash(t *testing.T) {
	for _, ref := range []string{"-o:1", "--privileged:1", "-x@sha256:" + strings.Repeat("a", 64)} {
		err := validateImageRef(ref)
		if err == nil || !strings.Contains(err.Error(), "must not start with") {
			t.Errorf("%q: err = %v", ref, err)
		}
	}
	if err := validateImageRef("nginx:1.27"); err != nil {
		t.Errorf("nginx:1.27 refused: %v", err)
	}
}
