package web

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
)

// The .env refusals say what was actually passed: a run of comment lines is not "a value larger than 1 MiB",
// and the work limits also count each '$' that starts a variable, a '$$' or a '${'.
func TestDotEnvBoundRefusalTexts(t *testing.T) {
	comments := composeBoundRefusal(&compose.DotEnvExcess{Comments: true})
	if !strings.Contains(comments, "comment lines in a row") || strings.Contains(comments, "larger than") {
		t.Errorf("comment-run refusal = %q", comments)
	}
	dollar := "each $ that starts a variable, a $$ or a ${"
	for name, msg := range map[string]string{
		"work":         composeBoundRefusal(&compose.DotEnvExcess{Work: true, Key: "A"}),
		"work, other":  composeBoundRefusal(&compose.DotEnvExcess{Work: true, Other: true}),
		"compose file": composeFileRefusal(compose.FillRescan),
	} {
		if !strings.Contains(msg, dollar) || !strings.Contains(msg, "counts 64 bytes") {
			t.Errorf("%s refusal doesn't say %q … counts 64 bytes: %q", name, dollar, msg)
		}
	}
	// Escapes count only in a .env's double-quoted values, not in the compose file.
	escapes := "each escape in a double-quoted value"
	for name, msg := range map[string]string{
		"work":        composeBoundRefusal(&compose.DotEnvExcess{Work: true, Key: "A"}),
		"work, other": composeBoundRefusal(&compose.DotEnvExcess{Work: true, Other: true}),
	} {
		if !strings.Contains(msg, escapes) {
			t.Errorf("%s refusal doesn't say %q: %q", name, escapes, msg)
		}
	}
	if msg := composeFileRefusal(compose.FillRescan); strings.Contains(msg, escapes) {
		t.Errorf("the compose file's refusal speaks of .env escapes: %q", msg)
	}
}
