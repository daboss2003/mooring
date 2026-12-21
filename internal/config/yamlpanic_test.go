package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/yamldiag"
)

// yaml.v3 panics (it does not return an error) on a mapping with a merge key next to a key that is a
// list, decoded into a struct. config.yaml with that in it is refused like any other bad file — with
// the refusal's exit status, not a crash of serve or config check — and nothing of the file is shown.
func TestParseSurvivesInputsThatPanicTheYAMLDecoder(t *testing.T) {
	for _, tail := range []string{
		"edge: {<<, [0]}\n",
		"<<: {port: x}\nedge: {<<, [0]} ",
		"session:\n  ? <<\n  ? [ZQXSECRETMARK]\n",
	} {
		in := validYAML(t, "") + tail
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Parse panics on %q: %v", tail, r)
				}
			}()
			_, err := Parse([]byte(in))
			if err == nil {
				t.Fatalf("Parse(%q) accepted", tail)
			}
			var d *yamldiag.Diagnostics
			if !errors.As(err, &d) {
				t.Errorf("Parse(%q): the refusal is %T, want the diagnostics (exit 78 path)", tail, err)
			}
			if s := err.Error(); strings.Contains(s, "ZQXSECRETMARK") || strings.Contains(s, "goroutine") || strings.Contains(s, "runtime error") {
				t.Errorf("Parse(%q): the refusal shows the file or a stack: %s", tail, s)
			}
		}()
	}
}
