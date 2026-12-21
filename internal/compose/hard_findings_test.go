package compose_test

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
)

// The limits that keep Mooring and docker compose within their memory and CPU — the 16 MiB fill budget (as
// Mooring and as compose fill in, each copy of a service counted), the work limits, a scale compose would fill
// in, anchors the validator can't expand to judge those — are Hard findings: compose_validation.mode: review
// doesn't waive them (Result.Refused). Policy findings stay soft.
func TestFillAndWorkFindingsAreHard(t *testing.T) {
	big := compose.Env{bigVar: strings.Repeat("v", 1<<20), "X": strings.Repeat("x", 1<<20), "N": "3"}
	scaled := func(scale string) []byte {
		return []byte("services:\n  web:\n    image: nginx:1.27\n    scale: " + scale + "\n    environment:\n      - A=${X}\n")
	}
	hard := map[string][]byte{
		"Mooring's values over 16 MiB":        docWithRefs(17),
		"compose's values over 16 MiB":        envRefDoc(5000, "${S}"),
		"each copy of a service counted":      scaled("17"),
		"a scale compose would fill in":       scaled("${N}"),
		"read again: the rest of the line":    argDoc(strings.Repeat("${B-}", 3400) + strings.Repeat("}", 470<<10)),
		"read again: every $":                 argDoc(strings.Repeat("$$", dollars+1)),
		"copied again":                        argDoc(strings.Repeat("${B-}", 100) + "${X}"),
		"anchors past the node bound":         []byte("x-a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\nx-b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\nx-c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\nx-d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\nx-e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\nx-f: [*e, *e]\nservices: {}\n"),
		"a second document":                   []byte("services:\n  web:\n    image: nginx:1.27\n---\nservices:\n  web:\n    scale: 1000\n"),
		"a tag, and values over 16 MiB":       []byte("x-t: !!str tagged\n" + string(docWithRefs(17))),
		"a key twice, and values over 16 MiB": []byte("x-k: 1\nx-k: 2\n" + string(docWithRefs(17))),
	}
	for name, doc := range hard {
		res := boundedValidate(t, doc, big)
		if !res.Refused(true) || !res.Refused(false) {
			t.Errorf("%s: review mode waives it: %s", name, res.Error())
			continue
		}
		for _, v := range res.Violations {
			if v.Hard && (strings.Contains(v.Message, "tag") || strings.Contains(v.Message, "written twice")) {
				t.Errorf("%s: a policy finding is hard: %s", name, v.Message)
			}
		}
	}
	soft := map[string][]byte{
		"privileged":         []byte("services:\n  web:\n    image: nginx:1.27\n    privileged: true\n"),
		"a bind out":         []byte("services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /etc:/etc\n"),
		"a tag":              []byte("x-t: !!str tagged\nservices:\n  web:\n    image: nginx:1.27\n"),
		"a variable in bind": []byte("services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - ${X}:/data\n"),
		"invalid YAML":       []byte("services: [unclosed\n"),
		"15 references":      docWithRefs(15),
	}
	for name, doc := range soft {
		res := boundedValidate(t, doc, big)
		if res.Refused(true) {
			t.Errorf("%s: review mode doesn't waive it: %s", name, res.Error())
		}
	}
}
