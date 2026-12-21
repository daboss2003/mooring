package compose_test

import (
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"gopkg.in/yaml.v3"
)

// FuzzInterpolateValidate drives the interpolate-then-validate path with an arbitrary env value
// and an arbitrary document. Each input has a hard time budget (abuseBound): a spin is a failure.
// For the generated compose the verdict may not depend on the value at all. A document the validator
// accepts holds no explicit YAML tag and no key twice (checked here with a parser of its own).
func FuzzInterpolateValidate(f *testing.F) {
	gen := generated(f, bombDef)
	for _, v := range hostileValues() {
		if len(v) < 4096 {
			f.Add(v, []byte("services:\n  web:\n    image: nginx:1.27\n    environment:\n      - X=${BOMB}\n"))
		}
	}
	f.Add("x", []byte("x-a: &a [*a, *a]\nservices:\n  web:\n    image: nginx:1.27\n    labels: *a\n"))
	f.Add("x", []byte("x-m: &m {source: /etc}\nservices:\n  web:\n    image: nginx:1.27\n    volumes: [{<<: *m}]\n"))
	f.Add("/etc", []byte("services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - ${BOMB}:/t\nsecrets:\n  s:\n    file: ${BOMB}\n"))
	f.Add("x", []byte("services:\n  web:\n    image: nginx:1.27\n    volumes: [!!binary L2V0YzovaG9zdA==, \"./data:/a\", \"./data/sub:/b\", \"./.:/c\", \"./.mooring/cfg/web/0:/d:ro\"]\n"))
	f.Add("x", []byte("services:\n  web:\n    image: nginx:1.27\n    ports: [\"79-81:8079-8081\", \":::80:8080\", {target: 1, published: 0x50}]\n    build: {context: ., dockerfile: .mooring/Dockerfile.web}\nvolumes:\n  v: {external: true}\n"))
	f.Add("x", []byte("services:\n  web:\n    image: nginx:1.27\n    scale: 3\n    command: [\"${B-}${B:+${BOMB}}}}\", \"${BOMB:-}\"]\n    environment:\n      - K=${BOMB:-}\n"))
	f.Add("3", []byte("services:\n  web:\n    image: nginx:1.27\n    scale: ${BOMB}\n"))
	f.Fuzz(func(t *testing.T, value string, doc []byte) {
		env := compose.Env{"BOMB": value}
		if res := boundedValidate(t, gen, env); !res.OK() {
			t.Fatalf("an env value changed the verdict on the generated compose: %d finding(s)", len(res.Violations))
		}
		if fs := boundedFileSecrets(t, gen, env); len(fs) != 0 {
			t.Fatalf("an env value added a file secret to the generated compose")
		}
		// An arbitrary document: the time bound, "no panic", and that an accepted one has no tag or
		// duplicate key.
		if res := boundedValidate(t, doc, env); res.OK() {
			var n yaml.Node
			if err := yaml.Unmarshal(doc, &n); err == nil {
				if line := taggedOrDuplicate(&n); line != 0 {
					t.Fatalf("accepted a document with a tag or a duplicate key at line %d", line)
				}
			}
		}
		boundedFileSecrets(t, doc, env)
	})
}

// taggedOrDuplicate returns the line of the first explicitly tagged node or repeated mapping key in
// n, or 0.
func taggedOrDuplicate(n *yaml.Node) int {
	if n.Style&yaml.TaggedStyle != 0 {
		return n.Line
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i]; k.Kind == yaml.ScalarNode {
				if seen[k.Value] {
					return k.Line
				}
				seen[k.Value] = true
			}
		}
	}
	for _, c := range n.Content {
		if l := taggedOrDuplicate(c); l != 0 {
			return l
		}
	}
	return 0
}
