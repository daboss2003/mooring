package compose

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func countNodes(n *yaml.Node, seen map[*yaml.Node]bool, shared *bool) int {
	if seen[n] {
		*shared = true
		return 0
	}
	seen[n] = true
	c := 1
	for _, ch := range n.Content {
		c += countNodes(ch, seen, shared)
	}
	return c
}

// The expanded tree holds no alias and no node twice: each use of an anchor is its own copy, so
// a later pass that rewrites one use cannot change another.
func TestAbuse_ExpandAliasesDeepCopies(t *testing.T) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte("a: &x {k: [1, 2]}\nb: *x\nc: [*x, *x]\n"), &doc); err != nil {
		t.Fatal(err)
	}
	out, err := expandAliases(&doc)
	if err != nil {
		t.Fatal(err)
	}
	shared := false
	if n := countNodes(out, map[*yaml.Node]bool{}, &shared); shared || n != 1+1+3+1+4*5 {
		t.Errorf("nodes=%d shared=%v, want %d distinct nodes", n, shared, 1+1+3+1+4*5)
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.AliasNode || n.Alias != nil {
			t.Errorf("an alias survived expansion at line %d", n.Line)
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(out)
}

// The node budget is a hard stop: one node over is an error, and the work done before the error
// is bounded by the budget, not by what the anchors would expand to.
func TestAbuse_ExpandAliasesBudget(t *testing.T) {
	width := maxExpandedNodes / 2
	doc := "a: &x [" + strings.TrimSuffix(strings.Repeat("0, ", width), ", ") + "]\nb: *x\n"
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &n); err != nil {
		t.Fatal(err)
	}
	if _, err := expandAliases(&n); err == nil || !strings.Contains(err.Error(), "too many nodes") {
		t.Errorf("two copies of %d nodes: err = %v, want the budget error", width, err)
	}
	small := "a: &x [" + strings.TrimSuffix(strings.Repeat("0, ", width/2-8), ", ") + "]\nb: *x\n"
	var m yaml.Node
	if err := yaml.Unmarshal([]byte(small), &m); err != nil {
		t.Fatal(err)
	}
	if _, err := expandAliases(&m); err != nil {
		t.Errorf("a document under the budget was refused: %v", err)
	}
}

func TestHasVarRef(t *testing.T) {
	for s, want := range map[string]bool{
		"": false, "plain": false, "a$$b": false, "$$": false, "$$$$": false,
		"$X": true, "${X}": true, "a${X:-d}b": true, "$$$X": true, "${": true, "$": true, "a$ b": true, "$$$": true, "$1": true,
	} {
		if got := hasVarRef(s); got != want {
			t.Errorf("hasVarRef(%q) = %v, want %v", s, got, want)
		}
	}
}
