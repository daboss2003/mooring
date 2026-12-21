package compose

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxExpandedNodes bounds the document the validator walks AFTER every alias has been replaced by
// a copy of its anchor. A generated compose has no anchors and a few hundred nodes (20 services at
// most); the bound exists so a hand-made document with nested anchors costs a fixed amount of
// work instead of the size it would expand to.
const maxExpandedNodes = 100_000

// maxInterpolated bounds the values of one document that hold a variable, all of them together, once
// their variables are filled in, by Mooring or by docker compose, whichever makes more of them (interpolate),
// each value of a service counted once for each copy of the service (serviceCopies). Each reference inserts a
// whole value, so a document that names a 1 MiB variable ten thousand times (one line each in mooring.yaml)
// would otherwise cost the validator, and docker compose after it, 10 GiB; and compose builds the create
// request of every new copy of a service at once, each with all of its filled-in values. A container's
// environment string or command argument can't be longer than 128 KiB anyway (Linux's limit for one exec
// argument).
const maxInterpolated = 16 << 20

// The refusals of a document over one of the bounds on filling in its variables (fillBudget). None names a
// value. Each is a Hard finding: compose_validation.mode: review doesn't waive it.
var (
	errInterpolatedTooLarge = fmt.Sprintf("the values that hold a variable come to more than %d MiB together once their variables are filled in, a service's values counted once for each copy of it (scale); the document is refused", maxInterpolated>>20)
	errInterpolatedRescan   = fmt.Sprintf("filling in the variables costs docker compose more than %d MiB of text read: the references with a default, an alternative or a check (${NAME:-…}, ${NAME-…}, ${NAME:+…}, ${NAME+…}, ${NAME:?…}, ${NAME?…}) make docker compose read the rest of their line again, once for each of them, and each $ that starts a variable or a $$ counts %d bytes (mooring.yaml writes each $ of a value as $$); write fewer of them, or put the references with a default at the end of a long value; the document is refused", MaxRescan>>20, RescanPerDollar)
	errInterpolatedRecopy   = fmt.Sprintf("the references with a default, an alternative or a check (${NAME:-…}, ${NAME-…}, ${NAME:+…}, ${NAME+…}, ${NAME:?…}, ${NAME?…}) make docker compose copy what the rest of their line fills in to, once for each of them, and that comes to more than %d MiB; write fewer of them before references to large values; the document is refused", MaxRecopy>>20)
)

// errInterpolatedBound is the refusal of a document whose values are within maxInterpolated as Mooring fills
// them in, but not as docker compose can: outside is ProcessEnvValueMax.
func errInterpolatedBound(outside int) string {
	return fmt.Sprintf("the values that hold a variable can come to more than %d MiB together once docker compose fills in their variables: each reference counts as the longest value compose can insert for it, the value it names and at least %d KiB (compose also fills in names from its own environment), so a document can hold at most about %d references (fewer to large values; a service's values count once for each copy of it); refer to variables fewer times or to smaller values; the document is refused",
		maxInterpolated>>20, outside>>10, maxInterpolated/outside)
}

// FillExcess is which bound on filling in a document's variables a value takes the document over.
type FillExcess int

const (
	FillWithin  FillExcess = iota // within every bound
	fillOwnSize                   // maxInterpolated, with the values as Mooring fills them in
	FillSize                      // maxInterpolated, with the values as docker compose can fill them in
	FillRescan                    // MaxRescan
	FillRecopy                    // MaxRecopy
)

// fillBudget is what is left of the bounds on filling in the variables of one document: maxInterpolated, and
// the work compose does beside the lengths (MaxRescan and MaxRecopy: refWork, and dollarWork for every '$'
// that starts a match).
type fillBudget struct{ size, rescan, recopy int }

func newFillBudget() fillBudget {
	return fillBudget{size: maxInterpolated, rescan: MaxRescan, recopy: MaxRecopy}
}

// take charges one value, raw as written, to the budget, unless it takes the document over a bound (then
// nothing is charged, and the bound is returned). own is the length Mooring's own reading fills raw in to
// (0 when Mooring doesn't fill it in), size bounds the value docker compose inserts for a name, and copies is
// how many containers compose builds from the value at once (serviceCopies). A copy is charged the larger of
// own and refBound; the work is charged once, as compose fills in the document once.
func (b *fillBudget) take(raw string, own, copies int, size func(name string) int) FillExcess {
	if own*copies > b.size {
		return fillOwnSize
	}
	per := b.size / copies
	if c := max(own, refBound(raw, size, per)); c > per {
		return FillSize
	} else {
		b.size -= c * copies
	}
	rescan, recopy := refWork(raw, size, b.rescan, b.recopy)
	if rescan <= b.rescan {
		rescan += dollarWork(raw, b.rescan-rescan)
	}
	switch {
	case rescan > b.rescan:
		return FillRescan
	case recopy > b.recopy:
		return FillRecopy
	}
	b.rescan -= rescan
	b.recopy -= recopy
	return FillWithin
}

// maxCopies bounds serviceCopies: more than any budget can pay for even one byte each.
const maxCopies = maxInterpolated + 1

// serviceCopies is how many containers docker compose builds at once from one service's values: its `scale`
// (one for none, for 0 — `compose run` makes one — and for a value compose can't read as a count), at most
// maxCopies. variable reports a scale that holds a variable: compose would fill it in, so the count can't be
// known. A service the autoscaler runs has no scale: the scaler and self-healing add one copy per compose call
// (`up --no-recreate --scale <svc>=<running+1>`), and every other call brings it to one copy.
func serviceCopies(svc *yaml.Node) (copies int, variable bool) {
	if svc.Kind != yaml.MappingNode {
		return 1, false
	}
	for i := 0; i+1 < len(svc.Content); i += 2 {
		k, v := svc.Content[i], svc.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.Value != "scale" || v.Kind != yaml.ScalarNode {
			continue
		}
		if strings.IndexByte(v.Value, '$') >= 0 {
			return 0, true
		}
		var n int64
		if err := v.Decode(&n); err != nil {
			// A string, as compose-go reads one (its toInt: strconv.Atoi), or a number YAML doesn't read as an int.
			i, aerr := strconv.Atoi(v.Value)
			switch {
			case errors.Is(aerr, strconv.ErrRange):
				return maxCopies, false
			case aerr != nil:
				return 1, false
			}
			n = int64(i)
		}
		return int(min(max(n, 1), maxCopies)), false
	}
	return 1, false
}

var (
	errAliasCycle  = errors.New("a YAML alias refers to itself (an anchor that contains its own alias)")
	errAliasBudget = fmt.Errorf("YAML anchors expand to too many nodes (limit %d)", maxExpandedNodes)
	errAliasTarget = errors.New("a YAML alias has no anchor")
)

// template is a parsed compose document as docker compose will read it: aliases expanded, then
// each VALUE scalar interpolated on its own. A variable's value therefore only ever becomes the
// content of the scalar it was written in; it cannot add a key, a list entry, a comment, an
// anchor or a second document, whatever it holds.
type template struct {
	root *yaml.Node
	// vars maps each value scalar that held a variable reference to its text as written. The
	// validator refuses a variable in any value it judges (see confiner.variable).
	vars map[*yaml.Node]string
	// mergeLines are the lines of YAML merge keys (`<<`), which are refused.
	mergeLines []int
	// fill is what is left of the bounds on filling in the document's variables while it is interpolated.
	fill fillBudget
	// refSize bounds the value docker compose inserts for a reference to a name (composeRefSize).
	refSize func(name string) int
}

// composeRefSize bounds the value docker compose inserts for a reference to name when Mooring hands it env:
// env's value, or one of compose's own process variables (outside, ProcessEnvValueMax), which wins over the
// env file's value of the same name.
func composeRefSize(env Env, outside int) func(name string) int {
	return func(name string) int { return max(outside, len(env[name])) }
}

// fillWalk calls value, in document order, for each value scalar under root that holds a '$' (what docker
// compose fills in: never a mapping key), with the number of containers compose builds from it at once: its
// service's serviceCopies for a value under services.<name>, 1 for any other; and key, when not nil, for each
// mapping key. It stops when value returns false (ok false), and before the values of a service whose scale
// holds a variable (ok false, with the service's name and the scale's line).
func fillWalk(root *yaml.Node, key func(k *yaml.Node), value func(n *yaml.Node, copies int) bool) (scaleOf string, scaleLine int, ok bool) {
	var walk func(n *yaml.Node, copies int) bool
	walk = func(n *yaml.Node, copies int) bool {
		switch n.Kind {
		case yaml.ScalarNode:
			return strings.IndexByte(n.Value, '$') < 0 || value(n, copies)
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				if key != nil {
					key(n.Content[i])
				}
				if !walk(n.Content[i+1], copies) {
					return false
				}
			}
		default:
			for _, c := range n.Content {
				if !walk(c, copies) {
					return false
				}
			}
		}
		return true
	}
	if root.Kind != yaml.MappingNode {
		return "", 0, walk(root, 1)
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if key != nil {
			key(k)
		}
		if k.Kind != yaml.ScalarNode || k.Value != "services" || v.Kind != yaml.MappingNode {
			if !walk(v, 1) {
				return "", 0, false
			}
			continue
		}
		for j := 0; j+1 < len(v.Content); j += 2 {
			name, svc := v.Content[j], v.Content[j+1]
			if key != nil {
				key(name)
			}
			copies, variable := serviceCopies(svc)
			if variable {
				return name.Value, scaleLineOf(svc), false
			}
			if !walk(svc, copies) {
				return "", 0, false
			}
		}
	}
	return "", 0, true
}

// scaleLineOf is the line of the mapping svc's scale value (0 when it has none).
func scaleLineOf(svc *yaml.Node) int {
	for i := 0; i+1 < len(svc.Content); i += 2 {
		if svc.Content[i].Value == "scale" {
			return svc.Content[i+1].Line
		}
	}
	return 0
}

// parseTemplate decodes one compose document and prepares it for judging. Any failure is returned
// as violations; the messages never contain an env value (only the document's own text reaches
// the YAML parser).
func parseTemplate(raw []byte, env Env) (*template, []Violation) {
	// Decode and reject a multi-document stream (compose is single-document, and validating only
	// the first doc while compose reads more is a bypass, #6).
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, []Violation{{Message: "invalid YAML: " + err.Error()}}
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		// Hard: docker compose reads every document, fills each in and merges them (a later one can give a
		// service of an earlier one its scale), which the bounds on filling in, judged on the first, don't cover.
		return nil, []Violation{{Message: "compose must be a single YAML document (multi-document streams are rejected)", Hard: true}}
	}
	// Tags and duplicate keys change what docker compose reads without changing the text the checks
	// below look at; a document with either is refused before anything else is judged, but for the bounds on
	// filling in its variables (below).
	bad := refuseTagsAndDuplicates(&doc)
	// Replace every alias with a copy of its anchor so an anchored construct cannot smuggle a
	// bind or a key past the node walk (critical review #1). Hard: without the copy the bounds on filling in
	// can't be judged.
	expanded, err := expandAliases(&doc)
	if err != nil {
		return nil, append(bad, Violation{Message: err.Error() + "; the document is refused", Hard: true})
	}
	if len(expanded.Content) == 0 {
		return nil, append(bad, Violation{Message: "empty compose document"})
	}
	outside := ProcessEnvValueMax()
	t := &template{root: expanded.Content[0], vars: map[*yaml.Node]string{}, fill: newFillBudget(), refSize: composeRefSize(env, outside)}
	// Intentional: judged even when a tag or a duplicate key refuses the document already. The bounds on filling
	// in are Hard findings, which compose_validation.mode: review never waives, so they are judged on every
	// document review mode can let through.
	if scaleOf, line, ex := t.interpolate(env); ex != FillWithin || scaleOf != "" {
		var msg string
		switch {
		case scaleOf != "":
			return nil, append(bad, Violation{Service: scaleOf, Key: "scale", Line: line, Hard: true, Message: "scale holds a variable: docker compose would fill it in, and Mooring counts a service's values once for each copy of it, so the count must be a number in the file (mooring.yaml: replicas); the document is refused"})
		case ex == fillOwnSize:
			msg = errInterpolatedTooLarge
		case ex == FillSize:
			msg = errInterpolatedBound(outside)
		case ex == FillRescan:
			msg = errInterpolatedRescan
		default:
			msg = errInterpolatedRecopy
		}
		return nil, append(bad, Violation{Message: msg, Line: line, Hard: true})
	}
	if len(bad) > 0 {
		return nil, bad
	}
	return t, nil
}

// maxTagFindings bounds the findings refuseTagsAndDuplicates collects (the document is refused at
// the first one; the rest only help the reader).
const maxTagFindings = 20

// refuseTagsAndDuplicates refuses every explicitly tagged node and every mapping that has the same
// key twice. docker compose decodes a tag (`!!binary L2V0Yw==` is "/etc", `!!int "0x50"` is 80) and
// applies its own merge tags (`!reset` empties a list, `!override` replaces one), while the checks
// read a node's text, so the two would judge different values. The generator writes no tag (yaml.v3
// quotes a string that would read as another type, and Mooring refuses to generate one that is not
// UTF-8, the only case it would tag) and no duplicate key. docker compose refuses duplicate keys
// itself; refusing them here too means the validator never has to guess which one counts.
func refuseTagsAndDuplicates(doc *yaml.Node) []Violation {
	var out []Violation
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if len(out) >= maxTagFindings {
			return
		}
		if n.Style&yaml.TaggedStyle != 0 {
			msg := "the explicit YAML tag " + quote(cut(n.Tag, 64)) + " is not allowed: docker compose would read the value differently from Mooring's check; write the value plainly"
			if n.Tag == "!reset" || n.Tag == "!override" {
				msg = "the YAML tag " + n.Tag + " is not allowed: docker compose uses it to change values merged from other files"
			}
			out = append(out, Violation{Message: msg, Line: n.Line})
		}
		if n.Kind == yaml.MappingNode {
			seen := make(map[string]bool, len(n.Content)/2)
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind != yaml.ScalarNode {
					continue
				}
				if seen[k.Value] {
					out = append(out, Violation{Key: k.Value, Message: "key " + quote(cut(k.Value, 64)) + " is written twice in one mapping", Line: k.Line})
				}
				seen[k.Value] = true
			}
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// expandAliases returns a copy of n in which every alias node is replaced by a deep copy of its
// anchor's node: the result holds no alias and no node twice. The work is bounded by
// maxExpandedNodes, and an anchor that (directly or through other anchors) contains an alias to
// itself is an error.
func expandAliases(n *yaml.Node) (*yaml.Node, error) {
	e := &expander{budget: maxExpandedNodes, open: map[*yaml.Node]bool{}}
	return e.copy(n)
}

type expander struct {
	budget int
	open   map[*yaml.Node]bool // anchored nodes being copied right now (the path from the root)
}

func (e *expander) copy(n *yaml.Node) (*yaml.Node, error) {
	if e.budget--; e.budget < 0 {
		return nil, errAliasBudget
	}
	if n.Kind == yaml.AliasNode {
		if n.Alias == nil {
			return nil, errAliasTarget
		}
		if e.open[n.Alias] {
			return nil, errAliasCycle
		}
		return e.copy(n.Alias)
	}
	out := *n
	out.Alias = nil
	out.Anchor = ""
	out.Content = nil
	if len(n.Content) > 0 {
		if n.Anchor != "" {
			e.open[n] = true
			defer delete(e.open, n)
		}
		out.Content = make([]*yaml.Node, len(n.Content))
		for i, c := range n.Content {
			cc, err := e.copy(c)
			if err != nil {
				return nil, err
			}
			out.Content[i] = cc
		}
	}
	return &out, nil
}

// interpolate resolves ${VAR} in every value scalar of the document, the way docker compose does: after
// parsing, values only, never a mapping key. It stops at the first value that takes the document past a
// bound on filling in its variables (fillBudget) and returns that value's line and the bound; nothing past
// the bound is built. A service whose scale holds a variable stops it too (scaleOf, the scale's line).
//
// Each value is charged the larger of what Mooring makes of it and what docker compose can make of it
// (refBound, with composeRefSize), once for each copy of its service: compose reads more than Mooring's
// grammar does — `${U:-${X}}` with U unset is X's whole value to compose, while Mooring's reader takes the
// default up to the first '}' — and finds its own process variables where Mooring finds none.
func (t *template) interpolate(env Env) (scaleOf string, line int, ex FillExcess) {
	mergeKey := func(k *yaml.Node) {
		if k.Kind == yaml.ScalarNode && k.Value == "<<" {
			t.mergeLines = append(t.mergeLines, k.Line)
		}
	}
	scaleOf, scaleLine, _ := fillWalk(t.root, mergeKey, func(n *yaml.Node, copies int) bool {
		v, ok := InterpolateLimit(n.Value, env.Get, t.fill.size/copies)
		ex = fillOwnSize
		if ok {
			ex = t.fill.take(n.Value, len(v), copies, t.refSize)
		}
		if ex != FillWithin {
			line = n.Line
			return false
		}
		if hasVarRef(n.Value) {
			t.vars[n] = n.Value
		}
		n.Value = v
		return true
	})
	if scaleOf != "" {
		return scaleOf, scaleLine, FillWithin
	}
	return "", line, ex
}

// InterpolationExcess reports which bound on filling in the variables of the compose document raw (the
// validator's: maxInterpolated, MaxRescan, MaxRecopy) docker compose's filling them in passes when each
// variable name's value is at most size(name) bytes, and the line of the value that takes the document over
// (0 when it isn't known): every value scalar holding a '$' counts with its refBound and refWork, once for
// each copy of its service for its length, aliases expanded. A document that doesn't parse is within: there
// is nothing compose can fill in. Anchors that expand past the validator's node bound are not, nor is a
// service whose scale holds a variable (FillSize).
func InterpolationExcess(raw []byte, size func(name string) int) (line int, ex FillExcess) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return 0, FillWithin
	}
	expanded, err := expandAliases(&doc)
	if err != nil {
		return 0, FillSize
	}
	if len(expanded.Content) == 0 {
		return 0, FillWithin
	}
	b := newFillBudget()
	scaleOf, scaleLine, _ := fillWalk(expanded.Content[0], nil, func(n *yaml.Node, copies int) bool {
		if ex = b.take(n.Value, 0, copies, size); ex != FillWithin {
			line = n.Line
			return false
		}
		return true
	})
	if scaleOf != "" {
		return scaleLine, FillSize
	}
	return line, ex
}

// InterpolationWithin reports whether InterpolationExcess finds raw within every bound, and the line of the
// value that takes it over one.
func InterpolationWithin(raw []byte, size func(name string) int) (line int, ok bool) {
	line, ex := InterpolationExcess(raw, size)
	return line, ex == FillWithin
}

// hasVarRef reports whether s holds anything docker compose would treat as a variable: any `$`
// that is not half of a `$$` pair (the escape for one literal dollar). A lone or unterminated `$`
// counts: compose refuses it or reads it its own way, and neither is a value to judge.
func hasVarRef(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			i++
			continue
		}
		return true
	}
	return false
}
