package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/daboss2003/mooring/internal/yamldiag"
)

// The effective config (v0.37.0): config.yaml merged with the dashboard settings document. The
// contract is in effective.go; this is its implementation.

// merge is one Effective call.
type merge struct {
	fileRaw []byte
	doc     *document
	// fileSets reports whether config.yaml writes a key; nil when the file can't be examined (over
	// yamldiag.MaxInput), and then every key counts as set.
	fileSets func(path string) bool
	ix       *yamldiag.Index
}

// Notes a refusal's messages end with.
const (
	setInDashboard = " is set in the dashboard settings"
	setEitherPlace = " (set it in config.yaml or in the dashboard settings)"
	overriddenNow  = "; config.yaml overrides it"
)

func newMerge(fileRaw []byte, doc *document) *merge {
	m := &merge{fileRaw: fileRaw, doc: doc}
	// Intentional: a file the index can't take (over yamldiag.MaxInput) sets every key — the document
	// is not applied rather than applied over keys the file may set.
	if ix, ierr := yamldiag.NewIndex(fileRaw); ierr == nil {
		m.ix, m.fileSets = ix, fileSetsFrom(fileRaw, ix)
	}
	return m
}

func effective(fileRaw, docRaw []byte, file string) (*Config, Sources, error) {
	c, src, _, err := effectiveWith(fileRaw, docRaw, file, false)
	return c, src, err
}

// effectiveWith is Effective, and EffectiveAtStart with atStart: then problems that belong only to
// document values config.yaml overrides don't refuse; they are returned.
func effectiveWith(fileRaw, docRaw []byte, file string, atStart bool) (*Config, Sources, []Overridden, error) {
	doc, err := parseDocument(docRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	m := newMerge(fileRaw, doc)
	c, err := m.build(m.applied)
	if errors.Is(err, ErrDocument) {
		return nil, nil, nil, err
	}
	if err != nil {
		return nil, nil, nil, explain(fileRaw, file, nil, fmt.Errorf("config: parse: %w", err))
	}
	src := m.sources()
	ps := c.Problems()
	over, keys, err := m.overriddenProblems()
	if err != nil {
		return nil, nil, nil, err
	}
	switch {
	case len(ps) == 0 && len(over) == 0:
		return c, src, nil, nil
	case len(ps) == 0 && atStart:
		out := make([]Overridden, len(over))
		for i, p := range over {
			out[i] = Overridden{Key: keys[i], Msg: p.Msg}
		}
		return c, src, out, nil
	}
	return nil, src, nil, m.refusal(file, src, ps, over)
}

// effectiveAfterRemoval is EffectiveAfterRemoval.
func effectiveAfterRemoval(fileRaw, oldDoc, newDoc []byte, file string) (*Config, Sources, error) {
	if !onlyRemoves(oldDoc, newDoc) {
		return effective(fileRaw, newDoc, file)
	}
	c, src, over, err := effectiveWith(fileRaw, newDoc, file, true)
	if err != nil || len(over) == 0 {
		return c, src, err
	}
	// Each overridden value is checked on its own (valueProblems), so a removal can't add one of these
	// problems today; the comparison keeps "adds no new problem" true if that ever changes.
	before, err := overriddenOf(fileRaw, oldDoc)
	if err != nil {
		return effective(fileRaw, newDoc, file)
	}
	for _, o := range over {
		if !before[o] {
			return effective(fileRaw, newDoc, file)
		}
	}
	return c, src, nil
}

// onlyRemoves reports whether newDoc differs from oldDoc and only by paths oldDoc sets and newDoc
// doesn't.
func onlyRemoves(oldDoc, newDoc []byte) bool {
	changed, err := documentChanged(oldDoc, newDoc)
	if err != nil || len(changed) == 0 {
		return false
	}
	for _, p := range changed {
		_, inOld, err := documentGet(oldDoc, p)
		if err != nil || !inOld {
			return false
		}
		if _, inNew, err := documentGet(newDoc, p); err != nil || inNew {
			return false
		}
	}
	return true
}

// overriddenOf is the set of problems of doc's values config.yaml overrides, worded and keyed as
// EffectiveAtStart returns them, whatever else is refused.
func overriddenOf(fileRaw, docRaw []byte) (map[Overridden]bool, error) {
	doc, err := parseDocument(docRaw)
	if err != nil {
		return nil, err
	}
	m := newMerge(fileRaw, doc)
	ps, keys, err := m.overriddenProblems()
	if err != nil {
		return nil, err
	}
	out := make(map[Overridden]bool, len(ps))
	for i, p := range ps {
		out[Overridden{Key: keys[i], Msg: p.Msg}] = true
	}
	return out, nil
}

// setInFile reports whether config.yaml writes path.
func (m *merge) setInFile(path string) bool { return m.fileSets == nil || m.fileSets(path) }

// applied reports whether the document's value for path is in the effective config.
func (m *merge) applied(path string) bool {
	_, ok := m.doc.nodes[path]
	return ok && !m.setInFile(path)
}

// build decodes config.yaml (no defaults), puts in the document's value of every path use reports
// that the document sets (in place of config.yaml's), and applies the defaults, so the ones derived
// from other keys see the merged values.
func (m *merge) build(use func(path string) bool) (*Config, error) {
	c := &Config{}
	if err := yamlStrict(m.fileRaw, c); err != nil {
		return nil, err
	}
	fromDoc := func(p string) bool {
		_, ok := m.doc.nodes[p]
		return ok && use(p)
	}
	for _, p := range m.doc.paths {
		if !fromDoc(p) {
			continue
		}
		v, err := decodeValue(p, m.doc.nodes[p]) // a fresh value: nothing is shared between builds
		if err != nil {
			return nil, err
		}
		cfgField(c, p).Set(v)
	}
	applyDefaultsFrom(c, fromDoc)
	return c, nil
}

func (m *merge) sources() Sources {
	src := make(Sources, len(Movable))
	for _, k := range Movable {
		_, inDoc := m.doc.nodes[k.Path]
		switch {
		case m.setInFile(k.Path):
			s := Source{Kind: SourceFile, Overridden: inDoc}
			if m.ix != nil {
				if pos, ok := m.ix.Pos(k.Path); ok {
					s.Line = pos.Line
				}
			}
			src[k.Path] = s
		case inDoc:
			src[k.Path] = Source{Kind: SourceDashboard}
		default:
			src[k.Path] = Source{Kind: SourceDefault}
		}
	}
	return src
}

func problemKey(p yamldiag.Problem) string { return p.Path + "\x00" + p.Msg }

// problemSet is the problems of the config build makes with use, judged with fileSets (nil: every
// rule, as in the effective config; else as in the file phase, see problems).
func (m *merge) problemSet(use, fileSets func(path string) bool) map[string]bool {
	c, err := m.build(use)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, p := range c.problems(fileSets) {
		out[problemKey(p)] = true
	}
	return out
}

// valueProblems are the problems of the document's value for path judged as if config.yaml wrote it
// and nothing else in place of what it writes: the rules on that value itself (a range, a form, an
// allowed set) and its checks against keys only config.yaml sets, not the ones that pair it with
// another key the dashboard settings may set. Only problems at or under path, or at a key only
// config.yaml sets (edge.client_ip_header needing edge.trusted_proxies), count, and none that
// config.yaml's own value there has too.
func (m *merge) valueProblems(path string) ([]yamldiag.Problem, error) {
	only := func(q string) bool { return q == path }
	own := m.problemSet(func(string) bool { return false }, only)
	c, err := m.build(only)
	if err != nil {
		return nil, err
	}
	var out []yamldiag.Problem
	for _, p := range c.problems(only) {
		if own[problemKey(p)] {
			continue
		}
		if mk, ok := movableOf(p.Path); ok && mk == path || fileOnlyKey(p.Path) {
			out = append(out, p)
		}
	}
	return out, nil
}

// fileOnlyKey reports whether a key path is at or under a FileOnly entry.
func fileOnlyKey(path string) bool {
	for _, f := range FileOnly {
		if rest, ok := strings.CutPrefix(path, f); ok && (rest == "" || rest[0] == '.' || rest[0] == '[') {
			return true
		}
	}
	return false
}

// overriddenProblems are the valueProblems of every document value config.yaml overrides, each
// noted as set in the dashboard settings. Intentional: checked though not in force — once the line
// in config.yaml is removed it is, and the service must not then refuse to start (also for a check
// against a key only config.yaml sets, reported at that key).
// keys[i] is the document key out[i] belongs to.
func (m *merge) overriddenProblems() (out []yamldiag.Problem, keys []string, err error) {
	for _, path := range m.doc.paths {
		if m.applied(path) {
			continue
		}
		ps, err := m.valueProblems(path)
		if err != nil {
			return nil, nil, err
		}
		for _, p := range ps {
			p.Msg += " (" + path + setInDashboard + overriddenNow + ")"
			out = append(out, p)
			keys = append(keys, path)
		}
	}
	return out, keys, nil
}

// refusal is Effective's error for the problems ps of the effective config and over (the
// overriddenProblems, already noted). A problem about a key the document sets says so and has no
// position in config.yaml. A problem at a key of config.yaml that a document value causes names the
// document's keys that cause it. A problem about a key neither sets (a required one) says it can be
// set in either place.
func (m *merge) refusal(file string, src Sources, ps, over []yamldiag.Problem) error {
	var applied []string
	for _, path := range m.doc.paths {
		if m.applied(path) {
			applied = append(applied, path)
		}
	}
	var baseline, filePhase map[string]bool
	var without, alone map[string]map[string]bool // applied path -> the problems without / with only its value
	causes := func(p yamldiag.Problem) []string {
		if len(applied) == 0 {
			return nil
		}
		key := problemKey(p)
		if baseline == nil {
			baseline = m.problemSet(func(string) bool { return false }, nil)
		}
		if baseline[key] {
			// config.yaml alone has it under the effective config's rules. When the file phase has it
			// too, config.yaml alone is refused for it. Else a rule the file phase leaves out while
			// config.yaml doesn't set the key it needs reports it: the document's keys that, written in
			// config.yaml with their value, would bring it into the file phase are the cause.
			if filePhase == nil {
				filePhase = m.problemSet(func(string) bool { return false }, m.fileSets)
			}
			if filePhase[key] {
				return nil
			}
			if alone == nil {
				alone = map[string]map[string]bool{}
				for _, path := range applied {
					alone[path] = m.problemSet(func(q string) bool { return q == path },
						func(q string) bool { return q == path || m.fileSets(q) })
				}
			}
			var keys []string
			for _, path := range applied {
				if alone[path][key] {
					keys = append(keys, path)
				}
			}
			return keys
		}
		if without == nil {
			without = map[string]map[string]bool{}
			for _, path := range applied {
				without[path] = m.problemSet(func(q string) bool { return q != path && m.applied(q) }, nil)
			}
		}
		var keys []string
		for _, path := range applied {
			if !without[path][key] {
				keys = append(keys, path)
			}
		}
		if len(keys) == 0 {
			return []string{""} // several values together; none alone
		}
		return keys
	}
	inFile := []yamldiag.Problem{}
	var fromDoc []yamldiag.Problem
	all := make([]yamldiag.Problem, 0, len(ps)+len(over))
	for _, p := range ps {
		mk, movable := movableOf(p.Path)
		switch kind := src[mk].Kind; {
		case movable && kind == SourceDashboard:
			p.Msg += " (" + mk + setInDashboard + ")"
			fromDoc = append(fromDoc, p)
			all = append(all, p)
			continue
		default:
			if keys := causes(p); len(keys) > 0 {
				p.Msg += " (" + dashboardKeys(keys) + ")"
			} else if movable && kind == SourceDefault {
				p.Msg += setEitherPlace
			}
		}
		inFile = append(inFile, p)
		all = append(all, p)
	}
	fromDoc = append(fromDoc, over...)
	all = append(all, over...)
	err := explain(m.fileRaw, file, inFile, refusal(all))
	var d *yamldiag.Diagnostics
	if len(fromDoc) > 0 && errors.As(err, &d) {
		// Intentional: appended after the file's problems, with no position — a key of the dashboard
		// settings has no line in config.yaml (Semantic would place it at its nearest parent there).
		d.Problems = append(d.Problems, fromDoc...)
		if n := len(d.Problems) - yamldiag.MaxProblems; n > 0 {
			d.More += n
			d.Problems = d.Problems[:yamldiag.MaxProblems:yamldiag.MaxProblems]
		}
	}
	return err
}

// dashboardKeys says which document keys cause a problem ([""]: several together).
func dashboardKeys(keys []string) string {
	switch {
	case len(keys) == 1 && keys[0] == "":
		return "because of values set in the dashboard settings"
	case len(keys) == 1:
		return keys[0] + setInDashboard
	}
	return strings.Join(keys[:len(keys)-1], ", ") + " and " + keys[len(keys)-1] + " are set in the dashboard settings"
}
