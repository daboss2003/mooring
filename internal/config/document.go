package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/yamldiag"
	"gopkg.in/yaml.v3"
)

// Settings documents (v0.37.0): YAML in config.yaml's shape holding only Movable keys, each whole.
// The contract is in effective.go; this is its implementation.

// document is a settings document that passed every check.
type document struct {
	paths []string              // the Movable paths it sets, in Movable order
	nodes map[string]*yaml.Node // each path's value as written
}

// docError is a refusal of a settings document: the key path it is about ("" for the document as a
// whole) and what is expected. It never quotes the document.
func docError(path, format string, a ...any) error {
	msg := fmt.Sprintf(format, a...)
	if path != "" {
		msg = path + ": " + msg
	}
	return fmt.Errorf("%w: %s", ErrDocument, msg)
}

// docKeyRe is how every key of config.yaml is spelled. Anything else in a document is refused
// without being named: it may be a value typed where a key belongs.
var docKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// yamlLineRe finds the line number yaml.v3 puts in its errors.
var yamlLineRe = regexp.MustCompile(`^yaml: line ([0-9]{1,9}):`)

// maxDocDepth bounds how deep a document's value may nest (base_domains[].dns01.credential is 3).
const maxDocDepth = 16

// singleDocument parses raw as exactly one YAML document and returns its top node (nil: no document,
// only blank lines or comments). where names the key in messages ("" for the whole document).
func singleDocument(raw []byte, where string) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	err := yamldiag.Safe(func() error { return dec.Decode(&doc) })
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	subject := "it"
	if where != "" {
		subject = "the value"
	}
	if err != nil {
		line := ""
		if m := yamlLineRe.FindStringSubmatch(err.Error()); m != nil {
			line = " (line " + m[1] + ")"
		}
		return nil, docError(where, "%s is not valid YAML%s", subject, line)
	}
	var next yaml.Node
	if err := yamldiag.Safe(func() error { return dec.Decode(&next) }); !errors.Is(err, io.EOF) {
		return nil, docError(where, "%s must be one YAML document (no --- line)", subject)
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	return doc.Content[0], nil
}

// parseDocument checks raw (ParseDocument's rules) and returns what it sets.
func parseDocument(raw []byte) (*document, error) {
	d := &document{nodes: map[string]*yaml.Node{}}
	if len(raw) > MaxDocumentBytes {
		return nil, docError("", "it is larger than %d KiB", MaxDocumentBytes>>10)
	}
	root, err := singleDocument(raw, "")
	if err != nil || root == nil {
		return d, err
	}
	if root.Kind != yaml.MappingNode || root.Anchor != "" || root.Style&yaml.TaggedStyle != 0 {
		return nil, docError("", "it must be a mapping of config.yaml keys")
	}
	if err := d.walk(root, ""); err != nil {
		return nil, err
	}
	sort.Slice(d.paths, func(i, j int) bool { return movableIndex(d.paths[i]) < movableIndex(d.paths[j]) })
	for _, p := range d.paths {
		if err := documentForm(p, d.nodes[p]); err != nil {
			return nil, err
		}
		if _, err := decodeValue(p, d.nodes[p]); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// walk collects the Movable paths under the mapping m written at prefix.
func (d *document) walk(m *yaml.Node, prefix string) error {
	seen := map[string]bool{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if err := plainNode(k, prefix); err != nil {
			return err
		}
		if k.Kind != yaml.ScalarNode || !docKeyRe.MatchString(k.Value) {
			if prefix == "" {
				return docError("", "it has a key at the top level that is not a config.yaml key")
			}
			return docError(prefix, "has a key that is not a config.yaml key")
		}
		path := k.Value
		if prefix != "" {
			path = prefix + "." + k.Value
		}
		if seen[k.Value] {
			return docError(path, "is written twice")
		}
		seen[k.Value] = true
		switch {
		case movableIndex(path) >= 0:
			if err := plainTree(v, path, 0); err != nil {
				return err
			}
			if v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
				return docError(path, "has no value")
			}
			d.paths = append(d.paths, path)
			d.nodes[path] = v
		case movableParent(path):
			if err := plainNode(v, path); err != nil {
				return err
			}
			if v.Kind != yaml.MappingNode {
				return docError(path, "must be a mapping of the keys under it")
			}
			if err := d.walk(v, path); err != nil {
				return err
			}
		default:
			if _, known := typeByPath(reflect.TypeOf(Config{}), path); known {
				return docError(path, "only config.yaml can set this")
			}
			if prefix == "" {
				return docError("", "it has a key at the top level that is not a config.yaml key")
			}
			return docError(prefix, "has a key that is not a config.yaml key")
		}
	}
	return nil
}

// plainNode refuses the YAML features that make what a document sets depend on more than its text
// at that place: an anchor, an alias, a tag, a merge key.
func plainNode(n *yaml.Node, path string) error {
	switch {
	case n.Kind == yaml.AliasNode:
		return docError(path, "an alias (*) is not allowed in the dashboard settings")
	case n.Anchor != "":
		return docError(path, "an anchor (&) is not allowed in the dashboard settings")
	case n.Style&yaml.TaggedStyle != 0:
		return docError(path, "a tag (!) is not allowed in the dashboard settings")
	case n.Kind == yaml.ScalarNode && (n.Value == "<<" || n.Tag == "!!merge"):
		return docError(path, "a merge key (<<) is not allowed in the dashboard settings")
	}
	return nil
}

// plainTree is plainNode over a whole value.
func plainTree(n *yaml.Node, path string, depth int) error {
	if depth > maxDocDepth {
		return docError(path, "nests too deeply")
	}
	if err := plainNode(n, path); err != nil {
		return err
	}
	for _, c := range n.Content {
		if err := plainTree(c, path, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// documentForm checks the values a document holds in a narrower form than config.yaml: a dns01
// block refers to a credential by name, and edge.trusted_proxies is the "Behind Cloudflare" switch.
func documentForm(path string, n *yaml.Node) error {
	switch path {
	case "edge.dns01":
		return credentialOnly(n, path)
	case "edge.base_domains":
		if n.Kind != yaml.SequenceNode {
			return nil // decodeValue says what is expected
		}
		for i, e := range n.Content {
			if e.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(e.Content); j += 2 {
				if e.Content[j].Value == "dns01" {
					if err := credentialOnly(e.Content[j+1], fmt.Sprintf("%s[%d].dns01", path, i)); err != nil {
						return err
					}
				}
			}
		}
	case "edge.trusted_proxies":
		cf := func(e *yaml.Node) bool {
			return e.Kind == yaml.ScalarNode && e.Tag == "!!str" && e.Value == "cloudflare"
		}
		if n.Kind != yaml.SequenceNode || len(n.Content) > 1 || (len(n.Content) == 1 && !cf(n.Content[0])) {
			return docError(path, "in the dashboard settings this is [] or [cloudflare] (other trusted proxies are set in config.yaml)")
		}
	}
	return nil
}

func credentialOnly(n *yaml.Node, path string) error {
	if n.Kind == yaml.MappingNode && len(n.Content) == 2 && n.Content[0].Value == "credential" &&
		n.Content[1].Kind == yaml.ScalarNode && n.Content[1].Tag == "!!str" && dnsCredentialNameRe.MatchString(n.Content[1].Value) {
		return nil
	}
	return docError(path, "in the dashboard settings a dns01 block holds only credential: NAME, the name of an edge.dns01_credentials entry in config.yaml")
}

var (
	durationType = reflect.TypeOf(Duration(0))
	configType   = reflect.TypeOf(Config{})
)

// decodeValue is the value written at a Movable path, decoded strictly into the key's Go type.
func decodeValue(path string, n *yaml.Node) (reflect.Value, error) {
	t, ok := typeByPath(configType, path)
	if !ok {
		return reflect.Value{}, docError(path, "is not a key the dashboard settings hold")
	}
	b, err := yaml.Marshal(n)
	if err != nil {
		return reflect.Value{}, docError(path, "%s", expectation(t))
	}
	v := reflect.New(t)
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := yamldiag.Safe(func() error { return dec.Decode(v.Interface()) }); err != nil {
		return reflect.Value{}, docError(path, "%s", expectation(t))
	}
	return v.Elem(), nil
}

// expectation is what a value of type t is written as.
func expectation(t reflect.Type) string {
	base := t
	for base.Kind() == reflect.Pointer {
		base = base.Elem()
	}
	switch {
	case base == durationType:
		return "must be a duration such as 30s, 5m, 12h or 30d"
	case base.Kind() == reflect.Bool:
		return "must be true or false, without quotes"
	case base.Kind() == reflect.Int:
		return "must be a whole number"
	case base.Kind() == reflect.String:
		return "must be text"
	case base == reflect.TypeOf([]string(nil)):
		return "must be a list of text values, such as [a, b]"
	case base == reflect.TypeOf([]EdgeBaseDomain(nil)):
		return "must be a list of base domains, each with name, domain, and optionally dns01: {credential: NAME} and catch_all"
	case base == reflect.TypeOf(EdgeDNS01{}):
		return "must be credential: NAME"
	}
	return "is not a valid value for this key"
}

// valueNode writes a key's value in its canonical form: a duration in its largest whole unit, a
// boolean, a number, text (quoted only where YAML needs it), a list of text in flow style ([a, b]),
// a list of objects in block style, an object's keys in field order without the unset ones.
func valueNode(v reflect.Value) *yaml.Node {
	scalar := func(tag, s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: s} }
	switch {
	case v.Type() == durationType:
		return scalar("!!str", formatDuration(time.Duration(v.Int())))
	case v.Kind() == reflect.Pointer:
		return valueNode(v.Elem())
	case v.Kind() == reflect.Bool:
		return scalar("!!bool", strconv.FormatBool(v.Bool()))
	case v.Kind() == reflect.Int || v.Kind() == reflect.Int64:
		return scalar("!!int", strconv.FormatInt(v.Int(), 10))
	case v.Kind() == reflect.String:
		return scalar("!!str", v.String())
	case v.Kind() == reflect.Slice:
		n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		if et := v.Type().Elem(); et.Kind() != reflect.Struct || v.Len() == 0 {
			n.Style = yaml.FlowStyle
		}
		for i := 0; i < v.Len(); i++ {
			n.Content = append(n.Content, valueNode(v.Index(i)))
		}
		return n
	case v.Kind() == reflect.Struct:
		n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for i := 0; i < v.NumField(); i++ {
			key := yamlKey(v.Type().Field(i))
			if key == "" || v.Field(i).IsZero() {
				continue
			}
			n.Content = append(n.Content, scalar("!!str", key), valueNode(v.Field(i)))
		}
		return n
	}
	panic("config: no canonical form for " + v.Type().String()) // every Movable key's type is above
}

// formatDuration writes d so ParseDuration reads it back exactly: whole days as "30d", else the
// largest whole unit ("12h", "90m", "45s", "250ms"), else Go's form.
func formatDuration(d time.Duration) string {
	const day = 24 * time.Hour
	switch {
	case d == 0:
		return "0s"
	case d == math.MinInt64: // no positive twin
		return d.String()
	case d < 0:
		// Intentional: no day form below zero — ParseDuration reads "-1d" as an error.
		return "-" + formatUnits(-d)
	case d%day == 0 && d/day <= maxDurationDays:
		return strconv.FormatInt(int64(d/day), 10) + "d"
	}
	return formatUnits(d)
}

// maxDurationDays is the most days ParseDuration's "Nd" form takes.
const maxDurationDays = 36500

// formatUnits writes a positive d in its largest whole unit up to hours.
func formatUnits(d time.Duration) string {
	for _, u := range []struct {
		d    time.Duration
		name string
	}{{time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}, {time.Millisecond, "ms"}} {
		if d%u.d == 0 {
			return strconv.FormatInt(int64(d/u.d), 10) + u.name
		}
	}
	return d.String()
}

// tree builds a document from values by Movable path: keys in Movable order, each section created
// where its first key is.
func tree(values map[string]*yaml.Node) *yaml.Node {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parents := map[string]*yaml.Node{"": root}
	key := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
	for _, k := range Movable {
		v, ok := values[k.Path]
		if !ok {
			continue
		}
		segs := strings.Split(k.Path, ".")
		parent := root
		for i := 1; i < len(segs); i++ {
			p := strings.Join(segs[:i], ".")
			n, ok := parents[p]
			if !ok {
				n = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				parent.Content = append(parent.Content, key(segs[i-1]), n)
				parents[p] = n
			}
			parent = n
		}
		parent.Content = append(parent.Content, key(segs[len(segs)-1]), v)
	}
	return root
}

// encodeYAML writes n with two-space indentation.
func encodeYAML(n *yaml.Node) ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// values decodes every value d sets.
func (d *document) values() (map[string]reflect.Value, error) {
	out := make(map[string]reflect.Value, len(d.paths))
	for _, p := range d.paths {
		v, err := decodeValue(p, d.nodes[p])
		if err != nil {
			return nil, err
		}
		out[p] = v
	}
	return out, nil
}

// canonical is d written in the canonical form; the empty document for no settings. The result is
// read back and must hold the same values.
func (d *document) canonical() ([]byte, error) {
	if len(d.paths) == 0 {
		return []byte{}, nil
	}
	vals, err := d.values()
	if err != nil {
		return nil, err
	}
	nodes := make(map[string]*yaml.Node, len(vals))
	for p, v := range vals {
		nodes[p] = valueNode(v)
	}
	out, err := encodeYAML(tree(nodes))
	if err != nil {
		return nil, docError("", "it could not be written")
	}
	back, err := parseDocument(out)
	if err != nil {
		return nil, err
	}
	again, err := back.values()
	if err != nil || !slices.Equal(back.paths, d.paths) {
		return nil, docError("", "it could not be written")
	}
	for p, v := range vals {
		if !reflect.DeepEqual(v.Interface(), again[p].Interface()) {
			return nil, docError(p, "could not be written in its canonical form")
		}
	}
	return out, nil
}

// notMovable is the refusal of a path a document can't hold, named only when it is a key of
// config.yaml.
func notMovable(path string) error {
	if _, known := typeByPath(configType, path); known && docKeyPathRe.MatchString(path) {
		return docError(path, "is not a key the dashboard settings hold")
	}
	return docError("", "the key given is not one the dashboard settings hold")
}

// docKeyPathRe is a dotted path of config.yaml keys.
var docKeyPathRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63}){0,7}$`)

func documentGet(raw []byte, path string) (string, bool, error) {
	d, err := parseDocument(raw)
	if err != nil {
		return "", false, err
	}
	if movableIndex(path) < 0 {
		return "", false, notMovable(path)
	}
	n, ok := d.nodes[path]
	if !ok {
		return "", false, nil
	}
	v, err := decodeValue(path, n)
	if err != nil {
		return "", false, err
	}
	out, err := encodeYAML(valueNode(v))
	if err != nil {
		return "", false, docError(path, "could not be written")
	}
	return strings.TrimSuffix(string(out), "\n"), true, nil
}

func documentSet(raw []byte, path, valueYAML string) ([]byte, error) {
	d, err := parseDocument(raw)
	if err != nil {
		return nil, err
	}
	if movableIndex(path) < 0 {
		return nil, notMovable(path)
	}
	if len(valueYAML) > MaxDocumentBytes {
		return nil, docError(path, "the value is larger than %d KiB", MaxDocumentBytes>>10)
	}
	v, err := singleDocument([]byte(valueYAML), path)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, docError(path, "has no value")
	}
	nodes := make(map[string]*yaml.Node, len(d.nodes)+1)
	for p, n := range d.nodes {
		nodes[p] = n
	}
	nodes[path] = v
	out, err := encodeYAML(tree(nodes))
	if err != nil {
		return nil, docError(path, "the value could not be written")
	}
	next, err := parseDocument(out)
	if err != nil {
		return nil, err
	}
	return next.canonical()
}

func documentUnset(raw []byte, path string) ([]byte, error) {
	d, err := parseDocument(raw)
	if err != nil {
		return nil, err
	}
	if movableIndex(path) < 0 {
		return nil, notMovable(path)
	}
	if _, ok := d.nodes[path]; ok {
		delete(d.nodes, path)
		d.paths = slices.DeleteFunc(d.paths, func(p string) bool { return p == path })
	}
	return d.canonical()
}

func documentChanged(oldRaw, newRaw []byte) ([]string, error) {
	o, err := parseDocument(oldRaw)
	if err != nil {
		return nil, err
	}
	n, err := parseDocument(newRaw)
	if err != nil {
		return nil, err
	}
	ov, err := o.values()
	if err != nil {
		return nil, err
	}
	nv, err := n.values()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range Movable {
		a, inOld := ov[k.Path]
		b, inNew := nv[k.Path]
		if inOld != inNew || (inOld && !reflect.DeepEqual(a.Interface(), b.Interface())) {
			out = append(out, k.Path)
		}
	}
	return out, nil
}

// overriddenNote is the comment DocumentExport writes above a key config.yaml also sets.
const overriddenNote = "# overridden by config.yaml"

func documentExport(raw, fileRaw []byte) ([]byte, error) {
	d, err := parseDocument(raw)
	if err != nil {
		return nil, err
	}
	out, err := d.canonical()
	if err != nil || len(out) == 0 || fileRaw == nil {
		return out, err
	}
	// Intentional: a config.yaml that can't be examined (not YAML, over yamldiag.MaxInput) marks
	// nothing as overridden — the export is still the document; it is no check of the file.
	fileSets := fileSetsOf(fileRaw)
	if fileSets == nil {
		return out, nil
	}
	overridden := map[string]bool{}
	for _, p := range d.paths {
		if fileSets(p) {
			overridden[p] = true
		}
	}
	if len(overridden) == 0 {
		return out, nil
	}
	return commentOut(out, overridden)
}

// commentOut comments out the keys of the canonical document text whose paths are in overridden, each
// under overriddenNote, and a section whose every key is.
func commentOut(text []byte, overridden map[string]bool) ([]byte, error) {
	root, err := singleDocument(text, "")
	if err != nil || root == nil {
		return nil, docError("", "it could not be written")
	}
	type entry struct {
		path      string
		line      int
		movable   bool
		commented bool
	}
	var entries []*entry
	var walk func(m *yaml.Node, prefix string) bool // reports whether every key under m is overridden
	walk = func(m *yaml.Node, prefix string) bool {
		all := true
		for i := 0; i+1 < len(m.Content); i += 2 {
			k := m.Content[i]
			path := strings.TrimPrefix(prefix+"."+k.Value, ".")
			e := &entry{path: path, line: k.Line, movable: movableIndex(path) >= 0}
			entries = append(entries, e)
			if e.movable {
				e.commented = overridden[path]
			} else {
				e.commented = walk(m.Content[i+1], path)
			}
			all = all && e.commented
		}
		return all
	}
	walk(root, "")
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	commented := make([]bool, len(lines)+1)
	note := make([]bool, len(lines)+1)
	for i, e := range entries {
		if !e.commented {
			continue
		}
		end := len(lines)
		if e.movable {
			note[e.line] = true
			for _, later := range entries[i+1:] {
				if later.line > e.line {
					end = later.line - 1
					break
				}
			}
		} else {
			end = e.line
		}
		for l := e.line; l <= end && l <= len(lines); l++ {
			commented[l] = true
		}
	}
	var b strings.Builder
	for i, line := range lines {
		indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
		if note[i+1] {
			b.WriteString(indent + overriddenNote + "\n")
		}
		if commented[i+1] {
			line = indent + "# " + line[len(indent):]
		}
		b.WriteString(line + "\n")
	}
	return []byte(b.String()), nil
}

func documentFromFile(fileRaw []byte) ([]byte, []string, []string, error) {
	c := &Config{}
	if err := yamlStrict(fileRaw, c); err != nil {
		return nil, nil, nil, explain(fileRaw, "config.yaml", nil, fmt.Errorf("config: parse: %w", err))
	}
	fileSets := fileSetsOf(fileRaw)
	if fileSets == nil {
		return nil, nil, nil, errors.New("config: config.yaml is too large to examine")
	}
	nodes := map[string]*yaml.Node{}
	var paths, skipped []string
	for _, k := range Movable {
		if !fileSets(k.Path) {
			continue
		}
		v := cfgField(c, k.Path)
		if v.Kind() == reflect.Pointer && v.IsNil() {
			skipped = append(skipped, k.Path) // written with no value: a document holds no null
			continue
		}
		n := valueNode(v)
		one, err := encodeYAML(tree(map[string]*yaml.Node{k.Path: n}))
		if err == nil {
			_, err = parseDocument(one)
		}
		if err != nil {
			// Intentional: the refusal is dropped, not returned — a value a document can't hold (an
			// inline api_token, a trusted proxy other than cloudflare) stays in config.yaml.
			skipped = append(skipped, k.Path)
			continue
		}
		nodes[k.Path] = n
		paths = append(paths, k.Path)
	}
	if len(nodes) == 0 {
		return []byte{}, paths, skipped, nil
	}
	d, err := nodesDocument(nodes)
	if err != nil {
		return nil, nil, nil, err
	}
	// Intentional: a value the dashboard settings would refuse (one config.yaml breaks a rule new in
	// v0.37.0 with, used with a load warning) is not taken either; it stays in config.yaml.
	m := newMerge(fileRaw, d)
	for _, p := range d.paths {
		if ps, err := m.valueProblems(p); err != nil || len(ps) > 0 {
			delete(nodes, p)
			paths = slices.DeleteFunc(paths, func(q string) bool { return q == p })
			skipped = append(skipped, p)
		}
	}
	sort.Slice(skipped, func(i, j int) bool { return movableIndex(skipped[i]) < movableIndex(skipped[j]) })
	if len(nodes) == 0 {
		return []byte{}, paths, skipped, nil
	}
	if d, err = nodesDocument(nodes); err != nil {
		return nil, nil, nil, err
	}
	doc, err := d.canonical()
	return doc, paths, skipped, err
}

// nodesDocument is the document holding values by Movable path.
func nodesDocument(nodes map[string]*yaml.Node) (*document, error) {
	out, err := encodeYAML(tree(nodes))
	if err != nil {
		return nil, docError("", "it could not be written")
	}
	return parseDocument(out)
}
