package yamldiag

import (
	"errors"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// parseRoot parses the first document (the one the decoders read) and returns its top node, nil for
// an empty file.
func parseRoot(raw []byte) (root *yaml.Node, err error) {
	defer func() {
		if recover() != nil {
			root, err = nil, errors.New("yaml: the file could not be parsed")
		}
	}()
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		return doc.Content[0], nil
	}
	return nil, nil
}

func newIndex(raw []byte) (*Index, error) {
	if len(raw) > MaxInput {
		return nil, errors.New("yaml: the file is too large to examine")
	}
	root, err := parseRoot(raw)
	if err != nil {
		return nil, err
	}
	return &Index{root: root}, nil
}

func deref(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 8; i++ {
		n = n.Alias
	}
	return n
}

// keyName is the name the decoder gives the mapping key k when it decodes the mapping into a struct:
// a plain or quoted key's text, an alias (*name) as its anchor's key, a tagged key as yaml.v3
// decodes it into a string (a !!binary key is its base64 text decoded). "" for a key the decoder
// skips (a null key). ok is false for a key it can't decode — it then refuses the whole file.
func keyName(k *yaml.Node) (name string, ok bool) {
	if k.Kind == yaml.ScalarNode && k.Style&yaml.TaggedStyle == 0 {
		if isNull(k) {
			return "", true
		}
		return k.Value, true
	}
	var s string
	if err := Safe(func() error { return k.Decode(&s) }); err != nil {
		return "", false
	}
	return s, true
}

// child finds the key at the start of rest in the mapping m, by the name the decoder gives each key.
// unsure is true when m has a key the decoder can't read.
func child(m *yaml.Node, rest string) (k, v *yaml.Node, name string, unsure bool) {
	// Intentional: the longest key that is a prefix of the path wins, so a key that itself contains
	// dots ("example.com") is found.
	for i := 0; i+1 < len(m.Content); i += 2 {
		n, ok := keyName(m.Content[i])
		if !ok {
			unsure = true
			continue
		}
		if n == "" || !strings.HasPrefix(rest, n) || (k != nil && len(n) <= len(name)) {
			continue
		}
		if len(rest) == len(n) || rest[len(n)] == '.' || rest[len(n)] == '[' {
			k, v, name = m.Content[i], m.Content[i+1], n
		}
	}
	return k, v, name, unsure
}

// mergedChild finds the key at the start of rest among what the merges (<<) of the mapping m bring
// in, by the decoder's precedence (an earlier merge over a later one; a merged block's own keys over
// what it merges itself). via is the "<<" the key was reached through when that merge refers to an
// anchor (the outermost one), zero when every merge on the way is a mapping written in place.
func mergedChild(m *yaml.Node, rest string, depth int, budget *int) (k, v *yaml.Node, name string, via Pos, unsure bool) {
	if depth > maxDepth {
		return nil, nil, "", Pos{}, false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		mk, mv := m.Content[i], m.Content[i+1]
		if !isMerge(mk) {
			continue
		}
		items := []*yaml.Node{mv}
		if mv.Kind == yaml.SequenceNode {
			items = mv.Content
		}
		for _, item := range items {
			// Intentional: a budget, not only a depth — a block that merges itself several times
			// over fans out at every level.
			if *budget--; *budget < 0 {
				return nil, nil, "", Pos{}, unsure
			}
			block := deref(item)
			if block == nil || block.Kind != yaml.MappingNode {
				continue
			}
			var u bool
			if k, v, name, u = child(block, rest); k == nil {
				var u2 bool
				k, v, name, via, u2 = mergedChild(block, rest, depth+1, budget)
				u = u || u2
			}
			unsure = unsure || u
			if k == nil {
				continue
			}
			if item.Kind == yaml.AliasNode {
				via = Pos{mk.Line, mk.Column}
			}
			return k, v, name, via, unsure
		}
	}
	return nil, nil, "", Pos{}, unsure
}

// lookup follows path; ok is false when it stops early, and key/val are then the nearest parent.
// via is where the path leaves the lines it is written on: the first alias (*name) it goes through,
// or the "<<" of the first merge of an anchor that brings one of its keys in; zero when the path
// crosses neither. unsure is true when it stopped at a mapping holding a key the decoder can't read
// (that key may be the one looked for).
func (ix *Index) lookup(path string) (key, val *yaml.Node, via Pos, ok, unsure bool) {
	if ix == nil || ix.root == nil {
		return nil, nil, Pos{}, false, false
	}
	val = ix.root
	rest := path
	budget := maxNodes
	for depth := 0; rest != ""; depth++ {
		cur := deref(val)
		if cur == nil || depth > maxDepth {
			return key, val, via, false, false
		}
		if val.Kind == yaml.AliasNode && via == (Pos{}) {
			via = Pos{val.Line, val.Column}
		}
		if rest[0] == '[' {
			end := strings.IndexByte(rest, ']')
			if end < 0 || cur.Kind != yaml.SequenceNode {
				return key, val, via, false, false
			}
			i, err := strconv.Atoi(rest[1:end])
			if err != nil || i < 0 || i >= len(cur.Content) {
				return key, val, via, false, false
			}
			key, val, rest = nil, cur.Content[i], rest[end+1:]
		} else {
			if cur.Kind != yaml.MappingNode {
				return key, val, via, false, false
			}
			k, v, name, u := child(cur, rest)
			if k == nil { // a key that comes from a merge (<<: *anchor)
				var merge Pos
				var u2 bool
				if k, v, name, merge, u2 = mergedChild(cur, rest, depth, &budget); k != nil && via == (Pos{}) {
					via = merge
				}
				u = u || u2
			}
			if k == nil {
				return key, val, via, false, u
			}
			key, val, rest = k, v, rest[len(name):]
		}
		rest = strings.TrimPrefix(rest, ".")
	}
	return key, val, via, true, false
}

// pos is where a problem about path is shown. Intentional: a path that goes through an alias or a
// merge of an anchor is shown at that alias or "<<", not at the value. The value's lines are the
// anchor's own key's, where it may be right, and the walk places its problems the same way
// (walker.through).
func (ix *Index) pos(path string) (Pos, bool) {
	key, val, via, ok, _ := ix.lookup(path)
	if via != (Pos{}) {
		return via, ok
	}
	return posOf(key, val), ok
}
