package schemas

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/jsonschema"
	"github.com/daboss2003/mooring/internal/yamldiag"
	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "rewrite site/schema/*.schema.json from the Go types")

// repoRoot is the repository root, from this package's directory.
const repoRoot = "../.."

func committedPath(name string) string {
	return filepath.Join(repoRoot, "site", "schema", File(name))
}

// document is one of the three schemas with the type it describes.
type document struct {
	name string
	root reflect.Type
	opts jsonschema.Options
	raw  []byte
	tree map[string]any
}

func documents(t *testing.T) []document {
	t.Helper()
	docs := []document{
		{name: NameConfig, root: reflect.TypeOf(config.Config{}), opts: configOptions()},
		{name: NameMooring, root: reflect.TypeOf(definition.Definition{}), opts: appOptions()},
		{name: NameHost, root: reflect.TypeOf(definition.Host{}), opts: hostOptions()},
	}
	if got := Names(); len(got) != len(docs) {
		t.Fatalf("Names() = %v", got)
	}
	for i := range docs {
		d := &docs[i]
		if Names()[i] != d.name {
			t.Fatalf("Names() = %v", Names())
		}
		raw, err := ByName(d.name)
		if err != nil {
			t.Fatalf("%s: %v", d.name, err)
		}
		d.raw = raw
		if err := json.Unmarshal(raw, &d.tree); err != nil {
			t.Fatalf("%s: not JSON: %v", d.name, err)
		}
	}
	return docs
}

// The committed files are what the code generates. They are published and packaged as files, so a
// change to a config type, a definition type or a side table must be committed with them.
func TestGolden(t *testing.T) {
	for _, d := range documents(t) {
		path := committedPath(d.name)
		if *update {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, d.raw, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v\nrefresh with: go test ./internal/schemas -run TestGolden -update", err)
		}
		if !bytes.Equal(d.raw, want) {
			t.Errorf("site/schema/%s is not what the code generates.\nRefresh it with: go test ./internal/schemas -run TestGolden -update\nthen commit the file.", File(d.name))
		}
		again, err := ByName(d.name)
		if err != nil || !bytes.Equal(again, d.raw) {
			t.Errorf("%s: a second run differs (err %v)", d.name, err)
		}
	}
	if _, err := ByName("compose"); err == nil {
		t.Error("ByName accepted an unknown name")
	}
}

var (
	urlRe = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)
	// A path of a machine: a home, a temp or a system directory, or a Windows drive.
	localPathRe   = regexp.MustCompile(`(^|[^A-Za-z0-9_.:/-])(/(Users|home|root|private|tmp|var|etc|opt|usr|mnt|srv)\b|[A-Za-z]:\\|~/)`)
	credentialRes = []*regexp.Regexp{
		regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`), // a key, a token or a hash
		regexp.MustCompile(`AKIA[0-9A-Z]{12,}`),
		regexp.MustCompile(`-----BEGIN`),
		regexp.MustCompile(`\$argon2`),
		regexp.MustCompile(`(?i)\b(gh[pousr]_|xox[abprs]-|sk-|bearer )`),
		regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}`), // an email address
	}
)

// leak is what a published schema must not carry, found in text; "" when there is none.
func leak(text string) string {
	for _, u := range urlRe.FindAllString(text, -1) {
		if u != jsonschema.Draft && !strings.HasPrefix(u, BaseURL) {
			return "a URL that is not the public site: " + u
		}
	}
	if m := localPathRe.FindString(text); m != "" {
		return "a local path: " + m
	}
	for _, re := range credentialRes {
		if m := re.FindString(text); m != "" {
			return "something shaped like a credential or an address: " + m
		}
	}
	return ""
}

func TestLeakFinder(t *testing.T) {
	for _, s := range []string{
		`"x": "https://example.com/a"`, `see http://internal.host/x`, `file:///Users/me/x`,
		`"/Users/me/project"`, `at /home/op/app`, `(/etc/mooring/config.yaml)`, `C:\work`, `~/src`,
		`"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`, `AKIAIOSFODNN7EXAMPLE`, `-----BEGIN PRIVATE KEY-----`,
		`$argon2id$v=19$m=8192`, `ghp_abc`, `ops@example.com`,
	} {
		if leak(s) == "" {
			t.Errorf("not caught: %s", s)
		}
	}
	for _, s := range []string{
		`"$schema": "` + jsonschema.Draft + `"`, `"$id": "` + BaseURL + `config.schema.json"`,
		`"pattern": ` + quote(durationPattern), `"image_update_check_enabled"`, `config.yaml`, "`mooring config check`",
	} {
		if l := leak(s); l != "" {
			t.Errorf("%s: %s", s, l)
		}
	}
}

// Every schema is JSON with the draft, its public URL, a title and a description, and carries
// nothing of the machine it was generated on.
func TestSchemaEnvelope(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(filepath.Dir(wd))
	for _, d := range documents(t) {
		for _, raw := range [][]byte{d.raw, mustRead(t, committedPath(d.name))} {
			var tree map[string]any
			if err := json.Unmarshal(raw, &tree); err != nil {
				t.Fatalf("%s: not JSON: %v", d.name, err)
			}
			if tree["$schema"] != jsonschema.Draft {
				t.Errorf("%s: $schema = %v", d.name, tree["$schema"])
			}
			if want := "https://daboss2003.github.io/mooring/schema/" + d.name + ".schema.json"; tree["$id"] != want {
				t.Errorf("%s: $id = %v, want %s", d.name, tree["$id"], want)
			}
			for _, k := range []string{"title", "description"} {
				if s, _ := tree[k].(string); strings.TrimSpace(s) == "" {
					t.Errorf("%s: no %s", d.name, k)
				}
			}
			if tree["type"] != "object" || tree["additionalProperties"] != false {
				t.Errorf("%s: the root is not a closed object", d.name)
			}
			if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.Contains(raw, []byte("\r")) || bytes.Contains(raw, []byte("\t")) {
				t.Errorf("%s: not two-space indented text ending in one newline", d.name)
			}
			if l := leak(string(raw)); l != "" {
				t.Errorf("%s: %s", d.name, l)
			}
			// The folder name alone is no sign of a leak: a clone is named mooring by default, and the
			// schemas say mooring/ themselves (the $id URL, apiVersion mooring/v1). A source path is.
			base := filepath.Base(root)
			if bytes.Contains(raw, []byte(root)) || bytes.Contains(raw, []byte(base+"/internal/")) || bytes.Contains(raw, []byte(base+"/cmd/")) {
				t.Errorf("%s: names the checkout directory", d.name)
			}
			if host, err := os.Hostname(); err == nil && len(host) > 3 && bytes.Contains(raw, []byte(host)) {
				t.Errorf("%s: names this machine", d.name)
			}
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// --- key agreement with the strict decoder ---------------------------------------------------

// seg is one step of a path into a document: a key, a list item or a map entry.
type seg struct {
	key  string
	kind byte // 'k' key, 'i' list item, 'm' map entry
}

// nest writes a YAML document that holds leaf at path and nothing else.
func nest(path []seg, leaf string) string {
	out := leaf
	for i := len(path) - 1; i >= 0; i-- {
		switch path[i].kind {
		case 'i':
			out = "[" + out + "]"
		case 'm':
			out = "{entry: " + out + "}"
		default:
			out = "{" + path[i].key + ": " + out + "}"
		}
	}
	return out + "\n"
}

func show(path []seg) string {
	var b strings.Builder
	for _, s := range path {
		switch s.kind {
		case 'i':
			b.WriteString("[]")
		case 'm':
			b.WriteString(".*")
		default:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.key)
		}
	}
	return b.String()
}

func strictDecode(root reflect.Type, doc string) error {
	dec := yaml.NewDecoder(strings.NewReader(doc))
	dec.KnownFields(true)
	return dec.Decode(reflect.New(root).Interface())
}

// unknownKeys is how many unknown keys yamldiag's own walk of the type finds in doc.
func unknownKeys(root reflect.Type, doc string) int {
	n := 0
	for _, p := range yamldiag.Explain([]byte(doc), root, nil, yamldiag.Options{}).Problems {
		if p.Kind == yamldiag.KindUnknownKey {
			n++
		}
	}
	return n
}

const notAKey = "zz_not_a_key"

// hasType: the node's "type" is name, or a list with name.
func hasType(node map[string]any, name string) bool {
	switch t := node["type"].(type) {
	case string:
		return t == name
	case []any:
		return slices.Contains(t, any(name))
	}
	return false
}

// selfDescribed: the node's shape comes from a side table (a type that decodes itself), not from
// struct fields; its keys are checked by TestCustomTypeShapes.
func selfDescribed(node map[string]any) bool {
	_, any := node["anyOf"]
	_, one := node["oneOf"]
	return any || one
}

// schemaKeys calls visit for every object the schema describes by its fields, with its keys.
func schemaKeys(node map[string]any, path []seg, visit func(path []seg, keys []string)) {
	if selfDescribed(node) {
		return
	}
	if items, ok := node["items"].(map[string]any); ok {
		schemaKeys(items, append(slices.Clone(path), seg{kind: 'i'}), visit)
	}
	if ap, ok := node["additionalProperties"].(map[string]any); ok {
		schemaKeys(ap, append(slices.Clone(path), seg{kind: 'm'}), visit)
	}
	props, ok := node["properties"].(map[string]any)
	if !ok {
		return
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	visit(path, keys)
	for _, k := range keys {
		schemaKeys(props[k].(map[string]any), append(slices.Clone(path), seg{key: k, kind: 'k'}), visit)
	}
}

// Schema → decoder: a file with only one key of the schema is accepted by the strict decoder (and
// by yamldiag's walk of the same type), and a key the schema does not have is refused as unknown
// in every object the schema closes.
func TestSchemaKeysAreDecoderKeys(t *testing.T) {
	for _, d := range documents(t) {
		objects, keys := 0, 0
		schemaKeys(d.tree, nil, func(path []seg, names []string) {
			objects++
			for _, k := range names {
				keys++
				at := append(slices.Clone(path), seg{key: k, kind: 'k'})
				doc := nest(at, "null")
				if err := strictDecode(d.root, doc); err != nil {
					t.Errorf("%s: key %s is in the schema but the decoder refuses it: %v", d.name, show(at), err)
				}
				if n := unknownKeys(d.root, doc); n != 0 {
					t.Errorf("%s: key %s is in the schema but yamldiag calls it unknown", d.name, show(at))
				}
			}
			at := append(slices.Clone(path), seg{key: notAKey, kind: 'k'})
			doc := nest(at, "null")
			err := strictDecode(d.root, doc)
			if err == nil || !strings.Contains(err.Error(), "field "+notAKey+" not found") {
				t.Errorf("%s: %s is closed in the schema but the decoder takes any key there: %v", d.name, show(path), err)
			}
			if n := unknownKeys(d.root, doc); n != 1 {
				t.Errorf("%s: %s is closed in the schema but yamldiag found %d unknown keys there", d.name, show(path), n)
			}
		})
		t.Logf("%s: %d keys in %d objects", d.name, keys, objects)
		if min := map[string]int{NameConfig: 150, NameMooring: 150, NameHost: 15}[d.name]; keys < min {
			t.Errorf("%s: only %d keys checked", d.name, keys)
		}
	}
}

// Decoder → schema: every key the strict decoder accepts for a struct is a key of the schema. The
// candidates come from the struct itself, read without the generator: each field's yaml tag name
// and its lowercased Go name.
func TestDecoderKeysAreSchemaKeys(t *testing.T) {
	for _, d := range documents(t) {
		accepted := 0
		var walk func(typ reflect.Type, node map[string]any, path []seg)
		walk = func(typ reflect.Type, node map[string]any, path []seg) {
			for typ.Kind() == reflect.Ptr {
				typ = typ.Elem()
			}
			if _, custom := d.opts.Types[typ]; custom {
				if !selfDescribed(node) && node["type"] == nil {
					t.Errorf("%s: %s has no schema", d.name, show(path))
				}
				return
			}
			switch typ.Kind() {
			case reflect.Slice, reflect.Array:
				items, ok := node["items"].(map[string]any)
				if !hasType(node, "array") || !ok {
					t.Errorf("%s: %s is a list but the schema says %v", d.name, show(path), node["type"])
					return
				}
				walk(typ.Elem(), items, append(slices.Clone(path), seg{kind: 'i'}))
			case reflect.Map:
				ap, ok := node["additionalProperties"].(map[string]any)
				if !hasType(node, "object") || !ok {
					t.Errorf("%s: %s is a map but the schema says %v", d.name, show(path), node["type"])
					return
				}
				walk(typ.Elem(), ap, append(slices.Clone(path), seg{kind: 'm'}))
			case reflect.Struct:
				props, _ := node["properties"].(map[string]any)
				if !hasType(node, "object") || node["additionalProperties"] != false || props == nil {
					t.Errorf("%s: %s is a struct but the schema is not a closed object", d.name, show(path))
					return
				}
				for i := 0; i < typ.NumField(); i++ {
					f := typ.Field(i)
					tagName, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
					for _, k := range slices.Compact([]string{tagName, strings.ToLower(f.Name)}) {
						if k == "" || k == "-" {
							continue
						}
						at := append(slices.Clone(path), seg{key: k, kind: 'k'})
						if strictDecode(d.root, nest(at, "null")) != nil {
							continue // not a key of the file
						}
						accepted++
						sub, ok := props[k].(map[string]any)
						if slices.Contains(d.opts.Omit, show(at)) {
							if ok {
								t.Errorf("%s: %s is omitted by the side table but is in the schema", d.name, show(at))
							}
							continue
						}
						if !ok {
							t.Errorf("%s: the decoder accepts %s but the schema does not have it", d.name, show(at))
							continue
						}
						walk(f.Type, sub, at)
					}
				}
			}
		}
		walk(d.root, d.tree, nil)
		if min := map[string]int{NameConfig: 150, NameMooring: 150, NameHost: 15}[d.name]; accepted < min {
			t.Errorf("%s: only %d decoder keys checked", d.name, accepted)
		}
	}
}

// schemaNodes calls visit for every schema below the root that the generator wrote from a Go type:
// each key, list item and map value. A type that decodes itself is visited, not entered.
func schemaNodes(node map[string]any, path []seg, visit func(path []seg, node map[string]any)) {
	if len(path) > 0 {
		visit(path, node)
	}
	if selfDescribed(node) {
		return
	}
	if items, ok := node["items"].(map[string]any); ok {
		schemaNodes(items, append(slices.Clone(path), seg{kind: 'i'}), visit)
	}
	if ap, ok := node["additionalProperties"].(map[string]any); ok {
		schemaNodes(ap, append(slices.Clone(path), seg{kind: 'm'}), visit)
	}
	props, _ := node["properties"].(map[string]any)
	for k, sub := range props {
		schemaNodes(sub.(map[string]any), append(slices.Clone(path), seg{key: k, kind: 'k'}), visit)
	}
}

// Every value of the three documents may be written with no value: at each key, list item and map
// value the schema accepts a null, and the strict decoder of the real type accepts the same file,
// for each spelling of null. (Validation may still want the key: see nullNeedsKeys.) The document
// itself is an object only.
func TestEveryValueMayBeNull(t *testing.T) {
	for _, d := range documents(t) {
		if d.tree["type"] != "object" {
			t.Errorf("%s: the root's type is %v, want object alone", d.name, d.tree["type"])
		}
		if err := check(d.tree, nil, ""); err == nil {
			t.Errorf("%s: the schema accepts a null document", d.name)
		}
		visited, lists, maps, custom := 0, 0, 0, 0
		schemaNodes(d.tree, nil, func(path []seg, node map[string]any) {
			visited++
			switch {
			case selfDescribed(node) && node["type"] == nil:
				custom++
			case path[len(path)-1].kind == 'i':
				lists++
			case path[len(path)-1].kind == 'm':
				maps++
			}
			if err := check(node, nil, show(path)); err != nil {
				t.Errorf("%s: %s does not accept a null: %v", d.name, show(path), err)
			}
			for _, null := range []string{"null", "~", ""} {
				doc := nest(path, null)
				if err := strictDecode(d.root, doc); err != nil {
					t.Errorf("%s: %s: the decoder refuses %q: %v", d.name, show(path), null, err)
				}
				if v, err := decodeYAML([]byte(doc)); err != nil {
					t.Errorf("%s: %s: %v", d.name, show(path), err)
				} else if err := check(d.tree, v, ""); err != nil {
					t.Errorf("%s: %s: the schema flags a file with only that null: %v", d.name, show(path), err)
				}
			}
		})
		t.Logf("%s: %d values (%d list items, %d map values, %d of types that decode themselves)", d.name, visited, lists, maps, custom)
		min := map[string][4]int{NameConfig: {180, 12, 0, 20}, NameMooring: {180, 15, 2, 3}, NameHost: {20, 3, 0, 0}}[d.name]
		if visited < min[0] || lists < min[1] || maps < min[2] || custom < min[3] {
			t.Errorf("%s: only %d values, %d list items, %d map values, %d self-decoding", d.name, visited, lists, maps, custom)
		}
	}
}

// --- a minimal evaluator of the keywords the schemas use -------------------------------------

// evalKeywords are the JSON Schema keywords the generated schemas use; check implements exactly
// these (it is not a validator library).
var evalKeywords = []string{"$schema", "$id", "title", "description",
	"type", "enum", "pattern", "maxLength", "properties", "additionalProperties", "required", "items", "anyOf"}

func isType(name string, v any) bool {
	switch name {
	case "null":
		return v == nil
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "integer":
		// draft-07: a number with a zero fraction is an integer (8080.0, 1e3).
		switch n := v.(type) {
		case int, int64, uint64:
			return true
		case float64:
			return n == math.Trunc(n) && !math.IsInf(n, 0)
		}
	case "number":
		switch v.(type) {
		case int, int64, uint64, float64:
			return true
		}
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	}
	return false
}

func sameValue(a, b any) bool {
	num := func(v any) (float64, bool) {
		switch n := v.(type) {
		case int:
			return float64(n), true
		case int64:
			return float64(n), true
		case uint64:
			return float64(n), true
		case float64:
			return n, true
		}
		return 0, false
	}
	if x, ok := num(a); ok {
		y, ok := num(b)
		return ok && x == y
	}
	return reflect.DeepEqual(a, b)
}

// check reports the first place value v breaks schema s, or nil.
func check(s map[string]any, v any, at string) error {
	if at == "" {
		at = "the document"
	}
	if alts, ok := s["anyOf"].([]any); ok {
		var first error
		matched := false
		for _, a := range alts {
			err := check(a.(map[string]any), v, at)
			if err == nil {
				matched = true
				break
			}
			if first == nil {
				first = err
			}
		}
		if !matched {
			return fmt.Errorf("%s matches none of the accepted shapes (first: %v)", at, first)
		}
	}
	switch want := s["type"].(type) {
	case string:
		if !isType(want, v) {
			return fmt.Errorf("%s must be %s, found %T", at, want, v)
		}
	case []any:
		if !slices.ContainsFunc(want, func(n any) bool { return isType(n.(string), v) }) {
			return fmt.Errorf("%s must be one of %v, found %T", at, want, v)
		}
	}
	if enum, ok := s["enum"].([]any); ok {
		if !slices.ContainsFunc(enum, func(e any) bool { return sameValue(e, v) }) {
			return fmt.Errorf("%s must be one of %v, found %v", at, enum, v)
		}
	}
	if max, ok := s["maxLength"].(float64); ok {
		if str, isStr := v.(string); isStr && float64(utf8.RuneCountInString(str)) > max {
			return fmt.Errorf("%s is longer than %v", at, max)
		}
	}
	if p, ok := s["pattern"].(string); ok {
		if str, isStr := v.(string); isStr && !regexp.MustCompile(p).MatchString(str) {
			return fmt.Errorf("%s does not match %s", at, p)
		}
	}
	switch val := v.(type) {
	case map[string]any:
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				if _, has := val[r.(string)]; !has {
					return fmt.Errorf("%s needs %s", at, r)
				}
			}
		}
		props, _ := s["properties"].(map[string]any)
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			sub, known := props[k].(map[string]any)
			if !known {
				switch ap := s["additionalProperties"].(type) {
				case bool:
					if !ap {
						return fmt.Errorf("%s has no key %q", at, k)
					}
					continue
				case map[string]any:
					sub = ap
				default:
					continue
				}
			}
			if err := check(sub, val[k], at+"."+k); err != nil {
				return err
			}
		}
	case []any:
		if items, ok := s["items"].(map[string]any); ok {
			for i, e := range val {
				if err := check(items, e, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// checkYAML decodes one YAML document as an editor reads it and checks it against the schema.
func checkYAML(s map[string]any, doc string) error {
	v, err := decodeYAML([]byte(doc))
	if err != nil {
		return fmt.Errorf("not YAML: %w", err)
	}
	return check(s, v, "")
}

// decodeYAML reads one document into maps, lists and scalars the way an editor does. The YAML
// language server reads YAML 1.2's core schema, which is not what yaml.v3 resolves: to an editor
// `yes`, `2026-01-31` and `8_080` are strings, and only true/True/TRUE and false/False/FALSE are
// booleans. A mapping key is its text. Aliases and merge keys are followed.
func decodeYAML(raw []byte) (any, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Kind == 0 {
		return nil, nil // an empty document
	}
	return editorValue(&doc), nil
}

var (
	coreNull  = regexp.MustCompile(`^(~|null|Null|NULL|)$`)
	coreBool  = regexp.MustCompile(`^(true|True|TRUE|false|False|FALSE)$`)
	coreInt   = regexp.MustCompile(`^([-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$`)
	coreFloat = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`)
	coreInf   = regexp.MustCompile(`^[-+]?\.(inf|Inf|INF)$`)
	coreNaN   = regexp.MustCompile(`^\.(nan|NaN|NAN)$`)
)

func editorValue(n *yaml.Node) any {
	switch n.Kind {
	case yaml.DocumentNode:
		return editorValue(n.Content[0])
	case yaml.AliasNode:
		return editorValue(n.Alias)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			out = append(out, editorValue(c))
		}
		return out
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		var merged []any
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind == yaml.ScalarNode && k.Value == "<<" && k.Style == 0 {
				if m := editorValue(v); m != nil {
					if list, ok := m.([]any); ok {
						merged = append(merged, list...)
					} else {
						merged = append(merged, m)
					}
				}
				continue
			}
			if k.Kind == yaml.ScalarNode && k.Style == 0 && k.Tag != "!!str" && coreNull.MatchString(k.Value) {
				// Intentional: a null key ("~: 2") names nothing. The decoder skips it in a struct
				// (the pinned corpus has such a file, accepted), and no schema can list it.
				continue
			}
			out[k.Value] = editorValue(v)
		}
		for _, m := range merged {
			if from, ok := m.(map[string]any); ok {
				for k, v := range from {
					if _, set := out[k]; !set {
						out[k] = v
					}
				}
			}
		}
		return out
	}
	// A scalar. Quoted and block text is a string; an explicit tag decides; plain text is resolved
	// by the core schema.
	v, tag := n.Value, ""
	if n.Style&yaml.TaggedStyle != 0 {
		tag = n.ShortTag()
	}
	quoted := n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
	switch {
	case tag == "!!str" || tag == "!!binary" || (tag == "" && quoted):
		return v
	case tag == "!!null" || (tag == "" && coreNull.MatchString(v)):
		return nil
	case tag == "!!bool" || (tag == "" && coreBool.MatchString(v)):
		return strings.EqualFold(v, "true")
	case coreInt.MatchString(v) && (tag == "" || tag == "!!int" || tag == "!!float"):
		text, base := strings.TrimPrefix(v, "+"), 10
		if rest, ok := strings.CutPrefix(text, "0o"); ok {
			text, base = rest, 8
		} else if rest, ok := strings.CutPrefix(text, "0x"); ok {
			text, base = rest, 16
		}
		if i, err := strconv.ParseInt(text, base, 64); err == nil {
			return i
		}
		f, _ := strconv.ParseFloat(text, 64)
		return f
	case coreFloat.MatchString(v) && (tag == "" || tag == "!!float"):
		f, _ := strconv.ParseFloat(v, 64)
		return f
	case coreInf.MatchString(v) && (tag == "" || tag == "!!float"):
		return math.Inf(1)
	case coreNaN.MatchString(v) && (tag == "" || tag == "!!float"):
		return math.NaN()
	}
	return v
}

func TestDecodeYAMLReadsAsAnEditor(t *testing.T) {
	for doc, want := range map[string]any{
		"v:": nil, "v: ~": nil, "v: null": nil, "v: NULL": nil, `v: ""`: "", "v: nul": "nul", "v: !!str": "",
		"v: true": true, "v: False": false, "v: yes": "yes", "v: On": "On", "v: n": "n", `v: "true"`: "true", "v: tRue": "tRue",
		"v: 12": int64(12), "v: -3": int64(-3), "v: +3": int64(3), "v: 0x1F": int64(31), "v: 0o17": int64(15), "v: 017": int64(17),
		"v: 8_080": "8_080", "v: 0b101": "0b101", "v: '12'": "12", "v: !!str 12": "12", "v: !!int 12": int64(12),
		"v: 1.5": 1.5, "v: 8080.0": 8080.0, "v: 1e3": 1000.0, "v: .5": 0.5, "v: 1.2.3": "1.2.3", "v: 99999999999999999999": 1e20,
		"v: 2026-01-31": "2026-01-31", "v: 30s": "30s", "v: |\n  12": "12", "v: [1, a, ~]": []any{int64(1), "a", nil},
		"1: a": map[string]any{"1": "a"}, "true: a": map[string]any{"true": "a"},
		"a: &x {k: 1, j: 2}\nv:\n  <<: *x\n  k: 3": map[string]any{"k": int64(3), "j": int64(2)},
		"a: &x [1]\nv: *x":                         []any{int64(1)},
	} {
		got, err := decodeYAML([]byte(doc))
		if err != nil {
			t.Errorf("%s: %v", doc, err)
			continue
		}
		m := got.(map[string]any)
		if w, ok := want.(map[string]any); ok && m["v"] == nil {
			if !reflect.DeepEqual(m, w) {
				t.Errorf("%s: %#v, want %#v", doc, m, w)
			}
			continue
		}
		if !reflect.DeepEqual(m["v"], want) {
			t.Errorf("%s: %#v, want %#v", doc, m["v"], want)
		}
	}
	if v, err := decodeYAML([]byte("{~: 2, a: 1}")); err != nil || !reflect.DeepEqual(v, map[string]any{"a": int64(1)}) {
		t.Errorf("a null key: %#v, %v", v, err)
	}
	if v, err := decodeYAML(nil); v != nil || err != nil {
		t.Errorf("an empty document: %#v, %v", v, err)
	}
	if _, err := decodeYAML([]byte("a: [")); err == nil {
		t.Error("broken YAML was read")
	}
}

// The evaluator knows every keyword the schemas use: a new keyword in the generator or a side table
// must be added to check, or these tests would pass by ignoring it.
func TestEvaluatorCoversTheKeywords(t *testing.T) {
	for _, d := range documents(t) {
		var walk func(node any, inProps bool)
		walk = func(node any, inProps bool) {
			switch n := node.(type) {
			case map[string]any:
				for k, v := range n {
					if !inProps && !slices.Contains(evalKeywords, k) {
						t.Errorf("%s: keyword %q is not evaluated by the tests", d.name, k)
					}
					walk(v, !inProps && k == "properties")
				}
			case []any:
				for _, e := range n {
					walk(e, false)
				}
			}
		}
		walk(d.tree, false)
	}
	s := map[string]any{}
	if err := json.Unmarshal([]byte(`{"type": "object", "additionalProperties": false, "required": ["a"], "properties": {
		"a": {"type": "string", "enum": ["x", "y"]},
		"n": {"type": ["integer", "null"]},
		"f": {"type": "number"},
		"l": {"type": "array", "items": {"type": "boolean"}},
		"m": {"type": "object", "additionalProperties": {"type": "string", "pattern": "^a+$"}},
		"u": {"anyOf": [{"type": "string"}, {"type": "integer", "enum": [0]}]},
		"b": {"type": ["boolean", "string", "null"], "pattern": "^(yes|no)$"},
		"e": {"type": ["string", "null"], "enum": ["x", null]},
		"o": {"type": ["string", "null"], "anyOf": [{"enum": ["x", null]}, {"maxLength": 0}]},
		"s": {"type": ["string", "number", "boolean", "null"]},
		"t": {"type": ["object", "null"], "additionalProperties": false, "properties": {"k": {"type": ["array", "null"], "items": {"type": ["integer", "null"]}}}}}}`), &s); err != nil {
		t.Fatal(err)
	}
	for doc, ok := range map[string]bool{
		"a: x": true, "a: z": false, "a: 1": false, "b: 1": false, "n: 1": false, "{}": false, "[]": false,
		"{a: x, n: 3}": true, "{a: x, n: }": true, "{a: x, n: 1.5}": false, "{a: x, n: '3'}": false,
		"{a: x, f: 1.5}": true, "{a: x, f: 2}": true, "{a: x, f: no}": false,
		"{a: x, l: [true, false]}": true, "{a: x, l: [true, 1]}": false, "{a: x, l: true}": false,
		"{a: x, m: {k: aaa}}": true, "{a: x, m: {k: ab}}": false, "{a: x, m: [a]}": false,
		"{a: x, u: s}": true, "{a: x, u: 0}": true, "{a: x, u: 1}": false, "{a: x, u: [s]}": false,
		"{a: x, b: true}": true, "{a: x, b: yes}": true, "{a: x, b: }": true, "{a: x, b: 'no'}": true,
		"{a: x, b: ture}": false, "{a: x, b: 'true'}": false, "{a: x, b: 1}": false, "{a: x, b: [true]}": false,
		"{a: x, e: x}": true, "{a: x, e: }": true, "{a: x, e: ~}": true, "{a: x, e: ''}": false, "{a: x, e: y}": false, "{a: x, e: 1}": false,
		"{a: x, o: x}": true, "{a: x, o: }": true, "{a: x, o: ''}": true, "{a: x, o: y}": false, "{a: x, o: 1}": false, "{a: x, o: [x]}": false,
		"{a: x, s: text}": true, "{a: x, s: 1.5}": true, "{a: x, s: false}": true, "{a: x, s: }": true, "{a: x, s: [a]}": false, "{a: x, s: {k: v}}": false,
		"{a: x, t: }": true, "{a: x, t: {}}": true, "{a: x, t: {k: }}": true, "{a: x, t: {k: [1, ~, 2.0]}}": true,
		"{a: x, t: {k: [1.5]}}": false, "{a: x, t: {k: ['1']}}": false, "{a: x, t: {j: 1}}": false, "{a: x, t: text}": false, "{a: x, t: []}": false,
	} {
		if err := checkYAML(s, doc); (err == nil) != ok {
			t.Errorf("%s: err = %v, want accepted = %v", doc, err, ok)
		}
	}
}
