// Package jsonschema generates a JSON Schema (draft-07) from a Go type that is decoded from YAML
// by gopkg.in/yaml.v3 with KnownFields(true). The schema is an editor aid (completion, unknown
// keys while typing): the decoder and the validation stay the authority on what is accepted.
//
// Rules:
//   - a struct is an object with additionalProperties false and one property per key, named as
//     yaml.v3 names it (see fields), in declaration order;
//   - a slice or array is an array with items; a map is an object with additionalProperties;
//   - a pointer is its element;
//   - a string kind is string, number or boolean: yaml.v3 stores the text of any scalar, so
//     `ref: 1.2`, `username: 1234` and `mem_limit: 1073741824` are read as written. A string key
//     with a closed set of values (Options.Enums) is a string of that set, plus "" where the set
//     lists it;
//   - a bool kind is boolean, or one of the YAML 1.1 words yaml.v3 still reads into a bool
//     (BoolWords), which an editor reading YAML 1.2 sees as strings. No other string passes, so a
//     typo and a quoted "true" (which yaml.v3 refuses) are flagged;
//   - integer kinds are integer and float kinds number: yaml.v3 refuses a string there. (It drops
//     the fraction of a number under an integer kind; "integer" flags that slip.);
//   - every value but the document itself may also be null: yaml.v3 leaves the field at its zero
//     value for `key:`, `key: ~` and `key: null`, of every kind, and drops or zeroes a null list
//     item or map value. That is what a section looks like with all its children commented out;
//   - a type that decodes itself (UnmarshalYAML, UnmarshalText) cannot be read from its fields: its
//     schema comes from Options.Types as written (yaml.v3 does not call the type for a null, so
//     the entry should accept null), and a missing entry is an error;
//   - nothing is required: which keys must be set is decided by validation, not by the types.
//
// Options adds what only validation knows, by YAML path ("edge.mode", "users[].role",
// "spec.compose.services.*.restart": "[]" is a list's items, ".*" a map's values). An entry whose
// path the type does not have is an error, so a renamed key cannot leave a stale entry behind.
package jsonschema

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Draft is the JSON Schema dialect of every generated schema.
const Draft = "http://json-schema.org/draft-07/schema#"

// BoolWords are the strings yaml.v3 reads into a Go bool besides the YAML 1.2 booleans (its
// decoder's "compatibility with the 1.1 spec", applied only when the target is a bool; quoted or
// not). The jsonschema tests check the list against the decoder.
var BoolWords = []string{
	"y", "Y", "yes", "Yes", "YES", "on", "On", "ON",
	"n", "N", "no", "No", "NO", "off", "Off", "OFF",
}

// BoolPattern matches exactly BoolWords.
var BoolPattern = "^(" + strings.Join(BoolWords, "|") + ")$"

// maxDepth bounds the nesting followed; a recursive type is an error, not a loop.
const maxDepth = 64

// Options is what the Go type does not say.
type Options struct {
	ID          string // $id: the URL the schema is published at
	Title       string
	Description string

	// Types is the schema of each type that decodes itself, as a JSON object.
	Types map[reflect.Type]json.RawMessage
	// Enums is the closed set of values of a string key, by path. "" in a set says validation
	// accepts the empty string too (as "unset"): it is accepted but not offered as a value.
	Enums map[string][]string
	// Omit lists keys the decoder still reads but validation always refuses: they are left out.
	Omit []string
}

type obsoleteUnmarshaler interface {
	UnmarshalYAML(unmarshal func(interface{}) error) error
}

var (
	unmarshalerType     = reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()
	obsoleteType        = reflect.TypeOf((*obsoleteUnmarshaler)(nil)).Elem()
	textUnmarshalerType = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
)

// opaque: the type decodes itself, so its keys and value types cannot be read from struct tags.
func opaque(t reflect.Type) bool {
	for _, i := range []reflect.Type{unmarshalerType, obsoleteType, textUnmarshalerType} {
		if t.Implements(i) || (t.Kind() != reflect.Ptr && reflect.PointerTo(t).Implements(i)) {
			return true
		}
	}
	return false
}

// field is one key of a struct as yaml.v3 reads it.
type field struct {
	name string
	typ  reflect.Type
}

// structInfo is the keys of a struct, in declaration order.
type structInfo struct {
	fields    []field
	inlineMap reflect.Type // element type of an inline map, nil without one
}

// fields lists the keys of struct t by yaml.v3's rules: the name is the yaml tag's first part, or
// the lowercased field name without one; "-" skips the field; an unexported field is skipped;
// ",inline" on a struct adds its keys to the parent and on a map takes every other key. An embedded
// struct without ",inline" is an ordinary key (yaml.v3 does not flatten it as encoding/json does).
// A key declared twice is refused by yaml.v3 when it first sees the type.
func fields(t reflect.Type, si *structInfo, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%s: inline structs nest too deep", t)
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" && !f.Anonymous {
			continue
		}
		tag := f.Tag.Get("yaml")
		if tag == "" && !strings.Contains(string(f.Tag), ":") {
			tag = string(f.Tag)
		}
		if tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		if slices.Contains(parts[1:], "inline") {
			ft := f.Type
			for ft.Kind() == reflect.Ptr {
				ft = ft.Elem()
			}
			switch {
			case ft.Kind() == reflect.Map:
				si.inlineMap = ft.Elem()
			case ft.Kind() == reflect.Struct && !opaque(ft):
				if err := fields(ft, si, depth+1); err != nil {
					return err
				}
			default:
				return fmt.Errorf("%s.%s: an inline field that decodes itself has no readable keys", t, f.Name)
			}
			continue
		}
		name := parts[0]
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		if slices.ContainsFunc(si.fields, func(o field) bool { return o.name == name }) {
			return fmt.Errorf("%s: key %q is declared twice", t, name)
		}
		si.fields = append(si.fields, field{name, f.Type})
	}
	return nil
}

// member is one key of a JSON object being written; value is a string, a bool, an int, a
// []string, a []any of strings and nil (JSON null), an object, a []object or a json.RawMessage.
type member struct {
	key   string
	value any
}

type object []member

type generator struct {
	o    Options
	used map[string]bool // Options paths the walk met
}

// Generate returns the schema of t (a struct, or a pointer to one): indented with two spaces, keys
// in a fixed order, ending in a newline.
func Generate(t reflect.Type, o Options) ([]byte, error) {
	for t != nil && t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct || opaque(t) {
		return nil, fmt.Errorf("jsonschema: the root must be a struct read from its fields, got %v", t)
	}
	g := &generator{o: o, used: map[string]bool{}}
	body, err := g.schema(t, "", nil)
	if err != nil {
		return nil, fmt.Errorf("jsonschema: %w", err)
	}
	if err := g.unused(); err != nil {
		return nil, fmt.Errorf("jsonschema: %w", err)
	}
	// Intentional: the document itself is not nullable. An empty file is refused by validation in
	// all three documents, and an editor has nothing to complete in a null.
	body[0] = member{"type", "object"}
	root := object{{"$schema", Draft}}
	for _, m := range []member{{"$id", o.ID}, {"title", o.Title}, {"description", o.Description}} {
		if m.value != "" {
			root = append(root, m)
		}
	}
	var compact bytes.Buffer
	if err := write(&compact, append(root, body...)); err != nil {
		return nil, fmt.Errorf("jsonschema: %w", err)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, compact.Bytes(), "", "  "); err != nil {
		return nil, fmt.Errorf("jsonschema: %w", err)
	}
	out.WriteByte('\n')
	return inlineLists(out.Bytes()), nil
}

// scalarList is a list of strings, numbers, booleans and nulls as json.Indent writes it: one
// element per line. A string holds no raw line break, so "[" followed by one is always a list.
var scalarList = regexp.MustCompile(`\[\n\s*(?:"(?:[^"\\]|\\.)*"|null|true|false|-?[0-9.eE+-]+)(?:,\n\s*(?:"(?:[^"\\]|\\.)*"|null|true|false|-?[0-9.eE+-]+))*\n\s*\]`)

var listBreak = regexp.MustCompile(`\n\s*`)

// inlineLists puts each list of scalars ("type", "enum", "required") on one line.
func inlineLists(indented []byte) []byte {
	return scalarList.ReplaceAllFunc(indented, func(list []byte) []byte {
		var out []byte
		for i, part := range listBreak.Split(string(list), -1) {
			if i > 1 && part != "]" {
				out = append(out, ' ')
			}
			out = append(out, part...)
		}
		return out
	})
}

// unused reports the Options entries no key of the type matched.
func (g *generator) unused() error {
	var stale []string
	note := func(kind string, paths []string) {
		for _, p := range paths {
			if !g.used[kind+p] {
				stale = append(stale, kind+p)
			}
		}
	}
	enums := make([]string, 0, len(g.o.Enums))
	for p := range g.o.Enums {
		enums = append(enums, p)
	}
	note("enum ", enums)
	note("omit ", g.o.Omit)
	for t := range g.o.Types {
		if !g.used["type "+t.String()] {
			stale = append(stale, "type "+t.String())
		}
	}
	if len(stale) == 0 {
		return nil
	}
	sort.Strings(stale)
	return fmt.Errorf("options name what the type does not have: %s", strings.Join(stale, "; "))
}

func (g *generator) has(kind string, list []string, path string) bool {
	if !slices.Contains(list, path) {
		return false
	}
	g.used[kind+path] = true
	return true
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// schema is the schema of a value of type t at path; seen is the structs it is nested in.
func (g *generator) schema(t reflect.Type, path string, seen []reflect.Type) (object, error) {
	if len(seen) > maxDepth {
		return nil, fmt.Errorf("%s: nested too deep", path)
	}
	for {
		if raw, ok := g.o.Types[t]; ok {
			return g.custom(t, raw, path)
		}
		if t.Kind() != reflect.Ptr {
			break
		}
		t = t.Elem()
	}
	if opaque(t) {
		return nil, fmt.Errorf("%s: %s decodes itself and has no entry in Options.Types", path, t)
	}
	switch t.Kind() {
	case reflect.Struct:
		if slices.Contains(seen, t) {
			return nil, fmt.Errorf("%s: %s contains itself", path, t)
		}
		if err := g.scalarOnly(path); err != nil {
			return nil, err
		}
		var si structInfo
		if err := fields(t, &si, 0); err != nil {
			return nil, err
		}
		props := object{}
		for _, f := range si.fields {
			p := join(path, f.name)
			if g.has("omit ", g.o.Omit, p) {
				continue
			}
			s, err := g.schema(f.typ, p, append(seen, t))
			if err != nil {
				return nil, err
			}
			props = append(props, member{f.name, s})
		}
		out := object{{"type", []string{"object", "null"}}}
		if si.inlineMap != nil {
			s, err := g.schema(si.inlineMap, path+".*", append(seen, t))
			if err != nil {
				return nil, err
			}
			out = append(out, member{"additionalProperties", s})
		} else {
			out = append(out, member{"additionalProperties", false})
		}
		return append(out, member{"properties", props}), nil
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return nil, fmt.Errorf("%s: a map key must be a string, got %s", path, t.Key())
		}
		if err := g.scalarOnly(path); err != nil {
			return nil, err
		}
		s, err := g.schema(t.Elem(), path+".*", seen)
		if err != nil {
			return nil, err
		}
		return object{{"type", []string{"object", "null"}}, {"additionalProperties", s}}, nil
	case reflect.Slice, reflect.Array:
		if err := g.scalarOnly(path); err != nil {
			return nil, err
		}
		s, err := g.schema(t.Elem(), path+"[]", seen)
		if err != nil {
			return nil, err
		}
		return object{{"type", []string{"array", "null"}}, {"items", s}}, nil
	case reflect.String:
		return g.scalar("string", path)
	case reflect.Bool:
		return g.scalar("boolean", path)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return g.scalar("integer", path)
	case reflect.Float32, reflect.Float64:
		return g.scalar("number", path)
	}
	return nil, fmt.Errorf("%s: no schema for a %s", path, t)
}

// custom is the schema of a self-decoding type, taken from Options.Types.
func (g *generator) custom(t reflect.Type, raw json.RawMessage, path string) (object, error) {
	g.used["type "+t.String()] = true
	if err := g.scalarOnly(path); err != nil {
		return nil, err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("Options.Types[%s] is not a JSON object: %w", t, err)
	}
	// Intentional: kept as written (json.Compact keeps the key order), under one key that write
	// splices in, so the side table decides the order its keywords are read in.
	return object{{"", raw}}, nil
}

// scalarOnly refuses a per-key option on a key that is not a plain scalar.
func (g *generator) scalarOnly(path string) error {
	if _, ok := g.o.Enums[path]; ok {
		return fmt.Errorf("%s: an enum applies to a string key", path)
	}
	return nil
}

func (g *generator) scalar(kind, path string) (object, error) {
	values, enum := g.o.Enums[path]
	if enum {
		g.used["enum "+path] = true
		if kind != "string" {
			return nil, fmt.Errorf("%s: an enum applies to a string key", path)
		}
		// Intentional: null is in the set. `mode:` with no value decodes to the zero value like
		// any other key, and an enum without null would refuse it whatever "type" says.
		set := make([]any, 0, len(values)+1)
		empty := false
		for _, v := range values {
			if v == "" {
				empty = true
				continue
			}
			set = append(set, v)
		}
		if len(set) == 0 {
			return nil, fmt.Errorf("%s: an enum needs a value", path)
		}
		out := object{{"type", []string{"string", "null"}}}
		if empty {
			// Intentional: "" is a shape of its own, not a member of the set. An editor completes
			// the members of an "enum" and would offer the empty string; it offers nothing for
			// "maxLength".
			return append(out, member{"anyOf", []object{{{"enum", append(set, nil)}}, {{"maxLength", 0}}}}), nil
		}
		return append(out, member{"enum", append(set, nil)}), nil
	}
	switch kind {
	case "string":
		return object{{"type", []string{"string", "number", "boolean", "null"}}}, nil
	case "boolean":
		// "pattern" constrains strings only: true, false and null pass by their type.
		return object{{"type", []string{"boolean", "string", "null"}}, {"pattern", BoolPattern}}, nil
	}
	return object{{"type", []string{kind, "null"}}}, nil
}

// write renders v as compact JSON, object keys in the order given.
func write(b *bytes.Buffer, v any) error {
	switch v := v.(type) {
	case object:
		b.WriteByte('{')
		first := true
		for _, m := range v {
			if !first {
				b.WriteByte(',')
			}
			first = false
			if raw, ok := m.value.(json.RawMessage); ok && m.key == "" {
				// A custom type's object: its members become this object's.
				var c bytes.Buffer
				if err := json.Compact(&c, raw); err != nil {
					return err
				}
				inner := bytes.TrimSpace(c.Bytes())
				if len(inner) < 2 || inner[0] != '{' {
					return fmt.Errorf("a custom type's schema must be a JSON object")
				}
				b.Write(inner[1 : len(inner)-1])
				continue
			}
			if err := write(b, m.key); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := write(b, m.value); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []string:
		b.WriteByte('[')
		for i, s := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, s); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if e == nil {
				b.WriteString("null")
				continue
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case []object:
		b.WriteByte('[')
		for i, o := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, o); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case int:
		b.WriteString(strconv.Itoa(v))
	case string, bool:
		var s bytes.Buffer
		enc := json.NewEncoder(&s)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return err
		}
		b.Write(bytes.TrimRight(s.Bytes(), "\n"))
	default:
		return fmt.Errorf("cannot write a %T", v)
	}
	return nil
}
