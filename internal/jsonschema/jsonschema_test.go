package jsonschema

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type selfDecoding struct{ v string }

func (s *selfDecoding) UnmarshalYAML(n *yaml.Node) error { s.v = n.Value; return nil }

type textDecoding struct{ v string }

func (s *textDecoding) UnmarshalText(b []byte) error { s.v = string(b); return nil }

type inner struct {
	Deep  string `yaml:"deep"`
	Count int    `yaml:"count,omitempty"`
}

type flat struct {
	FromInline bool `yaml:"from_inline"`
}

type Embedded struct {
	E string `yaml:"e"`
}

type sample struct {
	Name     string            `yaml:"name"`
	Untagged string            // key "untagged"
	Skipped  string            `yaml:"-"`
	Flag     *bool             `yaml:"flag,omitempty"`
	Ratio    float64           `yaml:"ratio"`
	Size     uint16            `yaml:"size"`
	List     []inner           `yaml:"list"`
	ByName   map[string]inner  `yaml:"by_name"`
	Labels   map[string]string `yaml:"labels"`
	Ptr      *inner            `yaml:"ptr"`
	Self     selfDecoding      `yaml:"self"`
	SelfPtr  *selfDecoding     `yaml:"self_ptr"`
	Mode     string            `yaml:"mode"`
	Args     []string          `yaml:"args"`
	Flat     flat              `yaml:",inline"`
	Embedded                   // yaml.v3 does not flatten it: the key is "embedded"
	Gone     string            `yaml:"gone"`

	//lint:ignore U1000 an unexported field is not a key: sampleSchema and TestKeysAreTheStrictDecoders check that
	hidden string
}

func sampleOptions() Options {
	return Options{
		ID: "https://example.test/s.json", Title: "T", Description: "D",
		Types: map[reflect.Type]json.RawMessage{reflect.TypeOf(selfDecoding{}): json.RawMessage(`{"type": ["string", "null"]}`)},
		Enums: map[string][]string{"mode": {"a", "b"}},
		Omit:  []string{"gone"},
	}
}

const sampleSchema = `{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "$id": "https://example.test/s.json",
  "title": "T",
  "description": "D",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "name": {
      "type": ["string", "number", "boolean", "null"]
    },
    "untagged": {
      "type": ["string", "number", "boolean", "null"]
    },
    "flag": {
      "type": ["boolean", "string", "null"],
      "pattern": "^(y|Y|yes|Yes|YES|on|On|ON|n|N|no|No|NO|off|Off|OFF)$"
    },
    "ratio": {
      "type": ["number", "null"]
    },
    "size": {
      "type": ["integer", "null"]
    },
    "list": {
      "type": ["array", "null"],
      "items": {
        "type": ["object", "null"],
        "additionalProperties": false,
        "properties": {
          "deep": {
            "type": ["string", "number", "boolean", "null"]
          },
          "count": {
            "type": ["integer", "null"]
          }
        }
      }
    },
    "by_name": {
      "type": ["object", "null"],
      "additionalProperties": {
        "type": ["object", "null"],
        "additionalProperties": false,
        "properties": {
          "deep": {
            "type": ["string", "number", "boolean", "null"]
          },
          "count": {
            "type": ["integer", "null"]
          }
        }
      }
    },
    "labels": {
      "type": ["object", "null"],
      "additionalProperties": {
        "type": ["string", "number", "boolean", "null"]
      }
    },
    "ptr": {
      "type": ["object", "null"],
      "additionalProperties": false,
      "properties": {
        "deep": {
          "type": ["string", "number", "boolean", "null"]
        },
        "count": {
          "type": ["integer", "null"]
        }
      }
    },
    "self": {
      "type": ["string", "null"]
    },
    "self_ptr": {
      "type": ["string", "null"]
    },
    "mode": {
      "type": ["string", "null"],
      "enum": ["a", "b", null]
    },
    "args": {
      "type": ["array", "null"],
      "items": {
        "type": ["string", "number", "boolean", "null"]
      }
    },
    "from_inline": {
      "type": ["boolean", "string", "null"],
      "pattern": "^(y|Y|yes|Yes|YES|on|On|ON|n|N|no|No|NO|off|Off|OFF)$"
    },
    "embedded": {
      "type": ["object", "null"],
      "additionalProperties": false,
      "properties": {
        "e": {
          "type": ["string", "number", "boolean", "null"]
        }
      }
    }
  }
}
`

func TestGenerate(t *testing.T) {
	got, err := Generate(reflect.TypeOf(&sample{}), sampleOptions())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != sampleSchema {
		t.Errorf("schema:\n%s\nwant:\n%s", got, sampleSchema)
	}
	again, err := Generate(reflect.TypeOf(sample{}), sampleOptions())
	if err != nil || !bytes.Equal(got, again) {
		t.Errorf("a second run differs (err %v)", err)
	}
}

// The key names are yaml.v3's: a file with exactly the schema's keys passes the strict decoder,
// and each key the schema does not have is refused by it as unknown.
func TestKeysAreTheStrictDecoders(t *testing.T) {
	raw, err := Generate(reflect.TypeOf(sample{}), sampleOptions())
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	strict := func(doc string) error {
		dec := yaml.NewDecoder(strings.NewReader(doc))
		dec.KnownFields(true)
		return dec.Decode(&sample{})
	}
	if len(s.Properties) != 15 {
		t.Errorf("%d keys", len(s.Properties))
	}
	for k := range s.Properties {
		if err := strict(k + ":\n"); err != nil {
			t.Errorf("key %q of the schema is refused: %v", k, err)
		}
	}
	for _, k := range []string{"Name", "Untagged", "skipped", "Skipped", "-", "hidden", "flat", "Flat", "e", "Embedded", "deep", "inline"} {
		if _, ok := s.Properties[k]; ok {
			t.Errorf("the schema has key %q", k)
		}
		if err := strict(k + ":\n"); err == nil || !strings.Contains(err.Error(), "not found in type") {
			t.Errorf("key %q is not refused as unknown: %v", k, err)
		}
	}
}

type inlineMap struct {
	Known string         `yaml:"known"`
	Rest  map[string]int `yaml:",inline"`
}

func TestInlineMapTakesOtherKeys(t *testing.T) {
	got, err := Generate(reflect.TypeOf(inlineMap{}), Options{})
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(got, &s); err != nil {
		t.Fatal(err)
	}
	if ap, _ := s["additionalProperties"].(map[string]any); strings.Join(typeList(ap), " ") != "integer null" {
		t.Errorf("additionalProperties = %v", s["additionalProperties"])
	}
	if _, ok := s["properties"].(map[string]any)["known"]; !ok {
		t.Errorf("properties = %v", s["properties"])
	}
}

type loop struct {
	Next *loop `yaml:"next"`
}

// twice has one key on two fields (built at run time: go vet refuses the declaration).
var twice = reflect.StructOf([]reflect.StructField{
	{Name: "A", Type: reflect.TypeOf(""), Tag: `yaml:"k"`},
	{Name: "B", Type: reflect.TypeOf(""), Tag: `yaml:"k"`},
})

func TestGenerateRefuses(t *testing.T) {
	type holder struct {
		S selfDecoding `yaml:"s"`
	}
	type textHolder struct {
		S textDecoding `yaml:"s"`
	}
	type plain struct {
		N    int               `yaml:"n"`
		S    string            `yaml:"s"`
		L    []string          `yaml:"l"`
		Odd  map[int]string    `yaml:"odd,omitempty"`
		Chan chan int          `yaml:"chan,omitempty"`
		M    map[string]string `yaml:"m"`
	}
	type ok struct {
		N int      `yaml:"n"`
		S string   `yaml:"s"`
		L []string `yaml:"l"`
	}
	selfT := reflect.TypeOf(selfDecoding{})
	for name, c := range map[string]struct {
		t    reflect.Type
		o    Options
		want string
	}{
		"not a struct":           {reflect.TypeOf(""), Options{}, "root must be a struct"},
		"nil":                    {nil, Options{}, "root must be a struct"},
		"self-decoding root":     {selfT, Options{}, "root must be a struct"},
		"self-decoding no entry": {reflect.TypeOf(holder{}), Options{}, "decodes itself"},
		"text-decoding no entry": {reflect.TypeOf(textHolder{}), Options{}, "decodes itself"},
		"recursive":              {reflect.TypeOf(loop{}), Options{}, "contains itself"},
		"key twice":              {twice, Options{}, "declared twice"},
		"map key":                {reflect.TypeOf(plain{}), Options{}, "map key must be a string"},
		"stale enum":             {reflect.TypeOf(ok{}), Options{Enums: map[string][]string{"gone": {"a"}}}, "enum gone"},
		"stale omit":             {reflect.TypeOf(ok{}), Options{Omit: []string{"gone"}}, "omit gone"},
		"stale type":             {reflect.TypeOf(ok{}), Options{Types: map[reflect.Type]json.RawMessage{selfT: json.RawMessage(`{}`)}}, "type jsonschema.selfDecoding"},
		"enum on integer":        {reflect.TypeOf(ok{}), Options{Enums: map[string][]string{"n": {"1"}}}, "string key"},
		"enum on list":           {reflect.TypeOf(ok{}), Options{Enums: map[string][]string{"l": {"1"}}}, "string key"},
		"empty enum":             {reflect.TypeOf(ok{}), Options{Enums: map[string][]string{"s": {}}}, "needs a value"},
		"enum of \"\" alone":     {reflect.TypeOf(ok{}), Options{Enums: map[string][]string{"s": {""}}}, "needs a value"},
		"custom not an object":   {reflect.TypeOf(holder{}), Options{Types: map[reflect.Type]json.RawMessage{selfT: json.RawMessage(`["x"]`)}}, "not a JSON object"},
	} {
		got, err := Generate(c.t, c.o)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one with %q (schema %s)", name, err, c.want, got)
		}
	}
}

// kinds has one key of every kind the generator knows, and each as a list item and a map value.
type kinds struct {
	S   string             `yaml:"s"`
	B   bool               `yaml:"b"`
	BP  *bool              `yaml:"bp"`
	I   int                `yaml:"i"`
	U   uint16             `yaml:"u"`
	F   float64            `yaml:"f"`
	E   string             `yaml:"e"`
	St  inner              `yaml:"st"`
	StP *inner             `yaml:"stp"`
	C   selfDecoding       `yaml:"c"`
	CP  *selfDecoding      `yaml:"cp"`
	LS  []string           `yaml:"ls"`
	LB  []bool             `yaml:"lb"`
	LI  []int              `yaml:"li"`
	LSt []inner            `yaml:"lst"`
	MS  map[string]string  `yaml:"ms"`
	MI  map[string]int     `yaml:"mi"`
	MSt map[string]inner   `yaml:"mst"`
	MP  map[string]*inner  `yaml:"mp"`
	ML  map[string][]inner `yaml:"ml"`
}

func kindsOptions() Options {
	return Options{
		Types: map[reflect.Type]json.RawMessage{reflect.TypeOf(selfDecoding{}): json.RawMessage(`{"type": ["string", "null"]}`)},
		Enums: map[string][]string{"e": {"a", "b"}},
	}
}

func strictKinds(doc string) error {
	dec := yaml.NewDecoder(strings.NewReader(doc))
	dec.KnownFields(true)
	return dec.Decode(&kinds{})
}

// nodes calls visit for every schema below the root: each property, list item and map value.
func nodes(node map[string]any, path string, visit func(path string, node map[string]any)) {
	if path != "" {
		visit(path, node)
	}
	if items, ok := node["items"].(map[string]any); ok {
		nodes(items, path+"[]", visit)
	}
	if ap, ok := node["additionalProperties"].(map[string]any); ok {
		nodes(ap, path+".*", visit)
	}
	props, _ := node["properties"].(map[string]any)
	for k, sub := range props {
		p := k
		if path != "" {
			p = path + "." + k
		}
		nodes(sub.(map[string]any), p, visit)
	}
}

func typeList(node map[string]any) []string {
	switch t := node["type"].(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			out = append(out, e.(string))
		}
		return out
	}
	return nil
}

// at writes a document that holds value at path ("lst[].deep", "ml.*[].count").
func at(path, value string) string {
	out := value
	parts := strings.Split(path, ".")
	for i := len(parts) - 1; i >= 0; i-- {
		key := parts[i]
		for strings.HasSuffix(key, "[]") {
			key = strings.TrimSuffix(key, "[]")
			out = "[" + out + "]"
		}
		if key == "*" {
			key = "entry"
		}
		out = "{" + key + ": " + out + "}"
	}
	return out + "\n"
}

// Every schema below the root lists null, and the strict decoder accepts a null there in each of
// its spellings: as a key's value, as a list item and as a map value. The root is an object only.
func TestEveryValueMayBeNull(t *testing.T) {
	raw, err := Generate(reflect.TypeOf(kinds{}), kindsOptions())
	if err != nil {
		t.Fatal(err)
	}
	var tree map[string]any
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	if tree["type"] != "object" {
		t.Errorf("the root's type is %v, want object alone", tree["type"])
	}
	seen := 0
	nodes(tree, "", func(path string, node map[string]any) {
		seen++
		types := typeList(node)
		if len(types) < 2 || types[len(types)-1] != "null" {
			t.Errorf("%s: type %v does not end in null", path, node["type"])
		}
		if enum, ok := node["enum"].([]any); ok && enum[len(enum)-1] != nil {
			t.Errorf("%s: an enum without null refuses the null its type allows: %v", path, enum)
		}
		for _, null := range []string{"", "~", "null", "Null", "NULL"} {
			if err := strictKinds(at(path, null)); err != nil {
				t.Errorf("%s: the schema allows null but the decoder refuses %q: %v", path, null, err)
			}
		}
	})
	if seen != 42 {
		t.Errorf("%d schemas visited", seen)
	}
}

// The type of each kind is what the strict decoder takes: a string key takes any scalar, a number
// key refuses text, and neither takes a list or a mapping.
func TestScalarKindsMatchTheDecoder(t *testing.T) {
	raw, err := Generate(reflect.TypeOf(kinds{}), kindsOptions())
	if err != nil {
		t.Fatal(err)
	}
	var tree struct {
		Properties map[string]map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	// value → the JSON type an editor reading YAML 1.2 gives it.
	values := map[string]string{
		"text": "string", `"7"`: "string", "7": "integer", "7.0": "integer", "-3": "integer", "1.5": "number",
		"true": "boolean", "False": "boolean", "[a]": "array", "{a: b}": "object",
	}
	for key, want := range map[string]string{"s": "string number boolean null", "i": "integer null", "u": "integer null", "f": "number null"} {
		node := tree.Properties[key]
		types := typeList(node)
		if got := strings.Join(types, " "); got != want {
			t.Errorf("%s: type %q, want %q", key, got, want)
		}
		for value, jsonType := range values {
			allowed := false
			for _, ty := range types {
				if ty == jsonType || (ty == "number" && jsonType == "integer") {
					allowed = true
				}
			}
			err := strictKinds(key + ": " + value + "\n")
			// Intentional: the one case where the schema is stricter than the decoder. yaml.v3 drops
			// the fraction of a number under an integer key (1.5 is stored as 1); "integer" flags
			// it, which is the slip an editor should point at.
			if (key == "i" || key == "u") && value == "1.5" {
				if err != nil {
					t.Errorf("%s: %s: the decoder now refuses a fraction (%v): drop this exception", key, value, err)
				}
				continue
			}
			if key == "u" && value == "-3" {
				continue // refused for its range, which the schema does not carry
			}
			if (err == nil) != allowed {
				t.Errorf("%s: %s (%s): decoder err = %v, schema allows = %v", key, value, jsonType, err, allowed)
			}
		}
	}
}

// casings is every upper/lower spelling of word.
func casings(word string) []string {
	out := []string{""}
	for _, r := range word {
		var next []string
		for _, p := range out {
			next = append(next, p+strings.ToLower(string(r)), p+strings.ToUpper(string(r)))
		}
		out = next
	}
	return out
}

// A bool key's schema says what the decoder does, for every casing of the YAML 1.1 and 1.2
// boolean words, quoted and not, and for a few typos: true/True/TRUE and false/False/FALSE are
// booleans to an editor, every other spelling is a string that must be one of BoolWords.
func TestBoolWordsAreTheDecoders(t *testing.T) {
	raw, err := Generate(reflect.TypeOf(kinds{}), kindsOptions())
	if err != nil {
		t.Fatal(err)
	}
	var tree struct {
		Properties map[string]struct {
			Type    []string `json:"type"`
			Pattern string   `json:"pattern"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	var words []string
	for _, w := range []string{"y", "n", "yes", "no", "on", "off", "true", "false", "ture", "t", "f", "1", "0", "enabled", ""} {
		words = append(words, casings(w)...)
	}
	yaml12 := map[string]bool{"true": true, "True": true, "TRUE": true, "false": true, "False": true, "FALSE": true}
	for _, key := range []string{"b", "bp", "lb[]"} {
		node := tree.Properties[strings.TrimSuffix(key, "[]")]
		if key == "lb[]" {
			var list struct {
				Items struct {
					Type    []string `json:"type"`
					Pattern string   `json:"pattern"`
				} `json:"items"`
			}
			if err := json.Unmarshal(mustProperty(t, raw, "lb"), &list); err != nil {
				t.Fatal(err)
			}
			node.Type, node.Pattern = list.Items.Type, list.Items.Pattern
		}
		if strings.Join(node.Type, " ") != "boolean string null" || node.Pattern != BoolPattern {
			t.Fatalf("%s: type %v pattern %q", key, node.Type, node.Pattern)
		}
		re := regexp.MustCompile(node.Pattern)
		accepted, refused := 0, 0
		for _, w := range words {
			for _, quoted := range []bool{false, true} {
				if w == "" && !quoted {
					continue // no value: a null, covered by TestEveryValueMayBeNull
				}
				value := w
				if quoted {
					value = `"` + w + `"`
				}
				// The editor's reading: an unquoted YAML 1.2 boolean is a boolean (the type allows
				// it), an unquoted 0 or 1 a number (refused by the type), anything else a string.
				schema := re.MatchString(w)
				if !quoted {
					switch {
					case yaml12[w]:
						schema = true
					case w == "0" || w == "1":
						schema = false
					}
				}
				err := strictKinds(at(key, value))
				if (err == nil) != schema {
					t.Errorf("%s: %s: decoder err = %v, schema allows = %v", key, value, err, schema)
				}
				if err == nil {
					accepted++
				} else {
					refused++
				}
			}
		}
		if accepted != 2*len(BoolWords)+6 || refused < 40 {
			t.Errorf("%s: %d spellings accepted, %d refused", key, accepted, refused)
		}
	}
}

func mustProperty(t *testing.T, raw []byte, key string) json.RawMessage {
	t.Helper()
	var tree struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	return tree.Properties[key]
}

// Lists of scalars are written on one line; the document is the same JSON either way, whatever the
// strings hold.
func TestInlineLists(t *testing.T) {
	type holder struct {
		S selfDecoding `yaml:"s"`
		M string       `yaml:"m"`
	}
	custom := `{"anyOf": [{"type": ["string", "null"], "enum": ["[", "a\"b", "x, y", "]", null]}, {"type": "integer", "enum": [0, -1.5e3]},
		{"type": "array", "items": {"type": "boolean", "enum": [true, false]}}, {"required": []}, {"required": ["one"]}]}`
	o := Options{
		Title: "a [title] with \"quotes\" and [\n",
		Types: map[reflect.Type]json.RawMessage{reflect.TypeOf(selfDecoding{}): json.RawMessage(custom)},
		Enums: map[string][]string{"m": {"[", "]", `"`}},
	}
	got, err := Generate(reflect.TypeOf(holder{}), o)
	if err != nil {
		t.Fatal(err)
	}
	var tree map[string]any
	if err := json.Unmarshal(got, &tree); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, got)
	}
	if tree["title"] != o.Title {
		t.Errorf("title = %q", tree["title"])
	}
	props := tree["properties"].(map[string]any)
	var want any
	if err := json.Unmarshal([]byte(custom), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(props["s"], want) {
		t.Errorf("the custom schema changed:\n%s", got)
	}
	if e := props["m"].(map[string]any)["enum"]; !reflect.DeepEqual(e, []any{"[", "]", `"`, nil}) {
		t.Errorf("enum = %v", e)
	}
	for _, line := range []string{
		`"type": ["string", "null"],`, `"enum": ["[", "a\"b", "x, y", "]", null]`, `"enum": [0, -1.5e3]`,
		`"enum": [true, false]`, `"required": []`, `"required": ["one"]`, `"enum": ["[", "]", "\"", null]`,
	} {
		if !strings.Contains(string(got), "  "+line+"\n") && !strings.Contains(string(got), "  "+line+",\n") {
			t.Errorf("no line %s in:\n%s", line, got)
		}
	}
	if regexp.MustCompile(`\[\n\s*("|null|true|false|-?[0-9])`).Match(got) {
		t.Errorf("a list of scalars is still spread over lines:\n%s", got)
	}
}

// "" in a set is accepted through a shape of its own and is never a member of the "enum" an
// editor completes; a set without it has no such shape.
func TestEnumEmptyString(t *testing.T) {
	type holder struct {
		With    string `yaml:"with"`
		Without string `yaml:"without"`
	}
	got, err := Generate(reflect.TypeOf(holder{}), Options{Enums: map[string][]string{"with": {"a", "", "b"}, "without": {"a", "b"}}})
	if err != nil {
		t.Fatal(err)
	}
	var tree struct {
		Properties map[string]map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(got, &tree); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"type": []any{"string", "null"}, "anyOf": []any{
		map[string]any{"enum": []any{"a", "b", nil}}, map[string]any{"maxLength": 0.0},
	}}
	if !reflect.DeepEqual(tree.Properties["with"], want) {
		t.Errorf("with = %v, want %v", tree.Properties["with"], want)
	}
	want = map[string]any{"type": []any{"string", "null"}, "enum": []any{"a", "b", nil}}
	if !reflect.DeepEqual(tree.Properties["without"], want) {
		t.Errorf("without = %v, want %v", tree.Properties["without"], want)
	}
}
