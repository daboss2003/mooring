package definition

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/yamldiag"
	"gopkg.in/yaml.v3"
)

const tagRefusalEnd = "are not allowed in a definition: write the plain value instead"

// A YAML tag makes a value mean something else than it reads: `path_guard: !!binary bm8=` is base64 for "no" and
// turned the guard off, `!!null [/x.sql]` dropped a list. New input refuses every explicit tag but !!str, on
// any node, at the tag's line and column.
func TestParseRefusesYAMLTags(t *testing.T) {
	for _, c := range []struct {
		name, doc, tag string
		line, col      int
	}{
		{"binary bool", routeDef("path_guard: !!binary bm8="), "!!binary", 23, 21},
		{"binary off", routeDef("path_guard: !!binary b2Zm"), "!!binary", 23, 21},
		{"null", routeDef("path_guard: !!null"), "!!null", 23, 21},
		{"null list", routeDef("path_guard_allow: !!null [/x.sql]"), "!!null", 23, 27},
		{"binary list entry", routeDef("path_guard_allow: [!!binary L2V4cG9ydC5zcWw=]"), "!!binary", 23, 28},
		{"bool", routeDef("path_guard: !!bool false"), "!!bool", 23, 21},
		{"int", strings.Replace(goodDef, "        port: 8080", "        port: !!int 8080", 1), "!!int", 21, 15},
		{"local tag", routeDef("path_guard_allow: [!foo /x.sql]"), "!foo", 23, 28},
		{"verbatim", routeDef("path_guard: !<tag:yaml.org,2002:bool> false"), "!!bool", 23, 21},
		{"seq", routeDef("path_guard_allow: !!seq [/x.sql]"), "!!seq", 23, 27},
		{"map", strings.Replace(goodDef, "  slug: shop", "  slug: !!str shop", 1) + "  scaling: !!seq []\n", "!!seq", 23, 12},
		{"key", routeDef("!!binary cGF0aF9ndWFyZA==: false"), "!!binary", 23, 9},
		{"document", "--- !!map\n" + goodDef, "!!map", 1, 5},
		{"directive", "%TAG !e! tag:yaml.org,2002:\n---\n" + routeDef("path_guard: !e!bool false"), "!!bool", 25, 21},
		{"redefined !!", "%TAG !! tag:example.com,2000:\n---\n" + strings.Replace(goodDef, "  slug: shop", "  slug: !!str shop", 1), "tag:example.com,2000:str", 6, 9},
		{"unprintable", routeDef("path_guard_allow: [!foo%0Abar /x.sql]"), "!tag", 23, 28},
		{"long", routeDef("path_guard_allow: [!" + strings.Repeat("a", 60) + " /x.sql]"), "!tag", 23, 28},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.doc))
			d := diagOf(t, err)
			if len(d.Problems) != 1 {
				t.Fatalf("problems: %+v", d.Problems)
			}
			p := d.Problems[0]
			want := "YAML tags (" + c.tag + ") " + tagRefusalEnd
			if p.Msg != want || p.Line != c.line || p.Col != c.col || p.Kind != yamldiag.KindSyntax {
				t.Errorf("got %d:%d %s %q\nwant %d:%d %q", p.Line, p.Col, p.Kind, p.Msg, c.line, c.col, want)
			}
			if line := oneLine(t, err); !strings.HasPrefix(line, "mooring.yaml:") || !strings.Contains(line, tagRefusalEnd) {
				t.Errorf("Error() = %q", line)
			}
			if _, err := ParseNamed([]byte(c.doc), "mooring.staging.yaml"); err == nil || !strings.Contains(err.Error(), tagRefusalEnd) {
				t.Errorf("ParseNamed: %v", err)
			}
		})
	}
}

// !!str, in any spelling, can only make a value a string: it is accepted. So is the non-specific tag `!`, which
// the YAML library reads as no tag at all.
func TestParseAcceptsStrTags(t *testing.T) {
	for _, doc := range []string{
		routeDef("path_guard_allow: [!!str /x.sql]"),
		routeDef("path_guard_allow: [!<tag:yaml.org,2002:str> /x.sql]"),
		"%TAG !e! tag:yaml.org,2002:\n---\n" + routeDef("path_guard_allow: [!e!str /x.sql]"),
		strings.Replace(goodDef, "  slug: shop", "  !!str slug: !!str shop", 1),
		routeDef("path_guard_allow: [! /x.sql]"),
	} {
		d, err := Parse([]byte(doc))
		if err != nil {
			t.Errorf("%v\n%s", err, doc)
			continue
		}
		if a := d.Spec.Edge.Routes[0].PathGuardAllow; len(a) > 0 && a[0] != "/x.sql" {
			t.Errorf("allow = %q", a)
		}
	}
	// A tag that would decode is refused before it is used: !!str on a bool is the decoder's refusal.
	if _, err := Parse([]byte(routeDef("path_guard: !!str false"))); err == nil || strings.Contains(err.Error(), tagRefusalEnd) {
		t.Errorf("!!str on a bool: %v", err)
	}
}

// host.yaml is new input too.
func TestParseHostRefusesYAMLTags(t *testing.T) {
	src := "apiVersion: mooring/v1\nkind: Host\nspec:\n  defaults:\n    auto_deploy: !!binary eWVz\n"
	_, err := ParseHost([]byte(src))
	d := diagOf(t, err)
	if len(d.Problems) != 1 || d.Problems[0].Msg != "YAML tags (!!binary) "+tagRefusalEnd || d.Problems[0].Line != 5 || d.Problems[0].Col != 18 {
		t.Errorf("problems: %+v", d.Problems)
	}
	if _, err := ParseHost([]byte(strings.Replace(src, "!!binary eWVz", "true", 1))); err != nil {
		t.Errorf("untagged: %v", err)
	}
}

// A stored canonical stays readable with a tag in it: yaml.Marshal writes a string that is not UTF-8 as
// !!binary, which a definition parsed before tags were refused could hold.
func TestParseStoredReadsATaggedCanonical(t *testing.T) {
	d, err := ParseStored([]byte(goodDef))
	if err != nil {
		t.Fatal(err)
	}
	svc := d.Spec.Compose.Services["web"]
	svc.Env["FLAG"] = EnvValue{Value: "a\xffb"}
	d.Spec.Compose.Services["web"] = svc
	canon, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canon), "FLAG: !!binary ") {
		t.Fatalf("no tag in the canonical:\n%s", canon)
	}
	if _, err := ParseStored(canon); err != nil {
		t.Fatalf("ParseStored: %v", err)
	}
	if _, err := Parse(canon); err == nil || !strings.Contains(err.Error(), "YAML tags (!!binary) "+tagRefusalEnd) {
		t.Errorf("Parse: %v", err)
	}
}

// What new input can hold, Mooring writes with no tag: every definition the corpus has that Parse accepts
// comes out of Canonical tag-free, and Parse reads that canonical back.
func TestCanonicalOfNewInputHasNoTag(t *testing.T) {
	n := 0
	for i, r := range loadCorpus(t) {
		if r.Kind != "app" {
			continue
		}
		d, err := Parse(r.Raw)
		if err != nil {
			continue
		}
		n++
		canon, err := Canonical(d)
		if err != nil {
			t.Fatalf("#%d: %v", i, err)
		}
		var node yaml.Node
		if err := yaml.Unmarshal(canon, &node); err != nil {
			t.Fatalf("#%d: %v", i, err)
		}
		if tag, line := firstTag(&node); tag != "" {
			t.Errorf("#%d: the canonical has %s at line %d:\n%s", i, tag, line, canon)
		}
		if _, err := Parse(canon); err != nil {
			t.Errorf("#%d: Parse(Canonical): %v", i, err)
		}
	}
	if n < 100 {
		t.Fatalf("only %d accepted", n)
	}
}

func firstTag(n *yaml.Node) (string, int) {
	if n.Style&yaml.TaggedStyle != 0 {
		return n.Tag, n.Line
	}
	for _, c := range n.Content {
		if tag, line := firstTag(c); tag != "" {
			return tag, line
		}
	}
	return "", 0
}
