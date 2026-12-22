package yamldiag

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// Has and Pos read a key the way yaml.v3 decodes it into a struct field name: an alias key (*name)
// is its anchor's text, a !!binary key its base64 decoded, any other tagged key its text, and a null
// key no key at all. A key the decoder can't read counts as written: the decoder refuses that file,
// and nothing may count as unset because of it.
func TestIndexKeysAsTheDecoderReadsThem(t *testing.T) {
	raw := "monitor:\n" +
		"  &k poll_interval: 30s\n" + // 2
		"git:\n" +
		"  *k : 1m\n" + // 4
		"edge:\n" +
		"  !!binary YWNtZV9lbWFpbA==: a@example.com\n" + // 6: base64("acme_email")
		"  !!str acme_ca: x\n" + // 7
		"  !custom base_domain: y\n" + // 8
		"session:\n" +
		"  ~: 1\n" + // 10
		"  \"null\": 3\n" + // 11
		"server:\n" +
		"  <<: {*k : 2m}\n" // 13
	ix, err := NewIndex([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		line int
		has  bool
	}{
		{"monitor.poll_interval", 2, true},
		{"git.poll_interval", 4, true},
		{"edge.acme_email", 6, true},
		{"edge.YWNtZV9lbWFpbA==", 5, false},
		{"edge.acme_ca", 7, true},
		{"edge.base_domain", 8, true},
		{"session.null", 11, true},
		{"session.~", 9, false},
		{"server.poll_interval", 13, true},
		{"git.k", 3, false},
	} {
		pos, ok := ix.Pos(c.path)
		if ok != c.has || ix.Has(c.path) != c.has || pos.Line != c.line {
			t.Errorf("%q: Pos %d:%d %v, Has %v; want line %d, %v", c.path, pos.Line, pos.Col, ok, ix.Has(c.path), c.line, c.has)
		}
	}

	// The decoder agrees: it sets exactly the fields Has reports.
	var got struct {
		Monitor struct {
			PollInterval string `yaml:"poll_interval"`
		} `yaml:"monitor"`
		Git struct {
			PollInterval string `yaml:"poll_interval"`
		} `yaml:"git"`
		Edge struct {
			ACMEEmail  string `yaml:"acme_email"`
			ACMECA     string `yaml:"acme_ca"`
			BaseDomain string `yaml:"base_domain"`
		} `yaml:"edge"`
		Server struct {
			PollInterval string `yaml:"poll_interval"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	if got.Git.PollInterval != "1m" || got.Edge.ACMEEmail != "a@example.com" || got.Edge.ACMECA != "x" || got.Edge.BaseDomain != "y" || got.Server.PollInterval != "2m" {
		t.Fatalf("the decoder reads the keys otherwise: %+v", got)
	}

	// A key the decoder can't read: every key of that mapping counts as written.
	for _, bad := range []string{"edge:\n  !!binary '***': x\n", "edge:\n  !!int abc: y\n", "edge:\n  ? [a]\n  : x\n"} {
		ix, err := NewIndex([]byte(bad + "monitor:\n  x: 1\n"))
		if err != nil {
			t.Fatal(err)
		}
		if !ix.Has("edge.acme_email") || !ix.Has("edge.acme_ca") {
			t.Errorf("%q: a key the decoder can't read leaves edge.acme_email unset", bad)
		}
		if ix.Has("monitor.poll_interval") || ix.Has("git.poll_interval") {
			t.Errorf("%q: a key elsewhere counts as written", bad)
		}
	}
}
