package config

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/yamldiag"
)

const (
	fix3HookMsg = "alerting.dead_mans_url: must be an http:// or https:// URL of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it"
	fix3CAMsg   = "edge.acme_ca: must be an https:// URL (the ACME directory) of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it, and a port from 1 to 65535 if it has one"
)

// fix3YAMLQuote writes s as a YAML double-quoted scalar: tab and characters outside ASCII as \t and
// \uXXXX escapes, so each test value reaches the decoder whatever YAML allows raw.
func fix3YAMLQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteString(`\` + string(r))
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r >= 0x7f:
			b.WriteString(`\u` + fix3Hex4(r))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func fix3Hex4(r rune) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[r>>12&0xf], digits[r>>8&0xf], digits[r>>4&0xf], digits[r&0xf]})
}

// fix3Problem reports whether err holds a problem whose message is exactly want.
func fix3Problem(err error, want string) bool {
	var d *yamldiag.Diagnostics
	return errors.As(err, &d) && slices.ContainsFunc(d.Problems, func(p yamldiag.Problem) bool { return p.Msg == want })
}

// fix3Key places a value of alerting.dead_mans_url or edge.acme_ca in config.yaml (file) and in the
// settings document over a config.yaml without the key (base, doc).
type fix3Key struct {
	path, msg string
	file      func(t *testing.T, quoted string) string
	base      func(t *testing.T) string
	value     func(c *Config) string
}

var fix3Keys = []fix3Key{
	{"alerting.dead_mans_url", fix3HookMsg,
		func(t *testing.T, q string) string { return validYAML(t, cfgPlace("alerting.dead_mans_url", q)) },
		func(t *testing.T) string { return validYAML(t, "") },
		func(c *Config) string { return c.Alerting.DeadMansURL }},
	{"edge.acme_ca", fix3CAMsg,
		func(t *testing.T, q string) string {
			return strings.Replace(validYAML(t, ""), `"https://acme.example/directory"`, q, 1)
		},
		func(t *testing.T) string { return noACME(t, "  acme_email: ops@example.com\n") },
		func(c *Config) string { return c.Edge.ACMECA }},
}

// alerting.dead_mans_url and edge.acme_ca take printable ASCII only (bytes 0x21-0x7E): a character
// that doesn't show (a variation selector, a combining joiner, a Hangul filler, a zero-width space, a
// direction override), a tab, any other character outside ASCII, and a host written in another
// script, raw or percent-escaped, are refused from the dashboard settings; config.yaml's value is
// kept with a load warning. The xn-- form of an international domain name is taken. No message
// shows the value.
func TestCfgURLKeysTakePrintableASCIIOnly(t *testing.T) {
	refused := []string{
		"https://zqx.example/ping/abc\u200b",  // zero-width space (Cf)
		"https://zqx.example/ping/abc\u202e",  // right-to-left override (Cf)
		"https://zqx.example/ping/abc\ufe0f",  // variation selector (Mn)
		"https://zqx.example/ping/abc\u034f",  // combining grapheme joiner (Mn)
		"https://zqx.example/ping/\u3164abc",  // Hangul filler (Lo)
		"https://zqx.example/ping/\u115fabc",  // Hangul choseong filler (Lo)
		"https://zqx.example/ping/caf\u00e9",  // a letter outside ASCII
		"https://zqx.example/ping\tabc",       // tab
		"https://zqx.example/ping/abc\u007f",  // DEL
		"https://zqx.example/ping/abc\u00a0x", // no-break space
		"https://bücher.zqx.example/d",        // a raw international domain name
		"https://b%C3%BCcher.zqx.example/d",   // the same, percent-escaped in the host
		"https://x%E2%80%AE.zqx.example/d",    // a direction override, percent-escaped in the host
	}
	accepted := []string{
		"https://zqx.example/directory",
		"https://xn--bcher-kva.zqx.example/d", // bücher in its xn-- form
		"https://zqx.example:8443/ping/abc-123?x=1&y=%E2%80%8B",
	}
	for _, k := range fix3Keys {
		for _, v := range refused {
			name := k.path + " " + fix3YAMLQuote(v)
			q := fix3YAMLQuote(v)
			_, _, err := Effective([]byte(k.base(t)), []byte(cfgDoc(k.path, q)), "config.yaml")
			if want := k.msg + " (" + k.path + " is set in the dashboard settings)"; !fix3Problem(err, want) {
				t.Errorf("%s from the document: want the refusal %q, got %v", name, want, err)
			}
			if err != nil && strings.Contains(strings.ToLower(refusalText(err)), "zqx") {
				t.Errorf("%s: the refusal shows the value", name)
			}

			cfg, err := Parse([]byte(k.file(t, q)))
			if err != nil {
				t.Errorf("%s in config.yaml refused: %v", name, refusalText(err))
				continue
			}
			if want := k.msg + keptNote; !slices.Contains(cfg.LoadWarnings, want) {
				t.Errorf("%s in config.yaml: no warning %q in %q", name, want, cfg.LoadWarnings)
			}
			if got := k.value(cfg); got != v {
				t.Errorf("%s in config.yaml: %+q in force, want the value kept", name, got)
			}
			if ps := cfg.Problems(); len(ps) > 0 {
				t.Errorf("%s in config.yaml: the loaded config has problems: %v", name, ps)
			}
			for _, w := range cfg.LoadWarnings {
				if strings.Contains(strings.ToLower(w), "zqx") {
					t.Errorf("%s: a warning shows the value: %q", name, w)
				}
			}
		}
		for _, v := range accepted {
			name := k.path + " " + v
			cfg, _, err := Effective([]byte(k.base(t)), []byte(cfgDoc(k.path, fix3YAMLQuote(v))), "config.yaml")
			if err != nil {
				t.Errorf("%s from the document refused: %v", name, refusalText(err))
			} else if got := k.value(cfg); got != v {
				t.Errorf("%s from the document: %q in force", name, got)
			}
			cfg, err = Parse([]byte(k.file(t, fix3YAMLQuote(v))))
			if err != nil {
				t.Errorf("%s in config.yaml refused: %v", name, refusalText(err))
				continue
			}
			if slices.ContainsFunc(cfg.LoadWarnings, func(w string) bool { return strings.HasPrefix(w, k.path) }) {
				t.Errorf("%s in config.yaml warns: %q", name, cfg.LoadWarnings)
			}
		}
	}
}
