package schemas

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/definition"
	"gopkg.in/yaml.v3"
)

func tree(t *testing.T, name string) map[string]any {
	t.Helper()
	for _, d := range documents(t) {
		if d.name == name {
			return d.tree
		}
	}
	t.Fatalf("no schema %q", name)
	return nil
}

// --- corpora ---------------------------------------------------------------------------------

// missingKeys lists the key paths of value v that schema s does not have. Only keys are judged:
// where the schema offers several shapes, the one with the fewest missing keys counts.
func missingKeys(s map[string]any, v any, at string) []string {
	if alts, ok := s["anyOf"].([]any); ok {
		var best []string
		for i, a := range alts {
			m := missingKeys(a.(map[string]any), v, at)
			if i == 0 || len(m) < len(best) {
				best = m
			}
		}
		return best
	}
	var out []string
	switch val := v.(type) {
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		for k, e := range val {
			p := k
			if at != "" {
				p = at + "." + k
			}
			if sub, ok := props[k].(map[string]any); ok {
				out = append(out, missingKeys(sub, e, p)...)
			} else if ap, ok := s["additionalProperties"].(map[string]any); ok {
				out = append(out, missingKeys(ap, e, p)...)
			} else {
				out = append(out, p)
			}
		}
	case []any:
		if items, ok := s["items"].(map[string]any); ok {
			for i, e := range val {
				out = append(out, missingKeys(items, e, fmt.Sprintf("%s[%d]", at, i))...)
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestMissingKeys(t *testing.T) {
	s := tree(t, NameMooring)
	for doc, want := range map[string]string{
		"{spec: {compose: {services: {web: {image: x, env: {A: {secret: S}}}}}}}":         "",
		"{spec: {compose: {services: {web: {imagee: x}}}}}":                               "spec.compose.services.web.imagee",
		"{spec: {compose: {services: {web: {env: {A: {secret: S, bogus: 1}}}}}}}":         "spec.compose.services.web.env.A.bogus",
		"{spec: {compose: {services: {web: {healthcheck: {test: [a], period: 1s}}}}}}":    "spec.compose.services.web.healthcheck.period",
		"{spec: {edge: {routes: [{hostname: a}, {hostnam: b}]}}, metadata: {name: x}}":    "metadata.name spec.edge.routes[1].hostnam",
		"{spec: {compose: {path: x}}}":                                                    "spec.compose.path",
		"{spec: {compose: {services: {web: {config_files: [{bindings: {K: {x: 1}}}]}}}}}": "spec.compose.services.web.config_files[0].bindings.K.x",
	} {
		v, err := decodeYAML([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(missingKeys(s, v, ""), " "); got != want {
			t.Errorf("%s: missing %q, want %q", doc, got, want)
		}
	}
}

// corpusBase is the block the config corpus abbreviates as @BASE@ (internal/config/diag_test.go).
const corpusBase = `
bind_addr: "127.0.0.1:9000"
encryption_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ip_allowlist:
  - "203.0.113.10/32"
auth:
  username: "operator"
  password_hash: "@HASH@"
edge:
  mode: "managed"
  acme_email: "ops@example.com"
  acme_ca: "https://acme.example/directory"
`

var validHash = sync.OnceValues(func() (string, error) {
	return crypto.HashPassword([]byte("correct horse battery staple"), crypto.DefaultArgon2Params)
})

func hash(t *testing.T) string {
	t.Helper()
	h, err := validHash()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// corpusExceptions are the accepted corpus files the schema flags, by the schema's message: each
// is a difference a schema cannot express, named in the docs' "Editor support" sections. An entry
// no corpus file needs any more fails the test.
var corpusExceptions = map[string]map[string]string{
	NameConfig: {
		// docker.write_plane_min_mb: 1.5
		"must be one of [integer null], found float64": fractionDropped,
	},
	NameMooring: {
		// spec.scaling[].min: 1.5 and ports[].internal: 8080.5
		"must be one of [integer null], found float64": fractionDropped,
	},
	NameHost: {},
}

// Intentional: this one is a choice, not a limit of JSON Schema ("number" would accept it). A
// fraction under a whole-number key is a slip the decoder hides (replicas: 2.5 runs 2 copies), so
// the schema keeps "integer" and the editor points at it.
const fractionDropped = "yaml.v3 drops the fraction of a number under a whole-number key; the schema says integer, so the editor flags the fraction"

// flagged counts a corpus file the schema flags: an error unless the message is a known exception.
func flagged(t *testing.T, name string, used map[string]bool, err error, doc string) {
	t.Helper()
	for msg := range corpusExceptions[name] {
		if strings.Contains(err.Error(), msg) {
			used[name+" "+msg] = true
			return
		}
	}
	t.Errorf("%s: accepted by the parser, flagged by the schema: %v\n%s", name, err, doc)
}

func unusedExceptions(t *testing.T, used map[string]bool, names ...string) {
	t.Helper()
	for _, name := range names {
		for msg, why := range corpusExceptions[name] {
			if !used[name+" "+msg] {
				t.Errorf("%s: no accepted corpus file is flagged with %q (%s): remove the exception", name, msg, why)
			}
		}
	}
}

// Every file the pinned config corpus accepts passes the schema: its keys and its values.
func TestConfigCorpusPassesTheSchema(t *testing.T) {
	raw := mustRead(t, filepath.Join(repoRoot, "internal", "config", "testdata", "accept_reject_corpus.json"))
	var corpus []struct {
		YAML   string `json:"yaml"`
		Accept bool   `json:"accept"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	s := tree(t, NameConfig)
	accepted, strict := 0, 0
	used := map[string]bool{}
	for _, c := range corpus {
		if !c.Accept {
			continue
		}
		y := strings.ReplaceAll(strings.ReplaceAll(c.YAML, "@BASE@", corpusBase), "@HASH@", hash(t))
		if _, err := config.Parse([]byte(y)); err != nil {
			t.Fatalf("the corpus says accepted, Parse refuses: %v\n%s", err, c.YAML)
		}
		accepted++
		v, err := decodeYAML([]byte(y))
		if err != nil {
			t.Fatal(err)
		}
		if m := missingKeys(s, v, ""); len(m) > 0 {
			t.Errorf("accepted by config.Parse, but the schema lacks %v:\n%s", m, c.YAML)
		}
		if err := check(s, v, ""); err == nil {
			strict++
		} else {
			flagged(t, NameConfig, used, err, c.YAML)
		}
	}
	if accepted < 100 {
		t.Fatalf("%d accepted files in the corpus", accepted)
	}
	unusedExceptions(t, used, NameConfig)
	t.Logf("%d accepted files; %d pass the schema, %d are known exceptions", accepted, strict, accepted-strict)
}

// Every definition the pinned parse corpus accepts passes the schema of its kind: its keys and
// its values.
func TestDefinitionCorpusPassesTheSchema(t *testing.T) {
	f, err := os.Open(filepath.Join(repoRoot, "internal", "definition", "testdata", "parse_corpus.jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	accepted, strict := map[string]int{}, map[string]int{}
	used := map[string]bool{}
	for sc.Scan() {
		var r struct {
			Kind string `json:"kind"` // "app" (Parse) or "host" (ParseHost)
			OK   bool   `json:"ok"`
			Raw  []byte `json:"raw"`
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if !r.OK {
			continue
		}
		name := NameMooring
		_, perr := definition.Parse(r.Raw)
		if r.Kind == "host" {
			name = NameHost
			_, perr = definition.ParseHost(r.Raw)
		}
		if perr != nil && ((r.Kind == "app" && strings.Contains(perr.Error(), "is declared twice; remove one of them")) ||
			strings.Contains(perr.Error(), "are not allowed in a definition: write the plain value instead")) {
			// Intentional: refused since the corpus was captured, by a rule for new input (a secret declared twice,
			// v0.35.0; an explicit YAML tag, v0.42.0); internal/definition's TestParseVerdictsUnchanged pins which
			// inputs. No longer accepted, so not judged against the schema.
			continue
		}
		if perr != nil {
			t.Fatalf("the corpus says accepted, the parser refuses: %v\n%s", perr, r.Raw)
		}
		// The schema is picked by the document's own kind, as an editor's modeline would.
		if kind, err := definition.Kind(r.Raw); err != nil || (kind == "Host") != (name == NameHost) {
			t.Fatalf("kind %q (err %v) in a %s record", kind, err, r.Kind)
		}
		accepted[name]++
		v, err := decodeYAML(r.Raw)
		if err != nil {
			t.Fatal(err)
		}
		s := tree(t, name)
		if m := missingKeys(s, v, ""); len(m) > 0 {
			t.Errorf("accepted by the parser, but the %s schema lacks %v:\n%s", name, m, r.Raw)
		}
		if err := check(s, v, ""); err == nil {
			strict[name]++
		} else {
			flagged(t, name, used, err, string(r.Raw))
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if accepted[NameMooring] < 100 || accepted[NameHost] < 2 {
		t.Fatalf("accepted files in the corpus: %v", accepted)
	}
	unusedExceptions(t, used, NameMooring, NameHost)
	t.Logf("accepted %v; passing the schema %v", accepted, strict)
}

// --- enums -----------------------------------------------------------------------------------

const madeUp = "zz-made-up"

// configDoc is a config.yaml that config.Parse accepts, with more appended; edge is the edge block
// ("" for the usual one).
func configDoc(t *testing.T, edge, more string) string {
	t.Helper()
	if edge == "" {
		edge = `edge: {mode: managed, acme_email: "ops@example.com", acme_ca: "https://acme.example/directory"}`
	}
	return `bind_addr: "127.0.0.1:9000"
encryption_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ip_allowlist: ["203.0.113.10/32"]
auth: {username: operator, password_hash: "` + hash(t) + `"}
` + edge + "\n" + more + "\n"
}

// appDoc is a mooring.yaml that definition.Parse accepts: service is more keys of the web service,
// spec more keys of spec.
func appDoc(service, spec string) string {
	if service != "" {
		service = ", " + service
	}
	return `apiVersion: mooring/v1
kind: App
metadata: {slug: demo}
spec:
  secrets: [{name: DB_PASSWORD}]
  compose:
    services:
      web: {image: "nginx:1.27"` + service + `}
` + indent(spec, "  ")
}

func indent(s, by string) string {
	if s == "" {
		return ""
	}
	return by + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n"+by) + "\n"
}

func opsInterface(key, value string) string {
	base := `enabled: true, base_url: "http://web:8080"`
	switch key {
	case "mode":
		return fmt.Sprintf(`ops_interface: {%s, mode: %q}`, base, value)
	case "when":
		amount := "value: 5"
		if value == "above_usual" {
			amount = "factor: 3"
		}
		return fmt.Sprintf(`ops_interface: {%s, alerts: [{name: backlog, metric: {queue: mail, count: waiting}, when: %q, %s}]}`, base, value, amount)
	default:
		return fmt.Sprintf(`ops_interface: {%s, alerts: [{name: backlog, metric: {queue: mail, count: waiting}, when: above, value: 5, severity: %q}]}`, base, value)
	}
}

// enumCase is a file that sets one enum key to a value, and the parser that judges it.
type enumCase struct {
	doc    func(t *testing.T, value string) string
	accept func(doc string) error
}

func parseConfig(doc string) error { _, err := config.Parse([]byte(doc)); return err }
func parseApp(doc string) error    { _, err := definition.Parse([]byte(doc)); return err }
func parseHost(doc string) error   { _, err := definition.ParseHost([]byte(doc)); return err }

func configCase(format string) enumCase {
	return enumCase{accept: parseConfig, doc: func(t *testing.T, v string) string { return configDoc(t, "", fmt.Sprintf(format, v)) }}
}

func serviceCase(format string) enumCase {
	return enumCase{accept: parseApp, doc: func(_ *testing.T, v string) string { return appDoc(fmt.Sprintf(format, v), "") }}
}

func specCase(format string) enumCase {
	return enumCase{accept: parseApp, doc: func(_ *testing.T, v string) string { return appDoc("", fmt.Sprintf(format, v)) }}
}

var enumCases = map[string]map[string]enumCase{
	NameConfig: {
		"edge.mode": {accept: parseConfig, doc: func(t *testing.T, v string) string {
			return configDoc(t, fmt.Sprintf(`edge: {mode: %q, acme_email: "ops@example.com", acme_ca: "https://acme.example/directory"}`, v),
				"trust_proxy: true\ntrusted_proxies: [\"198.51.100.7/32\"]")
		}},
		"users[].role": {accept: parseConfig, doc: func(t *testing.T, v string) string {
			return configDoc(t, "", fmt.Sprintf(`users: [{username: second, password_hash: %q, role: %q}]`, hash(t), v))
		}},
		"cookie.prefix":               configCase(`cookie: {prefix: %q, base_path: "/"}`),
		"caddy_editor.mode":           configCase(`caddy_editor: {mode: %q}`),
		"compose_validation.mode":     configCase(`compose_validation: {mode: %q}`),
		"server.build_concurrency":    configCase(`server: {build_concurrency: %q}`),
		"security_logs.response.mode": configCase(`security_logs: {response: {mode: %q}}`),
		"settings_lock":               configCase(`settings_lock: %q`),
	},
	NameMooring: {
		"apiVersion": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return strings.Replace(appDoc("", ""), "apiVersion: mooring/v1", fmt.Sprintf("apiVersion: %q", v), 1)
		}},
		"kind": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return strings.Replace(appDoc("", ""), "kind: App", fmt.Sprintf("kind: %q", v), 1)
		}},
		"spec.compose.source": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return strings.Replace(appDoc("", ""), "  compose:\n", fmt.Sprintf("  compose:\n    source: %q\n", v), 1)
		}},
		"spec.compose.services.*.restart":          serviceCase(`restart: %q`),
		"spec.compose.services.*.ports[].protocol": serviceCase(`ports: [{internal: 8080, protocol: %q}]`),
		"spec.compose.services.*.build.language": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			build := fmt.Sprintf("build: {language: %q}", v)
			if v == "generic" {
				build = `build: {language: generic, base: "debian:12"}`
			}
			return strings.Replace(appDoc("", ""), `image: "nginx:1.27"`, build, 1)
		}},
		"spec.compose.services.*.self_healing.on_unhealthy": serviceCase(`self_healing: {on_unhealthy: %q}`),
		"spec.compose.services.*.ops_interface.mode": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return appDoc(opsInterface("mode", v), "")
		}},
		"spec.compose.services.*.ops_interface.alerts[].when": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return appDoc(opsInterface("when", v), "")
		}},
		"spec.compose.services.*.ops_interface.alerts[].severity": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return appDoc(opsInterface("severity", v), "")
		}},
		"spec.ops_interface.mode": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return appDoc("", opsInterface("mode", v))
		}},
		"spec.ops_interface.alerts[].when": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return appDoc("", opsInterface("when", v))
		}},
		"spec.ops_interface.alerts[].severity": {accept: parseApp, doc: func(_ *testing.T, v string) string {
			return appDoc("", opsInterface("severity", v))
		}},
		"spec.edge.routes[].upstream_scheme": specCase(`edge: {routes: [{hostname: app.example.com, service: web, port: 8080, upstream_scheme: %q}]}`),
		"spec.edge.routes[].lb":              specCase(`edge: {routes: [{hostname: app.example.com, service: web, port: 8080, lb: %q}]}`),
		"spec.edge.l4_routes[].protocol":     specCase(`edge: {l4_routes: [{listen: 8883, protocol: %q, service: web, port: 8883}]}`),
		"spec.edge.l4_routes[].tls":          specCase(`edge: {l4_routes: [{listen: 8883, protocol: tcp, service: web, port: 8883, tls: %q}]}`),
		"spec.edge.l4_routes[].lb":           specCase(`edge: {l4_routes: [{listen: 8883, protocol: tcp, service: web, port: 8883, lb: %q}]}`),
		"spec.edge.l4_routes[].forward":      specCase(`edge: {l4_routes: [{listen: 8883, protocol: tcp, service: web, port: 8883, forward: %q}]}`),
		"spec.scaling[].metrics[].source":    specCase(`scaling: [{service: web, enabled: true, min: 1, max: 3, metrics: [{name: load, source: %q, select: p95_latency_ms, up: 500, down: 100}]}]`),
		"spec.setup.trigger":                 specCase("setup: {script: \"echo ready\", trigger: %q}"),
	},
	NameHost: {
		"apiVersion": {accept: parseHost, doc: func(_ *testing.T, v string) string {
			return fmt.Sprintf("apiVersion: %q\nkind: Host\nspec: {apps: [{slug: demo, source: {managed: true}, enabled: true}]}\n", v)
		}},
		"kind": {accept: parseHost, doc: func(_ *testing.T, v string) string {
			return fmt.Sprintf("apiVersion: mooring/v1\nkind: %q\nspec: {apps: [{slug: demo, source: {managed: true}, enabled: true}]}\n", v)
		}},
	},
}

// Every value an enum of the side tables lists is accepted by the real parser and validation in an
// otherwise valid file, a made-up value is refused, and the schema says the same of both files.
// The empty string is listed exactly where validation accepts it, and the schema agrees; it is
// never a member of an "enum", which an editor would offer.
func TestEnumsMatchValidation(t *testing.T) {
	for _, d := range documents(t) {
		cases := enumCases[d.name]
		for path := range cases {
			if _, ok := d.opts.Enums[path]; !ok {
				t.Errorf("%s: a test case for %s, which is not an enum of the side table", d.name, path)
			}
		}
		for path, values := range d.opts.Enums {
			c, ok := cases[path]
			if !ok {
				t.Errorf("%s: enum %s has no test case: add one to enumCases", d.name, path)
				continue
			}
			for _, v := range values {
				doc := c.doc(t, v)
				if err := c.accept(doc); err != nil {
					t.Errorf("%s: %s lists %q, which validation refuses: %v\n%s", d.name, path, v, err, doc)
				}
				if err := checkYAML(d.tree, doc); err != nil {
					t.Errorf("%s: %s = %q: the schema refuses the file: %v\n%s", d.name, path, v, err, doc)
				}
			}
			empty := c.doc(t, "")
			perr, serr := c.accept(empty), checkYAML(d.tree, empty)
			if listed := slices.Contains(values, ""); (perr == nil) != listed || (serr == nil) != listed {
				t.Errorf("%s: %s = \"\": listed %v, parser err %v, schema err %v\n%s", d.name, path, listed, perr, serr, empty)
			}
			if regexp.MustCompile(`"enum": \[[^\]]*""`).Match(d.raw) {
				t.Errorf("%s: the empty string is a member of an enum", d.name)
			}
			// A made-up value, and a one-letter one (the empty string's shape must not take it).
			for _, bad := range []string{madeUp, "z"} {
				doc := c.doc(t, bad)
				if err := c.accept(doc); err == nil {
					t.Errorf("%s: %s is not a closed set: validation accepts %q\n%s", d.name, path, bad, doc)
				}
				if err := checkYAML(d.tree, doc); err == nil || !strings.Contains(err.Error(), "found "+bad) {
					t.Errorf("%s: %s = %q: the schema does not refuse the value: %v", d.name, path, bad, err)
				}
			}
		}
	}
}

// --- every kind of value ----------------------------------------------------------------------

// nullRule is what the real parser does with a null (no value, ~, null) at a key.
type nullRule int

const (
	// nullAccepted: the file is accepted, the key is unset. The schema must accept it.
	nullAccepted nullRule = iota
	// nullNeedsKeys: the decoder accepts the null and validation then refuses the file for a key
	// the null left out (a required key). The schema allows the null: it cannot say which keys are
	// required anyway, and the same file with an empty mapping is flagged by neither.
	nullNeedsKeys
	// nullRefused: the decoder itself refuses a null here (inside a type that decodes itself). The
	// schema must flag it.
	nullRefused
)

// kindCase is one key (or list item, or map value) of one kind, with values for it.
type kindCase struct {
	path     string // in the schema: "session.idle_timeout", "users[]", "spec.compose.services.*"
	kind     string // what the Go type there is (kindAt), checked by reflection
	template string // the file; a line that is "@" alone is where the key goes
	key      string // the key written at "@" ("-" for a list item)
	null     nullRule
	good     []string // values the parser accepts: the schema must too
	bad      []string // values of the wrong kind: the parser refuses them and the schema flags them
	// stricter are values the parser accepts and the schema flags: the differences the docs name.
	stricter []string
}

// place puts entry on the template's "@" line (a line that is "@" alone), or drops that line for "".
func place(template, entry string) string {
	var out []string
	for _, line := range strings.Split(template, "\n") {
		if strings.TrimSpace(line) == "@" {
			if entry == "" {
				continue
			}
			line = strings.Replace(line, "@", entry, 1)
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}

// appFile is a mooring.yaml in block style: service is more lines of the web service, spec more
// lines of spec.
func appFile(service, spec string) string {
	return "apiVersion: mooring/v1\nkind: App\nmetadata:\n  slug: demo\nspec:\n  secrets:\n    - name: DB_PASSWORD\n" +
		"  compose:\n    services:\n      web:\n        image: \"nginx:1.27\"\n" + indent(service, "        ") + indent(spec, "  ")
}

// buildFile is appFile with a built service instead of an image.
func buildFile(build string) string {
	return strings.Replace(appFile("build:\n  language: node\n"+indent(build, "  "), ""), "        image: \"nginx:1.27\"\n", "", 1)
}

const hostFile = "apiVersion: mooring/v1\nkind: Host\nspec:\n  apps:\n    - slug: demo\n      source:\n        managed: true\n      enabled: true\n"

var (
	wrongForMapping = []string{"text", "5", "true", "[a]"}
	wrongForList    = []string{"text", "5", "true", "{a: b}"}
	wrongForScalar  = []string{"[a]", "{a: b}"}
	goodBools       = []string{"true", "false", "True", "FALSE", "yes", "no", "on", "off", "Yes", "NO", "On", "OFF", "y", "N", `"yes"`, "'off'"}
	wrongForBool    = []string{"ture", "tRue", "yEs", "enabled", `"true"`, "'false'", `""`, "1", "0", "[true]", "{a: true}"}
	wrongForNumber  = []string{`"5"`, "abc", "true", "yes", "[5]", "{a: 5}"}
	// yaml.v3 drops a fraction under an integer key and reads its own number spellings (digit
	// groups, binary); an editor flags the first and reads the others as text.
	looseIntegers = []string{"2.5", "1_0", "0b10"}
)

func kindCases(t *testing.T, name string) []kindCase {
	t.Helper()
	user := `{username: second, password_hash: "` + hash(t) + `", role: viewer}`
	scale := "scaling:\n  - service: web\n    enabled: true\n    min: 1\n    max: 3\n    @"
	route := "edge:\n  routes:\n    - hostname: app.example.com\n      service: web\n      port: 8080\n      @"
	configFile := "config_files:\n  - template: \"listen {{hm.K}}\"\n    mount: /etc/app.conf\n    bindings:\n      @"
	switch name {
	case NameConfig:
		return []kindCase{
			{path: "backups", kind: "key struct", template: "@", key: "backups", good: []string{"{}", "{enabled: false}"}, bad: wrongForMapping},
			{path: "backups.s3", kind: "key *struct", template: "backups:\n  @", key: "s3", good: []string{"{}"}, bad: wrongForMapping},
			{path: "protected_projects", kind: "key list", template: "@", key: "protected_projects", good: []string{"[]", "[a, b]", "[1, true]"}, bad: wrongForList},
			{path: "users", kind: "key list", template: "@", key: "users", good: []string{"[]", "[" + user + "]"}, bad: wrongForList},
			{path: "protected_projects[]", kind: "item string", template: "protected_projects:\n  - first\n  @", key: "-",
				good: []string{"abc", "1234", "1.5", "true", "yes", "2026-01-31"}, bad: wrongForScalar},
			{path: "users[]", kind: "item struct", template: "users:\n  @", key: "-", good: []string{user}, bad: wrongForMapping},
			{path: "server.build_cache_keep", kind: "key string", template: "server:\n  @", key: "build_cache_keep",
				good: []string{"10GB", "10737418240", "1.5GB", `"10GB"`}, bad: wrongForScalar},
			{path: "users[].username", kind: "key string", template: "users:\n  - password_hash: \"" + hash(t) + "\"\n    role: viewer\n    @", key: "username",
				null: nullNeedsKeys, good: []string{"second", "1234", "1.5", "true", "0x1f"}, bad: wrongForScalar},
			{path: "caddy_editor.mode", kind: "key enum", template: "caddy_editor:\n  @", key: "mode",
				good: []string{"strict", "review", `"strict"`}, bad: []string{madeUp, "Strict", "5", "true", "[strict]", "{a: b}"}},
			{path: "edge.l4_enabled", kind: "key bool", template: "edge:\n  mode: managed\n  acme_email: \"ops@example.com\"\n  acme_ca: \"https://acme.example/directory\"\n  @",
				key: "l4_enabled", good: goodBools, bad: wrongForBool},
			{path: "server.disk_gc_enabled", kind: "key *bool", template: "server:\n  @", key: "disk_gc_enabled", good: goodBools, bad: wrongForBool},
			{path: "setup.memory_mb", kind: "key integer", template: "setup:\n  @", key: "memory_mb",
				good: []string{"512", "512.0", "+512", "0x200", "0o1000", "1e3"}, bad: wrongForNumber, stricter: looseIntegers},
			{path: "session.idle_timeout", kind: "key config.Duration", template: "session:\n  @", key: "idle_timeout",
				good: []string{"30m", "12h", "1h30m", `"30m"`}, bad: []string{"600", "1.5", "abc", "true", "[30m]", "{every: 30m}"}},
			{path: "git.poll_interval", kind: "key *config.Duration", template: "git:\n  @", key: "poll_interval",
				good: []string{"30s", "5m"}, bad: []string{"600", "1.5", "abc", "true", "[30s]", "{every: 30s}"}},
		}
	case NameMooring:
		return []kindCase{
			{path: "spec.git", kind: "key *struct", template: appFile("", "@"), key: "git",
				good: []string{`{repo: "https://github.com/a/b.git", ref: main}`}, bad: wrongForMapping},
			{path: "metadata", kind: "key struct", template: strings.Replace(appFile("", ""), "metadata:\n  slug: demo\n", "@\n", 1), key: "metadata",
				null: nullNeedsKeys, good: []string{"{slug: demo}"}, bad: wrongForMapping},
			{path: "spec.compose.services.*.ulimits", kind: "key *struct", template: appFile("@", ""), key: "ulimits",
				good: []string{"{nofile: {soft: 1024, hard: 2048}}"}, bad: wrongForMapping},
			{path: "spec.compose.services.*.env", kind: "key map", template: appFile("@", ""), key: "env",
				good: []string{"{}", "{A: b, PORT: 3000}"}, bad: wrongForMapping},
			{path: "spec.compose.services.*.build.env", kind: "key map", template: buildFile("@"), key: "env",
				good: []string{"{}", "{NODE_ENV: production, PORT: 3000, DEBUG: true}"}, bad: wrongForMapping},
			{path: "spec.compose.services.*", kind: "value struct", template: appFile("", "") + "      @", key: "other",
				null: nullNeedsKeys, good: []string{`{image: "nginx:1.27"}`}, bad: wrongForMapping},
			{path: "spec.compose.services.*.build.env.*", kind: "value string", template: buildFile("env:\n  @"), key: "PORT",
				good: []string{"3000", "production", "true", "0.5"}, bad: wrongForScalar},
			{path: "spec.compose.services.*.env.*", kind: "value definition.EnvValue", template: appFile("env:\n  @", ""), key: "KEY",
				good: []string{"production", "3000", "true", "1.5", `""`, "{secret: DB_PASSWORD}", "{secret: DB_PASSWORD, optional: true}"},
				bad:  []string{"[a]", "{}", "{value: x}", "{secret: DB_PASSWORD, optional: yes}", "{secret: [DB_PASSWORD]}"}},
			{path: "spec.compose.services.*.config_files[].bindings.*", kind: "value definition.Binding", template: appFile(configFile, ""), key: "K",
				good: []string{"hello", "8080", "true", "{secret: DB_PASSWORD}", "{app: slug}"}, bad: []string{"[a]", "{}", "{bogus: x}", "{app: name}"}},
			{path: "spec.compose.services.*.healthcheck", kind: "key *definition.Healthcheck", template: appFile("@", ""), key: "healthcheck",
				good: []string{"[pg_isready]", "[sleep, 5]", "{test: [pg_isready], interval: 10s, retries: 3}", "{test: [pg_isready], interval: , timeout: ~}"},
				bad:  []string{"text", "5", "true", "{}", "{interval: 10s}", "{test: }", "{test: ~}", "{test: [pg_isready], retries: \"3\"}"}},
			{path: "spec.compose.services.*.command", kind: "key list", template: appFile("@", ""), key: "command",
				good: []string{"[]", "[sleep, 30]", "[run, --flag, true, 1.5]"}, bad: wrongForList},
			{path: "spec.compose.services.*.ports", kind: "key list", template: appFile("@", ""), key: "ports",
				good: []string{"[]", "[{internal: 8080}]"}, bad: wrongForList},
			{path: "spec.compose.services.*.command[]", kind: "item string", template: appFile("command:\n  - run\n  @", ""), key: "-",
				good: []string{"abc", "30", "1.5", "true", "yes"}, bad: wrongForScalar},
			{path: "spec.compose.services.*.ports[]", kind: "item struct", template: appFile("ports:\n  @", ""), key: "-",
				good: []string{"{internal: 8080}", "{internal: 8080, protocol: tcp}"}, bad: wrongForMapping},
			{path: "spec.compose.services.*.mem_limit", kind: "key string", template: appFile("@", ""), key: "mem_limit",
				good: []string{"512m", "1g", "1073741824", `"512m"`}, bad: wrongForScalar},
			{path: "spec.compose.services.*.mem_reservation", kind: "key string", template: appFile("@", ""), key: "mem_reservation",
				good: []string{"256m", "268435456"}, bad: wrongForScalar},
			{path: "spec.compose.services.*.shm_size", kind: "key string", template: appFile("@", ""), key: "shm_size",
				good: []string{"256m", "268435456"}, bad: wrongForScalar},
			{path: "spec.git.ref", kind: "key string", template: appFile("", "git:\n  repo: \"https://github.com/a/b.git\"\n  @"), key: "ref",
				good: []string{"main", "1.2", "2026", "true", "v1.2.3"}, bad: wrongForScalar},
			{path: "spec.compose.services.*.restart", kind: "key enum", template: appFile("@", ""), key: "restart",
				good: []string{"no", "always", "on-failure", "unless-stopped", `"no"`}, bad: []string{madeUp, "Always", "5", "true", "[always]", "{a: b}"}},
			{path: "spec.git.auto_deploy", kind: "key bool", template: appFile("", "git:\n  repo: \"https://github.com/a/b.git\"\n  ref: main\n  @"), key: "auto_deploy",
				good: goodBools, bad: wrongForBool},
			{path: "spec.edge.routes[].redirect_http", kind: "key *bool", template: appFile("", route), key: "redirect_http", good: goodBools, bad: wrongForBool},
			{path: "spec.edge.routes[].path_guard", kind: "key *bool", template: appFile("", route), key: "path_guard", good: goodBools, bad: wrongForBool},
			{path: "spec.edge.routes[].path_guard_allow", kind: "key list", template: appFile("", route), key: "path_guard_allow",
				good: []string{"[]", "[/export.sql, /downloads/*]", `["/.env.example"]`}, bad: wrongForList},
			{path: "spec.compose.services.*.replicas", kind: "key integer", template: appFile("@", ""), key: "replicas",
				good: []string{"2", "2.0", "+2", "0x2"}, bad: wrongForNumber, stricter: looseIntegers},
			{path: "spec.compose.services.*.ports[].internal", kind: "key integer", template: appFile("ports:\n  - protocol: tcp\n    @", ""), key: "internal",
				null: nullNeedsKeys, good: []string{"8080", "8080.0"}, bad: wrongForNumber, stricter: []string{"8080.5", "8_080"}},
			{path: "spec.scaling[].up_cpu_pct", kind: "key number", template: appFile("", scale), key: "up_cpu_pct",
				good: []string{"70", "70.5", "7e1", "+70"}, bad: wrongForNumber, stricter: []string{"7_0"}},
		}
	case NameHost:
		return []kindCase{
			{path: "spec", kind: "key struct", template: "apiVersion: mooring/v1\nkind: Host\n@", key: "spec", good: []string{"{}", "{apps: []}"}, bad: wrongForMapping},
			{path: "spec.defaults", kind: "key *struct", template: hostFile + "  @", key: "defaults", good: []string{"{}", "{auto_deploy: true}"}, bad: wrongForMapping},
			{path: "spec.apps", kind: "key list", template: "apiVersion: mooring/v1\nkind: Host\nspec:\n  @", key: "apps",
				good: []string{"[]", "[{slug: demo, source: {managed: true}, enabled: true}]"}, bad: wrongForList},
			{path: "spec.apps[]", kind: "item struct", template: hostFile + "    @", key: "-",
				good: []string{"{slug: other, source: {managed: true}, enabled: false}"}, bad: wrongForMapping},
			{path: "spec.apps[].slug", kind: "key string", template: hostFile + "    - source:\n        managed: true\n      @", key: "slug",
				null: nullNeedsKeys, good: []string{"other"}, bad: wrongForScalar},
			{path: "kind", kind: "key enum", template: strings.Replace(hostFile, "kind: Host", "@", 1), key: "kind",
				null: nullNeedsKeys, good: []string{"Host", `"Host"`}, bad: []string{madeUp, "host", "5", "true", "[Host]"}},
			{path: "spec.apps[].enabled", kind: "key bool", template: strings.Replace(hostFile, "enabled: true", "@", 1), key: "enabled", good: goodBools, bad: wrongForBool},
			{path: "spec.orchestration.setup_order[]", kind: "item string", template: hostFile + "  orchestration:\n    setup_order:\n      - demo\n      @", key: "-",
				good: []string{"demo"}, bad: wrongForScalar},
			{path: "spec.defaults.auto_deploy", kind: "key *bool", template: hostFile + "  defaults:\n    @", key: "auto_deploy", good: goodBools, bad: wrongForBool},
			{path: "spec.defaults.scaling.max", kind: "key integer", template: hostFile + "  defaults:\n    scaling:\n      @", key: "max",
				good: []string{"3", "3.0"}, bad: wrongForNumber, stricter: looseIntegers},
		}
	}
	return nil
}

// kindAt is the kind of value the Go type has at path: "key", "item" or "value" (of a map), and
// struct, list, map, string, enum, bool, integer, number or the name of a type that decodes itself
// ("*" in front of a pointer where a pointer decodes differently: a struct, a bool, such a type).
func kindAt(t *testing.T, d document, path string) string {
	t.Helper()
	typ, where := d.root, "key"
	deref := func() {
		for typ.Kind() == reflect.Ptr {
			typ = typ.Elem()
		}
	}
	for _, part := range strings.Split(path, ".") {
		deref()
		items := strings.Count(part, "[]")
		part = strings.TrimSuffix(part, strings.Repeat("[]", items))
		where = "key"
		if part == "*" {
			if typ.Kind() != reflect.Map {
				t.Fatalf("%s: %s is not a map", path, typ)
			}
			typ, where = typ.Elem(), "value"
		} else {
			if typ.Kind() != reflect.Struct {
				t.Fatalf("%s: %s is not a struct", path, typ)
			}
			var field reflect.Type
			for i := 0; i < typ.NumField(); i++ {
				if name, _, _ := strings.Cut(typ.Field(i).Tag.Get("yaml"), ","); name == part {
					field = typ.Field(i).Type
				}
			}
			if field == nil {
				t.Fatalf("%s: no key %q", path, part)
			}
			typ = field
		}
		for ; items > 0; items-- {
			deref()
			if typ.Kind() != reflect.Slice {
				t.Fatalf("%s: %s is not a list", path, typ)
			}
			typ, where = typ.Elem(), "item"
		}
	}
	return where + " " + kindName(d, typ, path)
}

func kindName(d document, typ reflect.Type, path string) string {
	ptr := ""
	for typ.Kind() == reflect.Ptr {
		typ, ptr = typ.Elem(), "*"
	}
	if _, custom := d.opts.Types[typ]; custom {
		return ptr + typ.String()
	}
	switch typ.Kind() {
	case reflect.Struct:
		return ptr + "struct"
	case reflect.Slice, reflect.Array:
		return "list"
	case reflect.Map:
		return "map"
	case reflect.String:
		if _, enum := d.opts.Enums[path]; enum {
			return "enum"
		}
		return "string"
	case reflect.Bool:
		return ptr + "bool"
	case reflect.Float32, reflect.Float64:
		return "number"
	}
	return "integer"
}

// allKinds is every kind of value the document's type has, by a walk of the type.
func allKinds(d document) map[string]string {
	out := map[string]string{}
	var walk func(typ reflect.Type, where, path string)
	walk = func(typ reflect.Type, where, path string) {
		if slices.Contains(d.opts.Omit, path) {
			return
		}
		if path != "" {
			if k := where + " " + kindName(d, typ, path); out[k] == "" {
				out[k] = path
			}
		}
		for typ.Kind() == reflect.Ptr {
			typ = typ.Elem()
		}
		if _, custom := d.opts.Types[typ]; custom {
			return
		}
		switch typ.Kind() {
		case reflect.Slice, reflect.Array:
			walk(typ.Elem(), "item", path+"[]")
		case reflect.Map:
			walk(typ.Elem(), "value", path+".*")
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
				if name == "" || name == "-" || !f.IsExported() {
					continue
				}
				p := name
				if path != "" {
					p = path + "." + name
				}
				walk(f.Type, "key", p)
			}
		}
	}
	walk(d.root, "key", "")
	return out
}

// A key of every kind the three documents have, as a key, a list item and a map value, written
// absent, with no value, as ~ and as null, with its usual values and with values of the wrong
// kind: the schema accepts every file the real parser accepts, and flags the wrong kinds the
// parser refuses. The few values the parser accepts and the schema flags are pinned as such.
func TestEveryKindAgreesWithTheParser(t *testing.T) {
	accept := map[string]func(string) error{NameConfig: parseConfig, NameMooring: parseApp, NameHost: parseHost}
	for _, d := range documents(t) {
		cases := kindCases(t, d.name)
		covered := map[string]bool{}
		for _, c := range cases {
			if got := kindAt(t, d, c.path); got != c.kind {
				t.Errorf("%s: %s is a %q, the table says %q", d.name, c.path, got, c.kind)
			}
			covered[c.kind] = true
			render := func(entry string) string {
				doc := place(c.template, entry)
				switch {
				case d.name != NameConfig:
				case strings.HasPrefix(c.template, "edge:"):
					doc = configDoc(t, doc, "") // the base file's own edge block is replaced
				default:
					doc = configDoc(t, "", doc)
				}
				return doc
			}
			file := func(value string) string {
				if c.key == "-" {
					return render("- " + value)
				}
				return render(c.key + ": " + value)
			}
			judge := func(form, doc string) (perr, serr error) {
				perr, serr = accept[d.name](doc), checkYAML(d.tree, doc)
				if perr == nil && serr != nil && !slices.Contains(c.stricter, form) {
					t.Errorf("%s: %s = %s: the parser accepts the file, the schema flags it: %v\n%s", d.name, c.path, form, serr, doc)
				}
				return perr, serr
			}
			absent := render("")
			if c.null != nullNeedsKeys {
				if perr, _ := judge("absent", absent); perr != nil {
					t.Errorf("%s: %s absent: the parser refuses the base file: %v\n%s", d.name, c.path, perr, absent)
				}
			}
			for _, null := range []string{"", "~", "null"} {
				doc := file(null)
				perr, serr := judge("null", doc)
				switch c.null {
				case nullAccepted:
					if perr != nil {
						t.Errorf("%s: %s = %q: the parser refuses a null: %v\n%s", d.name, c.path, null, perr, doc)
					}
				case nullNeedsKeys:
					if derr := strictDecode(d.root, doc); derr != nil || perr == nil {
						t.Errorf("%s: %s = %q: want the decoder to accept (%v) and validation to refuse (%v)\n%s", d.name, c.path, null, derr, perr, doc)
					}
					if serr != nil {
						t.Errorf("%s: %s = %q: the schema flags a null the decoder accepts: %v", d.name, c.path, null, serr)
					}
				case nullRefused:
					if perr == nil || serr == nil {
						t.Errorf("%s: %s = %q: parser err %v, schema err %v: both must refuse\n%s", d.name, c.path, null, perr, serr, doc)
					}
				}
			}
			for _, v := range c.good {
				doc := file(v)
				if perr, _ := judge(v, doc); perr != nil {
					t.Errorf("%s: %s = %s: the parser refuses a usual value: %v\n%s", d.name, c.path, v, perr, doc)
				}
			}
			for _, v := range c.bad {
				doc := file(v)
				perr, serr := judge(v, doc)
				if perr == nil {
					t.Errorf("%s: %s = %s: the parser accepts a value the table calls the wrong kind\n%s", d.name, c.path, v, doc)
				}
				if serr == nil {
					t.Errorf("%s: %s = %s: the schema does not flag a wrong kind the parser refuses (%v)", d.name, c.path, v, perr)
				}
			}
			for _, v := range c.stricter {
				doc := file(v)
				perr, serr := judge(v, doc)
				if perr != nil || serr == nil {
					t.Errorf("%s: %s = %s: no longer a difference (parser err %v, schema err %v): move it to good or bad and update the docs",
						d.name, c.path, v, perr, serr)
				}
			}
		}
		for kind, path := range allKinds(d) {
			if !covered[kind] {
				t.Errorf("%s: no case for a %q (such as %s): add one to kindCases", d.name, kind, path)
			}
		}
		if len(cases) < 8 {
			t.Errorf("%s: %d cases", d.name, len(cases))
		}
	}
}

// The files a review found flagged by the published schemas although the parser accepts them. Each
// is accepted by the real parser and passes the schema.
func TestReviewedFilesPassTheSchema(t *testing.T) {
	const git = `git: {repo: "https://github.com/a/b.git", ref: main`
	for name, c := range map[string]struct {
		doc    string
		config bool
	}{
		"a size as a byte count": {doc: appDoc("mem_limit: 1073741824, mem_reservation: 268435456, shm_size: 268435456", "")},
		"routes with no value":   {doc: appDoc("", "edge:\n  routes:\n")},
		"env with no value":      {doc: appDoc("env: ", "")},
		"depends_on: ~":          {doc: appDoc("depends_on: ~", "")},
		"scaling with no value":  {doc: appDoc("", "scaling:\n")},
		"volumes: null":          {doc: appDoc("volumes: null", "")},
		"a numeric git ref":      {doc: appDoc("", `git: {repo: "https://github.com/a/b.git", ref: 1.2}`)},
		"auto_deploy: yes":       {doc: appDoc("", git+", auto_deploy: yes}")},
		"auto_deploy: off":       {doc: appDoc("", git+", auto_deploy: off}")},
		"a port with .0":         {doc: appDoc("ports: [{internal: 8080.0}]", "")},
		"a build version":        {doc: strings.Replace(appDoc("", ""), `image: "nginx:1.27"`, "build: {language: node, version: 22, dir: ., packages: [curl]}", 1)},

		"a duration with no value":  {config: true, doc: "session:\n  idle_timeout:\n"},
		"a section with no value":   {config: true, doc: "backups:\n"},
		"a list with no value":      {config: true, doc: "protected_projects:\n"},
		"megabytes with .0":         {config: true, doc: "docker: {write_plane_min_mb: 512.0}"},
		"a numeric username":        {config: true, doc: `users: [{username: 1234, password_hash: "@HASH@", role: viewer}]`},
		"build_cache_keep in bytes": {config: true, doc: "server: {build_cache_keep: 10737418240}"},
		"numeric S3 names": {config: true, doc: "backups: {s3: {bucket: 12345, endpoint: s3.example.com, region: auto, " +
			"access_key_id: 0012345678901234567890123, secret_access_key: abcdefgh}}"},
		"trust_proxy: no": {config: true, doc: "trust_proxy: no"},
	} {
		doc, s, accept := c.doc, tree(t, NameMooring), parseApp
		if c.config {
			doc, s, accept = configDoc(t, "", strings.ReplaceAll(c.doc, "@HASH@", hash(t))), tree(t, NameConfig), parseConfig
		}
		if err := accept(doc); err != nil {
			t.Errorf("%s: the parser refuses the file: %v\n%s", name, err, doc)
		}
		if err := checkYAML(s, doc); err != nil {
			t.Errorf("%s: the schema flags a file the parser accepts: %v\n%s", name, err, doc)
		}
	}
}

// --- the types that decode themselves --------------------------------------------------------

// shape is one YAML value of a self-decoding type and whether it is accepted.
type shape struct {
	value string
	ok    bool
}

func decodeDuration(doc string) error {
	var v struct {
		V config.Duration `yaml:"v"`
	}
	dec := yaml.NewDecoder(strings.NewReader(doc))
	dec.KnownFields(true)
	return dec.Decode(&v)
}

// Each value is judged by the real decoder (for the definition types, definition.Parse of a file
// that is valid but for the value) and by the schema of the side table: they agree on all of them.
func TestCustomTypeShapes(t *testing.T) {
	app := tree(t, NameMooring)
	service := func(format string) func(string) string {
		return func(v string) string { return appDoc(fmt.Sprintf(format, v), "") }
	}
	for _, c := range []struct {
		name   string
		schema map[string]any
		doc    func(value string) string
		accept func(doc string) error
		shapes []shape
	}{
		{
			name:   "config.Duration",
			schema: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"v": jsonTree(t, durationSchema)}},
			doc:    func(v string) string { return "v: " + v + "\n" },
			accept: decodeDuration,
			shapes: []shape{
				{"30s", true}, {"15m", true}, {"36h", true}, {"30d", true}, {"1h30m", true}, {"1.5h", true},
				{"100ms", true}, {"5us", true}, {"5µs", true}, {"7ns", true}, {".5s", true}, {"1.s", true},
				{"0", true}, {`"0"`, true}, {"0d", true}, {"", true}, {"~", true}, {"null", true}, {"365d", true}, {"-5s", true}, {"+5s", true}, {`"30s"`, true},
				{"30", false}, {"1.5", false}, {"1d12h", false}, {"1.5d", false}, {"-1d", false}, {`""`, false},
				{"abc", false}, {"5x", false}, {"5S", false}, {"30 s", false}, {"d", false}, {"s", false},
				{"true", false}, {"[30s]", false}, {"{every: 30s}", false}, {"1", false},
			},
		},
		{
			name: "definition.Healthcheck", schema: app, accept: parseApp, doc: service("healthcheck: %s"),
			shapes: []shape{
				{"[wget, -qO-, \"http://localhost:3000/health\"]", true}, {"[sleep, 5]", true}, {"[check, true, 1.5]", true}, {"[]", true},
				{"{test: [pg_isready]}", true},
				{"{test: [curl, -f, \"http://localhost/\"], interval: 10s, timeout: 5s, retries: 3, start_period: 30s}", true},
				{"{test: [pg_isready], interval: , timeout: null, retries: ~, start_period: }", true},
				{"", true}, {"~", true}, {"null", true}, {"[pg_isready, ~]", true}, {"{test: [pg_isready, ~, 5]}", true},
				{"{test: }", false}, {"{test: ~}", false},
				{`"curl -f http://localhost/"`, false}, {"5", false}, {"true", false},
				{"{interval: 10s}", false}, {"{}", false}, {"{test: \"curl -f http://localhost/\"}", false},
				{"{test: [pg_isready], period: 10s}", false}, {"{test: [pg_isready], retries: \"3\"}", false},
				{"{test: [pg_isready], retries: 2.5}", false}, {"{test: [pg_isready], retries: [3]}", false},
				{"{test: [pg_isready], interval: [10s]}", false}, {"{test: [pg_isready], interval: {every: 10s}}", false},
				{"{test: [pg_isready], interval: 10}", false}, {"{test: [pg_isready], start_period: 30}", false},
				{"{test: [pg_isready], start_period: 0}", true}, {"{test: [pg_isready], start_period: \"0\"}", true},
				{"[[pg_isready]]", false}, {"[{cmd: pg_isready}]", false}, {"{test: [[pg_isready]]}", false},
			},
		},
		{
			name: "definition.EnvValue", schema: app, accept: parseApp, doc: service("env: {KEY: %s}"),
			shapes: []shape{
				{"production", true}, {"3000", true}, {"true", true}, {"1.5", true}, {`""`, true}, {"", true}, {"~", true},
				{`"quoted text"`, true}, {"{secret: DB_PASSWORD}", true}, {"{secret: DB_PASSWORD, optional: true}", true},
				{"{secret: DB_PASSWORD, optional: false}", true},
				{"[a, b]", false}, {"{}", false}, {"{optional: true}", false}, {"{value: x}", false},
				{"{secret: DB_PASSWORD, extra: 1}", false}, {"{secret: DB_PASSWORD, optional: \"yes\"}", false}, {"{secret: DB_PASSWORD, optional: yes}", false},
				{"{secret: DB_PASSWORD, optional: on}", false}, {"{secret: DB_PASSWORD, optional: }", false}, {"{secret: DB_PASSWORD, optional: True}", true},
				{"{secret: }", false}, {"{secret: ~}", false}, {"null", true},
				{"{secret: DB_PASSWORD, optional: 1}", false}, {"{secret: [DB_PASSWORD]}", false}, {"{secret: {name: DB_PASSWORD}}", false},
			},
		},
		{
			name: "definition.Binding", schema: app, accept: parseApp,
			doc: service("env: {KEY: value}, cert_bindings: [{hostname: app.example.com, mount: /certs}], " +
				"config_files: [{template: \"listen {{hm.K}}\", mount: /etc/app.conf, bindings: {K: %s}}]"),
			shapes: []shape{
				{"hello", true}, {"8080", true}, {"true", true}, {"1.5", true}, {`""`, true}, {"", true}, {"~", true}, {"null", true},
				{"{secret: }", false}, {"{env: ~}", false}, {"{cert: }", false},
				{"{secret: DB_PASSWORD}", true}, {"{env: KEY}", true}, {"{app: slug}", true}, {"{cert: app.example.com.crt}", true},
				{"[a]", false}, {"{}", false}, {"{bogus: x}", false}, {"{app: name}", false},
				{"{secret: DB_PASSWORD, env: KEY}", false}, {"{secret: [DB_PASSWORD]}", false}, {"{env: {name: KEY}}", false},
			},
		},
	} {
		accepted, refused := 0, 0
		for _, s := range c.shapes {
			doc := c.doc(s.value)
			err := c.accept(doc)
			if (err == nil) != s.ok {
				t.Errorf("%s %q: the decoder's verdict is accepted=%v, the table says %v (err %v)", c.name, s.value, err == nil, s.ok, err)
			}
			serr := checkYAML(c.schema, doc)
			if (serr == nil) != s.ok {
				t.Errorf("%s %q: the schema's verdict is accepted=%v, the decoder's %v (schema: %v)", c.name, s.value, serr == nil, s.ok, serr)
			}
			if s.ok {
				accepted++
			} else {
				refused++
			}
		}
		if accepted < 5 || refused < 5 {
			t.Errorf("%s: %d accepted and %d refused values", c.name, accepted, refused)
		}
	}
	// A name inside these types is any scalar's text: a secret called `true` or `on` is referenced
	// without quotes.
	for _, name := range []string{"true", "on", "x2048"} {
		doc := strings.Replace(appDoc("env: {KEY: {secret: "+name+"}}", ""), "secrets: [{name: DB_PASSWORD}]", "secrets: [{name: "+name+"}]", 1)
		if err := parseApp(doc); err != nil {
			t.Errorf("a secret called %s: the parser refuses: %v", name, err)
		}
		if err := checkYAML(app, doc); err != nil {
			t.Errorf("a secret called %s: the schema flags a file the parser accepts: %v", name, err)
		}
	}
}

func jsonTree(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// --- the documented examples -----------------------------------------------------------------

var yamlFence = regexp.MustCompile("(?ms)^```ya?ml[^\n]*\n(.*?)^```[ \t]*$")

// Every complete definition in docs/ (a fenced yaml block with apiVersion and kind that the real
// parser accepts) passes the schema of its kind: an editor must not flag what the docs tell the
// operator to write.
func TestDocExamplesPassTheSchema(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, "docs", "*.md"))
	if err != nil || len(files) < 10 {
		t.Fatalf("docs: %d files, err %v", len(files), err)
	}
	checked := map[string]int{}
	for _, f := range files {
		for _, m := range yamlFence.FindAllStringSubmatch(string(mustRead(t, f)), -1) {
			block := m[1]
			if !regexp.MustCompile(`(?m)^apiVersion:`).MatchString(block) || !regexp.MustCompile(`(?m)^kind:`).MatchString(block) {
				continue // a snippet of a larger file
			}
			name, accept := NameMooring, parseApp
			if kind, _ := definition.Kind([]byte(block)); kind == "Host" {
				name, accept = NameHost, parseHost
			}
			if err := accept(block); err != nil {
				t.Logf("%s: a block the parser refuses (an abbreviated example), skipped: %v", filepath.Base(f), err)
				continue
			}
			checked[name]++
			if err := checkYAML(tree(t, name), block); err != nil {
				t.Errorf("%s: an example `mooring validate` accepts is flagged by the %s schema: %v\n%s", filepath.Base(f), name, err, block)
			}
		}
	}
	t.Logf("checked %v", checked)
	// The floor is far below the number of complete App examples in the docs, so that an edit of
	// the docs does not fail this test, only an extraction that finds none.
	// Intentional: no floor for Host examples. The docs show none: a Host file is parsed by
	// `mooring validate` only and has no effect at run time. The Host schema's agreement with the
	// decoder is covered by the key and corpus tests above.
	if checked[NameMooring] < 3 {
		t.Errorf("complete examples checked: %v", checked)
	}
}

// The example config shipped in the package passes the schema as it is, and with its commented
// blocks switched on (placeholders such as "<from gen-key>" are strings to the schema).
func TestExampleConfigPassesTheSchema(t *testing.T) {
	raw := string(mustRead(t, filepath.Join(repoRoot, "deploy", "nfpm", "config.example.yaml")))
	s := tree(t, NameConfig)
	if err := checkYAML(s, raw); err != nil {
		t.Errorf("the example config is flagged by the schema: %v", err)
	}
	// Uncomment the settings: a "# key: value" or "#   key:" line whose text is YAML on its own.
	setting := regexp.MustCompile(`^# ( *)([a-z_0-9]+:( .*)?|- .*)$`)
	var on []string
	settings := 0
	for _, line := range strings.Split(raw, "\n") {
		if m := setting.FindStringSubmatch(line); m != nil && !strings.Contains(line, "->") {
			on = append(on, m[1]+m[2])
			settings++
			continue
		}
		on = append(on, line)
	}
	full := strings.Join(on, "\n")
	v, err := decodeYAML([]byte(full))
	if err != nil {
		t.Skipf("the uncommented example is not one YAML document (%v): only the file as shipped was checked", err)
	}
	if settings < 20 {
		t.Errorf("only %d commented settings found", settings)
	}
	if err := check(s, v, ""); err != nil {
		t.Errorf("the example config with its commented settings switched on is flagged by the schema: %v", err)
	}
	if m := missingKeys(s, v, ""); len(m) > 0 {
		t.Errorf("the example config names keys the schema lacks: %v", m)
	}
}
