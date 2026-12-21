package compose_test

import (
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
)

const abuseRunDir = "/var/lib/mooring-apps/shop"

// abuseBound is the hard time limit of one validator call in these tests: a regression that makes
// the validator spin fails the test instead of hanging the suite.
const abuseBound = 5 * time.Second

// bounded runs fn and fails the test when it has not returned within abuseBound.
func bounded[T any](t testing.TB, what string, fn func() T) T {
	t.Helper()
	ch := make(chan T, 1)
	go func() { ch <- fn() }()
	select {
	case v := <-ch:
		return v
	case <-time.After(abuseBound):
		t.Fatalf("%s did not return within %s", what, abuseBound)
		panic("unreachable")
	}
}

func boundedValidate(t testing.TB, raw []byte, env compose.Env) compose.Result {
	t.Helper()
	return bounded(t, "ValidateBytes", func() compose.Result {
		return compose.ValidateBytes(raw, env, abuseRunDir, compose.Options{})
	})
}

func boundedFileSecrets(t testing.TB, raw []byte, env compose.Env) []compose.FileSecret {
	t.Helper()
	return bounded(t, "FileSecrets", func() []compose.FileSecret { return compose.FileSecrets(raw, env) })
}

// generated runs a mooring.yaml through the real chain up to the generated compose bytes.
func generated(t testing.TB, mooringYAML string) []byte {
	t.Helper()
	def, err := definition.Parse([]byte(mooringYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := definition.ValidateForSubmit(def); err != nil {
		t.Fatalf("submit: %v", err)
	}
	gen, err := definition.ComposeBytesAt(def, "0123456789abcdef0123456789abcdef01234567")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	return gen
}

// overlay is the deploy's env: the repo's .env file with the env store (pasted and generated
// secrets) on top.
func overlay(dotenv string, store map[string]string) compose.Env {
	env := compose.ParseEnvFile([]byte(dotenv))
	for k, v := range store {
		env[k] = v
	}
	return env
}

const bombDef = `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  secrets: [{name: BOMB}]
  compose:
    services:
      web:
        image: nginx:1.27
        env:
          X: {secret: BOMB, optional: true}
          Y: {secret: BOMB}
`

// The reproduced hang: the repo's .env sets a referenced variable to YAML that defines an anchor
// containing itself. The value is env content, so the document is accepted, at once.
func TestAbuse_EnvValueAliasBombThroughRealChain(t *testing.T) {
	gen := generated(t, bombDef)
	for name, env := range map[string]compose.Env{
		"repo .env":        overlay("BOMB=a: &b [*b, *b]\n", nil),
		"env store":        overlay("", map[string]string{"BOMB": "a: &b [*b, *b]"}),
		"store over .env":  overlay("BOMB=plain\n", map[string]string{"BOMB": "&b [*b, *b, *b]"}),
		"generated secret": overlay("", map[string]string{"BOMB": "*b"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := boundedValidate(t, gen, env); !res.OK() {
				t.Errorf("an env value is content, never structure; got %s", res.Error())
			}
			if fs := boundedFileSecrets(t, gen, env); len(fs) != 0 {
				t.Errorf("FileSecrets = %v, want none", fs)
			}
		})
	}
}

// hostileValues are values an attacker (or an unlucky password generator) can put behind a
// ${NAME}: every one is YAML structure, a comment or a document marker when read as text.
func hostileValues() map[string]string {
	return map[string]string{
		"self alias":       "a: &b [*b, *b]",
		"alias":            "*b",
		"anchor":           "&b x",
		"newline key":      "x\n    privileged: true",
		"newline service":  "x\n  evil:\n    image: alpine:3.20\n    privileged: true\n    volumes: [/var/run/docker.sock:/s]",
		"newline volume":   "x\n    volumes:\n      - /var/run/docker.sock:/sock",
		"network mode":     "x\n    network_mode: host\n    cap_add: [SYS_ADMIN]",
		"comment":          "x # the rest is a comment",
		"hash only":        "#",
		"flow close":       "x]}, privileged: true, y: [{",
		"flow open":        "{[",
		"double quote":     `x" , "privileged: true`,
		"single quote":     `x' , 'y`,
		"colon":            "a: b",
		"document marker":  "x\n---\nservices:\n  evil:\n    image: alpine:3.20\n    privileged: true",
		"document end":     "x\n...\n",
		"tab":              "x\tprivileged:\ttrue",
		"carriage return":  "x\r\n    privileged: true",
		"nul":              "x\x00y",
		"merge key":        "x\n    <<: {privileged: true}",
		"tag":              "!!binary x",
		"directive":        "%YAML 1.1",
		"block scalar":     "|\n      x",
		"dollar":           "$$ ${BOMB} $BOMB ${BOMB:-${BOMB}}",
		"unicode line sep": "x\u2028    privileged: true",
		"long":             strings.Repeat("a: &b [*b, *b]\n", 1<<16),
		"very long":        strings.Repeat("x", 4<<20),
	}
}

// A value never changes the verdict on the generated compose, whichever source it comes from and
// whatever it holds: docker compose substitutes it into one environment string.
func TestAbuse_HostileEnvValuesAreContentNotStructure(t *testing.T) {
	gen := generated(t, bombDef)
	for name, val := range hostileValues() {
		t.Run(name, func(t *testing.T) {
			sources := map[string]compose.Env{"env store": overlay("", map[string]string{"BOMB": val})}
			if !strings.ContainsAny(val, "\n\r") { // a .env line holds one line
				sources["repo .env"] = overlay("BOMB="+val+"\n", nil)
			}
			for src, env := range sources {
				res := boundedValidate(t, gen, env)
				if !res.OK() {
					t.Errorf("%s: verdict changed by an env value (%d finding(s))", src, len(res.Violations))
				}
				if len(val) > 8 && strings.Contains(res.Error(), val) {
					t.Errorf("%s: the value is echoed in the findings", src)
				}
				if fs := boundedFileSecrets(t, gen, env); len(fs) != 0 {
					t.Errorf("%s: FileSecrets = %v, want none", src, fs)
				}
			}
		})
	}
}

// The same values behind a top-level secrets file: FileSecrets reports the one declared entry and
// nothing a value tried to add.
func TestAbuse_FileSecretsHostileValues(t *testing.T) {
	doc := []byte("services:\n  web:\n    image: nginx:1.27\n    environment:\n      - X=${BOMB}\nsecrets:\n  tls:\n    file: ./certs/tls.pem\n  other:\n    file: ./certs/${BOMB}\n")
	for name, val := range hostileValues() {
		t.Run(name, func(t *testing.T) {
			fs := boundedFileSecrets(t, doc, compose.Env{"BOMB": val})
			if len(fs) != 2 || fs[0].Name != "tls" || fs[0].Path != "./certs/tls.pem" || fs[1].Name != "other" {
				t.Errorf("FileSecrets returned %d entries, want exactly tls and other", len(fs))
			}
		})
	}
}

// Anchors written in the document itself (the generator emits none): a self-referential anchor,
// exponential expansion and a merge key are findings, returned at once.
func TestAbuse_AliasBombsInTheDocumentAreRefused(t *testing.T) {
	laughs := "x-a: &a [x, x, x, x, x, x, x, x, x]\n"
	prev := "a"
	for _, n := range []string{"b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"} {
		laughs += "x-" + n + ": &" + n + " [" + strings.TrimSuffix(strings.Repeat("*"+prev+", ", 9), ", ") + "]\n"
		prev = n
	}
	laughs += "services:\n  web:\n    image: nginx:1.27\n    labels: *" + prev + "\n"
	cases := map[string]struct{ doc, want string }{
		"self-referential sequence": {"services:\n  web:\n    image: nginx:1.27\n    environment:\n      - X=a\n    labels: &b [*b, *b]\n", "refers to itself"},
		"self-referential mapping":  {"services:\n  web: &w\n    image: nginx:1.27\n    labels: {a: *w}\n", "refers to itself"},
		"mutual":                    {"x-a: &a {k: &b {j: *a}}\nservices:\n  web:\n    image: nginx:1.27\n    labels: *b\n", "refers to itself"},
		"nested self":               {"x-a: &a [[[[*a]]]]\nservices:\n  web:\n    image: nginx:1.27\n", "refers to itself"},
		"billion laughs":            {laughs, "too many nodes"},
		"merge key":                 {"x-m: &m {source: /etc, target: /e, type: bind}\nservices:\n  web:\n    image: nginx:1.27\n    volumes:\n      - {<<: *m}\n", "merge keys"},
		"merge key at service":      {"x-m: &m {privileged: true}\nservices:\n  web:\n    <<: *m\n    image: nginx:1.27\n", "merge keys"},
		"merge key inline":          {"services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - {<<: {source: /etc}, target: /e}\n", "merge keys"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res := boundedValidate(t, []byte(c.doc), compose.Env{})
			if res.OK() || !strings.Contains(res.Error(), c.want) {
				t.Errorf("want a finding containing %q, got ok=%v %s", c.want, res.OK(), res.Error())
			}
			// With a file secret declared next to the refused construct, the panel still lists none.
			withSecret := c.doc + "secrets:\n  tls:\n    file: ./certs/tls.pem\n"
			if fs := boundedFileSecrets(t, []byte(withSecret), compose.Env{}); len(fs) != 0 {
				t.Errorf("FileSecrets = %v, want none for a refused document", fs)
			}
		})
	}
}

// An ordinary anchor is still expanded and judged (a shared bind is confined like a written one),
// and a document that reuses one anchor many times is not mistaken for a bomb.
func TestAbuse_OrdinaryAnchorsStillJudged(t *testing.T) {
	ok := "x-env: &env [A=1, B=2]\nservices:\n"
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		ok += "  " + n + ":\n    image: nginx:1.27\n    environment: *env\n"
	}
	if res := boundedValidate(t, []byte(ok), compose.Env{}); !res.OK() {
		t.Errorf("a reused anchor was refused: %s", res.Error())
	}
	bad := "x-v: &v [\"/var/run/docker.sock:/s\"]\nservices:\n  a:\n    image: nginx:1.27\n    volumes: *v\n  b:\n    image: nginx:1.27\n    volumes: *v\n"
	res := boundedValidate(t, []byte(bad), compose.Env{})
	if n := strings.Count(res.Error(), "forbidden host path"); n != 2 {
		t.Errorf("want the shared bind refused for both services, got %d: %s", n, res.Error())
	}
}

const varBindDef = `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    services:
      web:
        image: nginx:1.27
        volumes:
          - source: data/${X}
            target: /t
`

// A variable inside a bind source is filled in by docker compose, with compose's own .env reader
// and its own ${...} grammar, and neither matches Mooring's exactly. Each case below is a value
// docker compose resolves to a host path outside the app directory (checked with
// `docker compose config`) while the text Mooring would judge stays inside it. A variable in a
// value Mooring judges is refused, so there is nothing to disagree about. A new mooring.yaml with a
// `$` in a path is refused before this (TestDollarPathRefusedBeforeTheValidator); a definition
// stored before that rule still reaches the generator.
func TestAbuse_VariableInJudgedPathIsRefused(t *testing.T) {
	gen := generatedStored(t, varBindDef)
	nested := generatedStored(t, strings.Replace(varBindDef, "data/${X}", "data/${A-${B}}", 1))
	cases := map[string]struct {
		gen []byte
		env compose.Env
	}{
		// compose drops ` #…` from an unquoted .env value: it binds <run dir>/../../../etc.
		"inline comment in .env": {gen, overlay("X=../../../../etc #/../../var/lib/mooring-apps/shop/x\n", nil)},
		// read as text, ` #` starts a YAML comment and the entry loses its `:/t` half.
		"yaml comment":       {gen, overlay("", map[string]string{"X": "../../../../etc/ #/.."})},
		"plain traversal":    {gen, overlay("X=../../../../etc\n", nil)},
		"harmless value":     {gen, overlay("X=uploads\n", nil)},
		"unset":              {gen, overlay("", nil)},
		"nested default":     {nested, overlay("B=../../../../etc\n", nil)},
		"nested default set": {nested, overlay("A=ok\n", nil)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res := boundedValidate(t, c.gen, c.env)
			if res.OK() || !strings.Contains(res.Error(), "variable") {
				t.Fatalf("a variable in a bind source must be refused; got ok=%v %s", res.OK(), res.Error())
			}
			for _, v := range c.env {
				if len(v) > 4 && strings.Contains(res.Error(), v) {
					t.Errorf("the finding echoes an env value: %s", res.Error())
				}
			}
		})
	}
}

// Every value the validator judges refuses a variable; the same text without one is accepted when
// it is a form Mooring writes, and refused for that reason alone when it is not.
func TestAbuse_VariableRefusedInEveryJudgedValue(t *testing.T) {
	head := "services:\n  web:\n    image: nginx:1.27\n"
	build := "services:\n  web:\n"
	type variant struct {
		head, withVar, written string
		writtenOK              bool // the written-out form is one the generator writes
	}
	cases := map[string]variant{ // with a variable, and the same thing written out
		"volume short":      {head, "    volumes:\n      - ./d/${X}:/t\n", "    volumes:\n      - ./d/x:/t\n", true},
		"volume bare $":     {head, "    volumes:\n      - ./d/$X:/t\n", "    volumes:\n      - ./d/x:/t\n", true},
		"volume target":     {head, "    volumes:\n      - ./d:/t${X}\n", "    volumes:\n      - ./d:/t\n", true},
		"volume long":       {head, "    volumes:\n      - {type: bind, source: \"./d/${X}\", target: /t}\n", "    volumes:\n      - {type: bind, source: ./d/x, target: /t}\n", true},
		"port short":        {head, "    ports:\n      - \"${X}:8080\"\n", "    ports:\n      - \"8081:8080\"\n", true},
		"port published":    {head, "    ports:\n      - {target: 8080, published: \"${X}\"}\n", "    ports:\n      - {target: 8080, published: \"8081\"}\n", true},
		"build context":     {build, "    build: {context: \"${X}\", dockerfile: .mooring/Dockerfile.web}\n", "    build: {context: ., dockerfile: .mooring/Dockerfile.web}\n", true},
		"build dockerfile":  {build, "    build: {context: ., dockerfile: \".mooring/Dockerfile.${X}\"}\n", "    build: {context: ., dockerfile: .mooring/Dockerfile.web}\n", true},
		"unterminated":      {head, "    volumes:\n      - ./d/${X:/t\n", "    volumes:\n      - ./d/x:/t\n", true},
		"default form":      {head, "    volumes:\n      - ./d/${X:-x}:/t\n", "    volumes:\n      - ./d/x:/t\n", true},
		"escaped then real": {head, "    volumes:\n      - ./d/$$$X:/t\n", "    volumes:\n      - ./d/x:/t\n", true},
		// Keys and shapes the generator never writes: refused as such, and their paths still judged.
		"env_file":           {head, "    env_file: ./${X}.env\n", "    env_file: ./x.env\n", false},
		"env_file list":      {head, "    env_file:\n      - ./${X}.env\n", "    env_file:\n      - ./x.env\n", false},
		"env_file path":      {head, "    env_file:\n      - path: ./${X}.env\n", "    env_file:\n      - path: ./x.env\n", false},
		"build short":        {head, "    build: ./${X}\n", "    build: ./x\n", false},
		"build sub context":  {head, "    build: {context: \"./${X}\"}\n", "    build: {context: ./x}\n", false},
		"build other docker": {head, "    build: {context: ., dockerfile: \"${X}\"}\n", "    build: {context: ., dockerfile: x}\n", false},
		"secret file":        {head, "secrets:\n  s:\n    file: ./${X}\n", "secrets:\n  s:\n    file: ./x\n", false},
		"config file":        {head, "configs:\n  c:\n    file: ./${X}\n", "configs:\n  c:\n    file: ./x\n", false},
		"volume device":      {head, "volumes:\n  v:\n    driver_opts: {type: none, o: bind, device: \"./${X}\"}\n", "volumes:\n  v:\n    driver_opts: {type: none, o: bind, device: ./x}\n", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res := boundedValidate(t, []byte(c.head+c.withVar), compose.Env{"X": "x"})
			if res.OK() || !strings.Contains(res.Error(), "variable") {
				t.Errorf("with a variable: want it refused, got ok=%v %s", res.OK(), res.Error())
			}
			res = boundedValidate(t, []byte(c.head+c.written), compose.Env{"X": "x"})
			if res.OK() != c.writtenOK {
				t.Errorf("written out: ok=%v, want %v: %s", res.OK(), c.writtenOK, res.Error())
			}
			if strings.Contains(res.Error(), "variable") {
				t.Errorf("written out: a variable finding without a variable: %s", res.Error())
			}
		})
	}
	// `$$` is a literal dollar, not a variable; a variable in a value nothing is judged by stays allowed.
	for name, body := range map[string]string{
		"escaped dollar": "    volumes:\n      - ./d/a$$b:/t\n",
		"environment":    "    environment:\n      - A=${X}\n      - B=$X\n    command: [sh, -c, \"echo ${X}\"]\n",
	} {
		if res := boundedValidate(t, []byte(head+body), compose.Env{"X": "x"}); !res.OK() {
			t.Errorf("%s: refused: %s", name, res.Error())
		}
	}
}

// What docker compose reads is the template; a key is never interpolated and a value never adds
// one. The validator's view must match: a variable that names a forbidden key is not a key.
func TestAbuse_ValueCannotBecomeAKeyOrADocument(t *testing.T) {
	doc := "services:\n  web:\n    image: nginx:1.27\n    environment:\n      K: ${V}\n    command:\n      - ${V}\n"
	for name, val := range hostileValues() {
		if res := boundedValidate(t, []byte(doc), compose.Env{"V": val}); !res.OK() {
			t.Errorf("%s: a value changed the verdict (%d finding(s))", name, len(res.Violations))
		}
	}
	// A key is not interpolated (docker compose does not): a key written as a variable is that
	// literal, unknown key, whatever the variable holds.
	keyed := "services:\n  web:\n    ${K}: nginx:1.27\n"
	if res := boundedValidate(t, []byte(keyed), compose.Env{"K": "image"}); res.OK() || !strings.Contains(res.Error(), `key "${K}" is not allowed`) {
		t.Errorf("a key written as a variable: ok=%v %s", res.OK(), res.Error())
	}
	// The other direction: a dangerous key written in the template is refused whatever the env says.
	bad := "services:\n  web:\n    image: nginx:1.27\n    privileged: ${V}\n"
	for _, val := range []string{"", "false", "#", "x\n"} {
		if res := boundedValidate(t, []byte(bad), compose.Env{"V": val}); res.OK() {
			t.Errorf("V=%q: privileged was accepted", val)
		}
	}
}
