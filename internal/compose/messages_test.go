package compose_test

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
)

// generatedStored is generated for a definition stored before the rules for new input existed: read
// with ParseStored, so a shape those rules refuse still reaches the generator and the validator.
func generatedStored(t testing.TB, mooringYAML string) []byte {
	t.Helper()
	def, err := definition.ParseStored([]byte(mooringYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	gen, err := definition.ComposeBytesAt(def, "0123456789abcdef0123456789abcdef01234567")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	return gen
}

// The whole chain agrees about a `$` in a path: a new mooring.yaml is refused with its line, and a
// stored one is refused by the validator with the same advice.
func TestDollarPathRefusedBeforeTheValidator(t *testing.T) {
	const advice = "contains $, which docker compose reads as a variable: rename the path"
	for _, src := range []string{"data$x", "data$$x", "data/${X}"} {
		doc := strings.Replace(varBindDef, "data/${X}", src, 1)
		if _, err := definition.ParseNamed([]byte(doc), "mooring.yaml"); err == nil || !strings.Contains(err.Error(), advice) {
			t.Errorf("%s: new file: %v", src, err)
		}
		res := compose.ValidateBytes(generatedStored(t, doc), compose.Env{"x": "y", "X": "y"}, abuseRunDir, compose.Options{})
		if src == "data$$x" {
			// The generator writes it as is: docker compose reads `$$` as one `$` and mounts data$x, not the
			// data$$x Mooring would create. Only the definition layer can see that.
			continue
		}
		wantRefused(t, res, advice)
	}
}

// A `$` in a path is a variable to docker compose whether or not it was meant as one; the finding
// says to rename the path, as the definition layer does, and never to "write the value out" (a
// literal `$` in a path can't be written out).
func TestDollarInPathFindingSaysRenameThePath(t *testing.T) {
	const advice = "contains $, which docker compose reads as a variable: rename the path"
	for name, c := range map[string]struct{ doc, want string }{
		"short volume":    {svcHead + "    volumes:\n      - ./data$x:/d\n", `volume entry "./data$x:/d" ` + advice},
		"short target":    {svcHead + "    volumes:\n      - ./data:/d$x\n", `volume entry "./data:/d$x" ` + advice},
		"long source":     {svcHead + "    volumes:\n      - {type: bind, source: \"./d/${X}\", target: /t}\n", `volume source "./d/${X}" ` + advice},
		"env_file":        {svcHead + "    env_file: ./${X}.env\n", `env_file path "./${X}.env" ` + advice},
		"build context":   {"services:\n  web:\n    build: {context: \"${X}\", dockerfile: .mooring/Dockerfile.web}\n", `build context "${X}" ` + advice},
		"build file":      {"services:\n  web:\n    build: {context: ., dockerfile: \".mooring/Dockerfile.${X}\"}\n", `build dockerfile ".mooring/Dockerfile.${X}" ` + advice},
		"secret file":     {svcHead + "secrets:\n  s:\n    file: ./${X}\n", `secrets file path "./${X}" ` + advice},
		"volume device":   {svcHead + "volumes:\n  v:\n    driver_opts: {type: none, o: bind, device: \"./${X}\"}\n", `volume device "./${X}" ` + advice},
		"escaping value":  {svcHead + "    volumes:\n      - {type: bind, source: \"./d/${X}\", target: /t}\n", "with the current env it escapes the app directory"},
		"published port":  {svcHead + "    ports:\n      - {target: 8080, published: \"${X}\"}\n", `published port "${X}" contains $, which docker compose reads as a variable: write the port number out`},
		"short port form": {svcHead + "    ports:\n      - \"${X}:8080\"\n", `ports entry "${X}:8080" contains $, which docker compose reads as a variable: write the port number out`},
	} {
		t.Run(name, func(t *testing.T) {
			env := compose.Env{"X": "x"}
			if name == "escaping value" {
				env = compose.Env{"X": "../../../../srv"}
			}
			res := compose.ValidateBytes([]byte(c.doc), env, abuseRunDir, compose.Options{})
			wantRefused(t, res, c.want)
			if strings.Contains(res.Error(), "write the value out") {
				t.Errorf("old advice: %s", res.Error())
			}
		})
	}
}

// A host port of one of Mooring's configured listeners: the finding names the config.yaml key the
// port comes from when the caller says, and keeps its general wording when it doesn't.
func TestReservedPortFindingNamesTheConfigKey(t *testing.T) {
	ports := func(p string) string { return svcHead + "    ports:\n      - " + p + "\n" }
	keys := map[int]string{9100: "docker.proxy_addr", 9000: "bind_addr", 2020: "admin.listen"}
	opts := compose.Options{ReservedPorts: []int{9100, 9000, 2020}, ReservedPortKeys: keys}
	for p, want := range map[string]string{
		`"127.0.0.1:9100:8080"`:           "publishing host port 9100 is not allowed: Mooring listens on it (docker.proxy_addr in /etc/mooring/config.yaml); publish a different host port",
		`{target: 8080, published: 9100}`: "host port 9100 is not allowed: Mooring listens on it (docker.proxy_addr in /etc/mooring/config.yaml)",
		`"9090-9110:9090-9110"`:           "host port 9100 is not allowed: Mooring listens on it (docker.proxy_addr in",
		`"9000:8080"`:                     "host port 9000 is not allowed: Mooring listens on it (bind_addr in /etc/mooring/config.yaml)",
		`"2020:8080"`:                     "host port 2020 is not allowed: Mooring listens on it (admin.listen in /etc/mooring/config.yaml)",
		`"2375:8080"`:                     "publishing host port 2375 is not allowed: Mooring's own listeners use it",
		`"443:8080"`:                      "the managed edge owns ports 80 and 443",
	} {
		t.Run(p, func(t *testing.T) { wantRefused(t, validateIn(t, abuseRunDir, ports(p), opts), want) })
	}
	// Without the keys the finding reads as before.
	res := validateIn(t, abuseRunDir, ports(`"127.0.0.1:9100:8080"`), compose.Options{ReservedPorts: []int{9100}})
	wantRefused(t, res, "publishing host port 9100 is not allowed: Mooring's own listeners use it")
	if strings.Contains(res.Error(), "config.yaml") {
		t.Errorf("a key named without one given: %s", res.Error())
	}
}
