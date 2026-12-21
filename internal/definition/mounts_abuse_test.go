package definition

import (
	"fmt"
	"strings"
	"testing"
)

// The definition-layer half of the run-dir rules: a bind source that would cover Mooring's own
// files, bind sources inside each other, over-long paths, one-letter volume names and host ports
// Mooring's own listeners use. Each is refused when a NEW mooring.yaml is read (ParseNamed, so the
// operator gets the line), and again by ValidateForSubmit; a stored canonical is read unchanged.

func mountsDoc(services string) string {
	return "apiVersion: mooring/v1\nkind: App\nmetadata:\n  slug: shop\nspec:\n  compose:\n    services:\n" + services
}

// lineOf is the 1-based line of the first line of doc that contains needle.
func lineOf(t *testing.T, doc, needle string) int {
	t.Helper()
	for i, l := range strings.Split(doc, "\n") {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	t.Fatalf("%q not in the document", needle)
	return 0
}

// refusedAtLine parses doc as a new file and wants a refusal containing want, positioned on the
// line holding at.
func refusedAtLine(t *testing.T, doc, at, want string) {
	t.Helper()
	_, err := ParseNamed([]byte(doc), "mooring.yaml")
	if err == nil {
		t.Errorf("accepted, want %q\n%s", want, doc)
		return
	}
	msg := err.Error()
	if !strings.Contains(msg, want) {
		t.Errorf("want %q in %q", want, msg)
	}
	if prefix := fmt.Sprintf("mooring.yaml:%d:", lineOf(t, doc, at)); !strings.HasPrefix(msg, prefix) {
		t.Errorf("want the position %s…, got %q", prefix, msg)
	}
	if strings.Contains(msg, "§") || strings.Contains(msg, "plan ") {
		t.Errorf("plan jargon in %q", msg)
	}
	// The same rule holds for a definition that reaches ValidateForSubmit by another way.
	d, serr := ParseStored([]byte(doc))
	if serr != nil {
		t.Fatalf("ParseStored must read it (rules for new input only): %v", serr)
	}
	if err := ValidateForSubmit(d); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ValidateForSubmit: %v, want %q", err, want)
	}
}

func acceptedNew(t *testing.T, doc string) {
	t.Helper()
	d, err := ParseNamed([]byte(doc), "mooring.yaml")
	if err != nil {
		t.Errorf("refused: %v\n%s", err, doc)
		return
	}
	if err := ValidateForSubmit(d); err != nil {
		t.Errorf("ValidateForSubmit refused: %v", err)
	}
}

func bindDoc(src string) string {
	return mountsDoc("      web:\n        image: nginx:1.27\n        volumes:\n          - target: /host\n            source: " + src + "\n")
}

// H1, definition layer.
func TestAbuse_DefinitionBindCoversMooringFiles(t *testing.T) {
	for src, want := range map[string]string{
		".":                       "is the app directory itself",
		"./":                      "is the app directory itself",
		".//":                     "is the app directory itself",
		"./.":                     "is the app directory itself",
		"data/.":                  "",
		".mooring":                "inside .mooring",
		"./.mooring/":             "inside .mooring",
		".mooring/state":          "inside .mooring",
		".mooring/state/digests":  "inside .mooring",
		".mooring/cfg/web/0":      "inside .mooring",
		".mooring/secrets/web/K":  "inside .mooring",
		"docker-compose.yml":      "docker-compose.yml",
		"./docker-compose.yml":    "docker-compose.yml",
		".dockerignore":           ".dockerignore",
		".mooringx":               "",
		"data/.mooring":           "",
		"data/docker-compose.yml": "",
	} {
		t.Run(src, func(t *testing.T) {
			doc := bindDoc(quoted(src))
			if want == "" {
				acceptedNew(t, doc)
				return
			}
			refusedAtLine(t, doc, "source:", want)
		})
	}
}

func quoted(s string) string { return `"` + s + `"` }

// H2, definition layer: across every service of the app; equal sources and siblings stay allowed.
func TestAbuse_DefinitionNestedBindSources(t *testing.T) {
	refused := map[string]string{
		"same service": "      web:\n        image: nginx:1.27\n        volumes:\n          - {source: data, target: /a}\n          - {source: data/sub, target: /b}\n",
		"across services": "      web:\n        image: nginx:1.27\n        volumes:\n          - {source: data/sub/, target: /b}\n" +
			"      worker:\n        image: nginx:1.27\n        volumes:\n          - {source: ./data, target: /a}\n",
		"with a sibling between": "      web:\n        image: nginx:1.27\n        volumes:\n          - {source: data, target: /a}\n          - {source: data-x, target: /c}\n          - {source: data/sub, target: /b}\n",
	}
	for name, svcs := range refused {
		t.Run(name, func(t *testing.T) {
			refusedAtLine(t, mountsDoc(svcs), "data/sub", "is inside bind source")
		})
	}
	for name, svcs := range map[string]string{
		"shared": "      web:\n        image: nginx:1.27\n        volumes:\n          - {source: uploads, target: /u}\n" +
			"      worker:\n        image: nginx:1.27\n        volumes:\n          - {source: ./uploads/, target: /u}\n",
		"siblings":          "      web:\n        image: nginx:1.27\n        volumes:\n          - {source: data, target: /a}\n          - {source: data2, target: /b}\n          - {source: data-x, target: /c}\n          - {source: da, target: /d}\n",
		"with config files": "      web:\n        image: nginx:1.27\n        volumes:\n          - {source: config, target: /c}\n        config_files:\n          - {template: x, mount: /etc/x}\n        secret_files: [K]\n  secrets:\n    - name: K\n",
	} {
		t.Run(name, func(t *testing.T) { acceptedNew(t, mountsDoc(svcs)) })
	}
}

// M6, definition layer: a length cap on every path the compose file gets from mooring.yaml.
func TestAbuse_DefinitionPathLengthCaps(t *testing.T) {
	long := strings.TrimSuffix(strings.Repeat("a/", 2049), "/")
	part := strings.Repeat("p", 256)
	refusedAtLine(t, bindDoc(long), "source:", "too long")
	refusedAtLine(t, bindDoc(part), "source:", "too long")
	refusedAtLine(t, mountsDoc("      web:\n        image: nginx:1.27\n        volumes:\n          - source: data\n            target: /"+part+"\n"), "target:", "too long")
	refusedAtLine(t, mountsDoc("      web:\n        image: nginx:1.27\n        config_files:\n          - template: x\n            mount: /"+part+"\n"), "mount:", "too long")
	refusedAtLine(t, mountsDoc("      web:\n        image: nginx:1.27\n        cert_bindings:\n          - hostname: a.example.com\n            mount: /"+long+"\n"), "mount:", "too long")
	acceptedNew(t, bindDoc(strings.Repeat("p", 255)))
	acceptedNew(t, bindDoc(strings.TrimSuffix(strings.Repeat("q/", 2048), "/")))
}

// A one-letter volume name generates `v:/x`, which docker compose reads as a Windows drive.
func TestAbuse_DefinitionOneLetterVolumeName(t *testing.T) {
	refusedAtLine(t, mountsDoc("      web:\n        image: nginx:1.27\n        volumes:\n          - target: /x\n            name: v\n"), "name: v", "at least two characters")
	acceptedNew(t, mountsDoc("      web:\n        image: nginx:1.27\n        volumes:\n          - target: /x\n            name: vv\n"))
}

// Host ports: 80 and 443 through an internal port that is published, and the port of the
// dashboard's edge listener (9001) as a host port or an L4 listen port.
func TestAbuse_DefinitionMooringHostPorts(t *testing.T) {
	for _, p := range []string{
		"          - {internal: 80, publish: true}\n",
		"          - {internal: 443, publish: true, public: true}\n",
		"          - {internal: 9001, publish: true}\n",
		"          - {internal: 8080, publish: true, published: 9001}\n",
	} {
		refusedAtLine(t, mountsDoc("      web:\n        image: nginx:1.27\n        ports:\n"+p), "internal:", "host port")
	}
	acceptedNew(t, mountsDoc("      web:\n        image: nginx:1.27\n        ports:\n          - {internal: 9001}\n          - {internal: 80}\n"))
	l4 := mountsDoc("      broker:\n        image: eclipse-mosquitto:2.0.20\n        ports:\n          - internal: 1883\n") +
		"  edge:\n    l4_routes:\n      - listen: 9001\n        protocol: tcp\n        service: broker\n        port: 1883\n"
	refusedAtLine(t, l4, "listen: 9001", "9001")
}

// Stored canonicals are read as before: the new rules stop new input only, so an app that already
// mounts "." keeps its readable history (its next deploy, or any action the compose validator
// checks, is what refuses it).
func TestNewInputRulesDoNotTouchStoredCanonicals(t *testing.T) {
	for _, doc := range []string{
		bindDoc(`"."`),
		bindDoc(`".mooring/state"`),
		mountsDoc("      web:\n        image: nginx:1.27\n        volumes:\n          - {source: data, target: /a}\n          - {source: data/sub, target: /b}\n"),
		mountsDoc("      web:\n        image: nginx:1.27\n        volumes:\n          - {name: v, target: /x}\n"),
	} {
		if _, err := ParseStored([]byte(doc)); err != nil {
			t.Errorf("ParseStored refused a stored shape: %v", err)
		}
		if _, err := ParseNamed([]byte(doc), "mooring.yaml"); err == nil {
			t.Errorf("ParseNamed accepted it")
		}
	}
}
