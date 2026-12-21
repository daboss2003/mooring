package definition

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
)

// Shapes the definition layer used to accept and the compose validator refused at the deploy. Each
// is now refused (or accepted) by both, with a message that says what to change.

const dollarAdvice = "contains $, which docker compose reads as a variable: rename the path"

// A `$` in a path goes into the compose file as written, and docker compose reads it as a variable
// (`data$x` mounts `data`), `$$` included (it mounts `data$x` while Mooring created `data$$x`).
func TestDollarInMountPathsRefused(t *testing.T) {
	web := "      web:\n        image: nginx:1.27\n"
	for name, c := range map[string]struct{ svc, at, want string }{
		"bind source":         {web + "        volumes:\n          - target: /d\n            source: data$x\n", "source:", `service "web" volume source "data$x" ` + dollarAdvice},
		"bind source $$":      {web + "        volumes:\n          - target: /d\n            source: data$$x\n", "source:", `volume source "data$$x" ` + dollarAdvice},
		"bind source ${}":     {web + "        volumes:\n          - target: /d\n            source: data/${X}\n", "source:", `volume source "data/${X}" ` + dollarAdvice},
		"bind target":         {web + "        volumes:\n          - source: data\n            target: /d$x\n", "target:", `service "web" volume target "/d$x" ` + dollarAdvice},
		"named volume target": {web + "        volumes:\n          - name: vv\n            target: /d$\n", "target:", `volume target "/d$" ` + dollarAdvice},
		"config_files mount":  {web + "        config_files:\n          - template: x\n            mount: /etc/a$b.conf\n", "mount:", `service "web" config_files mount "/etc/a$b.conf" ` + dollarAdvice},
		"cert_bindings mount": {web + "        cert_bindings:\n          - hostname: a.example.com\n            mount: /etc/tls$x\n", "mount:", `service "web" cert_bindings mount "/etc/tls$x" ` + dollarAdvice},
	} {
		t.Run(name, func(t *testing.T) {
			refusedAtLine(t, mountsDoc(c.svc), c.at, c.want)
		})
	}
	// Elsewhere a `$` is fine: an env literal is escaped by the generator.
	acceptedNew(t, mountsDoc(web+"        env:\n          PRICE: \"5$\"\n        volumes:\n          - {source: data, target: /d}\n"))
}

// `mooring validate --run-dir` judges the generated compose against the run dir as a deploy does.
// A deploy names a subdomain cert binding's directory after the full hostname (the apex comes from
// config.yaml), so the validator sees .mooring/certs/<service>/<hostname>; without it the directory
// was .mooring/certs/<service>/ and refused as a mount inside .mooring.
func TestValidateWithRunDirAcceptsSubdomainCertBindings(t *testing.T) {
	doc := mountsDoc("      web:\n        image: nginx:1.27\n        ports:\n          - internal: 8443\n        cert_bindings:\n"+
		"          - subdomain: api\n            mount: /etc/tls\n"+
		"          - subdomain: www\n            base_domain: other\n            mount: /etc/tls-www\n"+
		"          - hostname: mqtt.example.com\n            mount: /etc/tls-mqtt\n") +
		"  edge:\n    routes:\n      - subdomain: api\n        service: web\n        port: 8443\n"
	d, err := ParseNamed([]byte(doc), "mooring.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, runDir := range []string{"/var/lib/mooring-apps/shop", t.TempDir()} {
		if err := Validate(d, runDir, compose.Env{}, nil); err != nil {
			t.Errorf("run dir %s: %v", runDir, err)
		}
	}
	if err := Validate(d, "", compose.Env{}, nil); err != nil {
		t.Errorf("no run dir: %v", err)
	}
	// The definition itself is left as written (a deploy expands it with the real apex).
	cbs := d.Spec.Compose.Services["web"].CertBindings
	if cbs[0].Hostname != "" || cbs[0].Subdomain != "api" || cbs[1].BaseDomain != "other" {
		t.Errorf("Validate changed the cert bindings: %+v", cbs)
	}
	// A bind source inside .mooring is still refused with a run dir.
	bad, err := ParseStored([]byte(mountsDoc("      web:\n        image: nginx:1.27\n        volumes:\n          - {source: .mooring/certs/web, target: /c}\n")))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(bad, "/var/lib/mooring-apps/shop", compose.Env{}, nil); err == nil || !strings.Contains(err.Error(), "inside .mooring") {
		t.Errorf("a bind of .mooring passed: %v", err)
	}
}

// A setup `file:` capture is written into the app directory; one over a file Mooring writes there
// would change what Mooring builds or runs next.
func TestSetupCaptureOverMooringFilesRefused(t *testing.T) {
	setup := func(produce string) string {
		return mountsDoc("      web:\n        image: nginx:1.27\n") +
			"  setup:\n    script: \"echo hi\"\n    trigger: on_demand\n    produces:\n      - env:TOKEN\n      - \"" + produce + "\"\n"
	}
	for produce, want := range map[string]string{
		"file:.mooring/state/digests":               "inside .mooring",
		"file:./.mooring/Dockerfile.web":            "inside .mooring",
		"file:.mooring/Dockerfile.web.dockerignore": "inside .mooring",
		"file:.mooring":                             "inside .mooring",
		"file:.dockerignore":                        ".dockerignore",
		"file:docker-compose.yml":                   "docker-compose.yml",
	} {
		t.Run(produce, func(t *testing.T) {
			refusedAtLine(t, setup(produce), produce, want)
			refusedAtLine(t, setup(produce), produce, "capture the file to another path")
		})
	}
	for _, produce := range []string{"file:.env", "file:data/.dockerignore", "file:out/docker-compose.yml", "file:.mooringx", "file:certs/tls.pem"} {
		t.Run(produce, func(t *testing.T) { acceptedNew(t, setup(produce)) })
	}
}
