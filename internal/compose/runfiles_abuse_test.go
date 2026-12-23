package compose_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
)

// The abuse tests for the shapes docker compose would read differently from what Mooring
// generates, or that let a container change what Mooring runs next. Each refused case was
// checked with `docker compose config` (compose v5.6.0) for what compose itself does with it.

const svcHead = "services:\n  web:\n    image: nginx:1.27\n"

func validateIn(t testing.TB, runDir, doc string, opts compose.Options) compose.Result {
	t.Helper()
	return bounded(t, "ValidateBytes", func() compose.Result {
		return compose.ValidateBytes([]byte(doc), compose.Env{}, runDir, opts)
	})
}

func wantRefused(t *testing.T, res compose.Result, want string) {
	t.Helper()
	if res.OK() {
		t.Errorf("accepted, want a finding containing %q", want)
		return
	}
	if !strings.Contains(res.Error(), want) {
		t.Errorf("want a finding containing %q, got %s", want, res.Error())
	}
}

func wantOK(t *testing.T, res compose.Result) {
	t.Helper()
	if !res.OK() {
		t.Errorf("refused: %s", res.Error())
	}
}

// shortAndLong writes one volume entry in both forms, with Mooring's read-only mode when ro.
func shortAndLong(src string, ro bool) map[string]string {
	short := "      - " + quoteYAML(src+":/host") + "\n"
	long := "      - {type: bind, source: " + quoteYAML(src) + ", target: /host}\n"
	if ro {
		short = "      - " + quoteYAML(src+":/host:ro") + "\n"
		long = "      - {type: bind, source: " + quoteYAML(src) + ", target: /host, read_only: true}\n"
	}
	return map[string]string{"short": "    volumes:\n" + short, "long": "    volumes:\n" + long}
}

func quoteYAML(s string) string { return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"` }

// H1: a bind source that is the run dir itself, Mooring's .mooring folder (or anything in it that
// is not this service's own read-only file mount), or a file Mooring writes. A container holding
// such a mount could rewrite the compose file, a Dockerfile, another service's secret or the
// digests Mooring reads, after the file was checked.
func TestAbuse_BindSourceCoversMooringFiles(t *testing.T) {
	cases := map[string]string{
		".":                                 "the app directory itself",
		"./":                                "the app directory itself",
		"./.":                               "the app directory itself",
		".//":                               "the app directory itself",
		"./data/..":                         "the app directory itself",
		"data/../":                          "the app directory itself",
		abuseRunDir:                         "the app directory itself",
		abuseRunDir + "/":                   "the app directory itself",
		"docker-compose.yml":                "docker-compose.yml",
		"./docker-compose.yml":              "docker-compose.yml",
		"./x/../docker-compose.yml":         "docker-compose.yml",
		abuseRunDir + "/docker-compose.yml": "docker-compose.yml",
		".dockerignore":                     ".dockerignore",
		".mooring":                          "inside .mooring",
		"./.mooring/":                       "inside .mooring",
		".mooring/state":                    "inside .mooring",
		".mooring/state/digests":            "inside .mooring",
		".mooring/Dockerfile.web":           "inside .mooring",
		".mooring/cfg":                      "inside .mooring",
		".mooring/secrets/web":              "inside .mooring",
		abuseRunDir + "/.mooring/state":     "inside .mooring",
		"./.mooring/../.mooring":            "inside .mooring",
	}
	for src, want := range cases {
		forms := shortAndLong(src, false)
		roForms := shortAndLong(src, true)
		if src == "docker-compose.yml" {
			// In the short form a bare name is a named volume to docker compose, not a path; the long
			// form with type: bind is a path (resolved against the project directory).
			delete(forms, "short")
			delete(roForms, "short")
		}
		for form, body := range forms {
			t.Run(src+" "+form, func(t *testing.T) {
				wantRefused(t, validateIn(t, abuseRunDir, svcHead+body, compose.Options{}), want)
			})
		}
		// Read-only changes nothing: a read-only mount of .mooring still shows every secret file.
		for form, body := range roForms {
			t.Run(src+" ro "+form, func(t *testing.T) {
				wantRefused(t, validateIn(t, abuseRunDir, svcHead+body, compose.Options{}), want)
			})
		}
	}
}

// Mooring's own file mounts (config_files, secret_files, cert_bindings) are the one shape inside
// .mooring that passes: read-only, this service's own folder, one entry.
func TestAbuse_MooringOwnMountsOnlyTheirExactShape(t *testing.T) {
	ok := []string{
		".mooring/cfg/web/0", "./.mooring/cfg/web/12", ".mooring/secrets/web/API_KEY",
		"./.mooring/certs/web/web.example.com", "./.mooring/certs/web/*.example.com",
	}
	for _, src := range ok {
		for form, body := range shortAndLong(src, true) {
			t.Run(src+" "+form, func(t *testing.T) { wantOK(t, validateIn(t, abuseRunDir, svcHead+body, compose.Options{})) })
		}
	}
	refused := map[string]bool{ // source → read-only
		".mooring/cfg/web/0":                false, // writable
		".mooring/secrets/web/API_KEY":      false,
		".mooring/cfg/worker/0":             true, // another service's file
		".mooring/secrets/worker/API_KEY":   true,
		".mooring/secrets/web/../worker/K":  true,
		".mooring/cfg/web":                  true, // the service's whole folder
		".mooring/cfg/web/0/x":              true, // deeper than an entry
		".mooring/other/web/0":              true,
		abuseRunDir + "/.mooring/cfg/web/0": false,
	}
	for src, ro := range refused {
		for form, body := range shortAndLong(src, ro) {
			t.Run(src+" "+form, func(t *testing.T) {
				wantRefused(t, validateIn(t, abuseRunDir, svcHead+body, compose.Options{}), "inside .mooring")
			})
		}
	}
	// Names next to Mooring's are ordinary directories.
	for _, src := range []string{"./.mooringx", "./.mooring-data", "./docker-compose.yml.d", "./data/.mooring", "./data/docker-compose.yml", "./DOCKER-COMPOSE.yml"} {
		for form, body := range shortAndLong(src, false) {
			t.Run(src+" "+form, func(t *testing.T) { wantOK(t, validateIn(t, abuseRunDir, svcHead+body, compose.Options{})) })
		}
	}
}

// A symlink in the run dir that points at the run dir or at .mooring is judged by where it leads.
func TestAbuse_BindSourceLinkToMooringFiles(t *testing.T) {
	rd := t.TempDir()
	for _, d := range []string{".mooring/cfg/web", "data"} {
		if err := os.MkdirAll(filepath.Join(rd, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{"self": ".", "state": ".mooring", "cfgdir": ".mooring/cfg/web", "abs": rd, "compose": "docker-compose.yml"}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(rd, name)); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{"self": "the app directory itself", "abs": "the app directory itself", "state": "inside .mooring", "cfgdir": "inside .mooring", "compose": "docker-compose.yml"} {
		for form, body := range shortAndLong("./"+name, true) {
			t.Run(name+" "+form, func(t *testing.T) { wantRefused(t, validateIn(t, rd, svcHead+body, compose.Options{}), want) })
		}
	}
	wantOK(t, validateIn(t, rd, svcHead+"    volumes:\n      - ./.mooring/cfg/web/0:/x:ro\n", compose.Options{}))
	// Mooring's own mount whose folder became a link is not Mooring's own mount any more.
	linked := t.TempDir()
	for _, d := range []string{".mooring/cfg", "data"} {
		if err := os.MkdirAll(filepath.Join(linked, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../../data", filepath.Join(linked, ".mooring", "cfg", "web")); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, validateIn(t, linked, svcHead+"    volumes:\n      - ./.mooring/cfg/web/0:/x:ro\n", compose.Options{}), "inside .mooring")
}

// H2: one bind source inside another (of any service of the app) is refused: a container that can
// write to the outer directory can replace part of the inner path with a symlink between Mooring's
// check and the mount (Docker follows a symlinked bind source).
func TestAbuse_NestedBindSources(t *testing.T) {
	two := func(a, b string) string {
		return "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - " + a + "\n  worker:\n    image: nginx:1.27\n    volumes:\n      - " + b + "\n"
	}
	refused := map[string]string{
		"same service":       svcHead + "    volumes:\n      - ./data:/a\n      - ./data/sub:/b\n",
		"same service, rev":  svcHead + "    volumes:\n      - ./data/sub/deeper:/b\n      - ./data:/a\n",
		"across services":    two("./data:/a", "./data/sub:/b"),
		"long and short":     two("{type: bind, source: data, target: /a}", "./data/sub:/b:ro"),
		"read-only outer":    two("./data:/a:ro", "./data/sub:/b"),
		"sibling in between": svcHead + "    volumes:\n      - ./data:/a\n      - ./data-x:/c\n      - ./data/sub:/b\n",
		"absolute spelling":  two(abuseRunDir+"/data:/a", "./data/sub:/b"),
		"dot segments":       two("./x/../data/.:/a", "data/./sub/:/b"),
	}
	for name, doc := range refused {
		t.Run(name, func(t *testing.T) {
			wantRefused(t, validateIn(t, abuseRunDir, doc, compose.Options{}), "is inside bind source")
		})
	}
	ok := map[string]string{
		// Equal sources are not nested: no container can replace the directory another one mounts.
		"shared directory": two("./uploads:/u", "./uploads:/u"),
		"shared, spelled":  two("./uploads:/u", "{type: bind, source: uploads/, target: /u}"),
		"siblings":         svcHead + "    volumes:\n      - ./data:/a\n      - ./data2:/b\n      - ./data-x:/c\n      - ./da:/d\n",
		"generated mounts": svcHead + "    volumes:\n      - ./config:/c\n      - ./.mooring/cfg/web/0:/etc/a:ro\n      - ./.mooring/cfg/web/1:/etc/b:ro\n      - ./.mooring/secrets/web/K:/run/secrets/K:ro\n      - ./.mooring/certs/web/a.example.com:/certs:ro\n",
		"named volumes":    svcHead + "    volumes:\n      - data:/a\n      - ./data/sub:/b\nvolumes:\n  data:\n",
	}
	for name, doc := range ok {
		t.Run(name, func(t *testing.T) { wantOK(t, validateIn(t, abuseRunDir, doc, compose.Options{})) })
	}
}

// Nesting is also judged on where the symlinks that exist lead.
func TestAbuse_NestedBindSourcesThroughALink(t *testing.T) {
	rd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rd, "data", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("data", filepath.Join(rd, "alias")); err != nil {
		t.Fatal(err)
	}
	doc := svcHead + "    volumes:\n      - ./data:/a\n      - ./alias/sub:/b\n"
	wantRefused(t, validateIn(t, rd, doc, compose.Options{}), "is inside bind source")
}

// M1: an explicitly tagged node is decoded by docker compose (!!binary is base64, !!int 0x50 is
// 80, !reset empties a list) while the validator reads the text. The generator writes no tag.
func TestAbuse_ExplicitYAMLTagsRefused(t *testing.T) {
	cases := map[string]string{
		"binary volume":    "    volumes: [!!binary L2V0YzovaG9zdA==]\n",
		"binary key":       "    volumes: [{type: bind, !!binary c291cmNl: /etc, target: /x}]\n",
		"binary published": "    ports: [{target: 8080, published: !!binary ODA=}]\n",
		"int published":    "    ports: [{target: 8080, published: !!int \"0x50\"}]\n",
		"str volume":       "    volumes: [!!str \"./x:/y\"]\n",
		"verbatim tag":     "    volumes: [!<tag:yaml.org,2002:str> \"./x:/y\"]\n",
		"custom tag":       "    command: !custom [a]\n",
		"reset":            "    volumes: !reset []\n",
		"override":         "    ports: !override [\"8080:80\"]\n",
		"map tag":          "    healthcheck: !!map {test: [CMD, x]}\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			res := validateIn(t, abuseRunDir, svcHead+body, compose.Options{})
			wantRefused(t, res, "YAML tag")
			if fs := compose.FileSecrets([]byte(svcHead+body), compose.Env{}); len(fs) != 0 {
				t.Errorf("FileSecrets read a refused document: %v", fs)
			}
		})
	}
	wantRefused(t, validateIn(t, abuseRunDir, "services: !!map\n  web:\n    image: nginx:1.27\n", compose.Options{}), "YAML tag")
	wantRefused(t, validateIn(t, abuseRunDir, "!!map\nservices:\n  web:\n    image: nginx:1.27\n", compose.Options{}), "YAML tag")
	// A tag's text is the document's; a very long one is not copied into the finding whole.
	long := "    command: !" + strings.Repeat("x", 5000) + " [a]\n"
	if res := validateIn(t, abuseRunDir, svcHead+long, compose.Options{}); res.OK() || len(res.Error()) > 1000 {
		t.Errorf("long tag: ok=%v, finding of %d bytes", res.OK(), len(res.Error()))
	}
}

// Duplicate keys are refused (docker compose refuses them too): which one counts must never be a
// question.
func TestAbuse_DuplicateKeysRefused(t *testing.T) {
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    volumes:\n      - {type: bind, source: ./ok, source: /etc, target: /x}\n", compose.Options{}), "twice")
	wantRefused(t, validateIn(t, abuseRunDir, "services:\n  web:\n    image: nginx:1.27\n  web:\n    image: nginx:1.27\n", compose.Options{}), "twice")
}

// The generator writes no tag for any string a definition can hold (yaml.v3 quotes a string that
// would read as another type), so the tag rule never refuses a generated file.
func TestGeneratedComposeHasNoTags(t *testing.T) {
	values := []string{"true", "1", "null", "0x10", "~", "!x", "&a", "*b", "<<", "#", "a: b", "0o7", "8_0", ".inf", "y", "no", "%x", "@x", "`x", "- x", "? x", "{x}", "[x]", "|", ">"}
	def := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    services:\n      web:\n        image: nginx:1.27\n        command: ["
	for i, v := range values {
		if i > 0 {
			def += ", "
		}
		def += quoteYAML(v)
	}
	def += "]\n        env:\n"
	for i, v := range values {
		def += "          K" + string(rune('A'+i)) + ": " + quoteYAML(v) + "\n"
	}
	gen := generated(t, def)
	if strings.Contains(string(gen), "!!") {
		t.Errorf("the generated compose holds a tag:\n%s", gen)
	}
	wantOK(t, validateIn(t, abuseRunDir, string(gen), compose.Options{}))
}

// M2: a build has exactly the keys and values Mooring writes: context "." and its generated
// Dockerfile. Every other build option is refused.
func TestAbuse_BuildOptionsRefused(t *testing.T) {
	head := "services:\n  web:\n    build:\n      context: .\n      dockerfile: .mooring/Dockerfile.web\n"
	wantOK(t, validateIn(t, abuseRunDir, head, compose.Options{}))
	for _, opt := range []string{
		"additional_contexts: {host: /}", "network: host", "privileged: true", "entitlements: [network.host]",
		"ssh: [default]", "secrets: [s]", "cache_to: [type=local,dest=/tmp/c]", "cache_from: [type=local,src=/]",
		"dockerfile_inline: FROM alpine", "extra_hosts: [\"h:1.2.3.4\"]", "args: {A: b}", "target: build",
		"labels: {a: b}", "platforms: [linux/arm64]", "shm_size: 1g", "ulimits: {nofile: 1}", "isolation: default",
		"no_cache: true", "pull: true", "tags: [x]", "provenance: true", "sbom: true",
	} {
		t.Run(opt, func(t *testing.T) {
			wantRefused(t, validateIn(t, abuseRunDir, head+"      "+opt+"\n", compose.Options{}), "is not allowed")
		})
	}
	refused := map[string]string{
		"short form":              "services:\n  web:\n    build: .\n",
		"repo Dockerfile":         "services:\n  web:\n    build:\n      context: .\n      dockerfile: Dockerfile\n",
		"other service's":         "services:\n  web:\n    build:\n      context: .\n      dockerfile: .mooring/Dockerfile.api\n",
		"subdir context":          "services:\n  web:\n    build:\n      context: ./sub\n      dockerfile: ../.mooring/Dockerfile.web\n",
		"no dockerfile":           "services:\n  web:\n    build:\n      context: .\n",
		"context in .mooring":     "services:\n  web:\n    build:\n      context: .mooring\n      dockerfile: Dockerfile.web\n",
		"list":                    "services:\n  web:\n    build: [.]\n",
		"dockerfile not scalar":   "services:\n  web:\n    build:\n      context: .\n      dockerfile: [.mooring/Dockerfile.web]\n",
		"dockerfile path spelled": "services:\n  web:\n    build:\n      context: .\n      dockerfile: ./.mooring/Dockerfile.web\n",
		// The Dockerfile named as Mooring writes it, under another context: the build would read
		// files from somewhere other than the app's checkout (.mooring holds rendered secrets).
		"other context":   "services:\n  web:\n    build:\n      context: ./sub\n      dockerfile: .mooring/Dockerfile.web\n",
		"mooring context": "services:\n  web:\n    build:\n      context: .mooring\n      dockerfile: .mooring/Dockerfile.web\n",
	}
	for name, doc := range refused {
		t.Run(name, func(t *testing.T) { wantRefused(t, validateIn(t, abuseRunDir, doc, compose.Options{}), "build") })
	}
}

// M3: the generator writes no top-level networks and only plain named volumes. An external or
// renamed volume could be another app's; a driver_opts volume can be a host bind; a declared
// network can be the host's.
func TestAbuse_TopLevelNetworksAndVolumes(t *testing.T) {
	refused := map[string]string{
		"external host network": "networks:\n  hostnet: {external: true, name: host}\n",
		"empty networks":        "networks: {}\n",
		"default network":       "networks:\n  default: {driver: bridge}\n",
		"external volume":       "volumes:\n  v: {external: true}\n",
		"renamed volume":        "volumes:\n  v: {name: other_db_data}\n",
		"driver":                "volumes:\n  v: {driver: local}\n",
		"driver_opts":           "volumes:\n  v: {driver_opts: {type: none, o: bind, device: ./x}}\n",
		"empty driver_opts":     "volumes:\n  v: {driver_opts: {}}\n",
		"labels":                "volumes:\n  v: {labels: {a: b}}\n",
		"scalar":                "volumes:\n  v: other\n",
		"list":                  "volumes:\n  v: [a]\n",
		"volumes a list":        "volumes: [v]\n",
		"configs":               "configs:\n  c: {file: ./c}\n",
		"secrets":               "secrets:\n  s: {file: ./s}\n",
		"include":               "include: [other.yml]\n",
	}
	for name, top := range refused {
		t.Run(name, func(t *testing.T) { wantRefused(t, validateIn(t, abuseRunDir, svcHead+top, compose.Options{}), "") })
	}
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+refused["external host network"], compose.Options{}), "top-level networks are not allowed")
	for name, top := range map[string]string{
		"null":          "volumes:\n  v: null\n",
		"empty":         "volumes:\n  v:\n",
		"tilde":         "volumes:\n  v: ~\n",
		"empty mapping": "volumes:\n  v: {}\n",
		"version":       "version: \"3.8\"\n",
		"extension":     "x-note: {a: b}\n",
	} {
		t.Run(name, func(t *testing.T) { wantOK(t, validateIn(t, abuseRunDir, svcHead+top, compose.Options{})) })
	}
}

// M4: every host port a ports entry can publish is checked, in each form docker compose accepts:
// ranges (both ends and everything between), the long form, raw IPv6 host addresses, and the
// ports of Mooring's own listeners. A published value is plain decimal only.
func TestAbuse_PortForms(t *testing.T) {
	refused := []string{
		`"79-81:8079-8081"`, `"1.2.3.4:79-81:80"`, `"0.0.0.0:440-450:8080"`, `"443:443/udp"`, `"[::]:443:8080"`,
		`":::80:8080"`, `"::1:80:8080"`, `"0.0.0.0:2019:2019"`, `"127.0.0.1:9000:9000"`, `"9001:9001"`, `"2375:8080"`,
		`"080:8080"`, `"x:8080"`, `"80/tcp:8080"`, `"80:8080/sctp"`, `" 8080:80"`, `"0x50:8080"`, `"[::1:80:8080"`,
		`"1.2.3.4:5:6:7"`, `"65536:80"`, `"0:80"`, `"81-79:80"`,
		`{target: 8080, published: "79-81"}`, `{target: 8080, published: 0x50}`, `{target: 8080, published: 0o120}`,
		`{target: 8080, published: 0b1010000}`, `{target: 8080, published: 8_0}`, `{target: 8080, published: "0x50"}`,
		`{target: 8080, published: " 80"}`, `{target: 8080, published: "+80"}`, `{target: 8080, published: [80]}`,
		`{target: 8080, published: 443}`, `{target: 8080, published: "9000"}`, `{target: 8080, published: 2019, host_ip: "::"}`,
		`{target: 8080, published: 80.0}`,
	}
	for _, p := range refused {
		t.Run(p, func(t *testing.T) {
			if validateIn(t, abuseRunDir, svcHead+"    ports:\n      - "+p+"\n", compose.Options{}).OK() {
				t.Errorf("accepted")
			}
		})
	}
	ok := []string{
		`127.0.0.1:3000:3000`, `19100:9100/udp`, `0.0.0.0:1883:1883/tcp`, `8443:8443`, `"8080"`, `"80"`, `"80-81"`,
		`"127.0.0.1::8080"`, `"[::1]:8443:8080"`, `"8000-8010:8000-8010"`, `"8080:443"`,
		`{target: 8080, published: 8443}`, `{target: 8080, published: "8000-8010"}`, `{target: 8080}`,
	}
	for _, p := range ok {
		t.Run(p, func(t *testing.T) {
			wantOK(t, validateIn(t, abuseRunDir, svcHead+"    ports:\n      - "+p+"\n", compose.Options{}))
		})
	}
	// A port the caller adds (a listener moved off its default) is refused too.
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    ports:\n      - \"127.0.0.1:9100:80\"\n", compose.Options{ReservedPorts: []int{9100}}), "9100")
}

// M5: a long-form bind whose source has no slash is still a host path (docker compose resolves it
// against the project directory) and is judged like any other: here it is a link to /etc.
func TestAbuse_LongFormSlashlessBindSource(t *testing.T) {
	rd := t.TempDir()
	if err := os.Symlink("/", filepath.Join(rd, "foo")); err != nil {
		t.Fatal(err)
	}
	// /etc is itself a link on macOS (to /private/etc): there the finding is "escapes the app
	// directory", on Linux "forbidden host path"; both refuse it.
	if err := os.Symlink("/etc", filepath.Join(rd, "etc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(rd, "plain"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, validateIn(t, rd, svcHead+"    volumes:\n      - {type: bind, source: foo, target: /x}\n", compose.Options{}), "forbidden host path")
	wantRefused(t, validateIn(t, rd, svcHead+"    volumes:\n      - ./foo:/x\n", compose.Options{}), "forbidden host path")
	wantRefused(t, validateIn(t, rd, svcHead+"    volumes:\n      - {type: bind, source: etc, target: /x}\n", compose.Options{}), `bind source "etc"`)
	wantOK(t, validateIn(t, rd, svcHead+"    volumes:\n      - {type: bind, source: plain, target: /x}\n", compose.Options{}))
	// The long form has the keys Mooring would write and nothing else.
	for _, body := range []string{
		"{type: bind, source: plain, target: /x, bind: {propagation: rshared}}",
		"{type: bind, source: plain, target: /x, bind: {create_host_path: true}}",
		"{type: volume, source: v, target: /x, volume: {subpath: ../..}}",
		"{type: tmpfs, target: /x}",
		"{type: image, source: alpine:3, target: /x}",
		"{type: npipe, source: plain, target: /x}",
		"{source: plain, target: /x}",
		"{type: bind, source: plain, target: /x, consistency: cached}",
	} {
		t.Run(body, func(t *testing.T) {
			if validateIn(t, rd, svcHead+"    volumes:\n      - "+body+"\n", compose.Options{}).OK() {
				t.Errorf("accepted")
			}
		})
	}
}

// Short-form volume entries: a one-letter name before ':' is read by docker compose as a Windows
// drive (`v:/x` becomes an anonymous volume with target "v:/x"); modes are those Mooring writes.
func TestAbuse_ShortVolumeForms(t *testing.T) {
	for _, e := range []string{"v:/x", "V:/x", "é:/x", "./a:/x:rshared", "./a:/x:z", "./a:/x:Z", "./a:/x:ro,z", "./a:/x:ro:x", ":/x", "./a:"} {
		t.Run(e, func(t *testing.T) {
			if validateIn(t, abuseRunDir, svcHead+"    volumes:\n      - "+quoteYAML(e)+"\nvolumes:\n  v:\n  V:\n", compose.Options{}).OK() {
				t.Errorf("accepted")
			}
		})
	}
	for _, e := range []string{"vv:/x", "0:/x", "./a:/x:ro", "./a:/x:rw", "/x"} {
		t.Run(e, func(t *testing.T) {
			wantOK(t, validateIn(t, abuseRunDir, svcHead+"    volumes:\n      - "+quoteYAML(e)+"\nvolumes:\n  vv:\n  \"0\":\n", compose.Options{}))
		})
	}
}

// M6: a very long bind source is refused before any file system work, in bounded time (it used to
// take seconds: 32,000 components ≈ 9.5 s).
func TestAbuse_LongBindSourceBounded(t *testing.T) {
	long := strings.TrimSuffix(strings.Repeat("a/", 32000), "/")
	for form, body := range shortAndLong("./"+long, false) {
		t.Run(form, func(t *testing.T) {
			start := time.Now()
			wantRefused(t, validateIn(t, abuseRunDir, svcHead+body, compose.Options{}), "too long")
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("took %s", d)
			}
		})
	}
	part := strings.Repeat("p", 256)
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    volumes:\n      - ./"+part+":/x\n", compose.Options{}), "too long")
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    volumes:\n      - ./x:/"+part+"\n", compose.Options{}), "too long")
	wantOK(t, validateIn(t, abuseRunDir, svcHead+"    volumes:\n      - ./"+strings.Repeat("p", 255)+":/x\n", compose.Options{}))
	// The cap is on the source as written: a 4096-byte source passes, one more byte does not.
	fits := "./" + strings.Repeat("q/", 2046) + "qq"
	if len(fits) != 4096 {
		t.Fatalf("fixture is %d bytes", len(fits))
	}
	wantOK(t, validateIn(t, abuseRunDir, svcHead+"    volumes:\n      - "+fits+":/x\n", compose.Options{}))
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    volumes:\n      - "+fits+"q:/x\n", compose.Options{}), "too long")
}

// The same long source through definition.Validate (the `mooring validate` path) is refused in
// bounded time by the definition's own cap.
func TestAbuse_LongBindSourceThroughDefinition(t *testing.T) {
	long := strings.TrimSuffix(strings.Repeat("a/", 32000), "/")
	def := &definition.Definition{APIVersion: definition.APIVersion, Kind: "App", Metadata: definition.Metadata{Slug: "shop"},
		Spec: definition.Spec{Compose: definition.Compose{Services: map[string]definition.Service{
			"web": {Image: "nginx:1.27", Volumes: []definition.Volume{{Source: long, Target: "/x"}}},
		}}}}
	err := bounded(t, "definition.Validate", func() error { return definition.Validate(def, abuseRunDir, compose.Env{}, nil) })
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("err = %v", err)
	}
}

// Service keys: exactly what the generator writes. The rest is refused, labels that claim docker
// compose's own names with a message of their own.
func TestAbuse_ServiceKeysOutsideTheGenerator(t *testing.T) {
	for _, kv := range []string{
		"container_name: shop-web-1", "oom_score_adj: -1000", "labels: {a: b}", "links: [db]",
		"logging: {driver: syslog, options: {syslog-address: \"udp://203.0.113.9:514\"}}",
		"deploy: {resources: {reservations: {devices: [{driver: cdi, device_ids: [vendor.com/gpu=all]}]}}}",
		"deploy: {replicas: 2}", "entrypoint: [sh]", "env_file: ./x.env", "expose: [\"80\"]", "networks: [default]",
		"working_dir: /", "user: root", "hostname: h", "domainname: d", "dns: [1.1.1.1]", "dns_search: [x]",
		"dns_opt: [x]", "extra_hosts: [\"host.docker.internal:host-gateway\"]", "stop_signal: SIGKILL", "tty: true",
		"stdin_open: true", "init: true", "read_only: true", "pull_policy: always", "platform: linux/amd64",
		"secrets: [s]", "configs: [c]", "cpu_shares: 1", "cpu_count: 1", "cpuset: \"0\"", "cap_drop: [ALL]",
		"annotations: {a: b}", "mac_address: 02:42:ac:11:00:02", "isolation: default", "attach: false",
		"gpus: all", "post_start: [{command: x}]", "develop: {watch: []}", "models: [m]", "provider: {type: x}",
		"use_api_socket: true", "storage_opt: {size: 1G}", "blkio_config: {weight: 10}", "mem_swappiness: 0",
		"memswap_limit: 1g", "pids_limit: -1", "oom_kill_disable: true", "cpu_rt_runtime: 1",
	} {
		t.Run(kv, func(t *testing.T) {
			wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    "+kv+"\n", compose.Options{}), "")
		})
	}
	// The keys reached for most often get a reason of their own.
	for kv, want := range map[string]string{
		"container_name: shop-web-1": "a fixed name can take the name of another app's container",
		"oom_score_adj: -1000":       "make the kernel stop other processes",
		"logging: {driver: syslog}":  "send the app's output off the host",
		"deploy: {replicas: 2}":      "it can reserve host devices",
		"labels: {a: b}":             "Mooring writes none",
		"env_file: ./x.env":          "Mooring passes the app's env itself",
		"networks: [default]":        "own default network",
		"user: root":                 "runs as its own user",
		"init: true":                 `key "init" is not allowed: Mooring generates the compose file`,
	} {
		wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    "+kv+"\n", compose.Options{}), want)
	}
	for _, labels := range []string{
		"labels: {com.docker.compose.project: other}",
		"labels: [com.docker.compose.project.working_dir=/etc]",
		"labels:\n      com.docker.compose.project.config_files: /tmp/x.yml",
	} {
		t.Run(labels, func(t *testing.T) {
			wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    "+labels+"\n", compose.Options{}), "com.docker.compose")
		})
	}
	// cap_drop holds NET_RAW alone, as Mooring writes it (cap_drop: [ALL] is refused above).
	wantOK(t, validateIn(t, abuseRunDir, svcHead+"    cap_drop: [NET_RAW]\n", compose.Options{}))
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    cap_drop: [NET_RAW, SYS_ADMIN]\n", compose.Options{}), "cap_drop must be [NET_RAW]")
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    cap_add: [NET_RAW]\n", compose.Options{}), "cap_add is forbidden")
	// ulimits holds nofile only, as Mooring writes it.
	wantOK(t, validateIn(t, abuseRunDir, svcHead+"    ulimits:\n      nofile: {soft: 1024, hard: 2048}\n", compose.Options{}))
	wantRefused(t, validateIn(t, abuseRunDir, svcHead+"    ulimits:\n      memlock: -1\n", compose.Options{}), "memlock")
}
