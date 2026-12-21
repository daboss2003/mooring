package compose

import (
	"strings"
	"testing"
)

func TestBindMountsShortAndLongForm(t *testing.T) {
	doc := `services:
  web:
    image: nginx
    volumes:
      - ./data:/data
      - ./.mooring/cfg/web/0:/etc/app.conf:ro
      - ./logs:/logs:rw
      - cache:/cache
      - /anon
  worker:
    image: alpine
    volumes:
      - type: bind
        source: data/sub
        target: /sub
        read_only: true
      - type: bind
        source: /srv/abs
        target: /abs
      - type: volume
        source: things
        target: /things
      - type: tmpfs
        target: /tmp
volumes:
  cache:
  things:
`
	got, err := BindMounts([]byte(doc), "/apps/shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []BindMount{
		{Service: "web", Source: "/apps/shop/data", Target: "/data"},
		{Service: "web", Source: "/apps/shop/.mooring/cfg/web/0", Target: "/etc/app.conf", ReadOnly: true},
		{Service: "web", Source: "/apps/shop/logs", Target: "/logs"},
		{Service: "worker", Source: "/apps/shop/data/sub", Target: "/sub", ReadOnly: true},
		{Service: "worker", Source: "/srv/abs", Target: "/abs"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d binds %+v, want %+v", len(got), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("bind %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// A source that looks like a path is a bind whatever type it declares (as the validator judges it), and
// a source with `..` is cleaned the way the kernel would walk it.
func TestBindMountsPathShapedSourcesAndCleaning(t *testing.T) {
	doc := `services:
  web:
    image: nginx
    volumes:
      - type: volume
        source: ./sneaky
        target: /x
      - ./a/../b/./c:/y
`
	got, err := BindMounts([]byte(doc), "/apps/shop/")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Source != "/apps/shop/sneaky" || got[1].Source != "/apps/shop/b/c" {
		t.Fatalf("binds = %+v", got)
	}
}

// Top-level config and secret files are bind mounted by docker compose, and a volume with a device is a
// host bind: both are reported (writable for a device, it can be).
func TestBindMountsTopLevelFileRefsAndDevices(t *testing.T) {
	doc := `services:
  web:
    image: nginx
configs:
  app:
    file: ./conf/app.conf
secrets:
  key:
    file: /etc/key
volumes:
  raw:
    driver_opts: {type: none, o: bind, device: ./raw}
`
	got, err := BindMounts([]byte(doc), "/apps/shop")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"/apps/shop/conf/app.conf": true, "/etc/key": true, "/apps/shop/raw": false}
	if len(got) != len(want) {
		t.Fatalf("binds = %+v", got)
	}
	for _, b := range got {
		ro, ok := want[b.Source]
		if !ok || b.ReadOnly != ro {
			t.Errorf("unexpected bind %+v", b)
		}
	}
}

// Everything the caller can't judge fails closed: a variable in a volume, a merge key, a source relative to
// a home directory, an entry of an unknown shape, a document that doesn't parse.
func TestBindMountsRefusesWhatItCannotJudge(t *testing.T) {
	for name, doc := range map[string]string{
		"variable in short form": "services:\n  web:\n    volumes: [\"./${X}:/x\"]\n",
		"variable in long form":  "services:\n  web:\n    volumes:\n      - {type: bind, source: \"${X}\", target: /x}\n",
		"variable in a device":   "services:\n  web: {image: x}\nvolumes:\n  v:\n    driver_opts: {device: \"${X}\"}\n",
		"merge key":              "x-v: &v {type: bind, source: ./a, target: /a}\nservices:\n  web:\n    volumes:\n      - {<<: *v}\n",
		"home directory":         "services:\n  web:\n    volumes: [\"~/x:/x\"]\n",
		"backslash":              "services:\n  web:\n    volumes: [\"\\\\x:/x\"]\n",
		"unknown entry":          "services:\n  web:\n    volumes:\n      - [a, b]\n",
		"short form too many :":  "services:\n  web:\n    volumes: [\"./a:/b:ro:z\"]\n",
		"volumes not a list":     "services:\n  web:\n    volumes: {a: b}\n",
		"services not a mapping": "services: [web]\n",
		"service not a mapping":  "services:\n  web: [x]\n",
		"not yaml":               "services: [\n",
		"two documents":          "services: {}\n---\nservices: {}\n",
		"tagged value":           "services:\n  web:\n    volumes: [!!binary Li9hOi9h]\n",
	} {
		if got, err := BindMounts([]byte(doc), "/apps/shop"); err == nil {
			t.Errorf("%s: want an error, got %+v", name, got)
		}
	}
	if _, err := BindMounts([]byte("services: {}\n"), "relative/dir"); err == nil {
		t.Error("a relative project directory must be refused")
	}
}

// Mounts that come from another service or file (extends, volumes_from, include) can't be read from the
// service itself: refused.
func TestBindMountsRefusesBorrowedMounts(t *testing.T) {
	for name, doc := range map[string]string{
		"extends":      "services:\n  base:\n    image: x\n    volumes: [\"./data:/d\"]\n  web:\n    extends: {service: base}\n",
		"volumes_from": "services:\n  base:\n    image: x\n    volumes: [\"./data:/d\"]\n  web:\n    image: x\n    volumes_from: [base]\n",
		"include":      "include: [other.yml]\nservices:\n  web: {image: x}\n",
	} {
		if got, err := BindMounts([]byte(doc), "/apps/shop"); err == nil {
			t.Errorf("%s: want an error, got %+v", name, got)
		}
	}
}

// depends_on in both forms, and the dependencies docker compose adds itself, make up the graph; the closure of
// a service is it and everything it depends on, directly or not.
func TestDependsOn(t *testing.T) {
	doc := `services:
  web:
    image: x
    depends_on: [api]
  api:
    image: x
    depends_on:
      db: {condition: service_healthy}
      cache:
  db: {image: x}
  cache: {image: x}
  lone: {image: x}
`
	d, err := DependsOn([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if d.Restarts {
		t.Error("no dependency restarts its dependents here")
	}
	if got := strings.Join(d.Closure("web"), ","); got != "api,cache,db,web" {
		t.Errorf("closure(web) = %s", got)
	}
	if got := strings.Join(d.Closure("lone"), ","); got != "lone" {
		t.Errorf("closure(lone) = %s", got)
	}
	if got := strings.Join(d.Closure("db", "lone"), ","); got != "db,lone" {
		t.Errorf("closure(db, lone) = %s", got)
	}
	// A cycle ends.
	d, err = DependsOn([]byte("services:\n  a: {image: x, depends_on: [b]}\n  b: {image: x, depends_on: [a]}\n"))
	if err != nil || strings.Join(d.Closure("a"), ",") != "a,b" {
		t.Fatalf("cycle: %v %v", d.Closure("a"), err)
	}
	// What compose implies: links, volumes_from and the service: namespace modes; links and the modes
	// restart their dependents.
	d, err = DependsOn([]byte(`services:
  a: {image: x, volumes_from: ["b:ro", "container:abc"]}
  b: {image: x}
`))
	if err != nil || d.Restarts || strings.Join(d.Closure("a"), ",") != "a,b" {
		t.Fatalf("volumes_from: %v restarts=%v %v", d.Closure("a"), d.Restarts, err)
	}
	for _, impl := range []string{"links: [\"b:alias\"]", "network_mode: \"service:b\"", "ipc: \"service:b\"", "pid: \"service:b\""} {
		d, err = DependsOn([]byte("services:\n  a:\n    image: x\n    " + impl + "\n  b: {image: x}\n"))
		if err != nil || !d.Restarts || strings.Join(d.Closure("a"), ",") != "a,b" {
			t.Errorf("%s: %v restarts=%v %v", impl, d.Closure("a"), d.Restarts, err)
		}
	}
	for _, restart := range []string{"true", "\"yes\"", "\"${R}\""} {
		d, err = DependsOn([]byte("services:\n  a:\n    image: x\n    depends_on:\n      b: {restart: " + restart + "}\n  b: {image: x}\n"))
		if err != nil || !d.Restarts {
			t.Errorf("restart: %s must count as restarting: restarts=%v %v", restart, d.Restarts, err)
		}
	}
	d, err = DependsOn([]byte("services:\n  a:\n    image: x\n    depends_on:\n      b: {restart: false}\n  b: {image: x}\n"))
	if err != nil || d.Restarts {
		t.Errorf("restart: false: restarts=%v %v", d.Restarts, err)
	}
	d, err = DependsOn([]byte("services:\n  a: {image: x, network_mode: \"bridge\"}\n"))
	if err != nil || d.Restarts || len(d.On["a"]) != 0 {
		t.Errorf("a plain network mode is no dependency: %+v %v", d, err)
	}
}

// What the reader can't follow fails closed.
func TestDependsOnRefusesWhatItCannotJudge(t *testing.T) {
	for name, doc := range map[string]string{
		"variable name":        "services:\n  a:\n    depends_on: [\"${X}\"]\n",
		"variable link":        "services:\n  a:\n    links: [\"${X}\"]\n",
		"variable mode":        "services:\n  a:\n    network_mode: \"${X}\"\n",
		"scalar depends_on":    "services:\n  a:\n    depends_on: b\n",
		"nested entry":         "services:\n  a:\n    depends_on: [[b]]\n",
		"entry options a list": "services:\n  a:\n    depends_on: {b: [x]}\n",
		"extends":              "services:\n  a:\n    extends: {service: b}\n  b: {image: x}\n",
		"include":              "include: [x.yml]\nservices: {}\n",
		"merge key":            "x: &d {depends_on: [b]}\nservices:\n  a: {<<: *d}\n",
		"services a list":      "services: [a]\n",
		"service a list":       "services:\n  a: [x]\n",
		"not yaml":             "services: [\n",
	} {
		if d, err := DependsOn([]byte(doc)); err == nil {
			t.Errorf("%s: want an error, got %+v", name, d)
		}
	}
}

// Anchors are expanded before the walk, so a bind behind an alias is still reported.
func TestBindMountsFollowsAliases(t *testing.T) {
	doc := "x-v: &v ./data:/data\nservices:\n  web:\n    image: nginx\n    volumes: [*v]\n  api:\n    image: nginx\n    volumes: [*v]\n"
	got, err := BindMounts([]byte(doc), "/apps/shop")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Source != "/apps/shop/data" || got[1].Source != "/apps/shop/data" {
		t.Fatalf("binds = %+v", got)
	}
	if got[0].Service == got[1].Service || !strings.Contains(got[0].Service+got[1].Service, "web") {
		t.Fatalf("each service reports its own bind: %+v", got)
	}
}
