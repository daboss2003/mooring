package edge

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestGuardRealCaddy runs the guard matrix (guard_match_test.go) against real Caddy in Docker:
// caddy:2.11.9 boots on the floor, then /loads a rendered document A (redirects on, marker on), B (every
// route redirect_http: false), A again and C (marker off); each request goes over HTTP/1.1 and HTTP/2
// (TLS on :443 with certificates from Caddy's internal issuer, prior-knowledge h2c and HTTP/1.1 on :80)
// with the target sent raw. A counting upstream on the host shows which requests reached the app;
// Caddy's access log shows the status and the guard's field. Then caddy:2.7.6 and caddy:2.6.2 (no
// log_append, and a vars_regexp that expands placeholders in the request's values) boot on a document
// rendered with GuardLog off, guard and redirect a sample of the matrix, answer a request whose query is
// 4000 copies of "{http.request.uri}" within a 300 MB memory limit, and refuse a document with the marker.
//
// Skipped unless MOORING_REAL_CADDY=1; needs docker and the caddy:2.11.9, caddy:2.7.6 and caddy:2.6.2
// images.
// The only changes to a rendered document: the pool address points at the host's upstream, the
// admin socket is under /tmp without enforce_origin (for `caddy reload` in the container), and TLS
// comes from Caddy's internal issuer.
func TestGuardRealCaddy(t *testing.T) {
	if os.Getenv("MOORING_REAL_CADDY") != "1" {
		t.Skip("set MOORING_REAL_CADDY=1 to run against caddy:2.11.9 and caddy:2.7.6 in docker")
	}
	for _, img := range []string{"caddy:2.11.9", "caddy:2.7.6", "caddy:2.6.2"} {
		if err := exec.Command("docker", "image", "inspect", img).Run(); err != nil {
			t.Fatalf("image %s is missing (docker pull %s)", img, img)
		}
	}
	up := newProbeUpstream(t)

	base := BaseConfig{
		AdminListen: "unix//tmp/caddy-admin.sock", ACMEEmail: "ops@example.com", ACMECA: "https://acme.example/directory",
		AccessLog: true, GuardLog: true,
	}
	routes := guardMatrixRoutes()
	plainRoutes := append([]Route(nil), routes...)
	for i := range plainRoutes {
		plainRoutes[i].PlainHTTP = true
	}
	noMark := base
	noMark.GuardLog = false
	docA := realCaddyDoc(t, base, routes, up.port)
	docB := realCaddyDoc(t, base, plainRoutes, up.port)
	docC := realCaddyDoc(t, noMark, routes, up.port)
	floor := realCaddyDoc(t, BootFloor(base), nil, up.port)
	if bytes.Contains(floor, []byte("log_append")) || bytes.Contains(docC, []byte("log_append")) || !bytes.Contains(docA, []byte("log_append")) {
		t.Fatal("marker in the wrong documents")
	}

	c := startCaddy(t, "caddy:2.11.9", floor)
	agree := map[string]bool{} // targets checked against GuardRefuses
	for _, step := range []struct {
		name   string
		doc    []byte
		marked bool
		plain  bool // every route redirect_http: false
	}{
		{"A", docA, true, false}, {"B", docB, true, true}, {"A again", docA, true, false}, {"C", docC, false, false},
	} {
		t.Run(step.name, func(t *testing.T) {
			c.load(t, step.doc)
			c.waitTLS(t, gApp, gAllow, gPre, gOff, gTen, gDown, gPct, gDbl, gSib, gSib2)
			var probes []*probe
			for _, gc := range guardCases {
				for _, tr := range []transport{h1TLS, h2TLS, h1Plain, h2cPlain} {
					if gc.h1Only && (tr == h2TLS || tr == h2cPlain) {
						continue
					}
					probes = append(probes, c.send(t, tr, gc.host, gc.target, wantFor(gc, tr.tls(), step.plain, step.marked)))
				}
			}
			for _, u := range guardUnknownHost {
				for _, tr := range []transport{h1Plain, h2cPlain} {
					if tr == h2cPlain && !strings.HasPrefix(u.target, "/") {
						continue // caddy 2.11.9 resets an HTTP/2 stream whose :path is not in origin form (TestGuardH2NonOriginFormRealCaddy)
					}
					w := want{status: 404, marked: u.marked && step.marked}
					probes = append(probes, c.send(t, tr, "nobody.example.net", u.target, w))
				}
			}
			c.check(t, up, probes)
			if step.marked {
				// GuardRefuses agrees with Caddy target by target: a route's guard answered exactly where
				// GuardRefuses says it does (HTTPS, so only the route and the host-less guard are in play).
				for _, pr := range probes {
					if !pr.tr.tls() {
						continue
					}
					gc := guardCaseFor(pr.host, pr.target)
					wantMark := GuardRefuses(guardMatrixRoute(t, guardRouteHost(pr.host), pr.target), pr.target)
					if !gc.refused && !gc.served {
						wantMark = GuardRefuses(Route{}, pr.target) // outside the host's routes: the host-less guard
					}
					if pr.gotMarked != wantMark {
						t.Errorf("%s%s: Caddy marked=%v, GuardRefuses=%v", pr.host, pr.target, pr.gotMarked, wantMark)
					}
					agree[pr.host+pr.target] = true
				}
			}
		})
	}
	if len(agree) == 0 {
		t.Fatal("no target was compared with GuardRefuses")
	}
	t.Logf("caddy:2.11.9: %d targets compared with GuardRefuses", len(agree))
	// "OPTIONS *" is answered by Go's server before any route, as before the dot-segment block.
	for _, useTLS := range []bool{true, false} {
		if st := rawStatus(t, c, useTLS, gApp, "OPTIONS * HTTP/1.1"); st != 200 {
			t.Errorf("OPTIONS * (tls=%v): status %d, want 200", useTLS, st)
		}
	}

	// Caddy before 2.8 has no log_append: a document without the marker loads, guards, redirects and
	// keeps its memory under a query of placeholders; one with the marker is refused as a whole.
	for _, img := range []string{"caddy:2.7.6", "caddy:2.6.2"} {
		t.Run(img, func(t *testing.T) {
			old := startCaddy(t, img, docC, "--memory", "300m", "--memory-swap", "300m")
			var probes []*probe
			for _, gc := range []struct {
				target string
				status int
			}{
				{"/.env", 404}, {"/dump.sql", 404}, {"/%2e%65nv", 404}, {"/", 308}, {"/.well-known/security.txt", 308},
				{"/.well-known/..;/.env", 404}, {"/.well-known/.;/../.env", 404}, {"/.well-known/%2e%2e%3b/x", 404},
				{"/.well-known/..;/x?{http.request.host}", 404}, {"/docker-compose-dev.yml", 404},
				{"x:dump.sql", 404}, {"http:.env", 404}, {"x:.evil.example/", 404}, {"*", 308},
				{"/.well-known/acme-challenge/tok", 200}, {"/.well-known/acme-challenge/..;/..;/x", 404},
				{"/.well-known/acme-challenge/tok?x", 308},
			} {
				probes = append(probes, old.send(t, h1Plain, gApp, gc.target, want{status: gc.status, upstream: gc.status == 200}))
			}
			for _, target := range []string{"/.well-known/..;/.env", "/static/..;/.env", "/x/.;/../.env", "x:.env"} {
				probes = append(probes, old.send(t, h1Plain, gOff, target, want{status: 404}))
			}
			probes = append(probes, old.send(t, h1Plain, gOff, "/.env", want{status: 308}))
			probes = append(probes, old.send(t, h1Plain, gPre, "x:.evil.example/", want{status: 404}))
			old.check(t, up, probes)
			// The placeholder query: each copy of "{http.request.uri}" in a vars_regexp value used to become
			// another copy of the whole target (caddy:2.7.6 went past 300 MB on one request).
			target := "/x?" + strings.Repeat("{http.request.uri}", 4000)
			old.waitTLS(t, gApp)
			for _, useTLS := range []bool{false, true} {
				start := time.Now()
				want := 308
				if useTLS {
					want = 200
				}
				if st := rawStatus(t, old, useTLS, gApp, "GET "+target+" HTTP/1.1"); st != want {
					t.Errorf("placeholder query (tls=%v): status %d, want %d", useTLS, st, want)
				}
				took := time.Since(start).Round(time.Millisecond)
				state, _ := dockerOut("inspect", "-f", "{{.State.Status}} oom={{.State.OOMKilled}}", old.name)
				mem, _ := dockerOut("stats", "--no-stream", "--format", "{{.MemUsage}}", old.name)
				t.Logf("%s placeholder query (tls=%v, %d bytes): %v, %s, %s", img, useTLS, len(target), took, strings.TrimSpace(state), strings.TrimSpace(mem))
				if strings.TrimSpace(state) != "running oom=false" {
					t.Fatalf("%s after the placeholder query: %s", img, state)
				}
			}
			load := old.tryLoad
			if img == "caddy:2.6.2" {
				// Intentional: caddy 2.6.2's CLI sends an empty Host over the admin socket, which its admin
				// endpoint refuses ("host not allowed"); validate provisions the document the same way.
				load = old.validate
			}
			if err := load(docA); err == nil {
				t.Errorf("%s accepted a document with log_append", img)
			} else if !strings.Contains(err.Error(), "log_append") {
				t.Errorf("%s refused the marked document for another reason: %v", img, err)
			} else {
				t.Logf("%s refused the marked document: %s", img, errorLine(err.Error()))
			}
			if err := load(docC); err != nil {
				t.Errorf("%s refused the unmarked document after the refusal: %v", img, err)
			}
		})
	}
}

// guardUnknownHost are targets for a host no route serves, over plain HTTP: marked is whether the
// host-less guard (GuardLog + access log) marks them; the answer is the default 404 either way.
var guardUnknownHost = []struct {
	target string
	marked bool
}{
	{"/.env", true}, {"/backup.sql", true}, {"/.git/config", true}, {"/.well-known/../.git/config", true}, {"/%2e%65nv", true},
	{"/.well-known/..;/.env", true}, {"/.well-known/.;/../.env", true}, {"/.well-known/acme-challenge/..;/..;/x", true},
	{"/", false}, {"/index.html", false}, {"/.well-known/acme-challenge/x", false}, {"/.well-known/security.txt", false},
	{"x:dump.sql", true}, {"http:.env", true}, {"x:.evil.example/", true},
}

func guardCaseFor(host, target string) guardCase {
	for _, c := range guardCases {
		if c.host == host && c.target == target {
			return c
		}
	}
	return guardCase{host: host, target: target}
}

type want struct {
	status   int
	marked   bool
	upstream bool
}

// wantFor is what Caddy answers for c over tls or plain HTTP. On plain HTTP a path outside a host's
// routes gets Caddy's own redirect (it sits before the host-less guard).
func wantFor(c guardCase, tls, plainRoutes, marked bool) want {
	served := want{status: 200, upstream: true}
	if c.host == gDown {
		served = want{status: 503}
	}
	switch {
	case c.refused:
		return want{status: 404, marked: marked}
	case c.served && (tls || plainRoutes):
		return served
	case c.served && regexp.MustCompile(acmeChallengeURI).MatchString(c.target):
		return served // an ACME fetch is not redirected
	case c.served || !tls:
		return want{status: 308}
	default:
		return want{status: 404, marked: marked && c.stray}
	}
}

type transport int

const (
	h1TLS transport = iota
	h2TLS
	h1Plain
	h2cPlain
)

func (tr transport) tls() bool { return tr == h1TLS || tr == h2TLS }
func (tr transport) String() string {
	return [...]string{"h1 tls", "h2 tls", "h1 plain", "h2c plain"}[tr]
}

type probe struct {
	id, host, target string
	tr               transport
	want             want
	gotStatus        int // HTTP/1.1: from the response; checked against the access log
	gotMarked        bool
}

// probeUpstream counts the requests that reach the app, by probe id.
type probeUpstream struct {
	port int
	mu   sync.Mutex
	hits map[string]string // probe id → request URI as received
}

func newProbeUpstream(t *testing.T) *probeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &probeUpstream{port: ln.Addr().(*net.TCPAddr).Port, hits: map[string]string{}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.hits[r.Header.Get("X-Probe-Id")] = r.RequestURI
		u.mu.Unlock()
		_, _ = io.WriteString(w, "upstream\n")
	}), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return u
}

func (u *probeUpstream) hit(id string) (string, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	uri, ok := u.hits[id]
	return uri, ok
}

// realCaddyDoc renders base + routes and adapts the document to the test container.
func realCaddyDoc(t *testing.T, base BaseConfig, routes []Route, upPort int) []byte {
	t.Helper()
	out, err := Render(base, routes, nil)
	if err != nil {
		t.Fatal(err)
	}
	out = bytes.ReplaceAll(out, []byte(`"dial": "`+guardMatrixDial+`"`), []byte(`"dial": "host.docker.internal:`+strconv.Itoa(upPort)+`"`))
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	// Intentional: `caddy reload` inside the container sends no Origin header, which enforce_origin
	// refuses; the admin block is not what this test is about.
	doc["admin"].(map[string]any)["enforce_origin"] = false
	apps := doc["apps"].(map[string]any)
	apps["tls"] = map[string]any{"automation": map[string]any{"policies": []any{map[string]any{"issuers": []any{map[string]any{"module": "internal"}}}}}}
	apps["pki"] = map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false}}}
	b, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type caddyCtr struct {
	name, http, https string
	ids               atomic.Int64
}

func dockerOut(args ...string) (string, error) {
	var stderr bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("docker %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// startCaddy boots image on boot; extra are more `docker create` flags (a memory limit).
func startCaddy(t *testing.T, image string, boot []byte, extra ...string) *caddyCtr {
	t.Helper()
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	c := &caddyCtr{name: "mooring-guard-test-" + hex.EncodeToString(rnd[:])}
	args := append([]string{"create", "--name", c.name, "-p", "127.0.0.1::80", "-p", "127.0.0.1::443",
		"--add-host", "host.docker.internal:host-gateway"}, extra...)
	if _, err := dockerOut(append(args, image, "caddy", "run", "--config", "/tmp/boot.json")...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = dockerOut("rm", "-f", c.name) })
	c.copyIn(t, boot, "/tmp/boot.json")
	if _, err := dockerOut("start", c.name); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		port string
		dst  *string
	}{{"80", &c.http}, {"443", &c.https}} {
		out, err := dockerOut("port", c.name, p.port)
		if err != nil {
			t.Fatal(err)
		}
		*p.dst = strings.TrimSpace(strings.Split(out, "\n")[0])
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", c.http, time.Second)
		if err == nil {
			_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: boot.invalid\r\nConnection: close\r\n\r\n")
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			resp, rerr := http.ReadResponse(bufio.NewReader(conn), nil)
			conn.Close()
			if rerr == nil {
				resp.Body.Close()
				break
			}
		}
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", c.name).CombinedOutput()
			t.Fatalf("%s did not answer on :80: %s", image, logs)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return c
}

func (c *caddyCtr) copyIn(t *testing.T, doc []byte, dst string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "doc.json")
	if err := os.WriteFile(f, doc, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := dockerOut("cp", f, c.name+":"+dst); err != nil {
		t.Fatal(err)
	}
}

// tryLoad /loads doc through the admin socket inside the container (caddy reload).
func (c *caddyCtr) tryLoad(doc []byte) error {
	dir, err := os.MkdirTemp("", "guard-doc")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "doc.json")
	if err := os.WriteFile(f, doc, 0o644); err != nil {
		return err
	}
	if _, err := dockerOut("cp", f, c.name+":/tmp/load.json"); err != nil {
		return err
	}
	out, err := exec.Command("docker", "exec", c.name, "caddy", "reload", "--force", "--config", "/tmp/load.json", "--address", "unix//tmp/caddy-admin.sock").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

// validate provisions doc in the container without loading it (caddy validate).
func (c *caddyCtr) validate(doc []byte) error {
	dir, err := os.MkdirTemp("", "guard-doc")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "doc.json")
	if err := os.WriteFile(f, doc, 0o644); err != nil {
		return err
	}
	if _, err := dockerOut("cp", f, c.name+":/tmp/validate.json"); err != nil {
		return err
	}
	out, err := exec.Command("docker", "exec", c.name, "caddy", "validate", "--config", "/tmp/validate.json").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func (c *caddyCtr) load(t *testing.T, doc []byte) {
	t.Helper()
	if err := c.tryLoad(doc); err != nil {
		t.Fatalf("/load: %v", err)
	}
}

// waitTLS waits until Caddy serves a certificate for each host.
func (c *caddyCtr) waitTLS(t *testing.T, hosts ...string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for _, h := range hosts {
		for {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", c.https, &tls.Config{ServerName: h, InsecureSkipVerify: true}) // #nosec G402 -- test: Caddy's internal CA
			if err == nil {
				conn.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no certificate for %s: %v", h, err)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
}

func (c *caddyCtr) send(t *testing.T, tr transport, host, target string, w want) *probe {
	t.Helper()
	p := &probe{id: strconv.FormatInt(c.ids.Add(1), 10), host: host, target: target, tr: tr, want: w}
	addr := c.http
	if tr.tls() {
		addr = c.https
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if tr.tls() {
		proto := "http/1.1"
		if tr == h2TLS {
			proto = "h2"
		}
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{proto}}) // #nosec G402 -- test: Caddy's internal CA
		if err := tc.Handshake(); err != nil {
			t.Fatalf("%s %s%s: %v", tr, host, target, err)
		}
		if tc.ConnectionState().NegotiatedProtocol != proto && proto == "h2" {
			t.Fatalf("%s: negotiated %q", tr, tc.ConnectionState().NegotiatedProtocol)
		}
		conn = tc
	}
	switch tr {
	case h1TLS, h1Plain:
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nX-Probe-Id: %s\r\nConnection: close\r\n\r\n", target, host, p.id); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s %s%s: %v", tr, host, target, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		p.gotStatus = resp.StatusCode
	default:
		scheme := "http"
		if tr.tls() {
			scheme = "https"
		}
		if err := h2Request(conn, scheme, host, target, p.id); err != nil {
			t.Fatalf("%s %s%s: %v", tr, host, target, err)
		}
	}
	return p
}

// rawStatus sends one HTTP/1.1 request line to c (with TLS on :443, else :80) and returns the status.
func rawStatus(t *testing.T, c *caddyCtr, useTLS bool, host, line string) int {
	t.Helper()
	addr := c.http
	if useTLS {
		addr = c.https
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if useTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) // #nosec G402 -- test: Caddy's internal CA
		if err := tc.Handshake(); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		conn = tc
	}
	if _, err := fmt.Fprintf(conn, "%s\r\nHost: %s\r\nConnection: close\r\n\r\n", line, host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%.80s: %v", line, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// check reads Caddy's access log and compares every probe with what it wants.
func (c *caddyCtr) check(t *testing.T, up *probeUpstream, probes []*probe) {
	t.Helper()
	type entry struct {
		status int
		marked any
		proto  string
	}
	var log map[string]entry
	deadline := time.Now().Add(15 * time.Second)
	for {
		out, err := dockerOut("logs", c.name)
		if err != nil {
			t.Fatal(err)
		}
		log = map[string]entry{}
		for _, line := range strings.Split(out, "\n") {
			var e struct {
				Status  int `json:"status"`
				Request struct {
					Proto   string              `json:"proto"`
					Headers map[string][]string `json:"headers"`
				} `json:"request"`
				Guard any `json:"mooring_guard"`
			}
			if json.Unmarshal([]byte(line), &e) != nil || len(e.Request.Headers["X-Probe-Id"]) != 1 {
				continue
			}
			log[e.Request.Headers["X-Probe-Id"][0]] = entry{e.Status, e.Guard, e.Request.Proto}
		}
		missing := 0
		for _, p := range probes {
			if _, ok := log[p.id]; !ok {
				missing++
			}
		}
		if missing == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d probes are not in the access log", missing)
		}
		time.Sleep(300 * time.Millisecond)
	}
	bad := 0
	for _, p := range probes {
		e := log[p.id]
		_, reached := up.hit(p.id)
		marked := e.marked == GuardLogValue
		p.gotMarked = marked
		wantProto := map[transport]string{h1TLS: "HTTP/1.1", h1Plain: "HTTP/1.1", h2TLS: "HTTP/2.0", h2cPlain: "HTTP/2.0"}[p.tr]
		if e.marked != nil && !marked {
			t.Errorf("%s %s%s: mooring_guard = %#v", p.tr, p.host, p.target, e.marked)
		}
		if e.status != p.want.status || marked != p.want.marked || reached != p.want.upstream || e.proto != wantProto ||
			(p.gotStatus != 0 && p.gotStatus != e.status) {
			bad++
			if bad <= 40 {
				t.Errorf("%s %s%s: status %d (response %d) marked=%v upstream=%v proto %s; want %d marked=%v upstream=%v",
					p.tr, p.host, p.target, e.status, p.gotStatus, marked, reached, e.proto, p.want.status, p.want.marked, p.want.upstream)
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d probes differ", bad, len(probes))
	} else {
		t.Logf("%d probes as expected", len(probes))
	}
}

// h2Request sends one GET over HTTP/2 with the :path exactly target (HPACK literals, no Huffman) and
// waits for the end of stream 1. The status is read from the access log.
func h2Request(conn net.Conn, scheme, host, target, id string) error {
	var hb bytes.Buffer
	for _, f := range [][2]string{{":method", "GET"}, {":scheme", scheme}, {":authority", host}, {":path", target}, {"x-probe-id", id}} {
		hb.WriteByte(0x00) // literal header field without indexing, new name
		hpackString(&hb, f[0])
		hpackString(&hb, f[1])
	}
	var out bytes.Buffer
	out.WriteString("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	writeFrame(&out, 0x4, 0, 0, nil)              // SETTINGS
	writeFrame(&out, 0x1, 0x1|0x4, 1, hb.Bytes()) // HEADERS, END_STREAM | END_HEADERS
	if _, err := conn.Write(out.Bytes()); err != nil {
		return err
	}
	r := bufio.NewReader(conn)
	goaway := false
	for {
		var hdr [9]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if goaway && stream1Done(err) {
				return nil // the server closed after its GOAWAY (Caddy's own redirect closes the connection)
			}
			return err
		}
		n := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		typ, flags, stream := hdr[3], hdr[4], binary.BigEndian.Uint32(hdr[5:])&0x7fffffff
		if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
			return err
		}
		switch {
		case typ == 0x4 && flags&0x1 == 0:
			var ack bytes.Buffer
			writeFrame(&ack, 0x4, 0x1, 0, nil)
			if _, err := conn.Write(ack.Bytes()); err != nil {
				return err
			}
		case stream == 1 && (typ == 0x0 || typ == 0x1) && flags&0x1 != 0:
			return nil
		case stream == 1 && typ == 0x3:
			return fmt.Errorf("stream reset")
		case typ == 0x7:
			goaway = true
		}
	}
}

func stream1Done(err error) bool { return err == io.EOF || err == io.ErrUnexpectedEOF }

func writeFrame(b *bytes.Buffer, typ, flags byte, stream uint32, payload []byte) {
	n := len(payload)
	b.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n), typ, flags})
	_ = binary.Write(b, binary.BigEndian, stream&0x7fffffff)
	b.Write(payload)
}

func hpackString(b *bytes.Buffer, s string) {
	// String length as an HPACK integer with a 7-bit prefix, Huffman bit off.
	n := len(s)
	if n < 127 {
		b.WriteByte(byte(n))
	} else {
		b.WriteByte(127)
		n -= 127
		for n >= 128 {
			b.WriteByte(byte(n%128 + 128))
			n /= 128
		}
		b.WriteByte(byte(n))
	}
	b.WriteString(s)
}

// errorLine is the line of Caddy's output that names log_append.
func errorLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "log_append") {
			return strings.TrimSpace(l)
		}
	}
	return s
}
