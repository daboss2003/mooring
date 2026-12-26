package edge

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The dot-segment block (GuardTraversalPattern) on real Caddy, in the documents and for the peers it
// used to miss, over HTTP/2, and under a query of placeholders with the dashboard's routes in the
// document. Skipped unless MOORING_REAL_CADDY=1; needs docker and the caddy:2.11.9, caddy:2.7.6 and
// caddy:2.6.2 images.

var realCaddyImages = []string{"caddy:2.11.9", "caddy:2.7.6", "caddy:2.6.2"}

func requireRealCaddy(t *testing.T) {
	t.Helper()
	if os.Getenv("MOORING_REAL_CADDY") != "1" {
		t.Skip("set MOORING_REAL_CADDY=1 to run against caddy:2.11.9, caddy:2.7.6 and caddy:2.6.2 in docker")
	}
	for _, img := range realCaddyImages {
		if err := exec.Command("docker", "image", "inspect", img).Run(); err != nil {
			t.Fatalf("image %s is missing (docker pull %s)", img, img)
		}
	}
}

const (
	tfAdminHost = "admin.example.com"
	tfAppHost   = "app.example.com"
	tfAdminDial = "127.0.0.1:9001"
)

// tfBase is a base with the dashboard hostname, an allowlist this test's address is outside of, the
// access log, and the guard's marker where the image has log_append.
func tfBase(img string) BaseConfig {
	return BaseConfig{
		AdminListen: "unix//tmp/caddy-admin.sock", ACMEEmail: "ops@example.com", ACMECA: "https://acme.example/directory",
		AdminHostname: tfAdminHost, AdminAllowlist: []string{"192.0.2.0/24"}, AdminUpstream: tfAdminDial,
		AccessLog: true, GuardLog: img == "caddy:2.11.9",
	}
}

func tfApp() Route {
	return Route{AppID: "shop", Hostname: tfAppHost, Upstream: "web:8080", Pool: []string{guardMatrixDial}, UpstreamScheme: "http", Enabled: true}
}

// tfDoc is realCaddyDoc with the dashboard upstream pointed at dashPort too.
func tfDoc(t *testing.T, base BaseConfig, routes []Route, appPort, dashPort int) []byte {
	t.Helper()
	doc := realCaddyDoc(t, base, routes, appPort)
	return []byte(strings.ReplaceAll(string(doc), `"dial": "`+tfAdminDial+`"`, `"dial": "host.docker.internal:`+strconv.Itoa(dashPort)+`"`))
}

// realCaddyPeer is the address Caddy sees this test's connections from: the X-Forwarded-For (the TCP
// peer) the dashboard's webhook route sends on.
func realCaddyPeer(t *testing.T) netip.Addr {
	t.Helper()
	dash := newHitUpstream(t)
	c := startCaddy(t, "caddy:2.11.9", tfDoc(t, tfBase("caddy:2.11.9"), nil, 0, dash.port))
	c.waitTLS(t, tfAdminHost)
	if st, _ := sendRaw(t, c, true, tfAdminHost, "POST", "/webhook/"+rdTok, "peer"); st != 200 {
		t.Fatalf("webhook POST: status %d", st)
	}
	h, ok := dash.hit("peer")
	if !ok {
		t.Fatal("the webhook POST did not reach the dashboard")
	}
	peer, err := netip.ParseAddr(h.xff)
	if err != nil {
		t.Fatalf("X-Forwarded-For %q: %v", h.xff, err)
	}
	t.Logf("Caddy sees this test's connections from %s", peer)
	return peer
}

// tfTargets are targets the dot-segment block answers: not in origin form (Caddy's own redirect used to
// copy them into its Location), and a ".." segment followed by ";".
var tfTargets = []string{"x:.evil.example/", "x:@evil.example/", "http:.evil.example/x", "x:dump.sql", "/x/..;/y", "/.well-known/..;/.env"}

// TestGuardTargetFormRealCaddy: the dot-segment block answers 404, with no Location, in the boot floor
// (with and without the dashboard hostname), on an edge serving the dashboard only, and for an
// allowlisted dashboard peer, on each Caddy. The dashboard still serves the allowlisted peer (pages,
// webhook, API deploy), an outside peer gets what it got before (Caddy's own redirect over http://, the
// webhook route, the 404), and "*" and "OPTIONS *" pass as before.
func TestGuardTargetFormRealCaddy(t *testing.T) {
	requireRealCaddy(t)
	peer := realCaddyPeer(t)
	self := netip.PrefixFrom(peer, peer.BitLen())
	app, dash := newProbeUpstream(t), newHitUpstream(t)
	type tfDocCase struct {
		name               string
		base               BaseConfig
		routes             []Route
		floor              bool // render BootFloor(base)
		admin, allowlisted bool
		api                bool // the API deploy route serves this test's address
	}
	for _, img := range realCaddyImages {
		outside := tfBase(img)
		outside.APIDeployRanges = []netip.Prefix{self}
		allowed := outside
		allowed.AdminAllowlist = []string{self.String()}
		allowed.APIDeployRanges = nil
		bare := tfBase(img)
		bare.AdminHostname, bare.AdminAllowlist, bare.AdminUpstream = "", nil, ""
		for _, d := range []tfDocCase{
			{name: "boot floor", base: outside, floor: true, admin: true},
			{name: "boot floor, allowlisted", base: allowed, floor: true, admin: true, allowlisted: true},
			{name: "boot floor, no dashboard", base: bare, floor: true},
			{name: "dashboard only", base: outside, admin: true, api: true},
			{name: "dashboard only, allowlisted", base: allowed, admin: true, allowlisted: true, api: true},
			{name: "allowlisted, with an app", base: allowed, routes: []Route{tfApp()}, admin: true, allowlisted: true, api: true},
		} {
			t.Run(img+"/"+d.name, func(t *testing.T) {
				b := d.base
				if d.floor {
					b = BootFloor(b)
				}
				c := startCaddy(t, img, tfDoc(t, b, d.routes, app.port, dash.port))
				var hosts []string
				if d.admin {
					hosts = append(hosts, tfAdminHost)
				}
				if len(d.routes) > 0 {
					hosts = append(hosts, tfAppHost)
				}
				c.waitTLS(t, hosts...)
				type req struct {
					tls                  bool
					method, host, target string
					status               int
					loc                  string
					guard, toDash, toApp bool
				}
				var reqs []req
				for _, target := range tfTargets {
					for _, host := range append([]string{"nobody.example.net"}, hosts...) {
						reqs = append(reqs, req{tls: false, method: "GET", host: host, target: target, status: 404, guard: true})
						if host != "nobody.example.net" {
							reqs = append(reqs, req{tls: true, method: "GET", host: host, target: target, status: 404, guard: true})
						}
					}
				}
				if d.admin {
					reqs = append(reqs,
						req{tls: false, method: "GET", host: tfAdminHost, target: "/login", status: 308, loc: "https://" + tfAdminHost + "/login"},
						req{tls: false, method: "GET", host: tfAdminHost, target: "*", status: 308, loc: "https://" + tfAdminHost + "*"},
						req{tls: true, method: "POST", host: tfAdminHost, target: "/webhook/" + rdTok, status: 200, toDash: true},
						req{tls: false, method: "POST", host: tfAdminHost, target: "/webhook/" + rdTok, status: 308, loc: "https://" + tfAdminHost + "/webhook/" + rdTok},
					)
					if d.allowlisted {
						reqs = append(reqs,
							req{tls: true, method: "GET", host: tfAdminHost, target: "/", status: 200, toDash: true},
							req{tls: true, method: "GET", host: tfAdminHost, target: "/apps/shop", status: 200, toDash: true},
						)
					} else {
						reqs = append(reqs, req{tls: true, method: "GET", host: tfAdminHost, target: "/", status: 404})
					}
					api := req{tls: true, method: "POST", host: tfAdminHost, target: "/api/v1/apps/shop/deploy", status: 404}
					if d.api || d.allowlisted {
						api.status, api.toDash = 200, true
					}
					reqs = append(reqs, api)
				}
				if len(d.routes) > 0 {
					reqs = append(reqs,
						req{tls: false, method: "GET", host: tfAppHost, target: "/", status: 308, loc: "https://" + tfAppHost + "/"},
						req{tls: true, method: "GET", host: tfAppHost, target: "/", status: 200, toApp: true},
					)
				}
				marked := b.GuardLog
				var probes []*probe
				for i, r := range reqs {
					id := fmt.Sprintf("%s-%d", strings.ReplaceAll(d.name, " ", ""), i)
					st, loc := sendRaw(t, c, r.tls, r.host, r.method, r.target, id)
					_, gotDash := dash.hit(id)
					if st != r.status || loc != r.loc || gotDash != r.toDash {
						t.Errorf("tls=%v %s %s%s: status %d Location %q dashboard=%v; want %d %q dashboard=%v", r.tls, r.method, r.host, r.target, st, loc, gotDash, r.status, r.loc, r.toDash)
					}
					tr := h1Plain
					if r.tls {
						tr = h1TLS
					}
					probes = append(probes, &probe{id: id, host: r.host, target: r.target, tr: tr, gotStatus: st,
						want: want{status: r.status, marked: r.guard && marked, upstream: r.toApp}})
				}
				// The access log: the status, the guard's field exactly on its answers, and no app reached.
				c.check(t, app, probes)
				// "OPTIONS *" is answered by Go's server before any route, as before.
				if st := rawStatus(t, c, false, "nobody.example.net", "OPTIONS * HTTP/1.1"); st != 200 {
					t.Errorf("OPTIONS *: status %d, want 200", st)
				}
			})
		}
	}
}

// h2Probe sends one GET over HTTP/2 (TLS with ALPN h2, or prior-knowledge h2c on :80) with the :path
// exactly target, and returns the error when Caddy refused the stream or the connection. The status is
// read from the access log.
func h2Probe(t *testing.T, c *caddyCtr, useTLS bool, host, target, id string) error {
	t.Helper()
	addr, scheme := c.http, "http"
	if useTLS {
		addr, scheme = c.https, "https"
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if useTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"h2"}}) // #nosec G402 -- test: Caddy's internal CA
		if err := tc.Handshake(); err != nil {
			t.Fatalf("h2 %s%s: %v", host, target, err)
		}
		if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
			t.Fatalf("h2 %s%s: negotiated %q", host, target, p)
		}
		conn = tc
	}
	return h2Request(conn, scheme, host, target, id)
}

// TestGuardH2NonOriginFormRealCaddy: an HTTP/2 :path not in origin form never reaches an app or the
// dashboard. Caddy 2.6.2 and 2.7.6 take such a :path and the dot-segment block answers 404; Caddy
// 2.11.9 resets the stream (a 404 is accepted there too). The allowlisted dashboard peer included.
// "*" and an origin-form ".." segment with ";" are the controls.
func TestGuardH2NonOriginFormRealCaddy(t *testing.T) {
	requireRealCaddy(t)
	peer := realCaddyPeer(t)
	app, dash := newProbeUpstream(t), newHitUpstream(t)
	for _, img := range realCaddyImages {
		t.Run(img, func(t *testing.T) {
			base := tfBase(img)
			base.AdminAllowlist = []string{netip.PrefixFrom(peer, peer.BitLen()).String()}
			c := startCaddy(t, img, tfDoc(t, base, []Route{tfApp()}, app.port, dash.port))
			c.waitTLS(t, tfAdminHost, tfAppHost)
			var probes []*probe
			n, refused := 0, 0
			for _, host := range []string{tfAppHost, tfAdminHost} {
				for _, target := range []string{"x:dump.sql", "x:.evil.example/", "http:.env", "HTTP:.git/config", "x:index.html", "x:*a", "/x/..;/.env"} {
					for _, useTLS := range []bool{true, false} {
						n++
						id := strconv.Itoa(n)
						err := h2Probe(t, c, useTLS, host, target, id)
						_, toApp := app.hit(id)
						_, toDash := dash.hit(id)
						if toApp || toDash {
							t.Errorf("h2 tls=%v %s%s reached the app=%v dashboard=%v", useTLS, host, target, toApp, toDash)
						}
						tr := h2TLS
						if !useTLS {
							tr = h2cPlain
						}
						if err != nil {
							// Caddy 2.6 and 2.7 serve no h2c; 2.11.9 resets a stream whose :path is not in
							// origin form. Over TLS the older two must take the request (the block answers it).
							refused++
							if useTLS && (img != "caddy:2.11.9" || strings.HasPrefix(target, "/")) {
								t.Errorf("h2 tls %s%s: %v", host, target, err)
							}
							continue
						}
						probes = append(probes, &probe{id: id, host: host, target: target, tr: tr, want: want{status: 404, marked: base.GuardLog}})
					}
				}
			}
			// "*" alone passes as before.
			n++
			if err := h2Probe(t, c, true, tfAppHost, "*", strconv.Itoa(n)); err != nil {
				t.Errorf("h2 *: %v", err)
			} else {
				probes = append(probes, &probe{id: strconv.Itoa(n), host: tfAppHost, target: "*", tr: h2TLS, want: want{status: 200, upstream: true}})
			}
			c.check(t, app, probes)
			t.Logf("%s: %d HTTP/2 requests answered by the block, %d refused by Caddy", img, len(probes)-1, refused)
		})
	}
}

// tfSend sends one HTTP/1.1 request with the target exactly as given and an optional extra header line,
// and returns the status (-1 when Caddy closed the connection without an answer).
func tfSend(t *testing.T, c *caddyCtr, useTLS bool, method, host, target, hdr string) int {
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
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	if useTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) // #nosec G402 -- test: Caddy's internal CA
		if err := tc.Handshake(); err != nil {
			t.Fatalf("%s %s: %v", method, host, err)
		}
		conn = tc
	}
	if hdr != "" {
		hdr += "\r\n"
	}
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", method, target, host, hdr); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return -1
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// TestGuardPlaceholderQueryDashboardRealCaddy: a request whose query (or path, or a header) is 4000
// copies of "{http.request.uri}" (1000 on caddy 2.11.9) against every route kind of a document WITH the dashboard's routes
// (redirect, allowlisted proxy, block route, API deploy, webhook pair) and the dot-segment block, on
// each Caddy under a 200 MB memory limit: every request is answered as it would be without the
// placeholders and Caddy is never killed. The expression matchers read {http.request.uri} without
// expanding the placeholders in it; caddy 2.7.6 went past 300 MB on one such request against a
// vars_regexp.
func TestGuardPlaceholderQueryDashboardRealCaddy(t *testing.T) {
	requireRealCaddy(t)
	peer := realCaddyPeer(t)
	app, dash := newProbeUpstream(t), newHitUpstream(t)
	r := func(host, prefix string) Route {
		x := tfApp()
		x.Hostname, x.PathPrefix = host, prefix
		return x
	}
	plain := r("plain.example.com", "")
	plain.PlainHTTP = true
	off := r("off.example.com", "")
	off.GuardOff = true
	allow := r("allow.example.com", "")
	allow.GuardAllow = []string{"/downloads/*"}
	ca := r("*.apps.example.com", "")
	ca.CatchAll = true
	down := r("down.example.com", "")
	down.Pool = nil
	hsts := r("hsts.example.com", "")
	hsts.HSTS, hsts.SecurityHeaders = true, true
	routes := []Route{tfApp(), plain, off, allow, r("pre.example.com", "/api"), ca, down, hsts}
	type phCase struct {
		kind, method, host, target string
		tls                        bool
		hdr                        string
		status                     int
	}
	phCases := func(q string) []phCase {
		return []phCase{
			{"webhook", "POST", tfAdminHost, "/webhook/" + rdTok + "?" + q, true, "", 404},
			{"webhook", "POST", tfAdminHost, "/webhook/" + rdTok + "?" + q, false, "", 308},
			{"webhook path", "POST", tfAdminHost, "/webhook/" + q, true, "", 404},
			{"webhook pr", "POST", tfAdminHost, "/webhook/pr/" + rdTok + "?" + q, true, "", 404},
			{"api deploy", "POST", tfAdminHost, "/api/v1/apps/shop/deploy?" + q, true, "", 404},
			{"api deploy", "POST", tfAdminHost, "/api/v1/apps/shop/deploy?" + q, false, "", 308},
			{"dashboard", "GET", tfAdminHost, "/login?" + q, true, "", 404},
			{"dashboard", "GET", tfAdminHost, "/login?" + q, false, "", 308},
			{"dashboard opaque", "GET", tfAdminHost, "x:" + q, false, "", 404},
			{"acme", "GET", tfAppHost, "/.well-known/acme-challenge/" + rdTok + "?" + q, false, "", 308},
			{"acme path", "GET", tfAppHost, "/.well-known/acme-challenge/" + q, false, "", 308},
			{"guard query", "GET", tfAppHost, "/.env?" + q, true, "", 404},
			{"guard query", "GET", tfAppHost, "/.env?" + q, false, "", 404},
			{"guard path", "GET", tfAppHost, "/mooring" + q + ".yaml", true, "", 404},
			{"guard path", "GET", tfAppHost, "/x/" + q + "/.env", false, "", 404},
			{"traversal", "GET", tfAppHost, "/x/..;/y?" + q, true, "", 404},
			{"traversal", "GET", tfAppHost, "/x/..;/y?" + q, false, "", 404},
			{"opaque", "GET", tfAppHost, "x:a?" + q, false, "", 404},
			{"opaque", "GET", tfAppHost, "x:" + q, true, "", 404},
			{"app", "GET", tfAppHost, "/x?" + q, true, "", 200},
			{"app", "GET", tfAppHost, "/x?" + q, false, "", 308},
			{"app path", "GET", tfAppHost, "/" + q, true, "", 200},
			{"hsts", "GET", "hsts.example.com", "/x?" + q, true, "", 200},
			{"plain", "GET", "plain.example.com", "/x?" + q, false, "", 200},
			{"off", "GET", "off.example.com", "/.env?" + q, false, "", 308},
			{"allow", "GET", "allow.example.com", "/downloads/x.sql?" + q, false, "", 308},
			{"prefix", "GET", "pre.example.com", "/api/x?" + q, false, "", 308},
			{"prefix other", "GET", "pre.example.com", "/other?" + q, false, "", 308},
			{"catch-all", "GET", "foo.apps.example.com", "/x?" + q, false, "", 308},
			{"catch-all guard", "GET", "foo.apps.example.com", "/.env?" + q, false, "", 404},
			{"down", "GET", "down.example.com", "/x?" + q, false, "", 308},
			{"unknown", "GET", "nobody.example.net", "/x?" + q, false, "", 404},
			{"unknown guard", "GET", "nobody.example.net", "/.env?" + q, false, "", 404},
			{"header", "GET", tfAppHost, "/x", false, "X-Forwarded-Proto: " + q, 308},
			{"header", "GET", tfAppHost, "/x", true, "X-Forwarded-For: " + q, 200},
		}
	}
	for _, img := range realCaddyImages {
		t.Run(img, func(t *testing.T) {
			n := 4000
			if img == "caddy:2.11.9" {
				n = 1000 // caddy 2.11.9 answers a 72 KB request with 431
			}
			q := strings.Repeat("{http.request.uri}", n)
			cases := phCases(q)
			base := tfBase(img)
			base.APIDeployRanges = []netip.Prefix{netip.PrefixFrom(peer, peer.BitLen())}
			base.Blocked = prefixes("198.51.100.9/32")
			doc := tfDoc(t, base, routes, app.port, dash.port)
			c := startCaddy(t, img, doc, "--memory", "200m", "--memory-swap", "200m")
			c.waitTLS(t, tfAdminHost, tfAppHost, "hsts.example.com")
			for _, x := range cases {
				start := time.Now()
				st := tfSend(t, c, x.tls, x.method, x.host, x.target, x.hdr)
				took := time.Since(start).Round(time.Millisecond)
				state, _ := dockerOut("inspect", "-f", "{{.State.Status}} oom={{.State.OOMKilled}}", c.name)
				if strings.TrimSpace(state) != "running oom=false" {
					t.Fatalf("%s tls=%v %s: Caddy is %s", x.kind, x.tls, x.method, strings.TrimSpace(state))
				}
				if st != x.status {
					t.Errorf("%s tls=%v %s: status %d, want %d", x.kind, x.tls, x.method, st, x.status)
				}
				if took > 5*time.Second {
					t.Logf("%s tls=%v: %v", x.kind, x.tls, took)
				}
			}
			peak, _ := dockerOut("exec", c.name, "cat", "/sys/fs/cgroup/memory.peak")
			t.Logf("%s: %d requests of %d bytes and more; cgroup memory.peak %s", img, len(cases), len(q), strings.TrimSpace(peak))
		})
	}
}
