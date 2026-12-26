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
	"sync"
	"testing"
	"time"
)

// TestDashboardRoutesRealCaddy runs the routes that match on the request target as sent (the webhook
// and API deploy routes, the ACME exemption of the http:// redirects, the dot-segment block before all of
// them) against
// real Caddy and compares every answer with rdServe over the same document: the status, the Location
// of a redirect, and which upstream (dashboard or app) the request reached. Three documents: the test's
// address outside ip_allowlist, the same with an API deploy range for it, the address allowlisted (the
// block list takes public addresses only, and Docker's is not). Each boots its own container;
// caddy:2.11.9 with the guard's marker, caddy:2.7.6 and caddy:2.6.2 without (they have no log_append).
//
// Skipped unless MOORING_REAL_CADDY=1; needs docker and the three images.
func TestDashboardRoutesRealCaddy(t *testing.T) {
	if os.Getenv("MOORING_REAL_CADDY") != "1" {
		t.Skip("set MOORING_REAL_CADDY=1 to run against caddy:2.11.9, caddy:2.7.6 and caddy:2.6.2 in docker")
	}
	imgs := []string{"caddy:2.11.9", "caddy:2.7.6", "caddy:2.6.2"}
	for _, img := range imgs {
		if err := exec.Command("docker", "image", "inspect", img).Run(); err != nil {
			t.Fatalf("image %s is missing (docker pull %s)", img, img)
		}
	}
	const adminHost, appHost, adminDial = "admin.example.com", "app.example.com", "127.0.0.1:9001"
	dash, app := newHitUpstream(t), newHitUpstream(t)
	base := BaseConfig{
		AdminListen: "unix//tmp/caddy-admin.sock", ACMEEmail: "ops@example.com", ACMECA: "https://acme.example/directory",
		AdminHostname: adminHost, AdminAllowlist: []string{"192.0.2.0/24"}, AdminUpstream: adminDial, AccessLog: true,
	}
	routes := []Route{{AppID: "shop", Hostname: appHost, Upstream: "web:8080", Pool: []string{guardMatrixDial}, UpstreamScheme: "http", Enabled: true}}
	render := func(b BaseConfig) (out, doc []byte) {
		out = rdRender(t, b, routes)
		doc = realCaddyDoc(t, b, routes, app.port)
		doc = []byte(strings.ReplaceAll(string(doc), `"dial": "`+adminDial+`"`, `"dial": "host.docker.internal:`+strconv.Itoa(dash.port)+`"`))
		return out, doc
	}

	reqs := []struct{ host, method, target string }{
		{adminHost, "POST", "/webhook/" + rdTok}, {adminHost, "POST", "/webhook/pr/" + rdTok}, {adminHost, "GET", "/webhook/" + rdTok},
		{adminHost, "POST", "/webhook/short123"}, {adminHost, "POST", "/webhook/" + rdTok + "?x=1"}, {adminHost, "POST", "/webhook/" + rdTok + "/"},
		{adminHost, "POST", "/webhook/" + rdTok + "/..;/x"}, {adminHost, "POST", "/webhook/%2e%2e;/" + rdTok}, {adminHost, "POST", "/WEBHOOK/" + rdTok},
		{adminHost, "POST", "/webhook/" + rdTok + "%2F"}, {adminHost, "POST", "//webhook/" + rdTok}, {adminHost, "POST", "/webhook/../webhook/" + rdTok},
		{adminHost, "POST", "x:webhook/" + rdTok}, {adminHost, "POST", "/webhook/" + rdTok + "%00"}, {adminHost, "POST", "/webhook/{http.request.uri}"},
		{adminHost, "POST", "/api/v1/apps/shop/deploy"}, {adminHost, "GET", "/api/v1/apps/shop/deploy"}, {adminHost, "POST", "/api/v1/apps/shop/deploy?x=1"},
		{adminHost, "POST", "/api/v1/apps/shop/deploy/"}, {adminHost, "POST", "/api/v1/apps/Shop/deploy"}, {adminHost, "POST", "/api/v1/apps/shop/../shop/deploy"},
		{adminHost, "POST", "/api/v1/apps/shop/deploy%2f"}, {adminHost, "GET", "/"}, {adminHost, "GET", "/login"},
		{adminHost, "GET", "/.well-known/acme-challenge/" + rdTok}, {adminHost, "GET", "/.well-known/acme-challenge/" + rdTok + "?x"},
		{appHost, "GET", "/"}, {appHost, "GET", "/.well-known/acme-challenge/" + rdTok}, {appHost, "GET", "/.well-known/acme-challenge/" + rdTok + "?x=1"},
		{appHost, "GET", "/.well-known/acme-challenge/" + rdTok + "/"}, {appHost, "GET", "/.well-known/acme-challenge/"}, {appHost, "GET", "/.well-known/acme-challenge/a.b"},
		{appHost, "GET", "/.WELL-KNOWN/acme-challenge/" + rdTok}, {appHost, "GET", "/.well-known/acme-challenge/%41" + rdTok}, {appHost, "GET", "//.well-known/acme-challenge/" + rdTok},
		{appHost, "GET", "/.well-known/acme-challenge/" + rdTok + "%2F.."}, {appHost, "GET", "/.well-known/acme-challenge/..;/..;/x"},
		{appHost, "GET", "/.well-known/acme-challenge/{http.request.uri}"}, {appHost, "POST", "/webhook/" + rdTok}, {appHost, "GET", "x:.evil.example/"},
		{appHost, "GET", "*"}, {"nobody.example.net", "GET", "/.well-known/acme-challenge/" + rdTok}, {"nobody.example.net", "GET", "x:dump.sql"},
		{adminHost, "GET", "x:.evil.example/"}, {adminHost, "GET", "x:@evil.example/"}, {adminHost, "GET", "http:.evil.example/x"}, {adminHost, "GET", "/x/..;/y"},
		{adminHost, "GET", "*"},
	}
	subject := map[string]bool{adminHost: true, appHost: true}
	// pins are answers fixed outright (variant "" = every document), so the test also fails when the
	// renderer and rdServe change together.
	pins := []struct {
		variant      string
		tls          bool
		method, host string
		target       string
		status       int
		up           string
	}{
		{"", true, "POST", adminHost, "/webhook/" + rdTok, 200, "dashboard"},
		{"", true, "POST", adminHost, "/webhook/pr/" + rdTok, 200, "dashboard"},
		{"", false, "POST", adminHost, "/webhook/" + rdTok, 308, ""},
		// The dot-segment block comes before every dashboard route: the allowlisted peer gets its 404 too,
		// and no redirect copies a target not in origin form into its Location.
		{"", true, "POST", adminHost, "/webhook/" + rdTok + "/..;/x", 404, ""},
		{"", false, "GET", adminHost, "x:.evil.example/", 404, ""},
		{"", true, "GET", adminHost, "x:.evil.example/", 404, ""},
		{"", false, "GET", adminHost, "/x/..;/y", 404, ""},
		{"", false, "GET", appHost, "/.well-known/acme-challenge/" + rdTok, 200, "app"},
		{"", false, "GET", appHost, "/.well-known/acme-challenge/" + rdTok + "?x=1", 308, ""},
		{"", false, "GET", appHost, "/.well-known/acme-challenge/..;/..;/x", 404, ""},
		{"", false, "GET", appHost, "x:.evil.example/", 404, ""},
		{"", true, "GET", appHost, "x:.evil.example/", 404, ""},
		{"outside ip_allowlist", true, "GET", adminHost, "/webhook/" + rdTok, 404, ""},
		{"outside ip_allowlist", true, "POST", adminHost, "/webhook/" + rdTok + "?x=1", 404, ""},
		{"outside ip_allowlist", true, "POST", adminHost, "/api/v1/apps/shop/deploy", 404, ""},
		{"API deploy range", true, "POST", adminHost, "/api/v1/apps/shop/deploy", 200, "dashboard"},
		{"API deploy range", true, "POST", adminHost, "/api/v1/apps/shop/deploy?x=1", 404, ""},
		{"allowlisted", true, "GET", adminHost, "/", 200, "dashboard"},
	}

	var peer netip.Addr
	for _, img := range imgs {
		b := base
		b.GuardLog = img == "caddy:2.11.9"
		if !peer.IsValid() {
			// The address Caddy sees for this test's connections: what the webhook route writes into
			// X-Forwarded-For (the TCP peer) on the first document.
			_, doc := render(b)
			c := startCaddy(t, img, doc)
			c.waitTLS(t, adminHost, appHost)
			id := "peer"
			if st, _ := sendRaw(t, c, true, adminHost, "POST", "/webhook/"+rdTok, id); st != 200 {
				t.Fatalf("webhook POST: status %d", st)
			}
			h, ok := dash.hit(id)
			if !ok {
				t.Fatal("the webhook POST did not reach the dashboard")
			}
			var err error
			if peer, err = netip.ParseAddr(h.xff); err != nil {
				t.Fatalf("X-Forwarded-For %q: %v", h.xff, err)
			}
			t.Logf("Caddy sees this test's connections from %s", peer)
		}
		self := []netip.Prefix{netip.PrefixFrom(peer, peer.BitLen())}
		for _, v := range []struct {
			name string
			edit func(*BaseConfig)
		}{
			{"outside ip_allowlist", func(*BaseConfig) {}},
			{"API deploy range", func(b *BaseConfig) { b.APIDeployRanges = self }},
			{"allowlisted", func(b *BaseConfig) { b.AdminAllowlist = []string{self[0].String()} }},
		} {
			t.Run(img+"/"+v.name, func(t *testing.T) {
				vb := b
				v.edit(&vb)
				out, doc := render(vb)
				c := startCaddy(t, img, doc)
				c.waitTLS(t, adminHost, appHost)
				n, bad, pinned := 0, 0, 0
				seen := map[string]int{} // answers by kind, to show the matrix reaches every route kind
				for _, r := range reqs {
					for _, useTLS := range []bool{true, false} {
						if useTLS && !subject[r.host] {
							continue // no certificate
						}
						n++
						res := rdServe(t, out, rdReq{host: r.host, path: r.target, method: r.method, tls: useTLS, peer: peer.String()})
						wantSt, wantUp, wantLoc := 0, "", ""
						switch res.kind {
						case "proxy":
							wantSt, wantUp = 200, "app"
							if res.dial == adminDial {
								wantUp = "dashboard"
							}
						case "redirect":
							wantSt, wantLoc = 308, "https://"+r.host+rdRequestURI(t, r.target)
						case "403", "404", "503":
							wantSt, _ = strconv.Atoi(res.kind)
						case "default":
							wantSt = 404
							if !useTLS && subject[r.host] {
								wantSt, wantLoc = 308, "https://"+r.host+rdRequestURI(t, r.target) // Caddy's own redirect
							}
						default:
							t.Fatalf("rdServe kind %q", res.kind)
						}
						id := fmt.Sprintf("%s-%d", v.name, n)
						st, loc := sendRaw(t, c, useTLS, r.host, r.method, r.target, id)
						gotUp := ""
						if h, ok := dash.hit(id); ok {
							gotUp = "dashboard"
							if h.xff != peer.String() {
								t.Errorf("%s %s%s: the dashboard got X-Forwarded-For %q, want the TCP peer %s", r.method, r.host, r.target, h.xff, peer)
							}
							if h.method != r.method || h.uri != rdRequestURI(t, r.target) {
								t.Errorf("%s %s%s: the dashboard got %s %s", r.method, r.host, r.target, h.method, h.uri)
							}
						}
						if h, ok := app.hit(id); ok {
							gotUp += "app"
							if h.method != r.method || h.uri != rdRequestURI(t, r.target) {
								t.Errorf("%s %s%s: the app got %s %s", r.method, r.host, r.target, h.method, h.uri)
							}
						}
						for _, p := range pins {
							if (p.variant == "" || p.variant == v.name) && p.tls == useTLS && p.method == r.method && p.host == r.host && p.target == r.target {
								pinned++
								if st != p.status || gotUp != p.up {
									t.Errorf("tls=%v %s %s%s: Caddy %d upstream=%q, want %d upstream=%q", useTLS, r.method, r.host, r.target, st, gotUp, p.status, p.up)
								}
							}
						}
						seen[fmt.Sprintf("%d%s", wantSt, map[string]string{"": "", "app": " app", "dashboard": " dashboard"}[wantUp])]++
						if st != wantSt || gotUp != wantUp || loc != wantLoc {
							bad++
							t.Errorf("tls=%v %s %s%s: Caddy %d upstream=%q location=%q; rdServe (route %d, %s) %d upstream=%q location=%q",
								useTLS, r.method, r.host, r.target, st, gotUp, loc, res.route, res.kind, wantSt, wantUp, wantLoc)
						}
					}
				}
				if want := map[string]int{"outside ip_allowlist": 15, "API deploy range": 14, "allowlisted": 13}[v.name]; pinned != want {
					t.Errorf("%d pinned answers checked, want %d", pinned, want)
				}
				if seen["200 dashboard"] == 0 || seen["200 app"] == 0 || seen["308"] == 0 || seen["404"] == 0 {
					t.Errorf("the matrix missed a kind of answer: %v", seen)
				}
				if bad == 0 {
					t.Logf("%d requests answered as rdServe reads the document: %v", n, seen)
				}
			})
		}
	}
}

type upstreamHit struct{ method, uri, xff string }

// hitUpstream records each request it gets by its X-Probe-Id.
type hitUpstream struct {
	port int
	mu   sync.Mutex
	hits map[string]upstreamHit
}

func newHitUpstream(t *testing.T) *hitUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &hitUpstream{port: ln.Addr().(*net.TCPAddr).Port, hits: map[string]upstreamHit{}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.hits[r.Header.Get("X-Probe-Id")] = upstreamHit{r.Method, r.RequestURI, r.Header.Get("X-Forwarded-For")}
		u.mu.Unlock()
		_, _ = io.WriteString(w, "upstream\n")
	}), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return u
}

func (u *hitUpstream) hit(id string) (upstreamHit, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	h, ok := u.hits[id]
	return h, ok
}

// sendRaw sends one HTTP/1.1 request with the target exactly as given, a forged X-Forwarded-For and
// an empty body, and returns the status and Location.
func sendRaw(t *testing.T, c *caddyCtr, useTLS bool, host, method, target, id string) (int, string) {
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
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if useTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) // #nosec G402 -- test: Caddy's internal CA
		if err := tc.Handshake(); err != nil {
			t.Fatalf("%s %s%s: %v", method, host, target, err)
		}
		conn = tc
	}
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nX-Probe-Id: %s\r\nX-Forwarded-For: 198.51.100.7\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		method, target, host, id); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%s %s%s: %v", method, host, target, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}
