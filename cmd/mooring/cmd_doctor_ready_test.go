package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/s3"
)

// --- service state ---

func unit(active, sub string, restarts int) unitState {
	return unitState{ok: true, load: "loaded", active: active, sub: sub, result: "success", exit: "0", restarts: restarts}
}

func TestServiceStateResult(t *testing.T) {
	const journal = "sudo journalctl -u mooring -n 50 --no-pager"
	loopFix := journal + " shows the ERROR line. The usual causes: /etc/mooring/config.yaml is missing (create it: sudo mooring config init), or a required directory is missing or not writable (see the state dirs line)"
	failed78 := unitState{ok: true, load: "loaded", active: "failed", sub: "failed", result: "exit-code", exit: "78", restarts: 0}
	failedOOM := unitState{ok: true, load: "loaded", active: "failed", sub: "failed", result: "oom-kill", exit: "9", restarts: 0}
	looping := unitState{ok: true, load: "loaded", active: "activating", sub: "auto-restart", result: "exit-code", exit: "1", restarts: 41}
	loopingOld := unitState{ok: true, load: "loaded", active: "activating", sub: "auto-restart", result: "exit-code", exit: "1", restarts: -1}
	ptr := func(s unitState) *unitState { return &s }
	for _, tc := range []struct {
		name   string
		first  unitState
		second *unitState
		want   result
	}{
		{"systemctl did not answer", unitState{}, nil,
			result{"service", "skip", "could not read the state of mooring.service (no systemd on this host, or systemctl is not available)", ""}},
		{"empty output", unitState{ok: true, restarts: -1}, nil,
			result{"service", "skip", "could not read the state of mooring.service (no systemd on this host, or systemctl is not available)", ""}},
		{"unit not installed", unitState{ok: true, load: "not-found", active: "inactive", sub: "dead", restarts: 0}, nil,
			result{"service", "skip", "mooring.service is not installed on this host", ""}},
		{"stopped on a refused config", failed78, nil,
			result{"service", "fail", "stopped: config.yaml was refused (exit 78)",
				"sudo mooring config check shows what to fix (if it passes, the ERROR line is in: " + journal + "); then sudo systemctl start mooring"}},
		{"failed another way", failedOOM, nil,
			result{"service", "warn", "stopped after a failure (result oom-kill, exit status 9)", journal + " shows why; then sudo systemctl start mooring"}},
		{"auto-restart", looping, nil,
			result{"service", "fail", "restarting every 2 seconds: the service exits (status 1) and systemd starts it again, 41 times so far", loopFix}},
		{"auto-restart on a systemd without NRestarts", loopingOld, nil,
			result{"service", "fail", "restarting every 2 seconds: the service exits (status 1) and systemd starts it again", loopFix}},
		{"caught while it runs: the restart count rises", unit("active", "running", 7), ptr(unit("active", "running", 8)),
			result{"service", "fail", "restarting every 2 seconds: the service exits and systemd starts it again, 8 times so far", loopFix}},
		{"caught while it runs: auto-restart on the second read", unit("active", "running", 7), ptr(looping),
			result{"service", "fail", "restarting every 2 seconds: the service exits (status 1) and systemd starts it again, 41 times so far", loopFix}},
		{"second read finds it stopped on 78", unit("activating", "start", 0), ptr(failed78),
			result{"service", "fail", "stopped: config.yaml was refused (exit 78)",
				"sudo mooring config check shows what to fix (if it passes, the ERROR line is in: " + journal + "); then sudo systemctl start mooring"}},
		{"running, never restarted", unit("active", "running", 0), nil,
			result{"service", "ok", "mooring.service is running", ""}},
		{"running on a systemd without NRestarts", unit("active", "running", -1), nil,
			result{"service", "ok", "mooring.service is running", ""}},
		{"running, restarted earlier", unit("active", "running", 3), ptr(unit("active", "running", 3)),
			result{"service", "ok", "mooring.service is running (automatic restarts since it was started: 3, none in the last 3 seconds)", ""}},
		{"not started", unit("inactive", "dead", 0), nil,
			result{"service", "warn", "mooring.service is not running", "sudo systemctl enable --now mooring"}},
		{"starting", unit("activating", "start-pre", 0), ptr(unit("activating", "start-pre", 0)),
			result{"service", "warn", "mooring.service is activating (start-pre)", "run doctor again in a few seconds; if it stays there: sudo systemctl status mooring --no-pager"}},
		{"was starting, runs on the second read", unit("activating", "start", 0), ptr(unit("active", "running", 0)),
			result{"service", "ok", "mooring.service is running", ""}},
	} {
		if got := serviceStateResult(tc.first, tc.second); got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
	}
}

// The second read (3 seconds later) is taken only when the first can't settle it: a healthy
// service that never restarted costs no wait.
func TestUnitNeedsSecondRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    unitState
		want bool
	}{
		{"no systemd", unitState{}, false},
		{"not installed", unitState{ok: true, load: "not-found", active: "inactive", sub: "dead"}, false},
		{"running, never restarted", unit("active", "running", 0), false},
		{"running, NRestarts unknown", unit("active", "running", -1), false},
		{"running, restarted before", unit("active", "running", 2), true},
		{"auto-restart", unit("activating", "auto-restart", 5), false},
		{"failed", unit("failed", "failed", 0), false},
		{"inactive", unit("inactive", "dead", 0), false},
		{"starting", unit("activating", "start", 0), true},
		{"stopping", unit("deactivating", "stop-sigterm", 0), true},
	} {
		if got := unitNeedsSecondRead(tc.s); got != tc.want {
			t.Errorf("%s: second read = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// stubUnit stands in for systemctl: reads[i] answers the i-th read of the unit (the last one
// repeats). It returns the number of sleeps taken.
func stubUnit(t *testing.T, reads ...map[string]string) *int {
	t.Helper()
	origShow, origSleep := systemctlShow, serviceRecheckSleep
	n, sleeps := 0, 0
	systemctlShow = func(prop string) (string, bool) {
		m := reads[min(n, len(reads)-1)]
		if m == nil {
			return "", false
		}
		return m[prop], true
	}
	serviceRecheckSleep = func(time.Duration) { sleeps++; n++ }
	t.Cleanup(func() { systemctlShow, serviceRecheckSleep = origShow, origSleep })
	return &sleeps
}

func TestCheckServiceStateReads(t *testing.T) {
	running := map[string]string{"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success", "ExecMainStatus": "0", "NRestarts": "0"}
	sleeps := stubUnit(t, running)
	got, st := checkServiceState()
	if got.state != "ok" || *sleeps != 0 || !st.ok || st.active != "active" || st.restarts != 0 {
		t.Errorf("healthy service: %+v, state %+v, %d waits (want ok, no wait)", got, st, *sleeps)
	}

	// A crash loop caught while the process runs: NRestarts rises between the two reads.
	r1 := map[string]string{"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success", "ExecMainStatus": "0", "NRestarts": "12"}
	r2 := map[string]string{"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success", "ExecMainStatus": "0", "NRestarts": "13"}
	sleeps = stubUnit(t, r1, r2)
	got, _ = checkServiceState()
	if got.state != "fail" || !strings.HasPrefix(got.detail, "restarting every 2 seconds") || *sleeps != 1 {
		t.Errorf("crash loop seen as running: %+v, %d waits (want fail after one wait)", got, *sleeps)
	}

	// A systemd that doesn't know NRestarts prints nothing for it.
	old := map[string]string{"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success", "ExecMainStatus": "0"}
	sleeps = stubUnit(t, old)
	got, st = checkServiceState()
	if got.state != "ok" || st.restarts != -1 || *sleeps != 0 {
		t.Errorf("old systemd: %+v, restarts %d, %d waits (want ok, -1, no wait)", got, st.restarts, *sleeps)
	}

	sleeps = stubUnit(t, nil)
	got, st = checkServiceState()
	if got.state != "skip" || st.ok || *sleeps != 0 {
		t.Errorf("no systemctl: %+v %+v", got, st)
	}
}

// --- hostnames ---

func TestHostnameResults(t *testing.T) {
	cfg := &config.Config{}
	cfg.Edge.Mode = config.EdgeManaged
	if got := hostnameResults(cfg, nil); len(got) != 0 {
		t.Errorf("no hostname in the config: %+v, want no line", got)
	}
	cfg.Admin.Hostname = "admin.example.com"
	cfg.Edge.BaseDomain = "apps.example.com"
	cfg.Edge.DNS01 = &config.EdgeDNS01{Provider: "cloudflare", APIToken: "x"}
	want := []result{{"hostnames", "ok", "Certificates are requested for (plus one per app route with its own hostname):\n" +
		"  admin.example.com   the dashboard (admin.hostname)\n" +
		"  *.apps.example.com  edge.base_domain (DNS-01 wildcard)", ""}}
	if got := hostnameResults(cfg, nil); !reflect.DeepEqual(got, want) {
		t.Errorf("hostnames:\n got  %+v\n want %+v", got, want)
	}

	rep := &config.Config{}
	rep.Edge.Mode = config.EdgeManaged
	rep.Edge.BaseDomain = "dns.example.com"
	rep.Admin.Subdomain = "dns"
	got := hostnameResults(rep, nil)
	wantRep := result{"hostnames", "warn", "the dashboard hostname is dns.dns.example.com: admin.subdomain repeats the first label of edge.base_domain (if that is not meant, set edge.base_domain to the domain without it)", ""}
	if len(got) != 2 || got[0].state != "ok" || got[1] != wantRep {
		t.Errorf("repeated label:\n got  %+v\n want the list, then %+v", got, wantRep)
	}

	// With edge.mode external Mooring requests no certificate: no line, whatever else is set.
	ext := &config.Config{}
	ext.Edge.Mode = config.EdgeExternal
	ext.Edge.BaseDomain = "dns.example.com"
	ext.Admin.Subdomain = "dns"
	if got := hostnameResults(ext, nil); len(got) != 0 {
		t.Errorf("edge.mode external: %+v, want no line", got)
	}
}

// doctor and `config check` say the same about the hostnames: whatever config check prints is
// what the shared helpers return.
func TestHostnameHelpersMatchConfigCheck(t *testing.T) {
	path, _ := cliHost(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	y := strings.Replace(string(raw), "edge:\n", "admin:\n  subdomain: \"dns\"\nedge:\n  base_domain: \"dns.example.com\"\n", 1)
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	err = runConfigCheck([]string{"--config", path}, configCheckEnv{stdout: &out, stderr: &errb, load: config.Load,
		serviceUser: func() bool { return false }, serviceView: func(string) error { return nil }})
	if err != nil {
		t.Fatalf("config check: %v\n%s", err, errb.String())
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	host, ok := cfg.RepeatedLabel()
	if !ok {
		t.Fatal("the fixture has no repeated label")
	}
	lines := append([]string{"warning: " + repeatedLabelWarning(host), certHostnamesHeader}, certHostnameLines(cfg.CertHostnames())...)
	if len(lines) != 3 {
		t.Fatalf("lines = %q, want the warning, the header and one hostname", lines)
	}
	for _, l := range lines {
		if !strings.Contains(out.String(), l+"\n") {
			t.Errorf("config check doesn't print %q:\n%s", l, out.String())
		}
	}
}

// --- DNS ---

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(s))
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestDNSRecordResult(t *testing.T) {
	const h = "admin.example.com"
	local := addrs("203.0.113.10", "2001:db8::10", "10.0.0.5")
	cdn := edge.CDNRanges()
	const resolverFix = "check this server's resolver (/etc/resolv.conf), then run doctor again"
	const http01 = "For its certificate, ACME HTTP-01 must reach this server through the CDN on port 80 (or configure dns01)."
	const dns01 = "Its certificate comes from DNS-01, which needs no request to reach this server."
	const dash = " The dashboard's edge route checks the connecting address against ip_allowlist, and behind the CDN that is the CDN's address: set this record to DNS only (not proxied) to reach the dashboard."
	const withPreset = "edge.trusted_proxies lists cloudflare, so apps get the client address from CF-Connecting-IP. "
	const noPreset = "add cloudflare to edge.trusted_proxies in /etc/mooring/config.yaml, then sudo systemctl restart mooring: without it apps see the CDN's address as the client address (docs/edge-proxies-and-load-balancing.md, \"Behind a CDN or another proxy\"). "
	for _, tc := range []struct {
		name      string
		dashboard bool
		ans       dnsAnswer
		preset    bool
		dns01     bool
		want      result
	}{
		{"match", true, dnsAnswer{addrs: addrs("203.0.113.10")}, false, false,
			result{"dns record", "ok", h + " resolves to 203.0.113.10 (this server)", ""}},
		{"match on both families", true, dnsAnswer{addrs: addrs("203.0.113.10", "2001:db8::10")}, false, false,
			result{"dns record", "ok", h + " resolves to 203.0.113.10, 2001:db8::10 (this server)", ""}},
		{"IPv6 only", true, dnsAnswer{addrs: addrs("2001:db8::10")}, false, false,
			result{"dns record", "ok", h + " resolves to 2001:db8::10 (this server)", ""}},
		{"IPv4-mapped answer", true, dnsAnswer{addrs: addrs("::ffff:203.0.113.10")}, false, false,
			result{"dns record", "ok", h + " resolves to 203.0.113.10 (this server)", ""}},
		{"NAT", true, dnsAnswer{addrs: addrs("198.51.100.7")}, false, false,
			result{"dns record", "warn", h + " resolves to 198.51.100.7, which is not an address of this server; fine if 198.51.100.7 is this server's public IP behind NAT",
				"compare it with the public address your provider shows for this server; if they differ, point the DNS record of " + h + " at this server"}},
		{"two addresses elsewhere", true, dnsAnswer{addrs: addrs("198.51.100.7", "2001:db8:ffff::1")}, false, false,
			result{"dns record", "warn", h + " resolves to 198.51.100.7, 2001:db8:ffff::1, which are not addresses of this server; fine if they are this server's public IPs behind NAT",
				"compare them with the public addresses your provider shows for this server; if they differ, point the DNS record of " + h + " at this server"}},
		{"stale AAAA next to a good A", true, dnsAnswer{addrs: addrs("203.0.113.10", "2001:db8:ffff::1")}, false, false,
			result{"dns record", "warn", h + " resolves to 203.0.113.10 (this server) and 2001:db8:ffff::1, which is not an address of this server",
				"clients that get 2001:db8:ffff::1 don't reach this server: correct or remove that record (often a stale AAAA record); fine if it is this server's public IP behind NAT"}},
		{"CDN, preset set", true, dnsAnswer{addrs: addrs("104.16.1.1", "2606:4700::1")}, true, false,
			result{"dns record", "warn", h + " resolves to 104.16.1.1, 2606:4700::1: proxied through a CDN (Cloudflare)", withPreset + http01 + dash}},
		{"CDN, preset set, DNS-01", true, dnsAnswer{addrs: addrs("104.16.1.1")}, true, true,
			result{"dns record", "warn", h + " resolves to 104.16.1.1: proxied through a CDN (Cloudflare)", withPreset + dns01 + dash}},
		{"CDN, no preset", true, dnsAnswer{addrs: addrs("104.16.1.1")}, false, false,
			result{"dns record", "warn", h + " resolves to 104.16.1.1: proxied through a CDN (Cloudflare)", noPreset + http01 + dash}},
		{"CDN, not the dashboard", false, dnsAnswer{addrs: addrs("104.16.1.1")}, false, false,
			result{"dns record", "warn", h + " resolves to 104.16.1.1: proxied through a CDN (Cloudflare)", noPreset + http01}},
		{"NXDOMAIN", true, dnsAnswer{err: &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}}, false, false,
			result{"dns record", "warn", h + " does not resolve",
				"create a DNS record at your DNS provider: " + h + "  A  <this server's public IPv4 address> (AAAA for IPv6); a new record can take a few minutes to appear"}},
		{"no address, no error", true, dnsAnswer{}, false, false,
			result{"dns record", "warn", h + " does not resolve",
				"create a DNS record at your DNS provider: " + h + "  A  <this server's public IPv4 address> (AAAA for IPv6); a new record can take a few minutes to appear"}},
		{"timeout", true, dnsAnswer{err: &net.DNSError{Err: "i/o timeout", Name: h, IsTimeout: true}}, false, false,
			result{"dns record", "warn", "the lookup of " + h + " timed out", resolverFix}},
		{"resolver failure", true, dnsAnswer{err: &net.DNSError{Err: "server misbehaving", Name: h, Server: "127.0.0.53:53"}}, false, false,
			result{"dns record", "warn", "the lookup of " + h + " failed (server misbehaving)", resolverFix}},
		{"hosts file", true, dnsAnswer{addrs: addrs("127.0.1.1")}, false, false,
			result{"dns record", "warn", h + " resolves to 127.0.1.1 on this server, a loopback address (an /etc/hosts entry): doctor can't see its public DNS record",
				"check the public record from another machine: dig +short " + h}},
	} {
		// The table's config.yaml sets edge.trusted_proxies (the fix names it alone).
		got := dnsRecordResult(h, tc.dashboard, tc.ans, local, cdn, tc.preset, tc.dns01, config.Sources{"edge.trusted_proxies": {Kind: config.SourceFile}})
		if got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
	}

	// Where edge.trusted_proxies is changed follows where its value comes from (v0.37.0).
	viaCDN := dnsAnswer{addrs: addrs("104.16.1.1")}
	for _, c := range []struct {
		name   string
		src    config.Sources
		preset bool
		want   string
	}{
		{"neither sets it", config.Sources{"edge.trusted_proxies": {Kind: config.SourceDefault}}, false,
			"add cloudflare to edge.trusted_proxies in /etc/mooring/config.yaml or the dashboard settings (Settings page / sudo mooring settings set), then sudo systemctl restart mooring: without it"},
		{"not known", nil, false,
			"add cloudflare to edge.trusted_proxies in /etc/mooring/config.yaml or the dashboard settings (Settings page / sudo mooring settings set), then sudo systemctl restart mooring: without it"},
		{"the dashboard sets it", config.Sources{"edge.trusted_proxies": {Kind: config.SourceDashboard}}, false,
			"add cloudflare to edge.trusted_proxies in the dashboard settings, where it is set now (Settings page / sudo mooring settings set), then sudo systemctl restart mooring: without it"},
		{"the dashboard's preset", config.Sources{"edge.trusted_proxies": {Kind: config.SourceDashboard}}, true,
			"edge.trusted_proxies (set in the dashboard settings) lists cloudflare, so apps get the client address from CF-Connecting-IP. "},
	} {
		if got := dnsRecordResult(h, false, viaCDN, local, cdn, c.preset, false, c.src); got.state != "warn" || !strings.HasPrefix(got.fix, c.want) {
			t.Errorf("%s: %+v\nwant the fix to start with %q", c.name, got, c.want)
		}
	}
}

func TestCheckDNSRecords(t *testing.T) {
	origLookup, origIfaces := lookupHostAddrs, interfaceAddrs
	t.Cleanup(func() { lookupHostAddrs, interfaceAddrs = origLookup, origIfaces })
	var asked []string
	lookupHostAddrs = func(host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		return addrs("104.16.1.1"), nil
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("203.0.113.10"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
		}, nil
	}
	cfg := &config.Config{}
	cfg.Edge.Mode = config.EdgeManaged
	cfg.Edge.BaseDomain = "apps.example.com"
	cfg.Edge.DNS01 = &config.EdgeDNS01{Provider: "cloudflare", APIToken: "x"}
	if got := checkDNSRecords(cfg, nil); len(got) != 0 || len(asked) != 0 {
		t.Errorf("a base domain alone has no single name: %+v, looked up %v", got, asked)
	}
	cfg.Admin.Subdomain = "admin"
	cfg.Edge.TrustedProxies = []string{"198.51.100.0/24", " cloudflare "}
	got := checkDNSRecords(cfg, nil)
	if len(got) != 1 || !reflect.DeepEqual(asked, []string{"admin.apps.example.com"}) {
		t.Fatalf("lines %+v, looked up %v; want one line for the dashboard hostname", got, asked)
	}
	if !strings.HasPrefix(got[0].fix, "edge.trusted_proxies lists cloudflare") || !strings.Contains(got[0].fix, "comes from DNS-01") || !strings.Contains(got[0].fix, "set this record to DNS only") {
		t.Errorf("the preset, the namespace's DNS-01 and the dashboard are read from the config: %+v", got[0])
	}

	// The interface addresses decide "this server": loopback and link-local never do.
	lookupHostAddrs = func(string) ([]netip.Addr, error) { return addrs("203.0.113.10"), nil }
	if got := checkDNSRecords(cfg, nil); len(got) != 1 || got[0].state != "ok" {
		t.Errorf("an interface address: %+v, want ok", got)
	}
	lookupHostAddrs = func(string) ([]netip.Addr, error) { return addrs("fe80::1"), nil }
	if got := checkDNSRecords(cfg, nil); len(got) != 1 || got[0].state != "warn" {
		t.Errorf("a link-local interface address is not this server's public address: %+v", got)
	}

	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("no netlink") }
	want := []result{{"dns record", "skip", "could not read this server's network interfaces, so DNS records were not compared", ""}}
	if got := checkDNSRecords(cfg, nil); !reflect.DeepEqual(got, want) {
		t.Errorf("unreadable interfaces: %+v, want %+v", got, want)
	}

	// edge.mode external: Mooring serves no hostname itself, so nothing is looked up, even for a
	// dashboard hostname (validation refuses that pair; the check doesn't rely on it).
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("203.0.113.10"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	lookupHostAddrs = func(host string) ([]netip.Addr, error) {
		asked = append(asked, host)
		return addrs("203.0.113.10"), nil
	}
	ext := &config.Config{}
	ext.Edge.Mode = config.EdgeExternal
	ext.Admin.Hostname = "admin.example.com"
	if !ext.AdminExposed() {
		t.Fatal("the external fixture has no dashboard hostname")
	}
	asked = nil
	if got := checkDNSRecords(ext, nil); len(got) != 0 || len(asked) != 0 {
		t.Errorf("edge.mode external: %+v, looked up %v; want no line and no lookup", got, asked)
	}
}

// A missing config.yaml points at the wizard first, then at writing the file by hand.
func TestDoctorMissingConfigNamesConfigInit(t *testing.T) {
	missing := fmt.Errorf("config: stat /c: %w", &fs.PathError{Op: "stat", Path: "/c", Err: fs.ErrNotExist})
	want := result{"config", "warn", "there is no /c yet (runtime checks use the defaults)",
		"run: sudo mooring config init (it asks a few questions and writes the file); or write it by hand: sudo mooring config edit (template: /usr/share/mooring/config.example.yaml); or pass --config"}
	if got, ok := doctorConfigResult("/c", missing); !ok || got != want {
		t.Errorf("missing config:\n got  %+v\n want %+v", got, want)
	}
}

// --- edge ports ---

func TestEdgePortsResult(t *testing.T) {
	active := unit("active", "running", 0)
	const fix = "the caddy, caddy conflict and net-bind cap lines name the usual causes; the edge's own errors: sudo journalctl -u mooring -n 50 --no-pager"
	for _, tc := range []struct {
		name        string
		external    bool
		svc         unitState
		http, https bool
		want        result
	}{
		{"both", false, active, true, true,
			result{"edge ports", "ok", "127.0.0.1:80 and 127.0.0.1:443 accept connections (the edge's ports)", ""}},
		{"neither, service running", false, active, false, false,
			result{"edge ports", "fail", "mooring.service is running, but nothing accepts connections on 127.0.0.1:80 or 127.0.0.1:443: the edge is not running", fix}},
		{"only :80", false, active, true, false,
			result{"edge ports", "warn", "127.0.0.1:80 accepts connections, 127.0.0.1:443 does not", fix}},
		{"only :443", false, active, false, true,
			result{"edge ports", "warn", "127.0.0.1:443 accepts connections, 127.0.0.1:80 does not", fix}},
		{"service stopped", false, unit("inactive", "dead", 0), false, false,
			result{"edge ports", "skip", "not checked: mooring.service is not running", ""}},
		{"service state unknown, nothing listening", false, unitState{}, false, false,
			result{"edge ports", "warn", "nothing accepts connections on 127.0.0.1:80 or 127.0.0.1:443 (the state of mooring.service could not be read)", "start Mooring, then run doctor again"}},
		{"service state unknown, both", false, unitState{}, true, true,
			result{"edge ports", "ok", "127.0.0.1:80 and 127.0.0.1:443 accept connections (the edge's ports)", ""}},
		{"external", true, active, false, false,
			result{"edge ports", "skip", "edge.mode is external: Mooring runs no edge on this server", ""}},
	} {
		if got := edgePortsResult(tc.external, tc.svc, tc.http, tc.https); got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
	}
}

// The ports doctor dials are the ones the renderer makes the edge listen on.
func TestEdgePortsMatchTheRenderer(t *testing.T) {
	raw, err := edge.Render(edge.BaseConfig{AdminListen: "unix//run/mooring/caddy-admin.sock"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Listen []string `json:"listen"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range c.Apps.HTTP.Servers {
		got = append(got, s.Listen...)
	}
	want := []string{":" + edgeHTTPSPort, ":" + edgeHTTPPort}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the edge listens on %v; doctor dials %v", got, want)
	}
}

func TestCheckEdgePortsDials(t *testing.T) {
	orig := dialLoopback
	t.Cleanup(func() { dialLoopback = orig })
	var dialed []string
	dialLoopback = func(addr string) error {
		dialed = append(dialed, addr)
		if addr == "127.0.0.1:443" {
			return errors.New("connection refused")
		}
		return nil
	}
	cfg := &config.Config{}
	cfg.Edge.Mode = config.EdgeManaged
	got := checkEdgePorts(cfg, unit("active", "running", 0))
	if got.state != "warn" || got.detail != "127.0.0.1:80 accepts connections, 127.0.0.1:443 does not" || !reflect.DeepEqual(dialed, []string{"127.0.0.1:80", "127.0.0.1:443"}) {
		t.Errorf("got %+v after dialing %v", got, dialed)
	}
	dialed = nil
	cfg.Edge.Mode = config.EdgeExternal
	if got := checkEdgePorts(cfg, unit("active", "running", 0)); got.state != "skip" || len(dialed) != 0 {
		t.Errorf("edge.mode external dials nothing: %+v, dialed %v", got, dialed)
	}
	cfg.Edge.Mode = config.EdgeManaged
	if got := checkEdgePorts(cfg, unit("inactive", "dead", 0)); got.state != "skip" || len(dialed) != 0 {
		t.Errorf("a stopped service dials nothing: %+v, dialed %v", got, dialed)
	}
}

// --- dashboard through the edge ---

func TestDashboardResult(t *testing.T) {
	const h, listen = "admin.example.com", "127.0.0.1:9001"
	until := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	good := func(status int) edgeProbe {
		return edgeProbe{issuer: "Example CA R3", notBefore: until.AddDate(0, -3, 0), notAfter: until, status: status}
	}
	with := func(p edgeProbe, f func(*edgeProbe)) edgeProbe { f(&p); return p }
	refused := errors.New("dial tcp 127.0.0.1:9001: connect: connection refused")
	const journal = "sudo journalctl -u mooring -n 50 --no-pager"
	const restartFix = "sudo systemctl restart mooring (admin.* is read at start; a changed ip_allowlist is applied by a reload or a restart); if it stays that way: " + journal
	const certFix = "usually the edge has no certificate for " + h + " yet: check the dns record line and the edge's certificate errors (sudo journalctl -u mooring --since \"10 min ago\" | grep -i obtain)"
	const untrusted = "the certificate the edge serves for " + h + " is not trusted by this server's root certificates (issuer Example CA R3)"
	for _, tc := range []struct {
		name     string
		p        edgeProbe
		loopback bool
		direct   error
		want     result
	}{
		{"200", good(200), true, nil,
			result{"dashboard", "ok", "https://" + h + "/healthz answers through the edge (certificate from Example CA R3, valid until 2027-02-01)", ""}},
		{"404, loopback outside the allowlist", good(404), false, nil,
			result{"dashboard", "ok", h + ": the certificate is valid (from Example CA R3, until 2027-02-01) and the dashboard listener answers on " + listen +
				"; the edge answered 404 to this server, which is outside ip_allowlist, as expected (not proven: that an allowed address reaches the dashboard)", ""}},
		{"404, loopback outside the allowlist, listener down", good(404), false, refused,
			result{"dashboard", "fail", "the dashboard listener " + listen + " is not answering (" + refused.Error() + "); the edge answered 404 to this server, which is outside ip_allowlist", restartFix}},
		{"404, loopback allowed", good(404), true, nil,
			result{"dashboard", "fail", "the edge has no dashboard route for " + h + ": it answered 404 to this server, which ip_allowlist admits", restartFix}},
		{"404, loopback allowed, listener down", good(404), true, refused,
			result{"dashboard", "fail", "the edge has no dashboard route for " + h + ": it answered 404 to this server, which ip_allowlist admits; the dashboard listener " + listen + " is not answering either", restartFix}},
		{"200, loopback outside the allowlist", good(200), false, nil,
			result{"dashboard", "warn", "https://" + h + "/healthz answered 200 to this server, and 127.0.0.1 is not in this file's ip_allowlist: the running service uses another list",
				"apply the file: sudo systemctl reload mooring"}},
		{"502, listener down", good(502), true, refused,
			result{"dashboard", "fail", "the edge answered 502 for " + h + ": it can't reach the dashboard listener " + listen + " (not answering: " + refused.Error() + ")", restartFix}},
		{"503, listener up", good(503), true, nil,
			result{"dashboard", "fail", "the edge answered 503 for " + h + ": it can't reach the dashboard listener " + listen + " (which answers directly)", restartFix}},
		{"another status", good(403), true, nil,
			result{"dashboard", "fail", "the edge answered HTTP 403 for GET https://" + h + "/healthz (expected 200)", journal}},
		{"no answer after the handshake", with(good(0), func(p *edgeProbe) { p.httpErr = errors.New("EOF") }), true, nil,
			result{"dashboard", "fail", "the edge accepted the TLS connection for " + h + " but did not answer GET /healthz (EOF)", journal}},
		{"nothing listening", edgeProbe{dialErr: errors.New("connection refused")}, true, nil,
			result{"dashboard", "skip", "not checked: nothing accepts connections on 127.0.0.1:443 (see the edge ports line)", ""}},
		{"handshake fails", edgeProbe{tlsErr: errors.New("remote error: tls: internal error")}, true, nil,
			result{"dashboard", "fail", "the TLS handshake for " + h + " failed at the edge (remote error: tls: internal error)", certFix}},
		{"expired", with(good(0), func(p *edgeProbe) { p.cert = certExpired; p.notAfter = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC) }), true, nil,
			result{"dashboard", "fail", "the certificate the edge serves for " + h + " expired on 2026-01-02 (issuer Example CA R3)",
				"renewal is failing: sudo journalctl -u mooring --since \"1 hour ago\" | grep -i -e renew -e obtain"}},
		{"not yet valid", with(good(0), func(p *edgeProbe) {
			p.cert = certNotYetValid
			p.notBefore = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		}), true, nil,
			result{"dashboard", "fail", "the certificate the edge serves for " + h + " is not valid before 2027-01-01 (issuer Example CA R3)", "check this server's clock: timedatectl"}},
		{"wrong name", with(good(0), func(p *edgeProbe) { p.cert = certWrongName; p.names = "other.example.com, *.apps.example.com" }), true, nil,
			result{"dashboard", "fail", "the certificate the edge serves for " + h + " is for other names (other.example.com, *.apps.example.com; issuer Example CA R3)", certFix}},
		{"untrusted issuer, 200", with(good(200), func(p *edgeProbe) { p.cert = certUntrusted }), true, nil,
			result{"dashboard", "warn", untrusted + "; https://" + h + "/healthz answers through the edge",
				"expected with a staging or private CA (edge.acme_ca, edge.cas); browsers show a warning unless they trust that CA"}},
		{"untrusted issuer, 404 as expected", with(good(404), func(p *edgeProbe) { p.cert = certUntrusted }), false, nil,
			result{"dashboard", "warn", untrusted + "; the dashboard listener answers on " + listen + "; the edge answered 404 to this server, which is outside ip_allowlist, as expected (not proven: that an allowed address reaches the dashboard)",
				"expected with a staging or private CA (edge.acme_ca, edge.cas); browsers show a warning unless they trust that CA"}},
		{"untrusted issuer, route missing", with(good(404), func(p *edgeProbe) { p.cert = certUntrusted }), true, nil,
			result{"dashboard", "fail", "the edge has no dashboard route for " + h + ": it answered 404 to this server, which ip_allowlist admits; also: " + untrusted, restartFix}},
	} {
		if got := dashboardResult(h, listen, tc.p, tc.loopback, tc.direct); got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
	}
}

// testCA is a throwaway CA for the probe tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return testCA{cert: cert, key: key, pool: pool}
}

// leaf issues a server certificate for names, valid from notBefore to notAfter.
func (ca testCA) leaf(t *testing.T, notBefore, notAfter time.Time, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// fakeEdge is a TLS server standing in for the edge: /healthz answers status for Host host, 421
// for any other Host.
func fakeEdge(t *testing.T, cert tls.Certificate, host string, status int) string {
	t.Helper()
	addr, _ := fakeEdgeSNI(t, cert, host, status)
	return addr
}

// fakeEdgeSNI is fakeEdge that also returns the server names its clients asked for in the TLS
// handshake. It serves the one certificate whatever the name, as fakeEdge does.
func fakeEdgeSNI(t *testing.T, cert tls.Certificate, host string, status int) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || r.URL.Path != "/healthz" || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("ok\n"))
	}))
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, hello.ServerName)
		return &cert, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), asked...)
	}
}

// The edge picks the certificate by the server name in the handshake: the probe sends the
// dashboard hostname, though it dials a loopback address.
func TestProbeEdgeSendsTheHostnameAsSNI(t *testing.T) {
	const h = "admin.example.com"
	ca := newTestCA(t, "Doctor Test CA")
	now := time.Now()
	addr, asked := fakeEdgeSNI(t, ca.leaf(t, now.Add(-time.Hour), now.Add(72*time.Hour), h), h, 200)
	if p := probeEdge(addr, h, ca.pool, now); p.cert != certOK || p.status != 200 {
		t.Fatalf("probe: %+v", p)
	}
	if got := asked(); !reflect.DeepEqual(got, []string{h}) {
		t.Errorf("server names in the handshake: %q, want %q once", got, h)
	}
}

func TestProbeEdge(t *testing.T) {
	const h = "admin.example.com"
	ca := newTestCA(t, "Doctor Test CA")
	other := newTestCA(t, "Some Other CA")
	now := time.Now()
	valid := ca.leaf(t, now.Add(-time.Hour), now.Add(72*time.Hour), h)

	p := probeEdge(fakeEdge(t, valid, h, 200), h, ca.pool, now)
	if p.dialErr != nil || p.tlsErr != nil || p.httpErr != nil || p.cert != certOK || p.status != 200 || p.issuer != "Doctor Test CA" {
		t.Errorf("valid leaf, 200: %+v", p)
	}
	if !p.notAfter.Equal(now.Add(72 * time.Hour).UTC().Truncate(time.Second)) {
		t.Errorf("notAfter = %v", p.notAfter)
	}
	// The request carries the hostname as SNI and Host, and the status comes back as it is.
	if p := probeEdge(fakeEdge(t, valid, h, 404), h, ca.pool, now); p.cert != certOK || p.status != 404 {
		t.Errorf("valid leaf, 404: %+v", p)
	}
	if p := probeEdge(fakeEdge(t, valid, h, 502), h, ca.pool, now); p.status != 502 {
		t.Errorf("valid leaf, 502: %+v", p)
	}

	// The chain is verified against the given roots: another CA's leaf is untrusted, by issuer.
	if p := probeEdge(fakeEdge(t, valid, h, 200), h, other.pool, now); p.cert != certUntrusted || p.issuer != "Doctor Test CA" || p.status != 200 {
		t.Errorf("a leaf of an unknown CA: %+v, want untrusted and the request still made", p)
	}
	expired := ca.leaf(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour), h)
	if p := probeEdge(fakeEdge(t, expired, h, 200), h, ca.pool, now); p.cert != certExpired || p.status != 0 {
		t.Errorf("expired leaf: %+v, want expired and no request", p)
	}
	early := ca.leaf(t, now.Add(24*time.Hour), now.Add(72*time.Hour), h)
	if p := probeEdge(fakeEdge(t, early, h, 200), h, ca.pool, now); p.cert != certNotYetValid || p.status != 0 {
		t.Errorf("leaf from the future: %+v", p)
	}
	wrong := ca.leaf(t, now.Add(-time.Hour), now.Add(72*time.Hour), "other.example.com", "*.apps.example.com")
	if p := probeEdge(fakeEdge(t, wrong, h, 200), h, ca.pool, now); p.cert != certWrongName || p.names != "other.example.com, *.apps.example.com" || p.status != 0 {
		t.Errorf("leaf for another name: %+v", p)
	}
	// A wildcard that covers the name is the right name.
	wild := ca.leaf(t, now.Add(-time.Hour), now.Add(72*time.Hour), "*.example.com")
	if p := probeEdge(fakeEdge(t, wild, h, 200), h, ca.pool, now); p.cert != certOK || p.status != 200 {
		t.Errorf("wildcard leaf: %+v", p)
	}

	// Nothing listening: a dial error, nothing else.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()
	if p := probeEdge(closed, h, ca.pool, now); p.dialErr == nil || p.tlsErr != nil {
		t.Errorf("closed port: %+v", p)
	}
	// A listener that is no TLS server: the handshake fails.
	plain := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)
	if p := probeEdge(plain.Listener.Addr().String(), h, ca.pool, now); p.dialErr != nil || p.tlsErr == nil {
		t.Errorf("plain HTTP listener: %+v", p)
	}
}

func TestProbeDashboardListener(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	}))
	t.Cleanup(srv.Close)
	if err := probeDashboardListener(srv.Listener.Addr().String()); err != nil {
		t.Errorf("a listener that answers /healthz: %v", err)
	}
	bad := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(bad.Close)
	if err := probeDashboardListener(bad.Listener.Addr().String()); err == nil || err.Error() != "HTTP 404 for /healthz" {
		t.Errorf("a listener that answers 404: %v", err)
	}
	addr := bad.Listener.Addr().String()
	bad.Close()
	if err := probeDashboardListener(addr); err == nil {
		t.Error("a closed port must be an error")
	}
}

func TestCheckDashboard(t *testing.T) {
	origEdge, origDirect := probeDashboardEdge, probeDashboardListener
	t.Cleanup(func() { probeDashboardEdge, probeDashboardListener = origEdge, origDirect })
	var sni, direct string
	probeDashboardEdge = func(host string) edgeProbe {
		sni = host
		return edgeProbe{issuer: "Example CA", notAfter: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), status: 404}
	}
	probeDashboardListener = func(listen string) error { direct = listen; return nil }

	path, _ := cliHost(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	load := func(allow string) *config.Config {
		t.Helper()
		y := strings.Replace(string(raw), `"127.0.0.1/32"`, allow, 1) + "admin:\n  hostname: \"admin.example.com\"\n  edge_listen: \"127.0.0.1:9123\"\n"
		cfg, err := config.Parse([]byte(y))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	// ip_allowlist admits loopback: the edge's 404 means the route is missing.
	got, ok := checkDashboard(load(`"127.0.0.0/8"`), unitState{ok: true, active: "active", sub: "running"})
	if !ok || got.state != "fail" || !strings.HasPrefix(got.detail, "the edge has no dashboard route for admin.example.com") {
		t.Errorf("loopback allowed: %+v", got)
	}
	if sni != "admin.example.com" || direct != "127.0.0.1:9123" {
		t.Errorf("probed %q and %q; want the dashboard hostname and admin.edge_listen", sni, direct)
	}
	// ip_allowlist without loopback: the 404 is the expected answer.
	if got, ok := checkDashboard(load(`"203.0.113.7"`), unitState{}); !ok || got.state != "ok" {
		t.Errorf("loopback outside the allowlist: %+v", got)
	}

	// No dashboard hostname, or no managed edge: no line and no probe.
	sni = ""
	plain, err := config.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := checkDashboard(plain, unitState{ok: true, active: "inactive"}); ok || sni != "" {
		t.Errorf("no admin.hostname: %+v, probed %q", got, sni)
	}
}

// --- memory ---

func TestMemoryResult(t *testing.T) {
	const mib = uint64(1) << 20
	const swapFix = "add swap: sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile && echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab"
	// Neither config.yaml nor the dashboard settings set the two keys (or it isn't known): either place.
	const serialFix = "set server.build_concurrency: serial (one image is built at a time) in /etc/mooring/config.yaml or the dashboard settings (Settings page / sudo mooring settings set), then sudo systemctl reload mooring"
	const gateFix = swapFix + "; then sudo systemctl restart mooring; or, at your own risk, lower docker.write_plane_min_mb in /etc/mooring/config.yaml or the dashboard settings (Settings page / sudo mooring settings set)"
	inFile := config.Sources{"server.build_concurrency": {Kind: config.SourceFile, Line: 9}, "docker.write_plane_min_mb": {Kind: config.SourceFile, Line: 12}}
	inDashboard := config.Sources{"server.build_concurrency": {Kind: config.SourceDashboard}, "docker.write_plane_min_mb": {Kind: config.SourceDashboard}}
	for _, tc := range []struct {
		name      string
		ram, swap uint64
		floor     uint64
		known     bool
		serial    bool
		want      result
		src       config.Sources
	}{
		{"unknown", 0, 0, 0, false, false, result{"memory", "skip", "could not read this server's memory", ""}, nil},
		{"zero RAM is unknown", 0, 0, 0, true, false, result{"memory", "skip", "could not read this server's memory", ""}, nil},
		{"one byte under the gate", 900*mib - 1, 0, 0, true, false,
			result{"memory", "warn", "deploys and builds are disabled below 900 MiB of RAM+swap: this server has 899 MiB of RAM and 0 MiB of swap",
				gateFix}, nil},
		{"at the gate", 900 * mib, 0, 0, true, false,
			result{"memory", "warn", "900 MiB of RAM and 0 MiB of swap: image builds can run out of memory on this server", swapFix + "; " + serialFix}, nil},
		{"swap counts toward the gate", 512 * mib, 388 * mib, 0, true, true,
			result{"memory", "ok", "512 MiB of RAM and 388 MiB of swap", ""}, nil},
		{"RAM and swap under the gate", 512 * mib, 387 * mib, 0, true, true,
			result{"memory", "warn", "deploys and builds are disabled below 900 MiB of RAM+swap: this server has 512 MiB of RAM and 387 MiB of swap",
				gateFix}, nil},
		{"a lowered gate", 512 * mib, 0, 400 * mib, true, true,
			result{"memory", "warn", "512 MiB of RAM and 0 MiB of swap: image builds can run out of memory on this server", swapFix}, nil},
		{"a raised gate", 1500 * mib, 0, 1600 * mib, true, true,
			result{"memory", "warn", "deploys and builds are disabled below 1600 MiB of RAM+swap: this server has 1500 MiB of RAM and 0 MiB of swap",
				gateFix}, nil},
		{"small, swap present, parallel builds", 1024 * mib, 512 * mib, 0, true, false,
			result{"memory", "warn", "1024 MiB of RAM and 512 MiB of swap: image builds can run out of memory on this server", serialFix}, nil},
		{"one byte under 2 GiB", 2048*mib - 1, 0, 0, true, true,
			result{"memory", "warn", "2047 MiB of RAM and 0 MiB of swap: image builds can run out of memory on this server", swapFix}, nil},
		{"2 GiB", 2048 * mib, 0, 0, true, false, result{"memory", "ok", "2048 MiB of RAM and 0 MiB of swap", ""}, nil},
		{"2 GiB with swap", 1024 * mib, 1024 * mib, 0, true, false, result{"memory", "ok", "1024 MiB of RAM and 1024 MiB of swap", ""}, nil},
		// Where the keys are changed follows where their values come from (v0.37.0).
		{"keys in config.yaml: the gate", 512 * mib, 0, 1600 * mib, true, true,
			result{"memory", "warn", "deploys and builds are disabled below 1600 MiB of RAM+swap: this server has 512 MiB of RAM and 0 MiB of swap",
				swapFix + "; then sudo systemctl restart mooring; or, at your own risk, lower docker.write_plane_min_mb in /etc/mooring/config.yaml"}, inFile},
		{"keys in config.yaml: serial builds", 1024 * mib, 512 * mib, 0, true, false,
			result{"memory", "warn", "1024 MiB of RAM and 512 MiB of swap: image builds can run out of memory on this server",
				"set server.build_concurrency: serial (one image is built at a time) in /etc/mooring/config.yaml, then sudo systemctl reload mooring"}, inFile},
		{"keys in the dashboard: the gate", 512 * mib, 0, 1600 * mib, true, true,
			result{"memory", "warn", "deploys and builds are disabled below 1600 MiB of RAM+swap: this server has 512 MiB of RAM and 0 MiB of swap",
				swapFix + "; then sudo systemctl restart mooring; or, at your own risk, lower docker.write_plane_min_mb in the dashboard settings, where it is set now (Settings page / sudo mooring settings set)"}, inDashboard},
		// server.build_concurrency applies at once when the dashboard changes it, after a reload when the CLI does.
		{"keys in the dashboard: serial builds", 1024 * mib, 512 * mib, 0, true, false,
			result{"memory", "warn", "1024 MiB of RAM and 512 MiB of swap: image builds can run out of memory on this server",
				"set server.build_concurrency: serial (one image is built at a time) in the dashboard settings, where it is set now (Settings page / sudo mooring settings set); set with the CLI it applies after a reload (sudo systemctl reload mooring), on the Settings page at once"}, inDashboard},
	} {
		if got := memoryResult(tc.ram, tc.swap, tc.floor, tc.known, tc.serial, tc.src); got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
	}
}

// The gate doctor names is the write plane's own.
func TestMemoryGateIsTheWritePlanes(t *testing.T) {
	if ok, _ := dockerexec.WritePlaneGate(defaultWritePlaneGate-1, 0, 0); ok {
		t.Errorf("the write plane is armed one byte under %d: doctor's gate is too high", defaultWritePlaneGate)
	}
	if ok, _ := dockerexec.WritePlaneGate(defaultWritePlaneGate, 0, 0); !ok {
		t.Errorf("the write plane is disabled at %d: doctor's gate is too low", defaultWritePlaneGate)
	}
}

// --- Fail2Ban ---

func TestFail2banResult(t *testing.T) {
	if got, ok := fail2banResult(false); ok {
		t.Errorf("no Fail2Ban: %+v, want no line", got)
	}
	want := result{"fail2ban", "warn", "Fail2Ban is installed: it can ban addresses that Mooring's own response would handle",
		"keep its jails to SSH and the other ports this host opens itself, and leave ports 80 and 443 to Mooring (docs/security-responses.md); Mooring installs and configures nothing in Fail2Ban"}
	if got, ok := fail2banResult(true); !ok || got != want {
		t.Errorf("Fail2Ban installed:\n got  %+v\n want %+v", got, want)
	}

	origUnit := unitExists
	t.Cleanup(func() { unitExists = origUnit })
	t.Setenv("PATH", t.TempDir()) // no fail2ban-client
	unitExists = func(string) bool { return false }
	if fail2banInstalled() {
		t.Error("neither the client nor the unit: not installed")
	}
	var asked string
	unitExists = func(u string) bool { asked = u; return true }
	if !fail2banInstalled() || asked != "fail2ban.service" {
		t.Errorf("the unit alone counts (asked for %q)", asked)
	}
}

// --- backups ---

func readyS3(bucket string) *config.BackupS3 {
	return &config.BackupS3{Bucket: bucket, Endpoint: "https://s3.eu-west-1.example.com/", Region: "eu-west-1", Prefix: "mooring/",
		AccessKeyID: markerKey, SecretAccessKey: markerSecret}
}

// Markers standing in for credentials: obviously fake words, never the shape of a real key.
const (
	markerKey    = "fake" + "-access-key-marker"
	markerSecret = "fake" + "-secret-key-marker"
)

func TestBackupsResult(t *testing.T) {
	const docs = "(docs/backup-and-recovery.md)"
	const restart = "in /etc/mooring/config.yaml, then sudo systemctl restart mooring " + docs
	// backups.enabled is a key of both places; backups.s3 is config.yaml's only (v0.37.0).
	const either = "in /etc/mooring/config.yaml or the dashboard settings (Settings page / sudo mooring settings set), then sudo systemctl restart mooring " + docs
	const there = "in the dashboard settings, where it is set now (Settings page / sudo mooring settings set), then sudo systemctl restart mooring " + docs
	inFile := config.Sources{"backups.enabled": {Kind: config.SourceFile, Line: 4}}
	inDashboard := config.Sources{"backups.enabled": {Kind: config.SourceDashboard}}
	for _, tc := range []struct {
		name string
		set  func(*config.Config)
		want result
		src  config.Sources
	}{
		{"off, no bucket", func(*config.Config) {},
			result{"backups", "warn", "backups are off: app data volumes and Mooring's own state are not backed up", "add an S3 bucket as backups.s3 in /etc/mooring/config.yaml and set backups.enabled: true " + either}, nil},
		{"off, bucket set", func(c *config.Config) { c.Backups.S3 = readyS3("bk") },
			result{"backups", "warn", "backups.enabled is false: app data volumes are not backed up (Mooring's own state is uploaded to s3.eu-west-1.example.com/bk/mooring/ once a day)",
				"set backups.enabled: true " + either}, nil},
		{"off, bucket incomplete", func(c *config.Config) { c.Backups.S3 = &config.BackupS3{Bucket: "bk"} },
			result{"backups", "warn", "backups are off and backups.s3 is incomplete: app data volumes and Mooring's own state are not backed up", "add an S3 bucket as backups.s3 in /etc/mooring/config.yaml and set backups.enabled: true " + either}, nil},
		{"on, no bucket", func(c *config.Config) { c.Backups.Enabled = true },
			result{"backups", "warn", "backups are kept only on this server: backups.s3 isn't set", "add an S3 bucket as backups.s3 " + restart}, nil},
		{"on, bucket set", func(c *config.Config) { c.Backups.Enabled = true; c.Backups.S3 = readyS3("bk") },
			result{"backups", "ok", "app data volumes are backed up (schedule: 1 day, 7 kept) and uploaded to s3.eu-west-1.example.com/bk/mooring/", ""}, nil},
		{"on, bucket set, own schedule", func(c *config.Config) {
			c.Backups.Enabled, c.Backups.S3, c.Backups.Schedule, c.Backups.Retention = true, readyS3("bk"), config.Duration(6*time.Hour), 3
		},
			result{"backups", "ok", "app data volumes are backed up (schedule: 6h, 3 kept) and uploaded to s3.eu-west-1.example.com/bk/mooring/", ""}, nil},
		{"off in config.yaml, no bucket", func(*config.Config) {},
			result{"backups", "warn", "backups are off: app data volumes and Mooring's own state are not backed up", "set backups.enabled: true and backups.s3 " + restart}, inFile},
		{"off in config.yaml, bucket set", func(c *config.Config) { c.Backups.S3 = readyS3("bk") },
			result{"backups", "warn", "backups.enabled is false: app data volumes are not backed up (Mooring's own state is uploaded to s3.eu-west-1.example.com/bk/mooring/ once a day)",
				"set backups.enabled: true " + restart}, inFile},
		{"off in the dashboard, bucket set", func(c *config.Config) { c.Backups.S3 = readyS3("bk") },
			result{"backups", "warn", "backups.enabled is false (set in the dashboard settings): app data volumes are not backed up (Mooring's own state is uploaded to s3.eu-west-1.example.com/bk/mooring/ once a day)",
				"set backups.enabled: true " + there}, inDashboard},
		{"off in the dashboard, no bucket", func(*config.Config) {},
			result{"backups", "warn", "backups are off: app data volumes and Mooring's own state are not backed up",
				"add an S3 bucket as backups.s3 in /etc/mooring/config.yaml and set backups.enabled: true " + there}, inDashboard},
	} {
		cfg := &config.Config{}
		tc.set(cfg)
		got := backupsResult(cfg, tc.src)
		if got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
		if s := got.detail + got.fix; strings.Contains(s, markerKey) || strings.Contains(s, markerSecret) {
			t.Errorf("%s: the backups line shows a credential: %+v", tc.name, got)
		}
	}
}

// --- S3 buckets ---

func TestS3BucketResult(t *testing.T) {
	target := s3.Target{Bucket: "bk", Region: "eu-west-1", Endpoint: "s3.eu-west-1.example.com"}
	refused := &s3.CheckError{Stage: "list", Err: &s3.Error{Op: "list", Status: 404, Code: "NoSuchBucket"}}
	const transportNote = "doctor's view of the network can differ from the service's (this shell's proxy settings, the unit's sandbox): if it persists, look for the service's own S3 errors in sudo journalctl -u mooring"
	for _, tc := range []struct {
		name           string
		err            error
		sentence, hint string
		want           result
	}{
		{"usable", nil, "", "",
			result{"backups bucket", "ok", "bucket bk at s3.eu-west-1.example.com is reachable and writable", ""}},
		{"missing bucket", refused, "bucket bk doesn't exist in eu-west-1", "create it, or fix the name",
			result{"backups bucket", "fail", "bucket bk doesn't exist in eu-west-1", "create it, or fix the name"}},
		{"key refused on write", &s3.CheckError{Stage: "write", Err: &s3.Error{Op: "put", Status: 403, Code: "AccessDenied"}}, "the key may not write to bucket bk", "allow s3:PutObject",
			result{"backups bucket", "fail", "the key may not write to bucket bk", "allow s3:PutObject"}},
		{"refusal wrapped again", fmt.Errorf("checking: %w", refused), "bucket bk doesn't exist in eu-west-1", "",
			result{"backups bucket", "fail", "bucket bk doesn't exist in eu-west-1", ""}},
		{"delete refused", &s3.CheckError{Stage: "delete", Err: &s3.Error{Op: "delete", Status: 403, Code: "AccessDenied"}}, "the key may not delete from bucket bk", "allow s3:DeleteObject",
			result{"backups bucket", "warn", "the key may not delete from bucket bk", "allow s3:DeleteObject"}},
		{"transport failure", &s3.CheckError{Stage: "list", Err: errors.New("dial tcp: lookup s3.eu-west-1.example.com: no such host")}, "s3.eu-west-1.example.com can't be reached", "check the endpoint",
			result{"backups bucket", "warn", "s3.eu-west-1.example.com can't be reached", "check the endpoint; " + transportNote}},
		{"transport failure without a hint", &s3.CheckError{Stage: "write", Err: errors.New("context deadline exceeded")}, "the request timed out", "",
			result{"backups bucket", "warn", "the request timed out", transportNote}},
		{"no sentence", refused, "", "",
			result{"backups bucket", "fail", "the S3 check failed", ""}},
	} {
		if got := s3BucketResult("backups bucket", target, tc.err, tc.sentence, tc.hint, true); got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
	}
}

func TestCheckS3Buckets(t *testing.T) {
	orig := checkS3Bucket
	t.Cleanup(func() { checkS3Bucket = orig })
	type call struct{ bucket, prefix string }
	var calls []call
	outcome := map[string]error{}
	checkS3Bucket = func(sc *config.BackupS3, prefix string) (s3.Target, error, error) {
		calls = append(calls, call{sc.Bucket, prefix})
		return s3.Target{Bucket: sc.Bucket, Region: sc.Region, Endpoint: "s3.eu-west-1.example.com"}, nil, outcome[sc.Bucket]
	}
	cfg := &config.Config{}
	if got := checkS3Buckets(cfg); len(got) != 0 || len(calls) != 0 {
		t.Errorf("no bucket configured: %+v, calls %v", got, calls)
	}

	cfg.Backups.S3 = readyS3("bk")
	cfg.SecurityLogs.Archive.S3 = readyS3("sec")
	cfg.SecurityLogs.Archive.S3.Prefix = "logs/"
	outcome["sec"] = &s3.CheckError{Stage: "list", Err: &s3.Error{Op: "list", Status: 403, Code: "AccessDenied"}}
	got := checkS3Buckets(cfg)
	// Each block is checked under its own prefix, as the service's start-up check does.
	if want := []call{{"bk", "mooring/"}, {"sec", "logs/"}}; !reflect.DeepEqual(calls, want) {
		t.Errorf("checked %v, want %v", calls, want)
	}
	if len(got) != 2 || got[0] != (result{"backups bucket", "ok", "bucket bk at s3.eu-west-1.example.com is reachable and writable", ""}) {
		t.Fatalf("results %+v", got)
	}
	sentence, hint := s3.Explain(outcome["sec"], s3.Target{Bucket: "sec", Region: "eu-west-1", Endpoint: "s3.eu-west-1.example.com"})
	if got[1] != (result{"archive bucket", "fail", sentence, hint}) {
		t.Errorf("archive bucket: %+v, want a fail with exactly Explain's sentence %q and hint %q", got[1], sentence, hint)
	}
	// Nothing doctor prints holds a credential.
	for _, r := range got {
		if s := r.name + r.state + r.detail + r.fix; strings.Contains(s, markerKey) || strings.Contains(s, markerSecret) {
			t.Errorf("a bucket line shows a credential: %+v", r)
		}
	}

	// A block the client can't be built from: a warn naming the key, never a credential.
	checkS3Bucket = func(sc *config.BackupS3, prefix string) (s3.Target, error, error) {
		return s3.Target{}, errors.New("s3: endpoint must be host[:port] (no credentials, path or query)"), nil
	}
	cfg.SecurityLogs.Archive.S3 = nil
	want := []result{{"backups bucket", "warn", "backups.s3 can't be used: endpoint must be host[:port] (no credentials, path or query)",
		"correct backups.s3 in /etc/mooring/config.yaml, then sudo systemctl restart mooring"}}
	if got := checkS3Buckets(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("unusable block:\n got  %+v\n want %+v", got, want)
	}

	// An incomplete backups.s3 (the config line reports it) and the archive of security logs that
	// are off are not checked.
	checkS3Bucket = func(sc *config.BackupS3, prefix string) (s3.Target, error, error) {
		t.Errorf("checked %s", sc.Bucket)
		return s3.Target{}, nil, nil
	}
	off := false
	cfg.Backups.S3 = &config.BackupS3{Bucket: "bk"}
	cfg.SecurityLogs.Archive.S3 = readyS3("sec")
	cfg.SecurityLogs.Enabled = &off
	if got := checkS3Buckets(cfg); len(got) != 0 {
		t.Errorf("unused blocks: %+v, want no line", got)
	}
}

// The real checker builds the client as the service does and never puts a credential in what it
// returns, even for a block s3.New refuses.
func TestCheckS3BucketBuildError(t *testing.T) {
	sc := readyS3("bk")
	sc.Endpoint = "https://" + markerKey + ":" + markerSecret + "@s3.example.com/path"
	target, buildErr, err := checkS3Bucket(sc, "mooring/")
	if buildErr == nil || err != nil {
		t.Fatalf("an endpoint with credentials and a path must not build: target %+v, build %v, check %v", target, buildErr, err)
	}
	if strings.Contains(buildErr.Error(), markerKey) || strings.Contains(buildErr.Error(), markerSecret) {
		t.Errorf("the build error shows a credential: %v", buildErr)
	}
}

// --- the whole group ---

func TestReadinessChecksWithoutConfig(t *testing.T) {
	stubReadiness(t)
	got := readinessChecks(nil, nil)
	var names []string
	for _, r := range got {
		names = append(names, r.name+":"+r.state)
	}
	want := []string{"service:ok", "readiness:skip", "memory:ok", "fail2ban:warn"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("lines %v, want %v", names, want)
	}
	if got[1].detail != "config.yaml was not loaded: the hostname, DNS record, edge port, dashboard, backup and S3 bucket checks were not run" {
		t.Errorf("skip line: %+v", got[1])
	}
}

// stubReadiness replaces every probe of the readiness checks with a healthy host.
func stubReadiness(t *testing.T) {
	t.Helper()
	stubUnit(t, map[string]string{"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success", "ExecMainStatus": "0", "NRestarts": "0"})
	oLookup, oIf, oDial, oEdge, oDirect, oMem, oF2B, oS3 := lookupHostAddrs, interfaceAddrs, dialLoopback, probeDashboardEdge, probeDashboardListener, readHostMemory, fail2banInstalled, checkS3Bucket
	t.Cleanup(func() {
		lookupHostAddrs, interfaceAddrs, dialLoopback, probeDashboardEdge, probeDashboardListener, readHostMemory, fail2banInstalled, checkS3Bucket = oLookup, oIf, oDial, oEdge, oDirect, oMem, oF2B, oS3
	})
	lookupHostAddrs = func(string) ([]netip.Addr, error) { return addrs("203.0.113.10"), nil }
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("203.0.113.10"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	dialLoopback = func(string) error { return nil }
	probeDashboardEdge = func(string) edgeProbe {
		return edgeProbe{issuer: "Example CA", notAfter: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), status: 200}
	}
	probeDashboardListener = func(string) error { return nil }
	readHostMemory = func() (uint64, uint64, bool) { return 4 << 30, 0, true }
	fail2banInstalled = func() bool { return true }
	checkS3Bucket = func(sc *config.BackupS3, prefix string) (s3.Target, error, error) {
		return s3.Target{Bucket: sc.Bucket, Region: sc.Region, Endpoint: "s3.eu-west-1.example.com"}, nil, nil
	}
}

func TestReadinessChecksOrderAndExit(t *testing.T) {
	stubReadiness(t)
	path, _ := cliHost(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	y := string(raw) + "admin:\n  hostname: \"admin.example.com\"\n" +
		"backups:\n  enabled: true\n  s3:\n    bucket: bk\n    endpoint: s3.eu-west-1.example.com\n    region: eu-west-1\n    access_key_id: " + markerKey + "\n    secret_access_key: " + markerSecret + "\n"
	cfg, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	states := func(rs []result) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.name+":"+r.state)
		}
		return out
	}
	got := readinessChecks(cfg, nil)
	want := []string{"service:ok", "hostnames:ok", "dns record:ok", "edge ports:ok", "dashboard:ok", "memory:ok", "fail2ban:warn", "backups:ok", "backups bucket:ok"}
	if !reflect.DeepEqual(states(got), want) {
		t.Fatalf("lines %v\nwant  %v", states(got), want)
	}
	for _, r := range got {
		if s := r.detail + r.fix; strings.Contains(s, markerKey) || strings.Contains(s, markerSecret) {
			t.Errorf("a readiness line shows a credential: %+v", r)
		}
	}
	// Warnings alone don't change the exit status.
	if err := doctorExit(report{results: got}); err != nil {
		t.Errorf("no fail line, yet doctor exits with %v", err)
	}

	// Each of the four failures makes doctor exit 1; the warn-only outcomes never do.
	exitCode := func(rs []result) int {
		var ee *exitError
		if err := doctorExit(report{results: rs}); errors.As(err, &ee) {
			return ee.code
		}
		return 0
	}
	fails := func(rs []result) []string {
		var out []string
		for _, r := range rs {
			if r.state == "fail" {
				out = append(out, r.name)
			}
		}
		return out
	}
	// (b) the service runs and nothing listens on the edge's ports.
	dialLoopback = func(string) error { return errors.New("connection refused") }
	probeDashboardEdge = func(string) edgeProbe { return edgeProbe{dialErr: errors.New("connection refused")} }
	got = readinessChecks(cfg, nil)
	if !reflect.DeepEqual(fails(got), []string{"edge ports"}) || exitCode(got) != 1 {
		t.Errorf("nothing listening: fails %v, exit %d", fails(got), exitCode(got))
	}
	dialLoopback = func(string) error { return nil }
	// (c) the dashboard hostname's path through the edge fails.
	probeDashboardEdge = func(string) edgeProbe { return edgeProbe{tlsErr: errors.New("remote error: tls: internal error")} }
	got = readinessChecks(cfg, nil)
	if !reflect.DeepEqual(fails(got), []string{"dashboard"}) || exitCode(got) != 1 {
		t.Errorf("dashboard handshake: fails %v, exit %d", fails(got), exitCode(got))
	}
	probeDashboardEdge = func(string) edgeProbe {
		return edgeProbe{issuer: "Example CA", notAfter: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), status: 200}
	}
	// (d) the bucket refuses the key.
	checkS3Bucket = func(sc *config.BackupS3, prefix string) (s3.Target, error, error) {
		return s3.Target{Bucket: sc.Bucket}, nil, &s3.CheckError{Stage: "write", Err: &s3.Error{Op: "put", Status: 403, Code: "AccessDenied"}}
	}
	got = readinessChecks(cfg, nil)
	if !reflect.DeepEqual(fails(got), []string{"backups bucket"}) || exitCode(got) != 1 {
		t.Errorf("bucket refuses the key: fails %v, exit %d", fails(got), exitCode(got))
	}
	// A transport failure to the bucket, a CDN in front, little memory: warnings, exit 0.
	checkS3Bucket = func(sc *config.BackupS3, prefix string) (s3.Target, error, error) {
		return s3.Target{Bucket: sc.Bucket}, nil, &s3.CheckError{Stage: "list", Err: errors.New("no route to host")}
	}
	lookupHostAddrs = func(string) ([]netip.Addr, error) { return addrs("104.16.1.1"), nil }
	readHostMemory = func() (uint64, uint64, bool) { return 512 << 20, 0, true }
	got = readinessChecks(cfg, nil)
	if len(fails(got)) != 0 || exitCode(got) != 0 {
		t.Errorf("warn-only outcomes: fails %v, exit %d", fails(got), exitCode(got))
	}
	var warns []string
	for _, r := range got {
		if r.state == "warn" {
			warns = append(warns, r.name)
		}
	}
	if want := []string{"dns record", "memory", "fail2ban", "backups bucket"}; !reflect.DeepEqual(warns, want) {
		t.Errorf("warns %v, want %v", warns, want)
	}
	// (a) the service stopped on exit 78; the edge and dashboard lines don't pile on.
	stubUnit(t, map[string]string{"LoadState": "loaded", "ActiveState": "failed", "SubState": "failed", "Result": "exit-code", "ExecMainStatus": "78", "NRestarts": "0"})
	dialLoopback = func(string) error { t.Error("a stopped service: the edge ports are not dialed"); return nil }
	probeDashboardEdge = func(string) edgeProbe { return edgeProbe{dialErr: errors.New("connection refused")} }
	got = readinessChecks(cfg, nil)
	if !reflect.DeepEqual(fails(got), []string{"service"}) || exitCode(got) != 1 {
		t.Errorf("stopped on 78: fails %v, exit %d", fails(got), exitCode(got))
	}
}

// preflight carries the readiness lines for doctor (runtime checks) and not for setup: its one
// call of readinessChecks sits under `if runtimeChecks`. Read from the source, because running
// preflight looks up a public name.
func TestPreflightHooksReadiness(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "cmd_doctor.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := func(n ast.Node) int {
		c := 0
		ast.Inspect(n, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "readinessChecks" {
					c++
				}
			}
			return true
		})
		return c
	}
	if n := calls(f); n != 1 {
		t.Fatalf("cmd_doctor.go calls readinessChecks %d times, want once", n)
	}
	guarded := 0
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "preflight" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			if st, ok := n.(*ast.IfStmt); ok {
				if id, ok := st.Cond.(*ast.Ident); ok && id.Name == "runtimeChecks" {
					guarded += calls(st.Body)
				}
			}
			return true
		})
	}
	if guarded != 1 {
		t.Errorf("preflight must call readinessChecks under `if runtimeChecks` (found %d such calls)", guarded)
	}
}
