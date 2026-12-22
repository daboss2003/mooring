package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/hostmon"
	"github.com/daboss2003/mooring/internal/s3"
)

// cmd_doctor_ready.go holds doctor's readiness checks: is the service up, do the configured
// hostnames reach this server, does the edge answer, is there memory to deploy with, are backups
// and their buckets usable. Each check is a pure evaluator over what was read, plus a thin
// collector that does the reading through a package-level variable tests replace.
//
// doctor stays read-only and asks no third party anything: these checks look up the operator's
// own hostnames, dial loopback addresses of this host, read `systemctl show` and /proc, and talk
// to the S3 endpoint config.yaml names.
//
// Severity: a fail is kept for a service that is crash-looping or stopped on a refused config, a
// running service with nothing listening on the edge's ports, a dashboard hostname whose path
// through the edge fails, and a bucket that is missing or refuses the key. Everything else warns.

// readinessChecks runs them in the order doctor prints them. cfg is the effective config
// (config.yaml with the dashboard settings); nil (config.yaml not loaded): the checks that read the
// config are replaced by one skip line. src (nil: not known) says where each Movable key's value
// comes from, for the fixes that name where to change one.
func readinessChecks(cfg *config.Config, src config.Sources) []result {
	svcLine, svc := checkServiceState()
	out := []result{svcLine}
	if cfg == nil {
		out = append(out, result{"readiness", "skip", "config.yaml was not loaded: the hostname, DNS record, edge port, dashboard, backup and S3 bucket checks were not run", ""})
	} else {
		out = append(out, hostnameResults(cfg, src)...)
		out = append(out, checkDNSRecords(cfg, src)...)
		out = append(out, checkEdgePorts(cfg, svc))
		if x, ok := checkDashboard(cfg, svc); ok {
			out = append(out, x)
		}
	}
	out = append(out, checkMemory(cfg, src))
	if x, ok := fail2banResult(fail2banInstalled()); ok {
		out = append(out, x)
	}
	if cfg != nil {
		out = append(out, backupsResult(cfg, src))
		out = append(out, checkS3Buckets(cfg)...)
	}
	return out
}

// --- the service: running, stopped on a refused config, or crash-looping ---

// serviceLogCommand shows the service's last log lines.
const serviceLogCommand = "sudo journalctl -u mooring -n 50 --no-pager"

// serviceRecheckDelay is the time between the two reads of the unit. The unit restarts a failed
// service after 2 seconds (RestartSec), so a crash loop adds a restart within 3.
const serviceRecheckDelay = 3 * time.Second

// serviceRecheckSleep waits between the two reads. A var so tests don't wait.
var serviceRecheckSleep = time.Sleep

// unitState is what `systemctl show mooring` says about the service.
type unitState struct {
	ok       bool   // systemctl answered
	load     string // LoadState: loaded, not-found, …
	active   string // ActiveState: active, activating, failed, inactive, …
	sub      string // SubState: running, auto-restart, dead, …
	result   string // Result: success, exit-code, oom-kill, …
	exit     string // ExecMainStatus: the main process's last exit status
	restarts int    // NRestarts: automatic restarts since the unit was started; -1 when systemd doesn't report it (before 235)
}

// stopped reports whether the unit says Mooring is not running: its state was read, the unit is
// installed, and it is not active.
// Intentional: a unit that is not installed (LoadState not-found: Mooring runs under another unit
// name, or by hand) says nothing, like a state that could not be read. The probes that skip a
// stopped service still run then.
func (s unitState) stopped() bool {
	return s.ok && s.load != "not-found" && s.active != "active"
}

// readUnitState reads the unit through systemctlShow.
func readUnitState() unitState {
	active, ok := systemctlShow("ActiveState")
	if !ok {
		return unitState{restarts: -1}
	}
	s := unitState{ok: true, active: active, restarts: -1}
	s.load, _ = systemctlShow("LoadState")
	s.sub, _ = systemctlShow("SubState")
	s.result, _ = systemctlShow("Result")
	s.exit, _ = systemctlShow("ExecMainStatus")
	if v, ok := systemctlShow("NRestarts"); ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			s.restarts = n
		}
	}
	return s
}

// unitNeedsSecondRead reports whether one read leaves the service's state open. A service that
// crash-loops is "running" for the moment its process lives, so a running service whose restart
// count isn't zero is read again after serviceRecheckDelay, as is one caught starting or stopping.
// Intentional: a running service that never restarted (NRestarts 0) is not read twice. It is the
// state of every healthy server, and doctor must not wait 3 seconds there; a loop can't be in
// progress with no restart counted. The cost: a healthy service that systemd restarted once since
// it was started (after an out-of-memory kill, say) waits the 3 seconds. A systemd too old to
// report NRestarts gets one read too (there is nothing to compare): a loop is then seen only in
// its auto-restart phase, which is most of each cycle.
func unitNeedsSecondRead(s unitState) bool {
	switch {
	case !s.ok || s.active == "" || s.load == "not-found":
		return false
	case s.sub == "auto-restart" || s.active == "failed" || s.active == "inactive":
		return false
	case s.active == "active" && s.sub == "running":
		return s.restarts > 0
	}
	return true
}

// checkServiceState reads the unit, a second time when the first read can't settle it, and
// returns doctor's line with the state last read.
func checkServiceState() (result, unitState) {
	first := readUnitState()
	if !unitNeedsSecondRead(first) {
		return serviceStateResult(first, nil), first
	}
	serviceRecheckSleep(serviceRecheckDelay)
	second := readUnitState()
	if !second.ok { // systemctl stopped answering between the reads: judge by the first
		return serviceStateResult(first, nil), first
	}
	return serviceStateResult(first, &second), second
}

// serviceStateResult maps the unit's state to doctor's line. second is the read taken
// serviceRecheckDelay after first, nil when there was one read.
func serviceStateResult(first unitState, second *unitState) result {
	const name = "service"
	cur := first
	if second != nil {
		cur = *second
	}
	if !cur.ok || cur.active == "" {
		return result{name, "skip", "could not read the state of mooring.service (no systemd on this host, or systemctl is not available)", ""}
	}
	if cur.load == "not-found" {
		return result{name, "skip", "mooring.service is not installed on this host", ""}
	}
	// Exit 78 is serve's status for a start that restarting can't fix (a refused or unreadable
	// config.yaml, a key that doesn't match the database, setup without a sandbox): the unit
	// doesn't restart on it (RestartPreventExitStatus).
	if cur.active == "failed" && cur.exit == strconv.Itoa(config.ExitInvalid) {
		return result{name, "fail", "stopped: config.yaml was refused (exit 78)",
			checkCommand + " shows what to fix (if it passes, the ERROR line is in: " + serviceLogCommand + "); then sudo systemctl start mooring"}
	}
	looping := first.sub == "auto-restart" || cur.sub == "auto-restart" ||
		(second != nil && first.restarts >= 0 && second.restarts > first.restarts)
	if looping {
		detail := "restarting every 2 seconds: the service exits"
		if cur.exit != "" && cur.exit != "0" {
			detail += " (status " + cur.exit + ")"
		}
		detail += " and systemd starts it again"
		if cur.restarts > 0 {
			detail += ", " + strconv.Itoa(cur.restarts) + " times so far"
		}
		return result{name, "fail", detail,
			serviceLogCommand + " shows the ERROR line. The usual causes: " + config.DefaultPath + " is missing (create it: sudo mooring config init), or a required directory is missing or not writable (see the state dirs line)"}
	}
	switch {
	case cur.active == "failed":
		return result{name, "warn", "stopped after a failure (result " + cur.result + ", exit status " + cur.exit + ")",
			serviceLogCommand + " shows why; then sudo systemctl start mooring"}
	case cur.active == "active" && cur.sub == "running":
		detail := "mooring.service is running"
		if second != nil && cur.restarts > 0 {
			detail += " (automatic restarts since it was started: " + strconv.Itoa(cur.restarts) + ", none in the last 3 seconds)"
		}
		return result{name, "ok", detail, ""}
	case cur.active == "inactive":
		return result{name, "warn", "mooring.service is not running", "sudo systemctl enable --now mooring"}
	}
	return result{name, "warn", "mooring.service is " + cur.active + " (" + cur.sub + ")",
		"run doctor again in a few seconds; if it stays there: sudo systemctl status mooring --no-pager"}
}

// --- hostnames the config asks certificates for ---

// certHostnamesHeader heads the list of certificate hostnames, in `config check` and in doctor.
const certHostnamesHeader = "Certificates are requested for (plus one per app route with its own hostname):"

// certHostnameLines formats the certificate hostnames as an aligned two-column list, one line
// each, indented by two spaces.
func certHostnameLines(names []config.CertName) []string {
	width := 0
	for _, n := range names {
		width = max(width, len(n.Host))
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, fmt.Sprintf("  %-*s  %s", width, n.Host, n.Why))
	}
	return out
}

// repeatedLabelWarning is the warning for a dashboard hostname whose first two labels are the same
// (config.RepeatedLabel).
func repeatedLabelWarning(host string) string {
	return "the dashboard hostname is " + host + ": admin.subdomain repeats the first label of edge.base_domain (if that is not meant, set edge.base_domain to the domain without it)"
}

// repeatedLabelText is repeatedLabelWarning, saying where edge.base_domain is changed when the
// dashboard settings set it (src; nil: not known).
func repeatedLabelText(host string, src config.Sources) string {
	if setInDashboardNote(src, "edge.base_domain") == "" {
		return repeatedLabelWarning(host)
	}
	return "the dashboard hostname is " + host + ": admin.subdomain repeats the first label of edge.base_domain, which is set in the dashboard settings (if that is not meant, set edge.base_domain to the domain without it there: " + settingsSetHow + ")"
}

// hostnameResults lists the hostnames the effective config makes the edge request certificates
// for, and warns about a repeated first label. No line when the config names none (app routes add
// their own, which only the running service knows) or with edge.mode external. src (nil: not known)
// says where each Movable key's value comes from.
func hostnameResults(cfg *config.Config, src config.Sources) []result {
	if cfg.Edge.Mode == config.EdgeExternal {
		return nil
	}
	var out []result
	if names := cfg.CertHostnames(); len(names) > 0 {
		out = append(out, result{"hostnames", "ok", certHostnamesHeader + "\n" + strings.Join(certHostnameLines(names), "\n"), ""})
	}
	if host, ok := cfg.RepeatedLabel(); ok {
		out = append(out, result{"hostnames", "warn", repeatedLabelText(host, src), ""})
	}
	return out
}

// --- DNS: do the configured hostnames reach this server ---

// dnsLookupTimeout bounds one hostname's lookup.
const dnsLookupTimeout = 3 * time.Second

// lookupHostAddrs resolves host's A and AAAA records. A var so tests can stand in for DNS.
var lookupHostAddrs = func(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// interfaceAddrs lists this host's interface addresses. A var so tests can stand in for them.
var interfaceAddrs = net.InterfaceAddrs

// dnsAnswer is what a lookup returned.
type dnsAnswer struct {
	addrs []netip.Addr
	err   error
}

// checkDNSRecords compares the DNS records of the hostnames config.yaml names outright with this
// server's addresses. That is the dashboard hostname only.
// Intentional: nothing is looked up for a base domain. The config serves no name of its own under
// it (the dashboard may never sit on an apex, and the names under it belong to app routes, which
// only the running service knows), and a made-up label would be a lookup of a name the operator
// never configured.
func checkDNSRecords(cfg *config.Config, src config.Sources) []result {
	if cfg.Edge.Mode != config.EdgeManaged || !cfg.AdminExposed() {
		return nil
	}
	host := strings.ToLower(cfg.AdminHostnameResolved())
	local, ok := localAddrs()
	if !ok {
		return []result{{"dns record", "skip", "could not read this server's network interfaces, so DNS records were not compared", ""}}
	}
	addrs, err := lookupHostAddrs(host)
	return []result{dnsRecordResult(host, true, dnsAnswer{addrs, err}, local, edge.CDNRanges(), hasCloudflarePreset(cfg), hostUsesDNS01(cfg, host), src)}
}

// localAddrs is this server's interface addresses a public DNS record can point at: not loopback,
// not link-local. ok=false when the interfaces can't be read.
func localAddrs() ([]netip.Addr, bool) {
	ifaces, err := interfaceAddrs()
	if err != nil {
		return nil, false
	}
	var out []netip.Addr
	for _, a := range ifaces {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
			continue
		}
		out = append(out, addr)
	}
	return out, true
}

// hasCloudflarePreset reports whether edge.trusted_proxies lists the cloudflare preset (entries
// are trimmed, as config validation and the edge read them).
func hasCloudflarePreset(cfg *config.Config) bool {
	for _, e := range cfg.Edge.TrustedProxies {
		if strings.TrimSpace(e) == "cloudflare" {
			return true
		}
	}
	return false
}

// hostUsesDNS01 reports whether host's certificate is a namespace's DNS-01 wildcard: host is one
// label under a base domain that has dns01.
func hostUsesDNS01(cfg *config.Config, host string) bool {
	ns, ok := cfg.NamespaceForHost(host)
	if !ok {
		return false
	}
	bd, ok := cfg.BaseDomainByName(ns)
	return ok && bd.DNS01 != nil
}

// dnsRecordResult maps one hostname's lookup to doctor's line. local is this server's interface
// addresses, cdn the CDN ranges Mooring ships (Cloudflare's); cfPreset: edge.trusted_proxies lists
// cloudflare; dns01: the name's certificate is a DNS-01 wildcard; dashboard: host is the dashboard
// hostname; src (nil: not known): where edge.trusted_proxies comes from.
// Intentional: a name that resolves somewhere else is a warn, never a fail. Behind a cloud
// provider's NAT the public address is on no interface of the server, so doctor can't tell that
// case from a wrong record.
func dnsRecordResult(host string, dashboard bool, ans dnsAnswer, local []netip.Addr, cdn []netip.Prefix, cfPreset, dns01 bool, src config.Sources) result {
	const name = "dns record"
	const resolverFix = "check this server's resolver (/etc/resolv.conf), then run doctor again"
	notFound := result{name, "warn", host + " does not resolve",
		"create a DNS record at your DNS provider: " + host + "  A  <this server's public IPv4 address> (AAAA for IPv6); a new record can take a few minutes to appear"}
	if ans.err != nil {
		var de *net.DNSError
		switch {
		case errors.As(ans.err, &de) && de.IsNotFound:
			return notFound
		case errors.As(ans.err, &de) && de.IsTimeout, errors.Is(ans.err, context.DeadlineExceeded):
			return result{name, "warn", "the lookup of " + host + " timed out", resolverFix}
		case de != nil:
			return result{name, "warn", "the lookup of " + host + " failed (" + de.Err + ")", resolverFix}
		}
		return result{name, "warn", "the lookup of " + host + " failed (" + ans.err.Error() + ")", resolverFix}
	}
	if len(ans.addrs) == 0 {
		return notFound
	}
	isLocal := map[netip.Addr]bool{}
	for _, a := range local {
		isLocal[a.Unmap()] = true
	}
	var all, here, loopback, viaCDN, elsewhere []string
	for _, a := range ans.addrs {
		a = a.Unmap()
		s := a.String()
		all = append(all, s)
		switch {
		case a.IsLoopback():
			loopback = append(loopback, s)
		case isLocal[a]:
			here = append(here, s)
		case inPrefixes(a, cdn):
			viaCDN = append(viaCDN, s)
		default:
			elsewhere = append(elsewhere, s)
		}
	}
	list := strings.Join(all, ", ")
	switch {
	case len(loopback) > 0:
		return result{name, "warn", host + " resolves to " + strings.Join(loopback, ", ") + " on this server, a loopback address (an /etc/hosts entry): doctor can't see its public DNS record",
			"check the public record from another machine: dig +short " + host}
	case len(viaCDN) > 0:
		fix := keyFix(src, "edge.trusted_proxies", "add cloudflare to edge.trusted_proxies") + ": without it apps see the CDN's address as the client address (docs/edge-proxies-and-load-balancing.md, \"Behind a CDN or another proxy\"). "
		if cfPreset {
			fix = "edge.trusted_proxies" + setInDashboardNote(src, "edge.trusted_proxies") + " lists cloudflare, so apps get the client address from CF-Connecting-IP. "
		}
		if dns01 {
			fix += "Its certificate comes from DNS-01, which needs no request to reach this server."
		} else {
			fix += "For its certificate, ACME HTTP-01 must reach this server through the CDN on port 80 (or configure dns01)."
		}
		if dashboard {
			// The edge's dashboard route matches the TCP peer (remote_ip), with or without
			// edge.trusted_proxies: behind a CDN the peer is the CDN.
			fix += " The dashboard's edge route checks the connecting address against ip_allowlist, and behind the CDN that is the CDN's address: set this record to DNS only (not proxied) to reach the dashboard."
		}
		return result{name, "warn", host + " resolves to " + list + ": proxied through a CDN (Cloudflare)", fix}
	case len(elsewhere) == 0:
		return result{name, "ok", host + " resolves to " + list + " (this server)", ""}
	case len(here) > 0:
		other := strings.Join(elsewhere, ", ")
		is, it := "is not an address", "it is this server's public IP"
		if len(elsewhere) > 1 {
			is, it = "are not addresses", "they are this server's public IPs"
		}
		return result{name, "warn", host + " resolves to " + strings.Join(here, ", ") + " (this server) and " + other + ", which " + is + " of this server",
			"clients that get " + other + " don't reach this server: correct or remove that record (often a stale AAAA record); fine if " + it + " behind NAT"}
	case len(elsewhere) == 1:
		return result{name, "warn", host + " resolves to " + list + ", which is not an address of this server; fine if " + list + " is this server's public IP behind NAT",
			"compare it with the public address your provider shows for this server; if they differ, point the DNS record of " + host + " at this server"}
	}
	return result{name, "warn", host + " resolves to " + list + ", which are not addresses of this server; fine if they are this server's public IPs behind NAT",
		"compare them with the public addresses your provider shows for this server; if they differ, point the DNS record of " + host + " at this server"}
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// --- the edge's ports ---

// The ports the managed edge listens on (internal/edge/render.go: the edge server's Listen). A
// test renders a config and compares.
const (
	edgeHTTPPort  = "80"
	edgeHTTPSPort = "443"
)

// loopbackDialTimeout bounds one dial of a loopback port.
const loopbackDialTimeout = 2 * time.Second

// dialLoopback opens and closes a TCP connection to addr on this host. A var so tests can stand in
// for the listeners.
var dialLoopback = func(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, loopbackDialTimeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

// checkEdgePorts dials the edge's two ports on loopback. Nothing is dialed when Mooring runs no
// edge (edge.mode external) or the service is known not to run (unitState.stopped).
func checkEdgePorts(cfg *config.Config, svc unitState) result {
	external := cfg.Edge.Mode != config.EdgeManaged
	if external || svc.stopped() {
		return edgePortsResult(external, svc, false, false)
	}
	httpOK := dialLoopback("127.0.0.1:"+edgeHTTPPort) == nil
	httpsOK := dialLoopback("127.0.0.1:"+edgeHTTPSPort) == nil
	return edgePortsResult(false, svc, httpOK, httpsOK)
}

// edgePortsResult maps the two dials to doctor's line. A fail needs a service known to run: with
// its state unreadable (no systemd) or the unit not installed, nothing listening is a warn.
func edgePortsResult(external bool, svc unitState, httpOK, httpsOK bool) result {
	const name = "edge ports"
	const fix = "the caddy, caddy conflict and net-bind cap lines name the usual causes; the edge's own errors: " + serviceLogCommand
	p80, p443 := "127.0.0.1:"+edgeHTTPPort, "127.0.0.1:"+edgeHTTPSPort
	switch {
	case external:
		return result{name, "skip", "edge.mode is external: Mooring runs no edge on this server", ""}
	case svc.stopped():
		return result{name, "skip", "not checked: mooring.service is not running", ""}
	case httpOK && httpsOK:
		return result{name, "ok", p80 + " and " + p443 + " accept connections (the edge's ports)", ""}
	case httpOK:
		return result{name, "warn", p80 + " accepts connections, " + p443 + " does not", fix}
	case httpsOK:
		return result{name, "warn", p443 + " accepts connections, " + p80 + " does not", fix}
	case !svc.ok:
		return result{name, "warn", "nothing accepts connections on " + p80 + " or " + p443 + " (the state of mooring.service could not be read)", "start Mooring, then run doctor again"}
	case svc.load == "not-found":
		return result{name, "warn", "nothing accepts connections on " + p80 + " or " + p443 + " (mooring.service is not installed on this host)", "start Mooring, then run doctor again"}
	}
	return result{name, "fail", "mooring.service is running, but nothing accepts connections on " + p80 + " or " + p443 + ": the edge is not running", fix}
}

// --- the dashboard through the edge ---

// What the probe found about the certificate the edge served.
const (
	certOK          = ""
	certExpired     = "expired"
	certNotYetValid = "not yet valid"
	certWrongName   = "wrong name"
	certUntrusted   = "untrusted"
)

// edgeProbe is one request for the dashboard hostname's /healthz through the edge.
type edgeProbe struct {
	dialErr error // nothing accepted the TCP connection
	tlsErr  error // the TLS handshake failed

	cert      string // certOK, or what is wrong with the leaf
	issuer    string
	names     string // the leaf's DNS names, for certWrongName
	notBefore time.Time
	notAfter  time.Time

	status  int   // the HTTP status of GET /healthz; 0 when no request was made
	httpErr error // the request failed after the handshake
}

// edgeProbeTimeout bounds the whole probe.
const edgeProbeTimeout = 5 * time.Second

// probeDashboardEdge is probeEdge against the edge's HTTPS port on loopback, with the system's root
// certificates. A var so tests can stand in for the edge.
var probeDashboardEdge = func(host string) edgeProbe {
	return probeEdge("127.0.0.1:"+edgeHTTPSPort, host, nil, time.Now())
}

// probeEdge opens a TLS connection to addr with host as the server name, judges the certificate
// that comes back (validity at now, the name, the chain against roots; nil roots: the system's)
// and, unless the certificate is expired, not yet valid or for another name, sends GET /healthz
// with host as the Host header.
func probeEdge(addr, host string, roots *x509.CertPool, now time.Time) edgeProbe {
	var p edgeProbe
	deadline := time.Now().Add(edgeProbeTimeout)
	raw, err := (&net.Dialer{Deadline: deadline}).Dial("tcp", addr)
	if err != nil {
		p.dialErr = err
		return p
	}
	defer raw.Close()
	_ = raw.SetDeadline(deadline)
	// Intentional: InsecureSkipVerify, with the verification done right below instead of inside the
	// handshake. The handshake's own verification gives one error for every kind of bad certificate
	// and ends the connection; doctor has to tell an expired or wrong-name leaf (a fail) from one
	// of a staging or private CA (a warn, with the request still made), and name the issuer. No
	// certificate is accepted unjudged: judgeLeaf checks the dates, the name and the chain.
	conn := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}) // #nosec G402 -- verified by judgeLeaf, see above
	if err := conn.Handshake(); err != nil {
		p.tlsErr = err
		return p
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		p.tlsErr = errors.New("the server sent no certificate")
		return p
	}
	judgeLeaf(&p, certs, host, roots, now)
	if p.cert != certOK && p.cert != certUntrusted {
		return p
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+host+"/healthz", nil)
	if err != nil {
		p.httpErr = err
		return p
	}
	req.Header.Set("User-Agent", "mooring-doctor")
	req.Close = true
	if err := req.Write(conn); err != nil {
		p.httpErr = err
		return p
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		p.httpErr = err
		return p
	}
	_ = resp.Body.Close()
	p.status = resp.StatusCode
	return p
}

// judgeLeaf fills p's certificate fields from the chain the server sent: the leaf's dates at now,
// then its name against host, then the chain against roots.
func judgeLeaf(p *edgeProbe, certs []*x509.Certificate, host string, roots *x509.CertPool, now time.Time) {
	leaf := certs[0]
	p.issuer = issuerName(leaf)
	p.notBefore, p.notAfter = leaf.NotBefore, leaf.NotAfter
	switch {
	case now.After(leaf.NotAfter):
		p.cert = certExpired
		return
	case now.Before(leaf.NotBefore):
		p.cert = certNotYetValid
		return
	}
	if err := leaf.VerifyHostname(host); err != nil {
		p.cert, p.names = certWrongName, strings.Join(leaf.DNSNames, ", ")
		return
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host, CurrentTime: now}); err != nil {
		p.cert = certUntrusted
	}
}

// issuerName names a certificate's issuer for the report: its common name, else its organization,
// else the whole distinguished name.
func issuerName(c *x509.Certificate) string {
	switch {
	case c.Issuer.CommonName != "":
		return c.Issuer.CommonName
	case len(c.Issuer.Organization) > 0:
		return c.Issuer.Organization[0]
	}
	return c.Issuer.String()
}

// probeDashboardListener asks the dashboard's edge listener (admin.edge_listen, loopback) for
// /healthz directly; nil when it answers 200. A var so tests can stand in for the listener.
var probeDashboardListener = func(listen string) error {
	c := &http.Client{Timeout: loopbackDialTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get("http://" + listen + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d for /healthz", resp.StatusCode)
	}
	return nil
}

// checkDashboard requests the dashboard hostname's /healthz through the edge on loopback, and the
// dashboard's edge listener directly. ok=false (no line) when the dashboard has no hostname or
// Mooring runs no edge. Nothing is probed when the service is known not to run (unitState.stopped, as checkEdgePorts):
// whatever answers on the edge's port then is not the edge, and its certificate says nothing about
// Mooring.
func checkDashboard(cfg *config.Config, svc unitState) (result, bool) {
	if cfg.Edge.Mode != config.EdgeManaged || !cfg.AdminExposed() {
		return result{}, false
	}
	if svc.stopped() {
		return result{"dashboard", "skip", "not checked: mooring.service is not running", ""}, true
	}
	host := strings.ToLower(cfg.AdminHostnameResolved())
	p := probeDashboardEdge(host)
	var direct error
	if p.dialErr == nil {
		direct = probeDashboardListener(cfg.AdminEdgeListen())
	}
	return dashboardResult(host, cfg.AdminEdgeListen(), p, loopbackAllowed(cfg), direct), true
}

// loopbackAllowed reports whether ip_allowlist admits 127.0.0.1, the address doctor's request
// reaches the edge from.
func loopbackAllowed(cfg *config.Config) bool {
	return inPrefixes(netip.MustParseAddr("127.0.0.1"), cfg.Allowlist())
}

// dashboardResult maps the probe to doctor's line. The dashboard answers /healthz to anyone, but
// the edge's dashboard route admits only peers in ip_allowlist and everyone else gets the edge's
// 404. So with loopback outside ip_allowlist (loopbackAllowed false) a 404 is the expected answer,
// and what it proves is limited: the line says so. direct is the dashboard's edge listener asked
// directly (nil: it answers), which tells a listener that is down from an edge that is.
func dashboardResult(host, listen string, p edgeProbe, loopbackAllowed bool, direct error) result {
	const name = "dashboard"
	const restartFix = "sudo systemctl restart mooring (admin.* is read at start; a changed ip_allowlist is applied by a reload or a restart); if it stays that way: " + serviceLogCommand
	certFix := "usually the edge has no certificate for " + host + " yet: check the dns record line and the edge's certificate errors (sudo journalctl -u mooring --since \"10 min ago\" | grep -i obtain)"
	served := "the certificate the edge serves for " + host
	switch {
	case p.dialErr != nil:
		return result{name, "skip", "not checked: nothing accepts connections on 127.0.0.1:" + edgeHTTPSPort + " (see the edge ports line)", ""}
	case p.tlsErr != nil:
		return result{name, "fail", "the TLS handshake for " + host + " failed at the edge (" + p.tlsErr.Error() + ")", certFix}
	}
	switch p.cert {
	case certExpired:
		return result{name, "fail", served + " expired on " + p.notAfter.UTC().Format(time.DateOnly) + " (issuer " + p.issuer + ")",
			"renewal is failing: sudo journalctl -u mooring --since \"1 hour ago\" | grep -i -e renew -e obtain"}
	case certNotYetValid:
		return result{name, "fail", served + " is not valid before " + p.notBefore.UTC().Format(time.DateOnly) + " (issuer " + p.issuer + ")", "check this server's clock: timedatectl"}
	case certWrongName:
		return result{name, "fail", served + " is for other names (" + p.names + "; issuer " + p.issuer + ")", certFix}
	}
	untrusted := p.cert == certUntrusted
	untrustedDetail := served + " is not trusted by this server's root certificates (issuer " + p.issuer + ")"
	const untrustedFix = "expected with a staging or private CA (edge.acme_ca, edge.cas); browsers show a warning unless they trust that CA"
	until := p.notAfter.UTC().Format(time.DateOnly)
	// good is an answer that is right: ok, or a warn naming the issuer when the chain isn't trusted.
	good := func(trusted, rest string) result {
		if untrusted {
			return result{name, "warn", untrustedDetail + "; " + rest, untrustedFix}
		}
		return result{name, "ok", trusted, ""}
	}
	// bad is an answer that is wrong; an untrusted chain is added to what it says.
	bad := func(state, detail, fix string) result {
		if untrusted {
			detail += "; also: " + untrustedDetail
		}
		return result{name, state, detail, fix}
	}
	answers := "https://" + host + "/healthz answers through the edge"
	expected404 := "the edge answered 404 to this server, which is outside ip_allowlist, as expected (not proven: that an allowed address reaches the dashboard)"
	switch {
	case p.httpErr != nil:
		return bad("fail", "the edge accepted the TLS connection for "+host+" but did not answer GET /healthz ("+p.httpErr.Error()+")", serviceLogCommand)
	case p.status == http.StatusOK && loopbackAllowed:
		return good(answers+" (certificate from "+p.issuer+", valid until "+until+")", answers)
	case p.status == http.StatusOK:
		// The edge let through a peer this file's ip_allowlist doesn't admit: the running service was
		// started (or last reloaded) with another list.
		return bad("warn", "https://"+host+"/healthz answered 200 to this server, and 127.0.0.1 is not in this file's ip_allowlist: the running service uses another list",
			"apply the file: sudo systemctl reload mooring")
	case p.status == http.StatusNotFound && !loopbackAllowed && direct == nil:
		listener := "the dashboard listener answers on " + listen
		return good(host+": the certificate is valid (from "+p.issuer+", until "+until+") and "+listener+"; "+expected404, listener+"; "+expected404)
	case p.status == http.StatusNotFound && !loopbackAllowed:
		return bad("fail", "the dashboard listener "+listen+" is not answering ("+direct.Error()+"); the edge answered 404 to this server, which is outside ip_allowlist", restartFix)
	case p.status == http.StatusNotFound:
		detail := "the edge has no dashboard route for " + host + ": it answered 404 to this server, which ip_allowlist admits"
		if direct != nil {
			detail += "; the dashboard listener " + listen + " is not answering either"
		}
		return bad("fail", detail, restartFix)
	case p.status == http.StatusBadGateway || p.status == http.StatusServiceUnavailable || p.status == http.StatusGatewayTimeout:
		why := " (which answers directly)"
		if direct != nil {
			why = " (not answering: " + direct.Error() + ")"
		}
		return bad("fail", "the edge answered "+strconv.Itoa(p.status)+" for "+host+": it can't reach the dashboard listener "+listen+why, restartFix)
	}
	return bad("fail", "the edge answered HTTP "+strconv.Itoa(p.status)+" for GET https://"+host+"/healthz (expected 200)", serviceLogCommand)
}

// --- memory ---

// defaultWritePlaneGate is the write plane's default gate, 900 MiB of RAM + swap
// (internal/dockerexec; docker.write_plane_min_mb overrides it). A test checks it against
// dockerexec.WritePlaneGate.
const defaultWritePlaneGate = uint64(900) << 20

// smallHostMemory is the RAM + swap under which image builds are likely to run out of memory.
const smallHostMemory = uint64(2) << 30

// swapFix adds a 2 GiB swap file. doctor prints it and never runs it.
const swapFix = "add swap: sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile && echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab"

// readHostMemory reads this host's RAM and swap in bytes, as serve does for the write-plane gate.
// ok=false when they can't be read (not Linux). A var so tests can stand in for the host.
var readHostMemory = func() (ram, swap uint64, ok bool) {
	s, err := hostmon.New("/").Sample()
	if err != nil {
		return 0, 0, false
	}
	return s.MemTotal, s.SwapTotal, true
}

// checkMemory compares the host's RAM and swap with the write plane's gate. cfg nil: the default
// gate, and builds taken as not serial.
func checkMemory(cfg *config.Config, src config.Sources) result {
	ram, swap, ok := readHostMemory()
	var floor uint64
	serial := false
	if cfg != nil {
		floor = cfg.Docker.WritePlaneFloorBytes()
		serial = cfg.Server.BuildsOneAtATime(runtime.NumCPU())
	}
	return memoryResult(ram, swap, floor, ok, serial, src)
}

// memoryResult maps RAM and swap (bytes) to doctor's line. floor is docker.write_plane_min_mb in
// bytes, 0 for the default; known: the memory was read; serial: deploys already build one image at
// a time; src (nil: not known): where the two keys' values come from. Below the gate the write
// plane is off (dockerexec.WritePlaneGate decides, as in serve); under 2 GiB of RAM + swap the line
// recommends what is still missing of swap and serial builds.
func memoryResult(ram, swap, floor uint64, known, serial bool, src config.Sources) result {
	const name = "memory"
	if !known || ram == 0 {
		return result{name, "skip", "could not read this server's memory", ""}
	}
	have := strconv.FormatUint(ram>>20, 10) + " MiB of RAM and " + strconv.FormatUint(swap>>20, 10) + " MiB of swap"
	if armed, _ := dockerexec.WritePlaneGate(ram, swap, floor); !armed {
		gate := floor
		if gate == 0 {
			gate = defaultWritePlaneGate
		}
		return result{name, "warn", "deploys and builds are disabled below " + strconv.FormatUint(gate>>20, 10) + " MiB of RAM+swap: this server has " + have,
			swapFix + "; then " + restartCommand + "; or, at your own risk, lower docker.write_plane_min_mb in " + keyWhere(src, "docker.write_plane_min_mb")}
	}
	if ram+swap < smallHostMemory {
		var fix []string
		if swap == 0 {
			fix = append(fix, swapFix)
		}
		if !serial {
			fix = append(fix, keyFix(src, "server.build_concurrency", "set server.build_concurrency: serial (one image is built at a time)"))
		}
		if len(fix) > 0 {
			return result{name, "warn", have + ": image builds can run out of memory on this server", strings.Join(fix, "; ")}
		}
	}
	return result{name, "ok", have, ""}
}

// --- Fail2Ban ---

// fail2banInstalled reports whether Fail2Ban is on this host: its client on PATH, or its unit. A
// var so tests can stand in for the host.
var fail2banInstalled = func() bool {
	return have("fail2ban-client") || unitExists("fail2ban.service")
}

// fail2banResult is the warning for a host that runs Fail2Ban next to Mooring; ok=false (no line)
// without it. Mooring installs and configures nothing in Fail2Ban (owner decision): the line says
// what to keep it to. Reading Fail2Ban's log for security logs is a separate line (fail2ban log).
func fail2banResult(installed bool) (result, bool) {
	if !installed {
		return result{}, false
	}
	return result{"fail2ban", "warn", "Fail2Ban is installed: it can ban addresses that Mooring's own response would handle",
		"keep its jails to SSH and the other ports this host opens itself, and leave ports 80 and 443 to Mooring (docs/security-responses.md); Mooring installs and configures nothing in Fail2Ban"}, true
}

// --- backups ---

// s3Where writes an S3 block as endpoint/bucket/prefix, without a scheme. Never a credential.
func s3Where(sc *config.BackupS3) string {
	endpoint := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(sc.Endpoint, "https://"), "http://"), "/")
	return endpoint + "/" + sc.Bucket + "/" + sc.Prefix
}

// backupsResult reports whether app data is backed up and whether a copy leaves the server.
// backups.enabled turns on the scheduled app-data backups; backups.s3, when complete, also gets the
// daily Mooring-state backup, with backups on or off. The security-log archive is its own line. src
// (nil: not known) says where backups.enabled comes from (backups.s3 is config.yaml's only).
func backupsResult(cfg *config.Config, src config.Sources) result {
	const name = "backups"
	const docs = " (docs/backup-and-recovery.md)"
	const restart = "in " + config.DefaultPath + ", then " + restartCommand + docs
	enable := keyFix(src, "backups.enabled", "set backups.enabled: true") + docs
	// enableAndS3 sets both; one sentence when both go in config.yaml.
	enableAndS3 := "add an S3 bucket as backups.s3 in " + config.DefaultPath + " and " + enable
	if keyWhere(src, "backups.enabled") == config.DefaultPath {
		enableAndS3 = "set backups.enabled: true and backups.s3 " + restart
	}
	sc := cfg.Backups.S3
	complete := sc != nil && len(sc.Problems("backups.s3")) == 0
	switch {
	case cfg.BackupsOn() && complete:
		return result{name, "ok", "app data volumes are backed up (schedule: " + daysText(cfg.BackupSchedule()) + ", " + strconv.Itoa(cfg.BackupRetention()) + " kept) and uploaded to " + s3Where(sc), ""}
	case cfg.BackupsOn():
		return result{name, "warn", "backups are kept only on this server: backups.s3 isn't set", "add an S3 bucket as backups.s3 " + restart}
	case complete:
		return result{name, "warn", "backups.enabled is false" + setInDashboardNote(src, "backups.enabled") + ": app data volumes are not backed up (Mooring's own state is uploaded to " + s3Where(sc) + " once a day)",
			enable}
	case sc != nil:
		return result{name, "warn", "backups are off and backups.s3 is incomplete: app data volumes and Mooring's own state are not backed up", enableAndS3}
	}
	return result{name, "warn", "backups are off: app data volumes and Mooring's own state are not backed up", enableAndS3}
}

// --- S3 buckets ---

// doctorS3CheckTimeout bounds one bucket's check (a list, a zero-byte write and its delete).
const doctorS3CheckTimeout = 15 * time.Second

// checkS3Bucket builds the client for an S3 block as the service does (s3ClientFor) and checks the
// bucket under prefix: listable, writable, readable, deletable. buildErr: the block can't be used at all;
// err: s3's own check error. A var so tests can stand in for the bucket.
var checkS3Bucket = func(sc *config.BackupS3, prefix string) (target s3.Target, buildErr, err error) {
	client, buildErr := s3ClientFor(sc)
	if buildErr != nil {
		return s3.Target{}, buildErr, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), doctorS3CheckTimeout)
	defer cancel()
	return client.Target(), nil, client.Check(ctx, prefix, true)
}

// checkS3Buckets checks each bucket the service uploads to, under the block's own prefix: every
// key the service writes starts with it (app backups <prefix><id>.mbk, the Mooring-state backups
// <prefix>mooring-state/, the security-log archive <prefix>v1/), and it is the prefix the
// service's own start-up check uses, so both write the same test object
// (<prefix>mooring-check/write-test). An incomplete backups.s3 is not checked (the config line
// reports it), nor is the archive when security logs are off.
func checkS3Buckets(cfg *config.Config) []result {
	type block struct {
		name, key, prefix string
		sc                *config.BackupS3
		readWarns         bool // a test object that can't be read back is a warning, not a failure
	}
	var blocks []block
	if sc := cfg.Backups.S3; sc != nil && len(sc.Problems("backups.s3")) == 0 {
		blocks = append(blocks, block{"backups bucket", "backups.s3", sc.Prefix, sc, true})
	}
	if sc := cfg.SecurityLogs.Archive.S3; sc != nil && cfg.SecurityLogs.On() {
		blocks = append(blocks, block{"archive bucket", "security_logs.archive.s3", sc.Prefix, sc, false})
	}
	var out []result
	for _, b := range blocks {
		target, buildErr, err := checkS3Bucket(b.sc, b.prefix)
		if buildErr != nil {
			// s3.New's errors are fixed sentences about the block's shape; they quote nothing from it.
			out = append(out, result{b.name, "warn", b.key + " can't be used: " + strings.TrimPrefix(buildErr.Error(), "s3: "),
				"correct " + b.key + " in " + config.DefaultPath + ", then sudo systemctl restart mooring"})
			continue
		}
		sentence, hint := explainCheck(err, target)
		out = append(out, s3BucketResult(b.name, target, err, sentence, hint, b.readWarns))
	}
	return out
}

// s3BucketResult maps a bucket check to doctor's line. sentence and hint are s3.Explain's for err:
// the line shows them and nothing else about the error, so no credential, header or response body
// can reach the report. A provider's refusal (an *s3.Error in the chain) is a fail, except of the
// delete, and of the list when the write test worked after it (CheckError.Wrote): the bucket takes
// uploads, only pruning (and listing for a restore) fails. readWarns (the backups bucket) makes a test
// object that can't be read back a warn too: uploads work, a restore from S3 would not. The
// security-log archive reads every segment back, so there a refused read is a fail. Anything else
// never got an answer from the provider (DNS, connect, TLS, timeout): a warn, because the service's
// network view can differ from this shell's.
func s3BucketResult(name string, t s3.Target, err error, sentence, hint string, readWarns bool) result {
	if err == nil {
		return result{name, "ok", "bucket " + t.Bucket + " at " + t.Endpoint + " is reachable and writable", ""}
	}
	if sentence == "" {
		sentence = "the S3 check failed"
	}
	var ce *s3.CheckError
	if errors.As(err, &ce) && (ce.Stage == "delete" || (ce.Stage == "read" && readWarns) || (ce.Stage == "list" && ce.Wrote)) {
		return result{name, "warn", sentence, hint}
	}
	if !errors.As(err, new(*s3.Error)) {
		const note = "doctor's view of the network can differ from the service's (this shell's proxy settings, the unit's sandbox): if it persists, look for the service's own S3 errors in sudo journalctl -u mooring"
		if hint != "" {
			return result{name, "warn", sentence, hint + "; " + note}
		}
		return result{name, "warn", sentence, note}
	}
	return result{name, "fail", sentence, hint}
}
