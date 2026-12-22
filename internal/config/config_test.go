package config

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// validBase builds a minimal YAML config with a real key + password hash, then
// lets each test mutate one field to assert the fail-closed boot check fires.
func validYAML(t *testing.T, overrides string) string {
	t.Helper()
	hash, err := validHash()
	if err != nil {
		t.Fatal(err)
	}
	// 32-byte key, base64
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // 32 zero bytes
	base := `
bind_addr: "127.0.0.1:9000"
encryption_key: "` + key + `"
ip_allowlist:
  - "203.0.113.10/32"
auth:
  username: "operator"
  password_hash: "` + hash + `"
edge:
  mode: "managed"
  acme_email: "ops@example.com"
  acme_ca: "https://acme.example/directory"
`
	return base + overrides
}

// validHash is one argon2 hash of a test password, computed once (hashing takes ~100ms).
var validHash = sync.OnceValues(func() (string, error) {
	return crypto.HashPassword([]byte("a-strong-password"), crypto.DefaultArgon2Params)
})

func mustReject(t *testing.T, yaml, wantSubstr string) {
	t.Helper()
	_, err := Parse([]byte(yaml))
	if err == nil {
		t.Fatalf("expected rejection containing %q, but config was accepted", wantSubstr)
	}
	if got := refusalText(err); !strings.Contains(got, wantSubstr) {
		t.Fatalf("error %q does not mention %q", got, wantSubstr)
	}
}

// refusalText is everything a refusal says: its one-line form, every problem's message, and the
// errors it wraps (the pre-diagnostics "config: parse: …" / "config: refusing to boot: …" text).
func refusalText(err error) string {
	var parts []string
	for e := err; e != nil; e = errors.Unwrap(e) {
		parts = append(parts, e.Error())
	}
	var d *yamldiag.Diagnostics
	if errors.As(err, &d) {
		for _, p := range d.Problems {
			parts = append(parts, p.Msg)
		}
	}
	return strings.Join(parts, "\n")
}

func TestEdgeCAsValidatedAndParsed(t *testing.T) {
	// A valid private CA parses + is queryable by name.
	cfg, err := Parse([]byte(validYAML(t, "  cas:\n    - name: internal\n      directory_url: \"https://ca.lan/acme/acme/directory\"\n      email: \"pki@lan\"\n")))
	if err != nil {
		t.Fatalf("valid edge.cas rejected: %v", err)
	}
	ca, ok := cfg.EdgeCAByName("internal")
	if !ok || ca.DirectoryURL != "https://ca.lan/acme/acme/directory" || ca.Email != "pki@lan" {
		t.Errorf("EdgeCAByName wrong: %+v ok=%v", ca, ok)
	}
	if cfg.HasEdgeCA("nope") {
		t.Error("HasEdgeCA should be false for an undefined CA")
	}
	// Bad name, non-https URL, and duplicate names are rejected.
	mustReject(t, validYAML(t, "  cas:\n    - name: \"Bad Name\"\n      directory_url: \"https://x/d\"\n"), "name")
	mustReject(t, validYAML(t, "  cas:\n    - name: internal\n      directory_url: \"http://insecure/d\"\n"), "directory_url")
	mustReject(t, validYAML(t, "  cas:\n    - name: a\n      directory_url: \"https://x/d\"\n    - name: a\n      directory_url: \"https://y/d\"\n"), "duplicate")
	mustReject(t, validYAML(t, "  cas:\n    - name: internal\n      directory_url: \"https://x/d\"\n      trusted_root: \"/no/such/file.pem\"\n"), "trusted_root")
}

func TestEdgeBaseDomainsValidatedAndResolved(t *testing.T) {
	ov := "  base_domain: \"prod.example.com\"\n" +
		"  base_domains:\n" +
		"    - name: staging\n      domain: \"staging.example.com\"\n" +
		"    - name: edge\n      domain: \"edge.example.com\"\n      dns01:\n        provider: cloudflare\n        api_token: \"tok\"\n"
	cfg, err := Parse([]byte(validYAML(t, ov)))
	if err != nil {
		t.Fatalf("valid edge.base_domains rejected: %v", err)
	}
	// The empty name is the DEFAULT namespace — the scalar edge.base_domain.
	if bd, ok := cfg.BaseDomainByName(""); !ok || bd.Domain != "prod.example.com" {
		t.Errorf("default namespace resolve = %+v ok=%v, want prod.example.com", bd, ok)
	}
	if bd, ok := cfg.BaseDomainByName("staging"); !ok || bd.Domain != "staging.example.com" {
		t.Errorf("staging resolve = %+v ok=%v", bd, ok)
	}
	// A named namespace carries its own dns01.
	if bd, ok := cfg.BaseDomainByName("edge"); !ok || bd.DNS01 == nil || bd.DNS01.Provider != "cloudflare" {
		t.Errorf("edge namespace dns01 not carried: %+v ok=%v", bd, ok)
	}
	if !cfg.HasBaseDomain("staging") || cfg.HasBaseDomain("ghost") {
		t.Error("HasBaseDomain wrong")
	}
	// With no base_domain scalar set, the default namespace does not resolve.
	bare, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bare.BaseDomainByName(""); ok {
		t.Error("default namespace must be unresolved when edge.base_domain is empty")
	}

	// Rejections: bad name, invalid domain, duplicate name, duplicate/nested domain, nesting the
	// default scalar, and dns01 missing its token.
	mustReject(t, validYAML(t, "  base_domains:\n    - name: \"Bad Name\"\n      domain: \"x.example.com\"\n"), "name")
	mustReject(t, validYAML(t, "  base_domains:\n    - name: ok\n      domain: \"not a domain\"\n"), "domain")
	mustReject(t, validYAML(t, "  base_domains:\n    - name: a\n      domain: \"a.example.com\"\n    - name: a\n      domain: \"b.example.com\"\n"), "duplicate name")
	mustReject(t, validYAML(t, "  base_domains:\n    - name: a\n      domain: \"dup.example.com\"\n    - name: b\n      domain: \"dup.example.com\"\n"), "duplicates")
	mustReject(t, validYAML(t, "  base_domains:\n    - name: a\n      domain: \"example.com\"\n    - name: b\n      domain: \"sub.example.com\"\n"), "nests")
	mustReject(t, validYAML(t, "  base_domain: \"example.com\"\n  base_domains:\n    - name: b\n      domain: \"sub.example.com\"\n"), "nests")
	mustReject(t, validYAML(t, "  base_domains:\n    - name: a\n      domain: \"a.example.com\"\n      dns01:\n        provider: cloudflare\n"), "api_token")

	// catch_all (operator consent for a `subdomain: "*"` route) requires dns01 on that namespace —
	// the catch-all is served by the namespace's wildcard certificate.
	mustReject(t, validYAML(t, "  base_domains:\n    - name: a\n      domain: \"a.example.com\"\n      catch_all: true\n"), "catch_all requires dns01")
	// (v0.37.0: without edge.dns01 in config.yaml, the dashboard settings may set it — the effective config refuses.)
	mustRefuseEffective(t, validYAML(t, "  base_domain: \"example.com\"\n  catch_all: true\n"), "", "edge.catch_all requires edge.dns01")
	// dns01 + catch_all is valid and the consent flag is carried on resolve.
	okCA, err := Parse([]byte(validYAML(t, "  base_domains:\n    - name: shop\n      domain: \"shop.example.com\"\n      dns01:\n        provider: cloudflare\n        api_token: \"tok\"\n      catch_all: true\n")))
	if err != nil {
		t.Fatalf("dns01 + catch_all should be valid: %v", err)
	}
	if bd, ok := okCA.BaseDomainByName("shop"); !ok || !bd.CatchAll {
		t.Errorf("catch_all not carried on resolve: %+v ok=%v", bd, ok)
	}
}

// Hardening from the Phase-1 adversarial review.
func TestEdgeBaseDomainsHardening(t *testing.T) {
	// (1) An uppercase apex is rejected at validation — consistent with the scalar base_domain,
	// instead of being silently lowercased.
	mustReject(t, validYAML(t, "  base_domains:\n    - name: a\n      domain: \"Staging.Example.com\"\n"), "lowercase FQDN")

	// (2) BaseDomainByName normalizes (trim + lowercase) whatever is stored, so every expansion
	// site produces a well-formed, case-consistent apex.
	c := &Config{Edge: EdgeConfig{BaseDomains: []EdgeBaseDomain{{Name: "s", Domain: "  Staging.Example.COM  "}}}}
	if bd, ok := c.BaseDomainByName("s"); !ok || bd.Domain != "staging.example.com" {
		t.Errorf("BaseDomainByName should normalize the apex, got %q ok=%v", bd.Domain, ok)
	}

	// (3) Admin must not sit on a NAMED namespace apex (apex-HSTS hazard), not just the scalar.
	mustReject(t, validYAML(t, "  base_domains:\n    - name: staging\n      domain: \"staging.example.com\"\nadmin:\n  hostname: \"staging.example.com\"\n"), "apex")
}

// NamespaceForHost maps an expanded (literal) hostname back to the namespace it belongs to —
// used by preview pinning to recover a base app's namespace from its stored hostnames.
func TestNamespaceForHost(t *testing.T) {
	c := &Config{Edge: EdgeConfig{
		BaseDomain:  "prod.example.com",
		BaseDomains: []EdgeBaseDomain{{Name: "staging", Domain: "staging.example.com"}},
	}}
	cases := []struct {
		host, name string
		ok         bool
	}{
		{"api.prod.example.com", "", true},           // default namespace
		{"api.staging.example.com", "staging", true}, // named namespace
		{"prod.example.com", "", false},              // an apex is NOT one-label-under itself
		{"a.b.staging.example.com", "", false},       // two labels below → not covered
		{"api.other.com", "", false},                 // off every namespace
	}
	for _, tc := range cases {
		if name, ok := c.NamespaceForHost(tc.host); ok != tc.ok || name != tc.name {
			t.Errorf("NamespaceForHost(%q) = (%q,%v), want (%q,%v)", tc.host, name, ok, tc.name, tc.ok)
		}
	}
}

func TestServerTabConfigValidated(t *testing.T) {
	// A valid server block parses.
	cfg, err := Parse([]byte(validYAML(t, "server:\n  deb_cache_dir: \"/root/dl\"\n  file_roots:\n    - name: logs\n      path: \"/var/log/app\"\n")))
	if err != nil {
		t.Fatalf("valid server config rejected: %v", err)
	}
	if cfg.Server.DebCacheDir != "/root/dl" || len(cfg.Server.FileRoots) != 1 || cfg.Server.FileRoots[0].Name != "logs" {
		t.Errorf("server config not parsed: %+v", cfg.Server)
	}
	// Bad root name, relative paths, and duplicate names are rejected.
	mustReject(t, validYAML(t, "server:\n  file_roots:\n    - name: \"Bad Name\"\n      path: \"/x\"\n"), "file_roots")
	mustReject(t, validYAML(t, "server:\n  file_roots:\n    - name: logs\n      path: \"relative/dir\"\n"), "absolute")
	mustReject(t, validYAML(t, "server:\n  file_roots:\n    - name: a\n      path: \"/x\"\n    - name: a\n      path: \"/y\"\n"), "duplicate")
	mustReject(t, validYAML(t, "server:\n  deb_cache_dir: \"relative\"\n"), "absolute")
}

func TestServerChecksDefaultOn(t *testing.T) {
	// Unset → both checks default ON.
	cfg, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.VersionCheckOn() || !cfg.Server.ImageScanOn() {
		t.Error("version check + image scan must default ON when unset")
	}
	// Explicit false → OFF.
	off, err := Parse([]byte(validYAML(t, "server:\n  version_check_enabled: false\n  image_scan_enabled: false\n")))
	if err != nil {
		t.Fatal(err)
	}
	if off.Server.VersionCheckOn() || off.Server.ImageScanOn() {
		t.Error("explicit false must disable both checks")
	}
	// Explicit true → ON.
	on, err := Parse([]byte(validYAML(t, "server:\n  version_check_enabled: true\n")))
	if err != nil {
		t.Fatal(err)
	}
	if !on.Server.VersionCheckOn() {
		t.Error("explicit true must enable")
	}
}

func TestHostScanDefaultOn(t *testing.T) {
	cfg, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.HostScanOn() {
		t.Error("the host scan must default ON when unset")
	}
	off, err := Parse([]byte(validYAML(t, "server:\n  host_scan_enabled: false\n")))
	if err != nil {
		t.Fatal(err)
	}
	if off.Server.HostScanOn() {
		t.Error("host_scan_enabled: false must disable it")
	}
	if !off.Server.ImageScanOn() {
		t.Error("turning off the host scan must not turn off the app image scan")
	}
	on, err := Parse([]byte(validYAML(t, "server:\n  host_scan_enabled: true\n  image_scan_enabled: false\n")))
	if err != nil {
		t.Fatal(err)
	}
	if !on.Server.HostScanOn() || on.Server.ImageScanOn() {
		t.Error("the two scans are independent")
	}
}

func TestValidConfigLoads(t *testing.T) {
	cfg, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.Edge.Mode != EdgeManaged {
		t.Errorf("default edge mode not managed")
	}
	if len(cfg.Allowlist()) != 1 {
		t.Errorf("allowlist not parsed")
	}
	if cfg.Cookie.Prefix != "__Host-" {
		t.Errorf("default cookie prefix not __Host-")
	}
	// Turnkey default (key omitted): connected-repo auto-fetch is ON (2 min) so
	// connecting a repo in the dashboard "just works" with no webhook.
	if cfg.Git.PollIntervalD() != 2*time.Minute {
		t.Errorf("git poll interval default = %v, want 2m", cfg.Git.PollIntervalD())
	}
}

// An EXPLICIT poll_interval: 0 disables polling (must not collapse into the default).
func TestGitPollZeroDisables(t *testing.T) {
	cfg, err := Parse([]byte(validYAML(t, "git:\n  poll_interval: \"0s\"\n")))
	if err != nil {
		t.Fatalf("config with git poll 0 rejected: %v", err)
	}
	if cfg.Git.PollIntervalD() != 0 {
		t.Errorf("explicit poll_interval 0 must disable polling, got %v", cfg.Git.PollIntervalD())
	}
}

func TestGitPollNegativeDisablesIsPreserved(t *testing.T) {
	cfg, err := Parse([]byte(validYAML(t, "git:\n  poll_interval: \"-1s\"\n")))
	if err != nil {
		t.Fatalf("config with negative git poll rejected: %v", err)
	}
	if cfg.Git.PollIntervalD() >= 0 {
		t.Errorf("a negative git poll_interval must be preserved (disables polling), got %v", cfg.Git.PollIntervalD())
	}
}

func TestEmptyAllowlistRefused(t *testing.T) {
	y := `
bind_addr: "127.0.0.1:9000"
encryption_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ip_allowlist: []
auth:
  username: "operator"
  password_hash: "$argon2id$v=19$m=8192,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA"
edge:
  mode: "managed"
  acme_email: "ops@example.com"
  acme_ca: "https://acme.example/directory"
`
	mustReject(t, y, "ip_allowlist: empty")
}

func TestNonLoopbackBindRefused(t *testing.T) {
	mustReject(t, validYAML(t, `
`)+"\nbind_addr: \"0.0.0.0:9000\"\n", "bind_addr")
}

// The ACME contact is required in the effective config; config.yaml may leave it to the dashboard
// settings (v0.37.0), so the file phase accepts its absence.
func TestManagedRequiresACMEEmail(t *testing.T) {
	y := `
bind_addr: "127.0.0.1:9000"
encryption_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ip_allowlist:
  - "203.0.113.10/32"
auth:
  username: "operator"
  password_hash: "` + mustHash(t) + `"
edge:
  mode: "managed"
  acme_ca: "https://acme.example/directory"
`
	if _, err := Parse([]byte(y)); err != nil {
		t.Errorf("the file phase refused: %v", err)
	}
	mustRefuseEffective(t, y, "", "edge.acme_email")
}

func TestBadKeyLengthRefused(t *testing.T) {
	y := `
bind_addr: "127.0.0.1:9000"
encryption_key: "c2hvcnQ="
ip_allowlist:
  - "203.0.113.10/32"
auth:
  username: "operator"
  password_hash: "` + mustHash(t) + `"
edge:
  mode: "managed"
  acme_email: "ops@example.com"
  acme_ca: "https://acme.example/directory"
`
	mustReject(t, y, "encryption_key")
}

func TestTrustedProxyTooBroadRefused(t *testing.T) {
	mustReject(t, validYAML(t, `
trust_proxy: true
trusted_proxies:
  - "10.0.0.0/8"
`), "too broad")
}

func TestTrustProxyWithoutProxiesRefused(t *testing.T) {
	mustReject(t, validYAML(t, `
trust_proxy: true
`), "trusted_proxies is empty")
}

func TestUnknownKeyRefused(t *testing.T) {
	mustReject(t, validYAML(t, `
totally_unknown_key: "smuggled"
`), "parse")
}

func TestInvalidPasswordHashRefused(t *testing.T) {
	y := `
bind_addr: "127.0.0.1:9000"
encryption_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ip_allowlist:
  - "203.0.113.10/32"
auth:
  username: "operator"
  password_hash: "not-a-real-hash"
edge:
  mode: "managed"
  acme_email: "ops@example.com"
  acme_ca: "https://acme.example/directory"
`
	mustReject(t, y, "auth.password_hash")
}

func TestCookieSecurePrefixRequiresBasePath(t *testing.T) {
	mustReject(t, validYAML(t, `
cookie:
  prefix: "__Secure-"
`), "requires cookie.base_path")
}

func mustHash(t *testing.T) string {
	t.Helper()
	h, err := crypto.HashPassword([]byte("a-strong-password"), crypto.DefaultArgon2Params)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestTrustedProxyOverlapsAllowlistRefused(t *testing.T) {
	// validYAML's allowlist is 203.0.113.10/32; trusting the same IP must reject.
	mustReject(t, validYAML(t, `
trust_proxy: true
trusted_proxies:
  - "203.0.113.10/32"
`), "overlaps")
}

func TestParsePrefixCanonicalizes4in6(t *testing.T) {
	p, err := parsePrefix("::ffff:203.0.113.7/128")
	if err != nil {
		t.Fatal(err)
	}
	if p.Addr().Is4In6() {
		t.Errorf("4in6 prefix was not unmapped: %v", p)
	}
	if !p.Contains(netip.MustParseAddr("203.0.113.7")) {
		t.Errorf("canonicalized prefix %v does not contain the plain-v4 peer", p)
	}
	// The whole-IPv4-space 4in6 form must be flagged too broad (review #3).
	bp, err := parsePrefix("::ffff:0.0.0.0/96")
	if err != nil {
		t.Fatal(err)
	}
	if !tooBroad(bp) {
		t.Errorf("::ffff:0.0.0.0/96 (entire IPv4 space) not flagged too broad: %v", bp)
	}
}

func TestCheckPermsRejectsWorldAccess(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkPerms(p); err == nil {
		t.Error("checkPerms accepted a world-readable (0644) config")
	}
}

func TestCheckPermsRejectsNonRootOwnerUnlessDevHatch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; the owner check passes trivially")
	}
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(p, 0o600)
	t.Setenv(DevInsecurePermsEnv, "") // ensure the hatch is off
	if err := checkPerms(p); err == nil {
		t.Error("checkPerms accepted a non-root-owned config (root-of-trust bypass)")
	}
	t.Setenv(DevInsecurePermsEnv, "1")
	if err := checkPerms(p); err != nil {
		t.Errorf("dev escape hatch did not relax the owner check: %v", err)
	}
}

func TestBuildCacheKeepSize(t *testing.T) {
	bp := func(b bool) *bool { return &b }
	cases := []struct {
		in   string
		want string
	}{
		{"", "5GB"},                  // unset → default
		{"2GB", "2GB"},               // valid
		{"512MB", "512MB"},           // valid
		{"10gb", "10gb"},             // case-insensitive
		{"1073741824", "1073741824"}, // raw bytes
		{"5 GB", "5GB"},              // interior space rejected → default (a working prune)
		{"lots", "5GB"},              // garbage → default
		{"5GB; rm -rf /", "5GB"},     // never trust it → default
	}
	for _, c := range cases {
		got := ServerConfig{BuildCacheKeep: c.in}.BuildCacheKeepSize()
		if got != c.want {
			t.Errorf("BuildCacheKeepSize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Default-on semantics.
	if !(ServerConfig{}).BuildCacheGCOn() {
		t.Error("build-cache GC must be ON by default (unset)")
	}
	if (ServerConfig{BuildCacheKeepEnabled: bp(false)}).BuildCacheGCOn() {
		t.Error("explicit false must disable build-cache GC")
	}
}

func TestAdminHostnameResolved(t *testing.T) {
	// explicit hostname wins
	c := &Config{Admin: AdminConfig{Hostname: "dash.example.com"}, Edge: EdgeConfig{BaseDomain: "mooring.example.com"}}
	if got := c.AdminHostnameResolved(); got != "dash.example.com" {
		t.Errorf("hostname: got %q", got)
	}
	// subdomain expands against base_domain
	c2 := &Config{Admin: AdminConfig{Subdomain: "admin"}, Edge: EdgeConfig{BaseDomain: "mooring.example.com"}}
	if got := c2.AdminHostnameResolved(); got != "admin.mooring.example.com" {
		t.Errorf("subdomain: got %q", got)
	}
	if !c2.AdminExposed() {
		t.Error("admin.subdomain should count as exposed")
	}
	// subdomain with NO base_domain → not resolved (not exposed)
	c3 := &Config{Admin: AdminConfig{Subdomain: "admin"}}
	if c3.AdminHostnameResolved() != "" || c3.AdminExposed() {
		t.Error("subdomain without base_domain must not resolve/expose")
	}
	// nothing set → loopback only
	c4 := &Config{}
	if c4.AdminExposed() {
		t.Error("default must be loopback-only (not exposed)")
	}
	// edge listen default
	if c4.AdminEdgeListen() != "127.0.0.1:9001" {
		t.Errorf("default edge_listen: got %q", c4.AdminEdgeListen())
	}
}

// build_concurrency: auto builds one at a time on ≤2 CPUs; serial/parallel force it; anything else is
// rejected.
func TestBuildConcurrency(t *testing.T) {
	cfg, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.BuildsOneAtATime(1) || !cfg.Server.BuildsOneAtATime(2) || cfg.Server.BuildsOneAtATime(4) {
		t.Error("auto (unset) must build one at a time on ≤2 CPUs only")
	}
	serial, err := Parse([]byte(validYAML(t, "server:\n  build_concurrency: serial\n")))
	if err != nil || !serial.Server.BuildsOneAtATime(16) {
		t.Errorf("serial must always build one at a time: %v", err)
	}
	parallel, err := Parse([]byte(validYAML(t, "server:\n  build_concurrency: parallel\n")))
	if err != nil || parallel.Server.BuildsOneAtATime(1) {
		t.Errorf("parallel must never serialize: %v", err)
	}
	mustReject(t, validYAML(t, "server:\n  build_concurrency: fast\n"), "build_concurrency")
}

func TestStartGateSettings(t *testing.T) {
	cfg, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	def := cfg.Server.StartGateSettings()
	if !def.Enabled || def.CPUBusyPct != 85 || def.CPUSettlePct != 50 || def.SettleGrace != 30*time.Second ||
		def.MaxSettle != 3*time.Minute || def.MaxWait != 10*time.Minute {
		t.Errorf("defaults: %+v", def)
	}
	set, err := Parse([]byte(validYAML(t, "server:\n  start_gate:\n    enabled: false\n    cpu_busy_pct: 70\n    settle_grace: 45s\n    max_settle: 5m\n    max_wait: 20m\n    cpu_settle_pct: 150\n")))
	if err != nil {
		t.Fatal(err)
	}
	got := set.Server.StartGateSettings()
	if got.Enabled || got.CPUBusyPct != 70 || got.CPUSettlePct != 150 || got.SettleGrace != 45*time.Second ||
		got.MaxSettle != 5*time.Minute || got.MaxWait != 20*time.Minute {
		t.Errorf("set: %+v", got)
	}
	mustReject(t, validYAML(t, "server:\n  start_gate:\n    cpu_busy_pct: 5\n"), "cpu_busy_pct")
	mustReject(t, validYAML(t, "server:\n  start_gate:\n    cpu_settle_pct: 5000\n"), "cpu_settle_pct")
	mustReject(t, validYAML(t, "server:\n  start_gate:\n    max_settle: 2s\n"), "max_settle")
	mustReject(t, validYAML(t, "server:\n  start_gate:\n    max_wait: 5h\n"), "max_wait")
	mustReject(t, validYAML(t, "server:\n  start_gate:\n    settle_grace: 5m\n    max_settle: 1m\n"), "settle_grace")
	if def.DeployWait != 2*time.Minute || def.ServiceSettle != 15*time.Minute || def.RolloutBudget != 45*time.Minute {
		t.Errorf("rollout defaults: %+v", def)
	}
	ro, err := Parse([]byte(validYAML(t, "server:\n  start_gate:\n    deploy_wait: 30s\n    service_settle: 5m\n    rollout_budget: 20m\n")))
	if err != nil {
		t.Fatal(err)
	}
	if got := ro.Server.StartGateSettings(); got.DeployWait != 30*time.Second || got.ServiceSettle != 5*time.Minute || got.RolloutBudget != 20*time.Minute {
		t.Errorf("rollout settings: %+v", got)
	}
	mustReject(t, validYAML(t, "server:\n  start_gate:\n    deploy_wait: 45m\n"), "deploy_wait")
	zero, err := Parse([]byte(validYAML(t, "server:\n  start_gate:\n    deploy_wait: 0s\n")))
	if err != nil || zero.Server.StartGateSettings().DeployWait != 0 {
		t.Errorf("deploy_wait: 0s means no waiting: %v %+v", err, zero.Server.StartGateSettings())
	}
	mustReject(t, validYAML(t, "server:\n  start_gate:\n    service_settle: 5s\n"), "service_settle")
	mustReject(t, validYAML(t, "server:\n  start_gate:\n    rollout_budget: 5h\n"), "rollout_budget")
}

func TestParseDurationDays(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 720 * time.Hour, "1d": 24 * time.Hour, "0d": 0, "48h": 48 * time.Hour, "90m": 90 * time.Minute} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"d", "1d12h", "-1d", "1.5d", "99999999999999999999d", "36501d", "x"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) should fail", in)
		}
	}
}

func TestServiceLogLimits(t *testing.T) {
	cfg, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Server.ServiceLogLimits(); got.MaxRetain != 30*24*time.Hour || got.MaxLines != 200000 || got.MaxDiskBytes != 2048<<20 {
		t.Errorf("defaults: %+v", got)
	}
	set, err := Parse([]byte(validYAML(t, "server:\n  service_log_max_retain: 90d\n  service_log_max_lines: 500000\n  service_log_max_disk_mb: 4096\n")))
	if err != nil {
		t.Fatal(err)
	}
	if got := set.Server.ServiceLogLimits(); got.MaxRetain != 90*24*time.Hour || got.MaxLines != 500000 || got.MaxDiskBytes != 4096<<20 {
		t.Errorf("set: %+v", got)
	}
	if _, err := Parse([]byte(validYAML(t, "server:\n  service_log_max_retain: 1h\n  service_log_max_lines: 100\n  service_log_max_disk_mb: 64\n"))); err != nil {
		t.Errorf("lower bounds must be accepted: %v", err)
	}
	if _, err := Parse([]byte(validYAML(t, "server:\n  service_log_max_retain: 365d\n  service_log_max_lines: 10000000\n  service_log_max_disk_mb: 102400\n"))); err != nil {
		t.Errorf("upper bounds must be accepted: %v", err)
	}
	mustReject(t, validYAML(t, "server:\n  service_log_max_retain: 30m\n"), "service_log_max_retain")
	mustReject(t, validYAML(t, "server:\n  service_log_max_retain: 366d\n"), "service_log_max_retain")
	mustReject(t, validYAML(t, "server:\n  service_log_max_retain: -2h\n"), "service_log_max_retain")
	mustReject(t, validYAML(t, "server:\n  service_log_max_retain: 1d12h\n"), "not a valid duration")
	mustReject(t, validYAML(t, "server:\n  service_log_max_lines: 99\n"), "service_log_max_lines")
	mustReject(t, validYAML(t, "server:\n  service_log_max_lines: 10000001\n"), "service_log_max_lines")
	mustReject(t, validYAML(t, "server:\n  service_log_max_lines: -1\n"), "service_log_max_lines")
	mustReject(t, validYAML(t, "server:\n  service_log_max_disk_mb: 63\n"), "service_log_max_disk_mb")
	mustReject(t, validYAML(t, "server:\n  service_log_max_disk_mb: 102401\n"), "service_log_max_disk_mb")
}

// edge.trusted_proxies: CIDRs, IP addresses and preset names; client_ip_header defaults to
// X-Forwarded-For once a proxy is trusted.
func TestEdgeTrustedProxies(t *testing.T) {
	bare, err := Parse([]byte(validYAML(t, "")))
	if err != nil {
		t.Fatal(err)
	}
	if len(bare.Edge.TrustedProxies) != 0 || bare.Edge.ClientIPHeader != "" {
		t.Errorf("unset: trusted_proxies=%v client_ip_header=%q, want none", bare.Edge.TrustedProxies, bare.Edge.ClientIPHeader)
	}

	cfg, err := Parse([]byte(validYAML(t, "  trusted_proxies: [cloudflare, \"198.51.100.0/24\", \"2001:db8::/32\", \"192.0.2.7\"]\n")))
	if err != nil {
		t.Fatalf("valid edge.trusted_proxies rejected: %v", err)
	}
	if got := strings.Join(cfg.Edge.TrustedProxies, ","); got != "cloudflare,198.51.100.0/24,2001:db8::/32,192.0.2.7" {
		t.Errorf("trusted_proxies = %s", got)
	}

	// client_ip_header: an explicit value wins; otherwise CF-Connecting-IP when the cloudflare
	// preset is listed, else X-Forwarded-For.
	for _, c := range []struct{ keys, want string }{
		{"  trusted_proxies: [cloudflare]\n", "CF-Connecting-IP"},
		{"  trusted_proxies: [cloudflare, \"198.51.100.0/24\"]\n", "CF-Connecting-IP"},
		{"  trusted_proxies: [cloudflare]\n  client_ip_header: X-Forwarded-For\n", "X-Forwarded-For"},
		{"  trusted_proxies: [cloudflare]\n  client_ip_header: True-Client-IP\n", "True-Client-IP"},
		{"  trusted_proxies: [\"198.51.100.0/24\", \"192.0.2.7\"]\n", "X-Forwarded-For"},
		{"  trusted_proxies: [\"198.51.100.0/24\"]\n  client_ip_header: CF-Connecting-IP\n", "CF-Connecting-IP"},
	} {
		got, err := Parse([]byte(validYAML(t, c.keys)))
		if err != nil {
			t.Fatalf("%q rejected: %v", c.keys, err)
		}
		if got.Edge.ClientIPHeader != c.want {
			t.Errorf("%q: client_ip_header = %q, want %q", c.keys, got.Edge.ClientIPHeader, c.want)
		}
	}

	for _, entry := range []string{`"0.0.0.0/0"`, `"::/0"`, `"::ffff:0.0.0.0/96"`} {
		mustReject(t, validYAML(t, "  trusted_proxies: ["+entry+"]\n"), "trusts every address")
	}
	for _, entry := range []string{"fastly", "Cloudflare", `"10.0.0.0/33"`, `"fe80::1%eth0"`, `""`, `"10.0.0.0/8,10.1.0.0/16"`} {
		mustReject(t, validYAML(t, "  trusted_proxies: ["+entry+"]\n"), "edge.trusted_proxies[0]")
	}
	mustRefuseEffective(t, validYAML(t, "  client_ip_header: CF-Connecting-IP\n"), "", "edge.client_ip_header is set but edge.trusted_proxies is empty")
	for _, h := range []string{"Host", "host", "Forwarded", "Cookie", `"X Forwarded For"`, "X_Forwarded_For", "-Bad", strings.Repeat("A", 65)} {
		mustReject(t, validYAML(t, "  trusted_proxies: [\"198.51.100.0/24\"]\n  client_ip_header: "+h+"\n"), "edge.client_ip_header")
	}

	// External mode never renders the edge, so the keys are refused there instead of ignored.
	external := func(edgeKeys string) string {
		y := strings.Replace(validYAML(t, edgeKeys), `mode: "managed"`, `mode: "external"`, 1)
		return "trust_proxy: true\ntrusted_proxies: [\"10.9.9.9/32\"]\n" + y
	}
	if _, err := Parse([]byte(external(""))); err != nil {
		t.Fatalf("external base config must parse: %v", err)
	}
	mustReject(t, external("  trusted_proxies: [cloudflare]\n"), "edge.mode: managed")
}

// The config layer and the edge renderer validate trusted-proxy entries and the client IP header
// separately (the renderer re-checks); they must agree, or a config that loads could fail every
// render.
func TestEdgeTrustedProxyRulesMatchRenderer(t *testing.T) {
	var cfgNames []string
	for n := range edgeTrustedProxyPresets {
		cfgNames = append(cfgNames, n)
	}
	sort.Strings(cfgNames)
	if got, want := strings.Join(cfgNames, ","), strings.Join(edge.TrustedProxyPresetNames(), ","); got != want {
		t.Errorf("config presets %s, renderer presets %s", got, want)
	}
	for _, e := range []string{"cloudflare", "Cloudflare", " cloudflare ", "fastly", "", " ", "198.51.100.0/24", "198.51.100.9/24", "192.0.2.7",
		"::ffff:198.51.100.0/120", "::ffff:198.51.100.7", "::ffff:0.0.0.0/96", "::ffff:0.0.0.0/90", "2001:db8::/32", "2001:db8::1",
		"0.0.0.0/0", "::/0", "0.0.0.0/1", "10.0.0.0/33", "fe80::1%eth0", "fe80::/10", "10.0.0.0/8,10.1.0.0/16", "not-an-ip"} {
		_, rerr := edge.ParseTrustedProxy(e)
		if cerr := validateEdgeTrustedProxy(e); (cerr == nil) != (rerr == nil) {
			t.Errorf("trusted proxy %q: config err %v, renderer err %v", e, cerr, rerr)
		}
	}
	for _, list := range [][]string{nil, {"cloudflare"}, {" cloudflare "}, {"198.51.100.0/24"}, {"198.51.100.0/24", "cloudflare"},
		{"Cloudflare"}, {"2001:db8::/32", "192.0.2.7"}} {
		if got, want := edgeDefaultClientIPHeader(list), edge.DefaultClientIPHeader(list); got != want {
			t.Errorf("default client IP header for %q: config %q, renderer %q", list, got, want)
		}
	}
	for _, h := range []string{"X-Forwarded-For", "CF-Connecting-IP", "True-Client-IP", "x-real-ip", "Host", "HOST", "Forwarded", "Cookie",
		"Authorization", "Proxy-Authorization", "Connection", "Content-Length", "Transfer-Encoding", "Upgrade", "X Forwarded", "X_Real_IP",
		"-X", "", strings.Repeat("A", 64), strings.Repeat("A", 65), "X-Forwarded-For\r\nX-Evil: 1"} {
		rerr := edge.ValidateClientIPHeader(h)
		if cerr := validateEdgeClientIPHeader(h); (cerr == nil) != (rerr == nil) {
			t.Errorf("client IP header %q: config err %v, renderer err %v", h, cerr, rerr)
		}
	}
}

// Quiet hours are hours 0–23, or -1 to disable them; anything else turns quiet hours off with a load
// warning (never refuses to boot). 0 + 24 used to make every hour quiet, so warnings were held forever.
func TestQuietHoursValidated(t *testing.T) {
	for _, bad := range []string{
		"  quiet_start_hour: 0\n  quiet_end_hour: 24\n",
		"  quiet_start_hour: 24\n  quiet_end_hour: 7\n",
		"  quiet_start_hour: 22\n  quiet_end_hour: 25\n",
		"  quiet_start_hour: -2\n  quiet_end_hour: 7\n",
		"  quiet_start_hour: 22\n  quiet_end_hour: -5\n",
	} {
		// Out of range turns quiet hours off with a warning; it never refuses to boot (an upgrade must not
		// take the edge down over a value older releases accepted).
		cfg, err := Parse([]byte(validYAML(t, "alerting:\n"+bad)))
		if err != nil {
			t.Fatalf("%q refused: %v", bad, err)
		}
		if cfg.Alerting.QuietStartHour != -1 || cfg.Alerting.QuietEndHour != -1 {
			t.Errorf("%q: got %d→%d, want quiet hours off (-1→-1)", bad, cfg.Alerting.QuietStartHour, cfg.Alerting.QuietEndHour)
		}
		if w := alertingWarnings(cfg); len(w) != 1 || !strings.Contains(w[0], "quiet_start_hour") {
			t.Errorf("%q: want one quiet-hours load warning, got %q", bad, cfg.LoadWarnings)
		}
	}
	for _, ok := range []struct {
		yaml       string
		start, end int
	}{
		{"", -1, -1},
		{"alerting:\n  quiet_start_hour: 22\n  quiet_end_hour: 7\n", 22, 7},
		{"alerting:\n  quiet_start_hour: 0\n  quiet_end_hour: 7\n", 0, 7},
		{"alerting:\n  quiet_start_hour: 22\n  quiet_end_hour: 0\n", 22, 0},
		{"alerting:\n  quiet_start_hour: 23\n  quiet_end_hour: 23\n", 23, 23},
		{"alerting:\n  quiet_start_hour: -1\n  quiet_end_hour: -1\n", -1, -1},
	} {
		cfg, err := Parse([]byte(validYAML(t, ok.yaml)))
		if err != nil {
			t.Fatalf("%q rejected: %v", ok.yaml, err)
		}
		if cfg.Alerting.QuietStartHour != ok.start || cfg.Alerting.QuietEndHour != ok.end {
			t.Errorf("%q: got %d→%d, want %d→%d", ok.yaml, cfg.Alerting.QuietStartHour, cfg.Alerting.QuietEndHour, ok.start, ok.end)
		}
	}
}

// Valid quiet-hour values that mean "never quiet" are kept but reported as a load warning.
func TestQuietHoursNeverQuietWarning(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		warn bool
	}{
		{"alerting:\n  quiet_start_hour: 23\n  quiet_end_hour: 23\n", true},
		{"alerting:\n  quiet_start_hour: 22\n  quiet_end_hour: -1\n", false}, // -1 in either turns quiet hours off (documented)
		{"alerting:\n  quiet_start_hour: -1\n  quiet_end_hour: 7\n", false},
		{"alerting:\n  quiet_start_hour: -1\n", false},
		{"alerting:\n  quiet_start_hour: 22\n  quiet_end_hour: 7\n", false},
		{"alerting:\n  quiet_start_hour: -1\n  quiet_end_hour: -1\n", false},
		{"", false}, // unset → 0/0 → disabled, no warning
	} {
		cfg, err := Parse([]byte(validYAML(t, tc.yaml)))
		if err != nil {
			t.Fatalf("%q refused: %v", tc.yaml, err)
		}
		w := alertingWarnings(cfg)
		got := len(w) == 1 && strings.Contains(w[0], "no quiet hours")
		if got != tc.warn || (!tc.warn && len(w) != 0) {
			t.Errorf("%q: warnings %q, want warning=%v", tc.yaml, cfg.LoadWarnings, tc.warn)
		}
	}
}

// alertingWarnings is the alerting.* load warnings of cfg (the default config also warns that security
// logs have no S3 archive).
func alertingWarnings(cfg *Config) []string {
	var out []string
	for _, w := range cfg.LoadWarnings {
		if strings.HasPrefix(w, "alerting.") {
			out = append(out, w)
		}
	}
	return out
}

// With backups off, backups.s3 is used only by the daily Mooring-state backup: an incomplete block
// never refuses boot, it turns that backup off with a load warning. A complete one warns nothing.
func TestBackupsS3WithoutBackupsWarnsWhenIncomplete(t *testing.T) {
	warned := func(cfg *Config) bool {
		for _, w := range cfg.LoadWarnings {
			if strings.HasPrefix(w, "backups.s3:") {
				return true
			}
		}
		return false
	}
	cfg, err := Parse([]byte(validYAML(t, "backups:\n  s3:\n    bucket: b\n    region: r\n")))
	if err != nil {
		t.Fatalf("an incomplete backups.s3 with backups off refused boot: %v", err)
	}
	if !warned(cfg) {
		t.Errorf("no backups.s3 warning: %q", cfg.LoadWarnings)
	}
	full := "backups:\n  s3:\n    bucket: b\n    region: r\n    endpoint: s3.example.com\n    access_key_id: a\n    secret_access_key: s\n"
	cfg, err = Parse([]byte(validYAML(t, full)))
	if err != nil || warned(cfg) {
		t.Errorf("a complete block: err %v, warnings %q", err, cfg.LoadWarnings)
	}
	if p := cfg.Backups.S3.Problems("backups.s3"); len(p) != 0 {
		t.Errorf("Problems on a complete block: %q", p)
	}
}
