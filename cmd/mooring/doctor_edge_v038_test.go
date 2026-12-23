package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
)

// edgeDoctorConfig is a managed-edge config with the dashboard on its own hostname and one private CA.
func edgeDoctorConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{DataDir: t.TempDir(), Edge: config.EdgeConfig{Mode: config.EdgeManaged,
		CAs: []config.EdgeCA{{Name: "corp", DirectoryURL: "https://ca.corp.example/acme"}}}}
	cfg.Admin.Hostname = "dash.example.com"
	return cfg
}

// stubEdgeState makes doctor read st (exists, err) instead of the database.
func stubEdgeState(t *testing.T, st doctorEdgeState, exists bool, err error) {
	t.Helper()
	orig := readDoctorEdgeState
	readDoctorEdgeState = func(context.Context, string) (doctorEdgeState, bool, error) { return st, exists, err }
	t.Cleanup(func() { readDoctorEdgeState = orig })
}

func lineNamed(rs []result, name string) []result {
	var out []result
	for _, r := range rs {
		if r.name == name {
			out = append(out, r)
		}
	}
	return out
}

// doctor names every route and cert-only host the edge leaves out, with the reason and the fix, as
// the edge decides it (edge.RefusedHosts).
func TestDoctorRefusedHostLines(t *testing.T) {
	cfg := edgeDoctorConfig(t)
	stubEdgeState(t, doctorEdgeState{
		routes: []edge.Route{
			{AppID: "shop", Hostname: "dash.example.com", Upstream: "web:8080", Enabled: true},
			{AppID: "blog", Hostname: "blog.example.com", Upstream: "web:8080", Enabled: true, CA: "gone"},
			{AppID: "docs", Hostname: "docs.example.com", Upstream: "web:8080", Enabled: true, CA: "corp"},
			{AppID: "old", Hostname: "old.example.com", Upstream: "web:8080", Enabled: false, CA: "gone"},
		},
		certOnly: []edge.CertHost{
			{Hostname: "mqtt.example.com", CA: "gone"},
			{Hostname: "ok.example.com", CA: "corp"},
			{Hostname: "broker.example.com", CA: "gone", AppID: "iot"},
		},
	}, true, nil)

	got := lineNamed(edgeDatabaseChecks(cfg), "edge host")
	want := []result{
		{"edge host", "fail", `blog.example.com (app blog) is not served: uses CA "gone", which is not in config.yaml edge.cas`, refusedCAFix},
		{"edge host", "fail", `broker.example.com (a cert binding of app iot) gets no certificate: uses CA "gone", which is not in config.yaml edge.cas`, refusedCAFix},
		{"edge host", "fail", "dash.example.com (app shop) is not served: is the dashboard hostname", refusedDashboardFix},
		{"edge host", "fail", `mqtt.example.com (a cert binding) gets no certificate: uses CA "gone", which is not in config.yaml edge.cas`, refusedCAFix},
	}
	if len(got) != len(want) {
		t.Fatalf("lines %+v; want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %+v\nwant %+v", i, got[i], want[i])
		}
	}

	// Nothing refused, no database yet, or edge.mode external: no line.
	for name, c := range map[string]struct {
		st     doctorEdgeState
		exists bool
		mode   config.EdgeMode
	}{
		"all served":  {doctorEdgeState{routes: []edge.Route{{AppID: "docs", Hostname: "docs.example.com", Enabled: true}}}, true, config.EdgeManaged},
		"no database": {doctorEdgeState{}, false, config.EdgeManaged},
		"external":    {doctorEdgeState{routes: []edge.Route{{AppID: "shop", Hostname: "dash.example.com", Enabled: true}}}, true, config.EdgeExternal},
	} {
		stubEdgeState(t, c.st, c.exists, nil)
		cfg.Edge.Mode = c.mode
		if got := lineNamed(edgeDatabaseChecks(cfg), "edge host"); len(got) != 0 {
			t.Errorf("%s: %+v; want no line", name, got)
		}
	}
	cfg.Edge.Mode = config.EdgeManaged

	// The database can't be read: one line that says so.
	stubEdgeState(t, doctorEdgeState{}, true, errors.New("unable to open database file: permission denied"))
	got = lineNamed(edgeDatabaseChecks(cfg), "edge hosts")
	if len(got) != 1 || got[0].state != "skip" || !strings.Contains(got[0].detail, "permission denied") || got[0].fix != "run doctor with sudo" {
		t.Errorf("unreadable: %+v", got)
	}
}

// With a dashboard hostname, doctor says which address ranges reach the API deploy endpoint through
// it; without one there is no line.
func TestDoctorAPIDeployLine(t *testing.T) {
	cfg := edgeDoctorConfig(t)
	ranges := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/48")}
	stubEdgeState(t, doctorEdgeState{deployRanges: ranges}, true, nil)
	got := lineNamed(edgeDatabaseChecks(cfg), "api deploy")
	const open = "POST /api/v1/apps/<app>/deploy through dash.example.com is open at the edge to 192.0.2.0/24, 2001:db8::/48 (the address ranges of active API tokens with deploy:write; each request still needs its token)"
	if len(got) != 1 || got[0].state != "ok" || got[0].detail != open {
		t.Errorf("ranges: %+v\nwant detail %q", got, open)
	}

	stubEdgeState(t, doctorEdgeState{}, true, nil)
	got = lineNamed(edgeDatabaseChecks(cfg), "api deploy")
	const closed = "no active API token has deploy:write: POST /api/v1/apps/<app>/deploy through dash.example.com is open only to ip_allowlist"
	if len(got) != 1 || got[0].state != "ok" || got[0].detail != closed {
		t.Errorf("no ranges: %+v\nwant detail %q", got, closed)
	}
	stubEdgeState(t, doctorEdgeState{}, false, nil)
	if got = lineNamed(edgeDatabaseChecks(cfg), "api deploy"); len(got) != 1 || got[0].detail != closed {
		t.Errorf("no database: %+v", got)
	}

	// Many ranges: the first ten and how many more.
	var many []netip.Prefix
	for i := range 12 {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 32))
	}
	stubEdgeState(t, doctorEdgeState{deployRanges: many}, true, nil)
	if got = lineNamed(edgeDatabaseChecks(cfg), "api deploy"); len(got) != 1 || !strings.Contains(got[0].detail, "198.51.100.9/32 and 2 more (") {
		t.Errorf("many: %+v", got)
	}

	// No dashboard hostname, or external mode: no line.
	stubEdgeState(t, doctorEdgeState{deployRanges: ranges}, true, nil)
	cfg.Admin.Hostname = ""
	if got = lineNamed(edgeDatabaseChecks(cfg), "api deploy"); len(got) != 0 {
		t.Errorf("no hostname: %+v", got)
	}
	cfg.Admin.Hostname = "dash.example.com"
	cfg.Edge.Mode = config.EdgeExternal
	if got = lineNamed(edgeDatabaseChecks(cfg), "api deploy"); len(got) != 0 {
		t.Errorf("external: %+v", got)
	}
}

// The real read: routes, cert-only hosts and the deploy-token ranges come from mooring.db, opened
// read-only (no file is created next to it), and only active tokens that may deploy count.
func TestDoctorEdgeStateReadsTheDatabaseReadOnly(t *testing.T) {
	cfg := edgeDoctorConfig(t)
	ctx := context.Background()
	db := openTestDB(t, cfg.DataDir)
	routes := edge.NewRouteStore(db)
	for _, r := range []edge.Route{
		{AppID: "shop", Hostname: "dash.example.com", Upstream: "web:8080", Enabled: true},
		{AppID: "blog", Hostname: "blog.example.com", Upstream: "web:8080", Enabled: true, CA: "gone"},
	} {
		if err := routes.Save(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := cfgstore.New(db, nil).SaveCertBinding(ctx, "mqtt", cfgstore.CertBinding{BindingName: "broker", Hostname: "mqtt.example.com", SyncDirRel: "certs", CA: "gone"}); err != nil {
		t.Fatal(err)
	}
	tokens := apitoken.NewStore(db)
	now := time.Now()
	mint := func(scope, cidr string, ttl time.Duration) apitoken.Record {
		m, err := apitoken.Mint([]string{scope}, []string{cidr}, ttl, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := tokens.Insert(ctx, m.Record, "", now); err != nil {
			t.Fatal(err)
		}
		return m.Record
	}
	mint("deploy:write:shop", "192.0.2.0/24", time.Hour)
	mint("status:read", "198.51.100.0/24", time.Hour)
	revoked := mint("deploy:write:blog", "203.0.113.0/24", time.Hour)
	if err := tokens.Revoke(ctx, revoked.ID); err != nil {
		t.Fatal(err)
	}
	db.Close()
	before, _ := os.ReadDir(cfg.DataDir)

	st, exists, err := readDoctorEdgeState(ctx, cfg.DataDir)
	if err != nil || !exists {
		t.Fatalf("read: exists=%v err=%v", exists, err)
	}
	if len(st.routes) != 2 || len(st.certOnly) != 1 || st.certOnly[0].Hostname != "mqtt.example.com" || st.certOnly[0].CA != "gone" {
		t.Errorf("routes %+v cert-only %+v", st.routes, st.certOnly)
	}
	if len(st.deployRanges) != 1 || st.deployRanges[0].String() != "192.0.2.0/24" {
		t.Errorf("deploy ranges %v; want only the active deploy token's", st.deployRanges)
	}
	after, _ := os.ReadDir(cfg.DataDir)
	if len(after) != len(before) {
		t.Errorf("files in data_dir before %v, after %v: the read left something behind", before, after)
	}
	for _, side := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(filepath.Join(cfg.DataDir, "mooring.db"+side)); err == nil {
			t.Errorf("mooring.db%s exists after a read-only read", side)
		}
	}
	lines := edgeDatabaseChecks(cfg)
	if hosts := lineNamed(lines, "edge host"); len(hosts) != 3 {
		t.Errorf("edge host lines %+v; want blog, dash and mqtt", hosts)
	}
	if api := lineNamed(lines, "api deploy"); len(api) != 1 || !strings.Contains(api[0].detail, "open at the edge to 192.0.2.0/24 (") {
		t.Errorf("api deploy line %+v", api)
	}

	// No database yet.
	empty := t.TempDir()
	if _, exists, err := readDoctorEdgeState(ctx, empty); exists || err != nil {
		t.Errorf("no database: exists=%v err=%v", exists, err)
	}
	if ents, _ := os.ReadDir(empty); len(ents) != 0 {
		t.Errorf("reading created %v", ents)
	}
}
