package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/store"
)

// cmd_doctor_edge.go is doctor's view of what the managed edge serves from the database: the routes and
// cert-only hosts it leaves out (edge.RefusedHosts, the same decision the edge makes), and the address
// ranges the API deploy endpoint is open to on the dashboard hostname. Read-only: nothing is created,
// migrated or written.

// doctorEdgeState is what doctor reads from mooring.db for the edge lines.
type doctorEdgeState struct {
	routes       []edge.Route
	certOnly     []edge.CertHost
	deployRanges []netip.Prefix // active tokens with a deploy:write scope (apitoken.DeployCIDRUnion)
}

// readDoctorEdgeState reads the edge state from dataDir's mooring.db, read-only. exists=false: there is
// no database yet (nothing deployed, no token). A var so tests can stand in for the database.
var readDoctorEdgeState = func(ctx context.Context, dataDir string) (st doctorEdgeState, exists bool, err error) {
	dbPath := filepath.Join(dataDir, "mooring.db")
	err = cliSettingsReadOnly(ctx, dbPath, func(db *store.DB) error {
		st = doctorEdgeState{}
		routes, err := edge.NewRouteStore(db).List()
		if err != nil {
			return fmt.Errorf("could not read the routes: %w", err)
		}
		st.routes = routes
		for _, h := range cfgstore.New(db, nil).AllCertHosts() {
			st.certOnly = append(st.certOnly, edge.CertHost{Hostname: h.Hostname, CA: h.CA, AppID: h.Project})
		}
		if st.deployRanges, err = apitoken.NewStore(db).ActiveDeployCIDRUnion(ctx, time.Now()); err != nil {
			return fmt.Errorf("could not read the API tokens: %w", err)
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return doctorEdgeState{}, false, nil
	}
	return st, err == nil, err
}

// The fixes of a refused host, by reason (edge.RefusedHosts' two reasons).
const (
	refusedDashboardFix = "give it another hostname in the app's mooring.yaml and deploy the app again (the dashboard's is admin.hostname in config.yaml)"
	refusedCAFix        = "add the CA to edge.cas in config.yaml and restart Mooring (sudo systemctl restart mooring), or remove the CA from the app's mooring.yaml and deploy the app again"
	refusedOtherFix     = "change the hostname in the app's mooring.yaml and deploy the app again"
)

// maxDoctorRanges is how many API deploy ranges doctor lists before "and N more".
const maxDoctorRanges = 10

// edgeDatabaseChecks are doctor's lines about the managed edge from the database: one "edge host" fail
// per route or cert-only host the edge doesn't serve (the hostname, the app, the reason and the fix),
// and with a dashboard hostname one "api deploy" line naming the address ranges that reach
// POST /api/v1/apps/<app>/deploy through it. None with edge.mode external or no config.
func edgeDatabaseChecks(cfg *config.Config) []result {
	if cfg == nil || cfg.Edge.Mode != config.EdgeManaged {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, _, err := readDoctorEdgeState(ctx, doctorDataDir(cfg))
	if err != nil {
		return []result{{"edge hosts", "skip", "could not read " + filepath.Join(doctorDataDir(cfg), "mooring.db") + ": " + err.Error(), "run doctor with sudo"}}
	}
	var out []result
	refused := edge.RefusedHosts(edgeBaseConfig(cfg), st.routes, st.certOnly)
	apps := map[string]string{}
	for _, r := range st.routes {
		h := strings.ToLower(strings.TrimSpace(r.Hostname))
		if _, ok := apps[h]; !ok && r.Enabled {
			apps[h] = r.AppID
		}
	}
	certApps := map[string]string{} // cert-only host -> the app whose cert binding names it
	for _, c := range st.certOnly {
		h := strings.ToLower(strings.TrimSpace(c.Hostname))
		if _, ok := certApps[h]; !ok && c.AppID != "" {
			certApps[h] = c.AppID
		}
	}
	hosts := make([]string, 0, len(refused))
	for h := range refused {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		why := refused[h]
		fix := refusedOtherFix
		switch {
		case why == "is the dashboard hostname":
			fix = refusedDashboardFix
		case strings.HasPrefix(why, "uses CA "):
			fix = refusedCAFix
		}
		detail := h + " (a cert binding) gets no certificate: " + why
		if app, ok := certApps[h]; ok {
			detail = h + " (a cert binding of app " + app + ") gets no certificate: " + why
		}
		if app, ok := apps[h]; ok {
			detail = h + " (app " + app + ") is not served: " + why
		}
		out = append(out, result{"edge host", "fail", detail, fix})
	}
	if x, ok := apiDeployResult(cfg, st.deployRanges); ok {
		out = append(out, x)
	}
	return out
}

// apiDeployResult is the line naming the address ranges POST /api/v1/apps/<app>/deploy is open to at the
// edge on the dashboard hostname. ok=false without a dashboard hostname (the edge then serves no
// dashboard and no API).
func apiDeployResult(cfg *config.Config, ranges []netip.Prefix) (result, bool) {
	host := cfg.AdminHostnameResolved()
	if host == "" {
		return result{}, false
	}
	const endpoint = "POST /api/v1/apps/<app>/deploy through "
	if len(ranges) == 0 {
		return result{"api deploy", "ok", "no active API token has deploy:write: " + endpoint + host + " is open only to ip_allowlist", ""}, true
	}
	shown := make([]string, 0, maxDoctorRanges)
	for _, p := range ranges[:min(len(ranges), maxDoctorRanges)] {
		shown = append(shown, p.String())
	}
	list := strings.Join(shown, ", ")
	if more := len(ranges) - len(shown); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return result{"api deploy", "ok", endpoint + host + " is open at the edge to " + list +
		" (the address ranges of active API tokens with deploy:write; each request still needs its token)", ""}, true
}
