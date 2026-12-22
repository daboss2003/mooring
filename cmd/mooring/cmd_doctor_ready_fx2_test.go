package main

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/s3"
)

// mooring.service is not installed (Mooring runs under another unit name, or by hand, on a host
// with systemd): the unit says nothing about whether Mooring runs, so the edge ports and the
// dashboard are probed, as with a unit state that can't be read.
func TestDoctorProbesWhenTheUnitIsNotInstalled(t *testing.T) {
	stubReadiness(t)
	cfg := doctorDashboardConfig(t)
	stubUnit(t, map[string]string{"LoadState": "not-found", "ActiveState": "inactive", "SubState": "dead", "Result": "success", "ExecMainStatus": "0", "NRestarts": "0"})
	dials, probes := 0, 0
	oldDial := dialLoopback
	dialLoopback = func(string) error { dials++; return nil }
	t.Cleanup(func() { dialLoopback = oldDial })
	probeDashboardEdge = func(string) edgeProbe {
		probes++
		return edgeProbe{cert: certWrongName, names: "www.other.example", issuer: "Other CA"}
	}
	probeDashboardListener = func(string) error { return nil }

	got := readinessChecks(cfg, nil)
	lines := map[string]result{}
	for _, r := range got {
		lines[r.name] = r
	}
	if r := lines["service"]; r.state != "skip" || r.detail != "mooring.service is not installed on this host" {
		t.Errorf("service line = %+v", r)
	}
	if r := lines["edge ports"]; r.state != "ok" || dials != 2 {
		t.Errorf("edge ports line = %+v after %d dial(s), want both ports dialed", r, dials)
	}
	if r := lines["dashboard"]; r.state != "fail" || probes != 1 || !strings.Contains(r.detail, "is for other names (www.other.example") {
		t.Errorf("dashboard line = %+v after %d probe(s): the wrong certificate was hidden", r, probes)
	}
	for _, r := range got {
		if strings.Contains(r.detail, "mooring.service is not running") {
			t.Errorf("%s says the service is not running; the unit is not installed: %+v", r.name, r)
		}
	}
}

func TestEdgePortsResultWithoutTheUnit(t *testing.T) {
	notFound := unitState{ok: true, load: "not-found", active: "inactive", sub: "dead", restarts: -1}
	const fix = "the caddy, caddy conflict and net-bind cap lines name the usual causes; the edge's own errors: sudo journalctl -u mooring -n 50 --no-pager"
	for _, tc := range []struct {
		name        string
		http, https bool
		want        result
	}{
		{"both", true, true, result{"edge ports", "ok", "127.0.0.1:80 and 127.0.0.1:443 accept connections (the edge's ports)", ""}},
		{"only :80", true, false, result{"edge ports", "warn", "127.0.0.1:80 accepts connections, 127.0.0.1:443 does not", fix}},
		// Intentional: a warn, not a fail. Without the unit nothing says Mooring is meant to run.
		{"neither", false, false, result{"edge ports", "warn",
			"nothing accepts connections on 127.0.0.1:80 or 127.0.0.1:443 (mooring.service is not installed on this host)", "start Mooring, then run doctor again"}},
	} {
		if got := edgePortsResult(false, notFound, tc.http, tc.https); got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
	}
	// A unit that is installed and stopped is still not probed.
	stopped := unitState{ok: true, load: "loaded", active: "inactive", sub: "dead"}
	if got := edgePortsResult(false, stopped, false, false); got.state != "skip" || got.detail != "not checked: mooring.service is not running" {
		t.Errorf("installed and stopped: %+v", got)
	}
	if !stopped.stopped() || notFound.stopped() || (unitState{}).stopped() || (unitState{ok: true, load: "loaded", active: "active"}).stopped() {
		t.Error("stopped() must be true only for an installed unit that is not active")
	}
}

// doctor's bucket lines for a key that can upload but not list (the check's write test worked
// after a denied list): a warn for both blocks, as the service shows it. A denied list whose write
// test failed too stays a fail.
func TestS3BucketResultListDeniedWithWorkingWrites(t *testing.T) {
	target := s3.Target{Bucket: "bk", Endpoint: "s3.example.com"}
	denied := &s3.Error{Op: "list", Status: 403, Code: "AccessDenied"}
	for _, readWarns := range []bool{true, false} {
		got := s3BucketResult("b", target, &s3.CheckError{Stage: "list", Wrote: true, Err: denied}, "can't list", "allow listing", readWarns)
		if want := (result{"b", "warn", "can't list", "allow listing"}); got != want {
			t.Errorf("readWarns=%v, writes work: %+v, want %+v", readWarns, got, want)
		}
		got = s3BucketResult("b", target, &s3.CheckError{Stage: "list", Err: denied}, "can't use", "check the policy", readWarns)
		if want := (result{"b", "fail", "can't use", "check the policy"}); got != want {
			t.Errorf("readWarns=%v, nothing works: %+v, want %+v", readWarns, got, want)
		}
	}
}
