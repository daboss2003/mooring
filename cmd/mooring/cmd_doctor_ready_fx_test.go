package main

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/s3"
)

// doctorDashboardConfig is a config with a dashboard hostname behind the managed edge.
func doctorDashboardConfig(t *testing.T) *config.Config {
	t.Helper()
	path, _ := cliHost(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(string(raw) + "admin:\n  hostname: \"admin.example.com\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A fresh install: mooring.service is not running and another web server answers on 127.0.0.1:443
// with a certificate for other names. doctor must not blame the edge: the dashboard line is the same
// kind of skip as the edge ports line, nothing is probed, and doctor exits 0.
func TestDoctorDashboardIsNotProbedWhileTheServiceIsStopped(t *testing.T) {
	stubReadiness(t)
	cfg := doctorDashboardConfig(t)
	otherServer := func(string) edgeProbe {
		return edgeProbe{cert: certWrongName, names: "www.other.example", issuer: "Other CA"}
	}
	for _, st := range []map[string]string{
		{"LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead", "Result": "success", "ExecMainStatus": "0", "NRestarts": "0"},
		{"LoadState": "loaded", "ActiveState": "failed", "SubState": "failed", "Result": "exit-code", "ExecMainStatus": "1", "NRestarts": "0"},
	} {
		stubUnit(t, st)
		probed := 0
		probeDashboardEdge = func(h string) edgeProbe { probed++; return otherServer(h) }
		probeDashboardListener = func(string) error { probed++; return nil }
		got := readinessChecks(cfg, nil)
		var dash *result
		for i := range got {
			if got[i].state == "fail" {
				t.Errorf("%s: a stopped service made doctor fail: %+v", st["ActiveState"], got[i])
			}
			if got[i].name == "dashboard" {
				dash = &got[i]
			}
		}
		if dash == nil {
			t.Fatalf("%s: no dashboard line in %+v", st["ActiveState"], got)
		}
		if want := (result{"dashboard", "skip", "not checked: mooring.service is not running", ""}); *dash != want {
			t.Errorf("%s: dashboard line = %+v, want %+v", st["ActiveState"], *dash, want)
		}
		if probed != 0 {
			t.Errorf("%s: %d probe(s) of loopback with the service stopped", st["ActiveState"], probed)
		}
		if err := doctorExit(report{results: got}); err != nil {
			t.Errorf("%s: doctor exits with %v", st["ActiveState"], err)
		}
	}

	// The service runs: the same answer on 443 is the edge's, and it is a fail.
	stubUnit(t, map[string]string{"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success", "ExecMainStatus": "0", "NRestarts": "0"})
	probeDashboardEdge = otherServer
	got, ok := checkDashboard(cfg, unitState{ok: true, active: "active", sub: "running"})
	if !ok || got.state != "fail" || !strings.Contains(got.detail, "is for other names (www.other.example") {
		t.Errorf("running service: %+v", got)
	}
	// The unit's state can't be read (no systemd): the probe still runs, as the edge ports dial does.
	if got, ok := checkDashboard(cfg, unitState{}); !ok || got.state != "fail" {
		t.Errorf("unreadable unit state: %+v", got)
	}
}

// The same case against real sockets: something that is not the edge listens with a certificate for
// another name, and probeEdge reports it as a wrong name (what the skip keeps doctor from blaming on
// the edge).
func TestDoctorDashboardSkipAgainstAForeignListener(t *testing.T) {
	ca := newTestCA(t, "Other CA")
	cert := ca.leaf(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), "www.other.example")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _ = c.(*tls.Conn).Handshake() }(c)
		}
	}()
	stubReadiness(t)
	cfg := doctorDashboardConfig(t)
	probeDashboardEdge = func(host string) edgeProbe { return probeEdge(ln.Addr().String(), host, nil, time.Now()) }
	if p := probeDashboardEdge("admin.example.com"); p.cert != certWrongName {
		t.Fatalf("the foreign listener's probe = %+v, want a wrong-name certificate", p)
	}
	if got, ok := checkDashboard(cfg, unitState{ok: true, load: "loaded", active: "inactive", sub: "dead"}); !ok || got.state != "skip" {
		t.Errorf("stopped service, foreign listener on the port: %+v, want a skip", got)
	}
}

// doctor's bucket lines with the check's read step: the backups bucket still takes uploads when the
// test object can't be read back (a warn: restores from S3 would fail), the archive needs to read
// every segment back (a fail when the provider refuses; a warn when no answer came).
func TestS3BucketResultReadStage(t *testing.T) {
	target := s3.Target{Bucket: "bk", Endpoint: "s3.example.com"}
	refused := &s3.CheckError{Stage: "read", Err: &s3.Error{Op: "get", Status: 403, Code: "AccessDenied"}}
	transport := &s3.CheckError{Stage: "read", Err: errors.New("context deadline exceeded")}
	const note = "doctor's view of the network can differ from the service's (this shell's proxy settings, the unit's sandbox): if it persists, look for the service's own S3 errors in sudo journalctl -u mooring"
	for _, tc := range []struct {
		what      string
		readWarns bool
		err       error
		want      result
	}{
		{"backups, read refused", true, refused, result{"b", "warn", "can't read", "allow reads"}},
		{"backups, read timed out", true, transport, result{"b", "warn", "can't read", "allow reads"}},
		{"archive, read refused", false, refused, result{"b", "fail", "can't read", "allow reads"}},
		{"archive, read timed out", false, transport, result{"b", "warn", "can't read", "allow reads; " + note}},
		{"archive, delete refused", false, &s3.CheckError{Stage: "delete", Err: &s3.Error{Op: "delete", Status: 403}}, result{"b", "warn", "can't read", "allow reads"}},
		{"backups, write refused", true, &s3.CheckError{Stage: "write", Err: &s3.Error{Op: "put", Status: 403}}, result{"b", "fail", "can't read", "allow reads"}},
	} {
		if got := s3BucketResult("b", target, tc.err, "can't read", "allow reads", tc.readWarns); got != tc.want {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.what, got, tc.want)
		}
	}
}

// checkS3Buckets gives each block its own meaning of a failed read.
func TestCheckS3BucketsReadStagePerBlock(t *testing.T) {
	orig := checkS3Bucket
	t.Cleanup(func() { checkS3Bucket = orig })
	checkS3Bucket = func(sc *config.BackupS3, prefix string) (s3.Target, error, error) {
		return s3.Target{Bucket: sc.Bucket}, nil, &s3.CheckError{Stage: "read", Err: &s3.Error{Op: "get", Status: 403, Code: "AccessDenied"}}
	}
	cfg := &config.Config{}
	cfg.Backups.S3 = readyS3("bk")
	cfg.SecurityLogs.Archive.S3 = readyS3("sec")
	got := checkS3Buckets(cfg)
	if len(got) != 2 || got[0].name != "backups bucket" || got[0].state != "warn" || got[1].name != "archive bucket" || got[1].state != "fail" {
		t.Errorf("results = %+v, want a warn for the backups bucket and a fail for the archive bucket", got)
	}
}
