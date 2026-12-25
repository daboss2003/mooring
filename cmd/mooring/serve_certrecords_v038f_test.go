package main

import (
	"os"
	"strings"
	"testing"
)

// The one-time registration of the cert-binding records older releases left out runs from serve's start
// path: after the server and the edge hooks exist, before the renewal watcher, the webhook queue, the git
// poller and the dashboard can run anything that copies a key or deploys.
func TestServeRegistersCertBindingRecordsFirst(t *testing.T) {
	serve, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(serve)
	const call = "srv.RegisterCertBindingRecords(ctx)"
	if strings.Count(s, call) != 1 {
		t.Fatalf("cmd_serve.go has %q %d times, want once", call, strings.Count(s, call))
	}
	at := strings.Index(s, call)
	for _, before := range []string{"srv, err := web.New(", "edgeRecon.SetPoolDiscoverer(edgeIdxOnReconcile(refreshEdgeIdx, srv.DiscoverEdgePools))", "edgeRecon.SetStatusHook(srv.OnEdgeRouteStatus)"} {
		if i := strings.Index(s, before); i < 0 || i > at {
			t.Errorf("%q (at %d) must come before %q (at %d)", before, i, call, at)
		}
	}
	for _, after := range []string{"srv.RunCertRenewWatcher(", "srv.RunPendingDeploys(", "srv.RunGitPoller(", "srv.RunCron(", "runErr := srv.Run(ctx)"} {
		if i := strings.Index(s, after); i < 0 || i < at {
			t.Errorf("%q (at %d) must come after %q (at %d)", after, i, call, at)
		}
	}
	// Not inside a conditional block: it runs on every start (the marker makes it a no-op after the first).
	line := s[strings.LastIndex(s[:at], "\n")+1 : at]
	if line != "\t" {
		t.Errorf("the call must sit at serve's top level, indented %q", line)
	}
}
