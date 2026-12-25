package main

import (
	"os"
	"strings"
	"testing"
)

// The edge renders the API deploy route from the dashboard's union of deploy-token ranges: serve hands
// the reconciler the server's accessor once the server exists, with the other web hooks.
func TestServeWiresAPIDeployRanges(t *testing.T) {
	serve, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(serve)
	const wire = "edgeRecon.SetAPIDeployRanges(srv.APIDeployRanges)"
	if strings.Count(s, wire) != 1 {
		t.Fatalf("cmd_serve.go has %q %d times, want once", wire, strings.Count(s, wire))
	}
	// After the server is built, inside the block that wires the edge to it.
	built := strings.Index(s, "srv, err := web.New(")
	pool := strings.Index(s, "edgeRecon.SetPoolDiscoverer(edgeIdxOnReconcile(refreshEdgeIdx, srv.DiscoverEdgePools))")
	at := strings.Index(s, wire)
	if built < 0 || pool < 0 || at < built || at < pool || at-pool > 400 {
		t.Errorf("%q at %d; want it next to SetPoolDiscoverer (%d), after web.New (%d)", wire, at, pool, built)
	}
}
