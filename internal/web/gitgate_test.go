package web

import "testing"

// discoverUnderGate gives the git-deploy gate back even when the discovery panics: a gate left held would
// refuse every deploy, fetch and connect until a restart.
func TestDiscoverUnderGateReleasesOnAPanic(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	func() {
		defer func() { _ = recover() }()
		e.srv.discoverUnderGate(func() ([]discoveredFile, error) { panic("discovery failed") })
	}()
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("the git-deploy gate is still held after a panic in the discovery")
	}
	e.srv.gitDeploy.Release()
}
