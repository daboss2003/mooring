package web

import (
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/definition"
)

// Every deploy recomputes the app's rules record: a deploy of a definition that breaks no rule removes a
// record an earlier start wrote.
func TestDeployRecomputesTheRulesRecord(t *testing.T) {
	m := newMountDeploy(t)
	m.e.srv.defStore = definition.NewStore(m.e.srv.db, make([]byte, 32))
	stale := &AppRules{Version: appRulesVersion, Kind: AppRulesBlocked, Source: "git", File: "mooring.yaml",
		CheckedAt: time.Now().UTC().Format(time.RFC3339), Problems: []RuleProblem{{Rule: "an old rule"}}}
	if err := m.e.srv.writeAppRules("shop", stale); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.e.srv.readAppRules("shop"); !ok {
		t.Fatal("the stale record was not written")
	}
	if err := m.deploy(t, mountReleaseYAML("          - {source: data, target: /data}\n")); err != nil {
		t.Fatalf("deploy: %v\n%s", err, m.output())
	}
	if rec, ok := m.e.srv.readAppRules("shop"); ok {
		t.Errorf("the deploy left the record of its previous definition: %+v", rec)
	}
}
