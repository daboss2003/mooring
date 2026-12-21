package web

import (
	"context"
	"os"
	"strings"
	"testing"
)

// keypairClashYAML declares JWT_KEY_PUB as a secret of its own before the keypair JWT_KEY, which makes that
// name: every deploy minted JWT_KEY_PUB and never JWT_KEY.
const keypairClashYAML = rulesHeader + `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      web:
        image: nginx:1.27
  secrets:
    - {name: JWT_KEY_PUB, generate: "hex:32"}
    - {name: JWT_KEY, generate: ed25519}
`

// A deployed definition from before the rule (an earlier version stored it) still reads, keeps its compose
// file, and gets a next_deploy record naming the rule at the line of the committed mooring.yaml.
func TestAppRulesRecordAKeypairNameClash(t *testing.T) {
	e, logs := rulesEnv(t, keypairClashYAML)
	e.srv.MigrateComposeFiles(context.Background())
	if _, err := os.Lstat(appComposeFile(e.srv, "shop")); err != nil {
		t.Fatalf("the compose file must be written: %v\n%s", err, logs)
	}
	rec := readRules(t, e)
	if rec.Kind != AppRulesNextDeploy || len(rec.Problems) != 1 {
		t.Fatalf("record = %+v", rec)
	}
	want := `secret "JWT_KEY_PUB": a keypair secret "JWT_KEY" already makes JWT_KEY_PUB (its public half); rename one of them`
	if p := rec.Problems[0]; p.Path != "spec.secrets[0]" || p.Rule != want || p.Line != lineOf(t, keypairClashYAML, "name: JWT_KEY_PUB") {
		t.Fatalf("problem = %+v, want %q at spec.secrets[0]", p, want)
	}
	if warns := logLines(logs, "WARN"); len(warns) != 1 || !strings.Contains(warns[0], "already makes JWT_KEY_PUB") {
		t.Fatalf("want one WARN line naming the rule:\n%s", logs)
	}
}
