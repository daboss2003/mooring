package web

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
)

// The values a deploy read are still held when its entry point masks its audit entry: the reset runs after it.
// The operator rotates the secret while the deploy runs (at the "publish" step), so at the deploy's end the store
// no longer holds the value the deploy read, which a failing service quotes.
func TestDeployAuditMaskUsesWhatTheDeployRead(t *testing.T) {
	const (
		read    = "rotated-example-0123456789"
		rotated = "rotated-newval-9876543210"
	)
	m := newMountDeploy(t)
	m.paced()
	saveShopSecret(t, m.e, "WORKER_TOKEN", read)
	m.docker.failUp(t, read)
	m.sha = gitObjStoreFixture(t, m.e.srv.gitObjectDir("shop"), mountReleaseYAML("          - {source: data, target: /data}\n")+
		"      "+read+":\n        image: alpine:3\n")
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	var done atomic.Bool
	m.e.srv.deployLogSeam = func(step, _ string) {
		if step == "publish" && done.CompareAndSwap(false, true) {
			saveShopSecret(t, m.e, "WORKER_TOKEN", rotated)
		}
	}
	body := postDeploy(t, m.e, "/apps/shop/git/deploy?sha="+m.sha)
	if !done.Load() || !strings.Contains(body, "[done — deployed with problems]") {
		t.Fatalf("premise: rotated=%v\n%s", done.Load(), body)
	}
	r := lastAuditDetail(t, m.e, "git_deploy")
	if strings.Contains(r.Detail, read) {
		t.Fatalf("LEAK: the audit detail quotes the value the deploy read: %q", r.Detail)
	}
	if !strings.Contains(r.Detail, "[redacted]: start failed") {
		t.Fatalf("audit detail %q", r.Detail)
	}
}

// The audit entry at a deploy's end is written on a context of its own: a deploy that ran out its deadline still
// gets its entry.
func TestDeployAuditEndIsDetachedFromTheDeploy(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.srv.auditDeployEnd(ctx, audit.Event{Actor: "operator", Action: "git_deploy", Target: "shop@0123456789ab", Outcome: audit.OK, Level: audit.Security, Detail: "x"})
	if rows := secAuditRows(t, e, "git_deploy"); len(rows) != 1 {
		t.Fatalf("audit rows after a deploy whose context ended: %+v", rows)
	}
}

// reportDeployProblems (deferred in deployRepoApp, so it runs after a deploy panic too) masks with the bounded
// masker: with the single connection held it Redacts after maskDeployTextWait instead of waiting.
func TestDeployProblemsMaskIsBoundedOnABusyDatabase(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.alertStore = nil // only the ⚠ lines: no alert write to wait on
	defer func(w time.Duration) { maskDeployTextWait = w }(maskDeployTextWait)
	maskDeployTextWait = 50 * time.Millisecond
	tx, err := e.srv.db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	done := make(chan []string, 1)
	go func() {
		var lines []string
		e.srv.reportDeployProblems("shop", []rolloutProblem{{Service: "web", Reason: "start failed: exit status 1"}}, func(l string) { lines = append(lines, l) })
		done <- lines
	}()
	select {
	case got := <-done:
		if len(got) != 1 || got[0] != "⚠ web: [redacted]" {
			t.Fatalf("lines %q", got)
		}
	case <-time.After(2 * time.Second):
		_ = tx.Rollback()
		<-done
		t.Fatal("reportDeployProblems waited on the busy database")
	}
}
