package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/docker"
)

// failingOpenDaemonAlerts makes openDaemonAlerts fail on its first n calls, then read the store; calls counts
// every call.
func failingOpenDaemonAlerts(t *testing.T, n int) *int {
	t.Helper()
	calls := new(int)
	old := openDaemonAlerts
	openDaemonAlerts = func(ctx context.Context, s *Server) (map[string]string, error) {
		*calls++
		if *calls <= n {
			return nil, errors.New("database is locked")
		}
		return old(ctx, s)
	}
	t.Cleanup(func() { openDaemonAlerts = old })
	return calls
}

// daemonOutbox lists the docker_daemon_mismatch rows as "<transition> <dedupe key>".
func daemonOutbox(t *testing.T, e *testEnv) []string {
	t.Helper()
	rows, err := e.srv.db.Query(`SELECT transition, dedupe_key FROM alert_outbox WHERE kind = 'docker_daemon_mismatch' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var tr, key string
		if err := rows.Scan(&tr, &key); err != nil {
			t.Fatal(err)
		}
		out = append(out, tr+" "+key)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// After a restart, while the open mismatch alert can't be read from the outbox, no mismatch alert fires or
// resolves (a Warn log says why), though the verdict still pauses writes; the next comparison reads it again,
// and once it can, the alert open from before the restart is kept (no second one) and resolves on a match.
// Once read, the outbox is never read again.
func TestDaemonAlertReadoptionWaitsForRead(t *testing.T) {
	ctx := context.Background()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if err := e.srv.alertStore.EnqueueInfra(ctx, alert.Outbox{
		Kind: "docker_daemon_mismatch", Level: alert.LevelCritical, Transition: "firing", DedupeKey: daemonMismatchKey,
	}); err != nil {
		t.Fatal(err)
	}
	calls := failingOpenDaemonAlerts(t, 2)
	want := []string{"firing " + daemonMismatchKey}

	// Still on two daemons, the outbox unreadable: no second alert, but writes pause.
	e.srv.recordDaemonCheck(ctx, docker.Info{ID: "A"}, "B")
	if got := daemonOutbox(t, e); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("unread, mismatch: outbox %q, want %q", got, want)
	}
	if !e.srv.DaemonMismatch() {
		t.Error("a mismatch must pause writes while the outbox can't be read")
	}
	if !strings.Contains(logs.String(), "docker daemon alerts: the alert open before the restart can't be read; no daemon mismatch alert is raised or resolved until it can") {
		t.Errorf("no Warn log:\n%s", logs.String())
	}
	// Fixed, the outbox still unreadable: the open alert is not resolved yet (nor anything else sent).
	e.srv.recordDaemonCheck(ctx, docker.Info{ID: "B"}, "B")
	if got := daemonOutbox(t, e); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("unread, match: outbox %q, want %q", got, want)
	}
	if e.srv.DaemonMismatch() {
		t.Error("a match must resume writes while the outbox can't be read")
	}
	// Broken again, and now the outbox reads: the open alert is adopted, no second one fires.
	e.srv.recordDaemonCheck(ctx, docker.Info{ID: "A"}, "B")
	if got := daemonOutbox(t, e); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("read, mismatch: outbox %q, want %q", got, want)
	}
	// Fixed: it resolves.
	e.srv.recordDaemonCheck(ctx, docker.Info{ID: "B"}, "B")
	want = append(want, "resolved "+daemonMismatchKey)
	if got := daemonOutbox(t, e); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("read, match: outbox %q, want %q", got, want)
	}
	// Broken again: a new alert fires, from memory, without reading the outbox again.
	e.srv.recordDaemonCheck(ctx, docker.Info{ID: "A"}, "B")
	want = append(want, "firing "+daemonMismatchKey)
	if got := daemonOutbox(t, e); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("new mismatch: outbox %q, want %q", got, want)
	}
	if *calls != 3 {
		t.Errorf("the outbox was read %d times, want 3 (two failures, then once)", *calls)
	}
}

// With no alert open before the restart, a mismatch found while the outbox can't be read fires once it can.
func TestDaemonAlertFiresOnceReadoptionReads(t *testing.T) {
	ctx := context.Background()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.log = quietWebLog()
	failingOpenDaemonAlerts(t, 1)
	e.srv.recordDaemonCheck(ctx, docker.Info{ID: "A"}, "B")
	if got := daemonOutbox(t, e); len(got) != 0 {
		t.Errorf("unread: outbox %q, want nothing", got)
	}
	e.srv.recordDaemonCheck(ctx, docker.Info{ID: "A"}, "B")
	if got, want := daemonOutbox(t, e), []string{"firing " + daemonMismatchKey}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("read: outbox %q, want %q", got, want)
	}
}
