package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/monitor"
)

// After a failed start, a release job's dependency counts as started only by a container the start may have
// started: one that is new, or one that was not already running, restarting or paused just before the start.
// When that first read failed (before is nil), every container in such a state counts.
func TestReleaseDepsRunningLeavesOutContainersThatRanBeforeTheStart(t *testing.T) {
	old, fresh := strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	for _, c := range []struct {
		name, id, state string
		before          map[string]bool
		want            bool
	}{
		{"old restarting", old, "restarting", map[string]bool{old: true}, false},
		{"old paused", old, "paused", map[string]bool{old: true}, false},
		{"old crash loop caught running", old, "running", map[string]bool{old: true}, false},
		{"old stopped one the start ran", old, "running", map[string]bool{}, true},
		{"new restarting", fresh, "restarting", map[string]bool{old: true}, true},
		{"first read failed", old, "restarting", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := redirectEnv(t)
			eng := newFakeEngine(t, &fakeCtr{ID: c.id, Name: "shop-db-1", Project: "shop", Service: "db", State: c.state})
			e.srv.docker = eng.client()
			got := e.srv.releaseDepsRunning(context.Background(), "shop", []string{"db"}, c.before)
			if (len(got) == 1) != c.want {
				t.Errorf("releaseDepsRunning = %q, want started=%v", got, c.want)
			}
		})
	}
}

// failDepUps makes the fake docker's dependency `up … -- db` exit 1 without changing any container (an image
// that can't be pulled, say).
func failDepUps(t *testing.T, m *mountDeploy) {
	t.Helper()
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	const stopProbe = "case \"$1\" in\nstop)\n"
	fail := "case \"$*\" in\n*\" up -d --no-deps --no-build\"*\" -- db\")\n\techo \"$*\" >> \"$d/failed\"\n\techo 'pull access denied' >&2\n\texit 1 ;;\nesac\n"
	patched := strings.Replace(string(body), stopProbe, fail+stopProbe, 1)
	if patched == string(body) {
		t.Fatal("test setup: the fake docker script changed shape")
	}
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
}

const depStartedLine = "db, which it started for the job, runs the new version"

// A dependency whose old container Docker was already restarting (a crash loop) when the deploy began, and whose
// start then failed without touching it, is not a dependency the deploy started: it doesn't run the new version,
// and its volumes go back to their previous owner.
func TestReleaseDepAlreadyRestartingBeforeAFailedStartIsNotStarted(t *testing.T) {
	for _, atOnce := range []bool{false, true} {
		name := map[bool]string{false: "paced", true: "all-at-once"}[atOnce]
		t.Run(name, func(t *testing.T) {
			dbID := strings.Repeat("cd", 32)
			db := &fakeCtr{ID: dbID, Name: "shop-db-1", Project: "shop", Service: "db", State: "restarting", Restart: "always"}
			m := newMountDeploy(t, db)
			if !atOnce {
				m.paced()
			}
			m.e.srv.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop",
					Services: []monitor.ServiceStatus{{Service: "db", ContainerID: dbID, Name: "shop-db-1", State: "restarting"}}}}}
			}
			failDepUps(t, m)
			m.failReleaseRuns(t)
			if _, err := m.deployWith(t, mountReleaseJobYAML(true), atOnce); err == nil {
				t.Fatalf("deploy must fail\n%s", m.output())
			}
			if m.failedCalls() == "" {
				t.Fatalf("test setup: the dependency's up must have been tried and failed\n%s", m.output())
			}
			if strings.Contains(m.output(), depStartedLine) {
				t.Errorf("the old, crash-looping db counts as a dependency the deploy started\n%s", m.output())
			}
		})
	}
}

// A release job's dependency start the start guard refused ran no docker command, so it started nothing, also
// when the app's containers can't be read afterwards (the socket proxy went down): as a refused service start.
func TestReleaseDepStartTheGuardRefusedIsNotStarted(t *testing.T) {
	for _, atOnce := range []bool{false, true} {
		name := map[bool]string{false: "paced", true: "all-at-once"}[atOnce]
		t.Run(name, func(t *testing.T) {
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
			m := newMountDeploy(t, web)
			web.Mounts = []fakeMount{m.bind("data", true)}
			if !atOnce {
				m.paced()
			}
			m.e.srv.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop"}}}
			}
			m.probe = func(l string) {
				if strings.HasPrefix(l, "release: starting what web depends on") {
					m.engine.mu.Lock()
					m.engine.failList = true // the socket proxy goes down here and stays down
					m.engine.mu.Unlock()
				}
			}
			if _, err := m.deployWith(t, mountReleaseJobYAML(true), atOnce); err == nil {
				t.Fatalf("deploy must fail\n%s", m.output())
			}
			if calls := strings.Join(m.docker.calls(), "\n"); strings.Contains(calls, " up ") || strings.Contains(calls, " run ") {
				t.Fatalf("test setup: the guard must refuse before compose runs:\n%s", calls)
			}
			if !strings.Contains(m.output(), "release: the deploy stopped before replacing any service") {
				t.Fatalf("test setup: the release must fail\n%s", m.output())
			}
			if strings.Contains(m.output(), depStartedLine) {
				t.Errorf("db counts as started although the start guard refused its start\n%s", m.output())
			}
		})
	}
}
