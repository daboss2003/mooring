package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/monitor"
)

// mountReleaseJobYAML: web (binding data/sub) runs the release job; with deps it depends on db, which has no
// container, so the deploy starts db before the job.
func mountReleaseJobYAML(deps bool) string {
	y := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n" +
		"      web:\n        image: alpine:3\n        volumes:\n          - {source: data/sub, target: /sub}\n"
	if deps {
		y += "        depends_on: [db]\n      db:\n        image: postgres:16\n"
	}
	return y + "  release:\n    service: web\n    command: [/migrate]\n"
}

// failReleaseRuns makes the fake docker's `compose … run --rm …` (the release job) exit 3.
func (m *mountDeploy) failReleaseRuns(t *testing.T) {
	t.Helper()
	script := filepath.Join(m.docker.dir, "docker")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	const stopProbe = "case \"$1\" in\nstop)\n"
	failRun := "case \"$*\" in\n*\" run --rm \"*)\n\tprintf '%s\\n' \"$*\" >> \"$d/calls.log\"\n\techo 'migration failed' >&2\n\texit 3 ;;\nesac\n"
	patched := strings.Replace(string(body), stopProbe, failRun+stopProbe, 1)
	if patched == string(body) {
		t.Fatal("test setup: the fake docker script changed shape")
	}
	if err := os.WriteFile(script, []byte(patched), 0o755); err != nil {
		t.Fatal(err)
	}
}

// A failed release (the job, after its dependencies started or with none) ends before the new release's own
// services start, so the containers the deploy stopped before writing the run dir are started again, through
// the start guard; the deploy log says so, its "previous release keeps running" line names them, and both say
// which of the job's dependencies the deploy started.
func TestReleaseFailureStartsWhatTheMountStepStopped(t *testing.T) {
	for _, deps := range []bool{false, true} {
		name := "no dependencies"
		if deps {
			name = "after starting its dependencies"
		}
		t.Run(name, func(t *testing.T) {
			web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
			m := newMountDeploy(t, web)
			web.Mounts = []fakeMount{m.bind("data", true)}
			// The container view the release reads to find its dependencies with no running container.
			m.e.srv.snapFn = func() *monitor.Snapshot {
				return &monitor.Snapshot{At: time.Now(), DockerOK: true, Apps: []monitor.App{{Project: "shop"}}}
			}
			m.failReleaseRuns(t)
			err := m.deploy(t, mountReleaseJobYAML(deps))
			if err == nil || !strings.Contains(err.Error(), "release job failed") {
				t.Fatalf("want the release job to fail the deploy, got %v\n%s", err, m.output())
			}
			calls := m.docker.calls()
			stop, depsUp, run, start := m.index("stop -- "+webID, false), m.index(" up -d --no-deps --no-build --wait", true),
				m.index(" run --rm --no-deps -T -- web /migrate", true), m.index("start -- "+webID, false)
			if stop < 0 || run < stop || start < run || (deps && (depsUp < stop || depsUp > run)) || (!deps && depsUp >= 0) {
				t.Fatalf("want web stopped, [db started,] the job run, then web started again (stop %d, deps %d, run %d, start %d):\n%s",
					stop, depsUp, run, start, strings.Join(calls, "\n"))
			}
			out := m.output()
			prev := "release: the deploy stopped before replacing any service; the previous release keeps running, except the containers the deploy stopped before writing the new release (shop-web-1): the lines below say what happened to each"
			again := "started shop-web-1 again: the deploy ended before it started the new release"
			if deps {
				prev = "release: the deploy stopped before replacing any service; db, which it started for the job, runs the new version; the previous release keeps running, except the containers the deploy stopped before writing the new release (shop-web-1): the lines below say what happened to each"
				again += ", except db, which it started for the release job"
			}
			if i, j := strings.Index(out, prev), strings.Index(out, again); i < 0 || j < i {
				t.Fatalf("deploy log must say %q, then %q:\n%s", prev, again, out)
			}
			if strings.Contains(out, "stays stopped") {
				t.Fatalf("nothing stays stopped:\n%s", out)
			}
		})
	}
}

// What finishMountStops says for each container the deploy stopped: started again, refused by the start guard
// next to one that runs (removed: left stopped it could only start into the conflict, or Docker would start it
// by itself), running already, or gone (removed or replaced while the deploy ran — a dependency's up can
// recreate it). None of them fails the cleanup or stops the others.
func TestFinishMountStopsSaysWhatHappenedToEach(t *testing.T) {
	goneID, lateID := strings.Repeat("d4", 32), strings.Repeat("e5", 32)
	running := &fakeCtr{ID: otherID, Name: "shop-run-1", Project: "shop", Service: "run", State: "running"}
	inner := &fakeCtr{ID: workerID, Name: "shop-in-1", Project: "shop", Service: "in", State: "exited"}
	ok := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "exited"}
	late := &fakeCtr{ID: lateID, Name: "shop-late-1", Project: "shop", Service: "late", State: "exited"}
	m := newMountDeploy(t, running, inner, ok, late)
	running.Mounts = []fakeMount{m.bind("data", true)}
	inner.Mounts = []fakeMount{m.bind("data/sub", false)}
	ok.Mounts = []fakeMount{m.bind("cache", true)}
	late.Mounts = []fakeMount{m.bind("data/sub", false)}
	stopped := []mountUser{
		{id: goneID, name: "shop-old-1"},
		{id: otherID, name: "shop-run-1"},
		{id: workerID, name: "shop-in-1"},
		{id: webID, name: "shop-web-1"},
	}
	var lines []string
	m.e.srv.finishMountStops(&mountStops{slug: "shop", stopped: stopped}, true, func(l string) { lines = append(lines, l) })
	want := []string{
		"shop-old-1 (d4d4d4d4d4d4) was not started again: that container no longer exists (it was removed or replaced while the deploy ran)",
		"shop-run-1 was not started again: it is running already",
		"started shop-web-1 again: the deploy ended before it started the new release",
		"removed shop-in-1 rather than leave it stopped: container shop-run-1 of this app can write data, which contains data/sub that it mounts; the deploy ended before it started the new release",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lines:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if c := m.docker.calls(); len(c) != 2 || c[0] != "start -- "+webID || c[1] != "rm -f -- "+workerID {
		t.Fatalf("only shop-web-1 may be started and shop-in-1 removed: %q", c)
	}

	// Once the deploy started the new release, nothing is started again: what still exists and isn't running
	// is removed (compose didn't replace it), a gone one was replaced (no line), a running one stays.
	stopped = append(stopped, mountUser{id: lateID, name: "shop-late-1"})
	lines = nil
	m.e.srv.finishMountStops(&mountStops{slug: "shop", stopped: stopped, started: true}, true, func(l string) { lines = append(lines, l) })
	want = []string{
		"shop-run-1 was not removed: it is running",
		"shop-web-1 was not removed: it is running",
		"removed shop-late-1: it was stopped before writing the new release, and the deploy had started the new release when it failed",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("after the start, lines:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if c := m.docker.calls(); len(c) != 3 || c[2] != "rm -f -- "+lateID {
		t.Fatalf("only shop-late-1 may be removed, nothing started: %q", c)
	}
	// After a deploy that succeeded, the ones removed are gone: only the running ones get a line.
	lines = nil
	m.e.srv.finishMountStops(&mountStops{slug: "shop", stopped: stopped, started: true}, false, func(l string) { lines = append(lines, l) })
	if want := "shop-run-1 was not removed: it is running\nshop-web-1 was not removed: it is running"; strings.Join(lines, "\n") != want {
		t.Fatalf("a successful deploy: %q", lines)
	}
	if c := m.docker.calls(); len(c) != 3 {
		t.Fatalf("nothing more may run: %q", c)
	}
}
