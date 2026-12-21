package dockerexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// guardRunner is an armed runner whose fake docker logs each call ("$*") to calls.log, and a guard that
// records each request and returns refuse (nil = allow).
type guardRunner struct {
	r      *Runner
	log    string
	mu     sync.Mutex
	reqs   []StartRequest
	refuse error
	held   []bool // whether the slot was held when the guard ran
}

func newGuardRunner(t *testing.T) *guardRunner {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	fake := filepath.Join(dir, "fakedocker")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+log+"'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	g := &guardRunner{log: log}
	g.r = NewRunner(NewSemaphore(), true, "")
	g.r.binary = fake
	g.r.SetStartGuard(func(_ context.Context, req StartRequest) error {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.reqs = append(g.reqs, req)
		// The guard runs with the slot held: a TryAcquire must fail.
		free := g.r.sem.TryAcquire()
		if free {
			g.r.sem.Release()
		}
		g.held = append(g.held, !free)
		return g.refuse
	})
	return g
}

func (g *guardRunner) calls() []string {
	b, _ := os.ReadFile(g.log)
	s := strings.TrimSpace(string(b))
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func (g *guardRunner) requests() []StartRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]StartRequest(nil), g.reqs...)
}

var (
	idA = strings.Repeat("a1", 32)
	idB = strings.Repeat("b2", 32)
)

// Every compose action that can create or start a container goes through the guard, with the slot held,
// and a refusal executes nothing.
func TestStartGuardComposeStarts(t *testing.T) {
	ctx := context.Background()
	for _, action := range [][]string{{"up", "-d"}, {"run", "--rm"}, {"create"}, {"start"}, {"restart"}, {"scale", "web=2"}, {"--dry-run", "up"}, {"watch"}} {
		g := newGuardRunner(t)
		job := Job{Project: "shop", ConfigFiles: []string{"/c.yml"}, Action: action, Service: "web"}
		if err := g.r.Run(ctx, job, nil); err != nil {
			t.Fatalf("%v: %v", action, err)
		}
		reqs := g.requests()
		if len(reqs) != 1 || reqs[0].Job == nil || reqs[0].Job.Project != "shop" || reqs[0].Job.Service != "web" || len(reqs[0].IDs) != 0 {
			t.Fatalf("%v: guard requests = %+v", action, reqs)
		}
		if !g.held[0] {
			t.Errorf("%v: the guard must run with the docker slot held", action)
		}
		if len(g.calls()) != 1 {
			t.Errorf("%v: an allowed call must run: %q", action, g.calls())
		}

		g.refuse = errors.New("not started: no")
		for name, run := range map[string]func() error{
			"Run":         func() error { return g.r.Run(ctx, job, nil) },
			"RunHeld":     func() error { return heldDo(g.r, func() error { return g.r.RunHeld(ctx, job, nil) }) },
			"RunInternal": func() error { return g.r.RunInternal(ctx, job, nil) },
		} {
			if err := run(); err == nil || err.Error() != "not started: no" {
				t.Errorf("%v %s: a refusal must be returned as is, got %v", action, name, err)
			}
		}
		if got := g.calls(); len(got) != 1 {
			t.Errorf("%v: a refused call must execute nothing: %q", action, got)
		}
	}
}

// Calls that never start a container don't consult the guard (a stop must never be refused).
func TestStartGuardNotCalledForOtherActions(t *testing.T) {
	ctx := context.Background()
	g := newGuardRunner(t)
	g.refuse = errors.New("must not be asked")
	for _, action := range [][]string{{"ps", "-q"}, {"config", "--hash=*"}, {"build", "--", "web"}, {"stop"}, {"down", "--remove-orphans"}, {"rm", "-f"}, {"kill"}, {"pull"}, {"images"}, {"logs"}, {"pause"}, {"unpause"}} {
		if err := g.r.Run(ctx, Job{Project: "shop", Action: action}, nil); err != nil {
			t.Errorf("%v: %v", action, err)
		}
	}
	if err := g.r.RemoveContainers(ctx, []string{idA}, nil); err != nil {
		t.Error(err)
	}
	if err := g.r.StopContainers(ctx, []string{idA}, nil); err != nil {
		t.Error(err)
	}
	if _, err := g.r.CaptureTry(ctx, []string{"image", "inspect", "x"}); err != nil {
		t.Error(err)
	}
	if err := g.r.PruneImages(ctx, nil); err != nil {
		t.Error(err)
	}
	if reqs := g.requests(); len(reqs) != 0 {
		t.Fatalf("the guard was asked about calls that start nothing: %+v", reqs)
	}
}

// The four by-id start methods go through the guard with their ids and verb.
func TestStartGuardByID(t *testing.T) {
	ctx := context.Background()
	g := newGuardRunner(t)
	ids := []string{idA, idB}
	cases := []struct {
		verb string
		run  func() error
	}{
		{"start", func() error { return g.r.StartContainers(ctx, ids, nil) }},
		{"start", func() error { return heldDo(g.r, func() error { return g.r.StartContainersHeld(ctx, ids, nil) }) }},
		{"restart", func() error { return g.r.RestartContainers(ctx, ids, nil) }},
		{"restart", func() error { return heldDo(g.r, func() error { return g.r.RestartContainersHeld(ctx, ids, nil) }) }},
	}
	for i, tc := range cases {
		if err := tc.run(); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		req := g.requests()[i]
		if req.Job != nil || req.Verb != tc.verb || strings.Join(req.IDs, ",") != idA+","+idB {
			t.Errorf("case %d: request %+v", i, req)
		}
		if !g.held[i] {
			t.Errorf("case %d: the guard must run with the docker slot held", i)
		}
	}
	if n := len(g.calls()); n != 4 {
		t.Fatalf("allowed calls must run, got %q", g.calls())
	}
	g.refuse = errors.New("not started")
	for i, tc := range cases {
		if err := tc.run(); err == nil {
			t.Errorf("case %d: a refusal must fail the call", i)
		}
	}
	if n := len(g.calls()); n != 4 {
		t.Fatalf("refused calls must execute nothing, got %q", g.calls())
	}
}

// A start or restart by id passes only container ids, after a `--`, with or without a guard installed.
func TestStartByIDArgv(t *testing.T) {
	ctx := context.Background()
	g := newGuardRunner(t)
	g.r.SetStartGuard(nil)
	if err := g.r.StartContainers(ctx, []string{idA, idB[:12]}, nil); err != nil {
		t.Fatal(err)
	}
	if err := g.r.RestartContainers(ctx, []string{idA}, nil); err != nil {
		t.Fatal(err)
	}
	if got := g.calls(); len(got) != 2 || got[0] != "start -- "+idA+" "+idB[:12] || got[1] != "restart -- "+idA {
		t.Fatalf("argv = %q", got)
	}
	for _, bad := range [][]string{
		{"--help"}, {"-a"}, {"--time=0"}, {"web-1"}, {idA, "--attach"}, {strings.ToUpper(idA)}, {idA[:11]}, {idA + "0"}, {""}, {idA + " x"},
	} {
		for name, run := range map[string]func() error{
			"StartContainers":       func() error { return g.r.StartContainers(ctx, bad, nil) },
			"RestartContainers":     func() error { return g.r.RestartContainers(ctx, bad, nil) },
			"StartContainersHeld":   func() error { return heldDo(g.r, func() error { return g.r.StartContainersHeld(ctx, bad, nil) }) },
			"RestartContainersHeld": func() error { return heldDo(g.r, func() error { return g.r.RestartContainersHeld(ctx, bad, nil) }) },
		} {
			if err := run(); err == nil {
				t.Errorf("%s(%q) must be refused", name, bad)
			}
		}
	}
	if got := g.calls(); len(got) != 2 {
		t.Fatalf("refused starts must execute nothing: %q", got)
	}
	// The ids are checked before the guard is asked.
	g = newGuardRunner(t)
	if err := g.r.StartContainers(ctx, []string{"--help"}, nil); err == nil || len(g.requests()) != 0 {
		t.Fatalf("a bad id must be refused before the guard: %v %+v", err, g.requests())
	}
}

// Without a guard the runner behaves as before.
func TestNoStartGuardRuns(t *testing.T) {
	g := newGuardRunner(t)
	g.r.SetStartGuard(nil)
	if err := g.r.Run(context.Background(), Job{Project: "shop", Action: []string{"up", "-d"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := g.r.StartContainers(context.Background(), []string{idA}, nil); err != nil {
		t.Fatal(err)
	}
	if len(g.calls()) != 2 || len(g.requests()) != 0 {
		t.Fatalf("calls %q requests %+v", g.calls(), g.requests())
	}
}

// StopContainers takes only container ids (hex), runs `docker stop -- <ids>` under the write gate, and
// executes nothing for an empty or hostile list.
func TestStopContainersAbuse(t *testing.T) {
	ctx := context.Background()
	g := newGuardRunner(t)
	if err := g.r.StopContainers(ctx, []string{idA, idB[:12]}, nil); err != nil {
		t.Fatal(err)
	}
	if got := g.calls(); len(got) != 1 || got[0] != "stop -- "+idA+" "+idB[:12] {
		t.Fatalf("argv = %q", got)
	}
	for _, bad := range [][]string{
		{"-t"}, {"--time=0"}, {"web-1"}, {idA, "--help"}, {strings.ToUpper(idA)}, {idA[:11]}, {idA + "0"}, {""}, {idA + " x"}, {"../" + idA},
	} {
		if err := g.r.StopContainers(ctx, bad, nil); err == nil {
			t.Errorf("StopContainers(%q) must be refused", bad)
		}
		if err := heldDo(g.r, func() error { return g.r.StopContainersHeld(ctx, bad, nil) }); err == nil {
			t.Errorf("StopContainersHeld(%q) must be refused", bad)
		}
	}
	if err := g.r.StopContainers(ctx, nil, nil); err != nil {
		t.Errorf("an empty list is a no-op: %v", err)
	}
	if got := g.calls(); len(got) != 1 {
		t.Fatalf("refused stops must execute nothing: %q", got)
	}
	off := NewRunner(NewSemaphore(), false, "small")
	off.binary = "/nonexistent"
	if err := off.StopContainers(ctx, []string{idA}, nil); err != ErrWritePlaneDisabled {
		t.Errorf("a disabled write plane: %v", err)
	}
}

// A raw docker call can't start a container behind the guard's back: only the commands Mooring runs raw are
// allowed (the sidecars' run and read-only queries), nothing may come before the command, and a raw `run`
// may mount only named volumes.
func TestRawArgvCannotStartPastTheGuard(t *testing.T) {
	ctx := context.Background()
	g := newGuardRunner(t)
	allowed := [][]string{
		{"run", "--rm", "--network", "none", "-v", "shop_data:/data:ro", "busybox:1.36", "tar", "-c", "-C", "/data", "."},
		{"run", "--rm", "-i", "--network", "none", "-v", "shop_data:/data", "busybox:1.36", "tar", "-x", "-v", "/x"},
		{"run", "--rm", "--network=shop_default", "--env-file", "/e", "postgres:16", "pg_dump", "-v"},
		{"run", "--rm", "--network", "none", "-v", "9vol:/v", "busybox:1.36", "stat", "/v"},
		{"run", "--rm", "--network", "none", "-v", "shop_data:/data:ro", "--", "busybox:1.36", "tar", "-c", "."},
		{"image", "inspect", "--format", "{{.Id}}", "--", "x"},
		{"image", "inspect", "x", "--format", "{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}"},
		{"buildx", "imagetools", "inspect", "x", "--format", "{{.Manifest.Digest}}"},
		{"container", "inspect", "--", idA},
		{"volume", "ls", "--filter", "label=com.docker.compose.project=shop", "-q"},
		{"ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project=shop"},
		{"info", "--format", "{{.ID}}"},
	}
	for _, argv := range allowed {
		if err := g.r.RunStream(ctx, argv, &strings.Builder{}, nil); err != nil {
			t.Errorf("%q must run: %v", argv, err)
		}
	}
	refused := [][]string{
		{"start", idA},
		{"restart", idA},
		{"compose", "-p", "shop", "up", "-d"},
		{"container", "start", idA},
		{"container", "restart", idA},
		{"container", "run", "alpine"},
		{"container", "create", "alpine"},
		{"run", "--rm", "-v", "/:/host", "alpine"},
		{"run", "--rm", "-v", "/var/lib/mooring-apps/shop/data:/d", "alpine"},
		{"run", "--rm", "-v", "./data:/d", "alpine"},
		{"run", "--rm", "--volume=/etc:/etc", "alpine"},
		{"run", "--rm", "--volume", "~/x:/x", "alpine"},
		{"run", "--rm", "-v", "/anon", "alpine"},
		{"run", "--rm", "--mount", "type=bind,source=/,target=/h", "alpine"},
		{"run", "--rm", "--mount=type=volume,source=v,target=/v", "alpine"},
		{"run", "--rm", "--volumes-from", idA, "alpine"},
		{"run", "--rm", "--privileged", "alpine"},
		{"run", "--rm", "-v"},
		{"run", "--rm", "--"},
		{"create", "-v", "/:/h", "alpine"},
		{"create", "alpine"},
		{"run", "-v/:/h", "alpine"},
		// docker CLI 29 reads a source that starts with "." as a path relative to the working directory.
		{"run", "--rm", "-v", "..:/h", "alpine"},
		{"run", "--rm", "-v", ".:/h", "alpine"},
		{"run", "--rm", "-v", ".x:/h", "alpine"},
		{"run", "--rm", "--volume=.x:/h", "alpine"},
		{"run", "--rm", "-v_x:/h", "alpine"},
		// A global flag before the command used to skip every check.
		{"--context", "x", "run", "-v", "/:/h", "alpine"},
		{"-H", "unix:///var/run/docker.sock", "start", idA},
		{"--debug", "info"},
		{"-v", "/:/h", "run", "alpine"},
		// Commands Mooring never runs raw.
		{"service", "create", "--mount", "type=bind,source=/,target=/h", "alpine"},
		{"container", "update", "--restart", "always", idA},
		{"container", "ls"},
		{"exec", idA, "sh"},
		{"cp", "/etc/passwd", idA + ":/x"},
		{"update", "--restart", "always", idA},
		{"volume", "create", "--opt", "type=none", "--opt", "o=bind", "--opt", "device=/", "v"},
		{"image", "load"},
		{"buildx", "build", "."},
		{"buildx", "imagetools", "create", "x"},
		{"stack", "deploy", "x"},
		{"plugin", "install", "x"},
		{""},
	}
	for _, argv := range refused {
		if err := g.r.RunStream(ctx, argv, &strings.Builder{}, nil); err == nil {
			t.Errorf("%q must be refused", argv)
		}
		if _, err := g.r.CaptureTry(ctx, argv); err == nil {
			t.Errorf("CaptureTry %q must be refused", argv)
		}
		if err := g.r.RunStreamStdin(ctx, argv, strings.NewReader(""), nil); err == nil {
			t.Errorf("RunStreamStdin %q must be refused", argv)
		}
	}
	if got := len(g.calls()); got != len(allowed) {
		t.Fatalf("refused raw calls must execute nothing: %q", g.calls())
	}
	if len(g.requests()) != 0 {
		t.Fatalf("raw calls never reach the guard: %+v", g.requests())
	}
	if err := rawArgvRefusal([]string{"--context", "x", "run", "alpine"}); err == nil || !strings.Contains(err.Error(), "nothing may come before the command") {
		t.Errorf("a global flag first: %v", err)
	}
}

// heldDo runs f while holding the runner's slot, as a *Held caller does.
func heldDo(r *Runner, f func() error) error {
	if err := r.sem.Acquire(context.Background()); err != nil {
		return err
	}
	defer r.sem.Release()
	return f()
}

// RemoveContainers takes only container ids (hex) and passes them after a `--`, held or not, so a value read
// back from docker can never become a flag of `docker rm`.
func TestRemoveContainersAbuse(t *testing.T) {
	ctx := context.Background()
	g := newGuardRunner(t)
	if err := g.r.RemoveContainers(ctx, []string{idA, idB[:12]}, nil); err != nil {
		t.Fatal(err)
	}
	if err := heldDo(g.r, func() error { return g.r.RemoveContainersHeld(ctx, []string{idB}, nil) }); err != nil {
		t.Fatal(err)
	}
	if got := g.calls(); len(got) != 2 || got[0] != "rm -f -- "+idA+" "+idB[:12] || got[1] != "rm -f -- "+idB {
		t.Fatalf("argv = %q", got)
	}
	for _, bad := range [][]string{
		{"-v"}, {"--volumes"}, {"web-1"}, {idA, "--link"}, {strings.ToUpper(idA)}, {idA[:11]}, {idA + "0"}, {""}, {idA + " x"},
	} {
		if err := g.r.RemoveContainers(ctx, bad, nil); err == nil {
			t.Errorf("RemoveContainers(%q) must be refused", bad)
		}
		if err := heldDo(g.r, func() error { return g.r.RemoveContainersHeld(ctx, bad, nil) }); err == nil {
			t.Errorf("RemoveContainersHeld(%q) must be refused", bad)
		}
	}
	if got := g.calls(); len(got) != 2 {
		t.Fatalf("refused removals must execute nothing: %q", got)
	}
}

// ReapOneOffHeld removes only the container ids `docker ps` printed, after a `--`; any other line is dropped.
func TestReapOneOffPassesOnlyIDs(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	fake := filepath.Join(dir, "fakedocker")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + log + "'\n" +
		"if [ \"$1\" = ps ]; then printf '%s\\n' '" + idA + "' '--volumes' 'web-1' '" + idB + "'; fi\nexit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := NewRunner(NewSemaphore(), true, "")
	r.binary = fake
	heldDo(r, func() error { r.ReapOneOffHeld(context.Background(), "shop"); return nil })
	b, _ := os.ReadFile(log)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || lines[1] != "rm -f -- "+idA+" "+idB {
		t.Fatalf("calls = %q", lines)
	}
}
