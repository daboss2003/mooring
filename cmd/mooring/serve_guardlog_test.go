package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/siem"
)

// capsBin is a binary file the gate can stat; its version comes from the fake reader.
func capsBin(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "caddy")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

type versionReads struct {
	n    int
	v    edge.Version
	err  error
	bins []string
}

func (r *versionReads) read(_ context.Context, bin string) (edge.Version, error) {
	r.n++
	r.bins = append(r.bins, bin)
	return r.v, r.err
}

func newTestGate(r *versionReads) (*caddyCapsGate, *bytes.Buffer) {
	var buf bytes.Buffer
	g := newCaddyCapsGate(slog.New(slog.NewTextHandler(&buf, nil)))
	g.version = r.read
	return g, &buf
}

var (
	v276  = edge.Version{Major: 2, Minor: 7, Patch: 6}
	v211  = edge.Version{Major: 2, Minor: 11}
	v2119 = edge.Version{Major: 2, Minor: 11, Patch: 9}
)

// One version read gives both: the marker from 2.8.0, the 0-RTT refusal from 2.11.0; an unreadable
// version gives neither, and the caps say it wasn't read.
func TestCaddyCapsGateVersions(t *testing.T) {
	for _, c := range []struct {
		name string
		v    edge.Version
		err  error
		want edge.CaddyCaps
	}{
		{"2.6.2", edge.Version{Major: 2, Minor: 6, Patch: 2}, nil, edge.CaddyCaps{Known: true}},
		{"2.7.6", v276, nil, edge.CaddyCaps{Known: true}},
		{"2.8.0", edge.Version{Major: 2, Minor: 8}, nil, edge.CaddyCaps{Known: true, GuardLog: true}},
		{"2.10.9", edge.Version{Major: 2, Minor: 10, Patch: 9}, nil, edge.CaddyCaps{Known: true, GuardLog: true}},
		{"2.11.0", v211, nil, edge.CaddyCaps{Known: true, GuardLog: true, Refuse0RTT: true}},
		{"2.11.9", v2119, nil, edge.CaddyCaps{Known: true, GuardLog: true, Refuse0RTT: true}},
		{"3.0.0", edge.Version{Major: 3}, nil, edge.CaddyCaps{Known: true, GuardLog: true, Refuse0RTT: true}},
		{"unreadable", edge.Version{}, errors.New("exec: no such file"), edge.CaddyCaps{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, _ := newTestGate(&versionReads{v: c.v, err: c.err})
			if got := g.caps(); got != (edge.CaddyCaps{}) {
				t.Fatalf("before any read: %+v, want unknown", got)
			}
			g.check(context.Background(), 0, capsBin(t, "x"))
			if got := g.caps(); got != c.want {
				t.Fatalf("caps = %+v, want %+v", got, c.want)
			}
		})
	}
}

// A binary already read isn't run again; a changed file or a failed read is.
func TestCaddyCapsGateRereadsOnlyChangedFiles(t *testing.T) {
	r := &versionReads{v: v211}
	g, _ := newTestGate(r)
	bin := capsBin(t, "one")
	ctx := context.Background()
	g.check(ctx, 0, bin)
	n, _ := g.launched(bin)
	g.check(ctx, n, bin)
	if r.n != 1 {
		t.Fatalf("same file read %d times, want 1", r.n)
	}
	// A package upgrade replaces the file: older now, so both go off.
	r.v = v276
	if err := os.WriteFile(bin, []byte("replaced, longer"), 0o755); err != nil {
		t.Fatal(err)
	}
	n, _ = g.launched(bin)
	g.check(ctx, n, bin)
	if c := g.caps(); r.n != 2 || c.GuardLog || c.Refuse0RTT || !c.Known {
		t.Fatalf("replaced file: reads %d (want 2), caps %+v", r.n, c)
	}
	// A failed read is retried at the next launch.
	r.err = errors.New("timeout")
	if err := os.WriteFile(bin, []byte("third"), 0o755); err != nil {
		t.Fatal(err)
	}
	n, _ = g.launched(bin)
	g.check(ctx, n, bin)
	r.err, r.v = nil, v211
	n, known := g.launched(bin)
	g.check(ctx, n, bin)
	if c := g.caps(); known || r.n != 4 || !c.Refuse0RTT {
		t.Fatalf("after a failed read: known %v (want false), reads %d (want 4), caps %+v", known, r.n, c)
	}
}

// The cache key holds the modification time: a file rewritten with the same size and bytes (a package
// reinstall) is read again; one left alone is not.
func TestCaddyCapsGateRereadsOnMtimeChange(t *testing.T) {
	r := &versionReads{v: v211}
	g, _ := newTestGate(r)
	bin := capsBin(t, "same bytes")
	ctx := context.Background()
	g.check(ctx, 0, bin)
	if _, known := g.launched(bin); !known {
		t.Fatal("an untouched file isn't known")
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(bin, later, later); err != nil {
		t.Fatal(err)
	}
	n, known := g.launched(bin)
	g.check(ctx, n, bin)
	if known || r.n != 2 {
		t.Fatalf("mtime changed: known %v (want false), reads %d (want 2)", known, r.n)
	}
}

// A link to the file reads as the file itself (/proc/<pid>/exe and the path Caddy was launched from).
func TestCaddyCapsGateLinkIsSameFile(t *testing.T) {
	r := &versionReads{v: v211}
	g, _ := newTestGate(r)
	bin := capsBin(t, "x")
	link := filepath.Join(t.TempDir(), "exe")
	if err := os.Symlink(bin, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	g.check(context.Background(), 0, bin)
	if _, known := g.launched(link); !known {
		t.Fatal("the link to the file read isn't known")
	}
	if r.n != 1 {
		t.Fatalf("file and link read %d times, want 1", r.n)
	}
}

// One WARN when the marker goes off, none while it stays off, one INFO when it comes back; nothing at
// a start on a new enough Caddy.
func TestCaddyCapsGateLogsMarkerChanges(t *testing.T) {
	r := &versionReads{v: v211}
	g, buf := newTestGate(r)
	ctx := context.Background()
	relaunch := func(body string) {
		bin := capsBin(t, body)
		n, _ := g.launched(bin)
		g.check(ctx, n, bin)
	}
	g.check(ctx, 0, capsBin(t, "a"))
	if buf.Len() != 0 {
		t.Fatalf("a start on Caddy 2.11 logged: %s", buf)
	}
	r.v = v276
	relaunch("b")
	relaunch("c")
	out := buf.String()
	if n := strings.Count(out, "level=WARN"); n != 1 || !strings.Contains(out, "older than 2.8.0") || !strings.Contains(out, "sudo mooring setup") {
		t.Fatalf("want one WARN naming the version and the fix, got:\n%s", out)
	}
	r.v = v211
	relaunch("d")
	if !strings.Contains(buf.String(), "level=INFO") {
		t.Fatalf("no INFO when the marker came back:\n%s", buf)
	}
}

// With automated response on, the WARN about a version that couldn't be read says the edge serves no
// HTTP/3 until the next Caddy launch reads it; with it off (HTTP/3 doesn't wait for the version), or
// for an old version, it doesn't.
func TestCaddyCapsGateSaysHTTP3IsOff(t *testing.T) {
	http3 := `http3="` + caddyUnreadHTTP3 + `"`
	for _, tc := range []struct {
		name   string
		wanted bool
		err    error
		v      edge.Version
		says   bool
	}{
		{"unreadable, response on", true, errors.New("exec: signal: killed"), edge.Version{}, true},
		{"unreadable, response off", false, errors.New("exec: signal: killed"), edge.Version{}, false},
		{"old, response on", true, nil, v276, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, buf := newTestGate(&versionReads{v: tc.v, err: tc.err})
			g.noHTTP3Unread = tc.wanted
			g.check(context.Background(), 0, capsBin(t, "x"))
			w := buf.String()
			if strings.Count(w, "level=WARN") != 1 || strings.Contains(w, http3) != tc.says {
				t.Fatalf("log = %s, want one WARN, with %q: %v", w, http3, tc.says)
			}
		})
	}
	cfg := &config.Config{}
	cfg.Edge.Mode = config.EdgeManaged
	cfg.SecurityLogs.Response.Mode = siem.ResponseModeOff
	if serveCaddyCaps(context.Background(), cfg, capsBin(t, "x"), &lateBound{}, nil).noHTTP3Unread {
		t.Error("response off: the gate would say HTTP/3 waits for the version")
	}
	cfg.SecurityLogs.Response.Mode = ""
	if cfg.SecurityResponseMode() == siem.ResponseModeOff {
		t.Fatal("test setup: the default response mode must be on")
	}
	if !serveCaddyCaps(context.Background(), cfg, capsBin(t, "x"), &lateBound{}, nil).noHTTP3Unread {
		t.Error("response on: the gate wouldn't say HTTP/3 waits for the version")
	}
}

// A file that can't be stat'ed has no cache key: it is never the file read last, so each launch
// pushes the routes first and reads it again.
func TestCaddyCapsGateUnstatableFile(t *testing.T) {
	r := &versionReads{err: errors.New("fork/exec: no such file or directory")}
	g, _ := newTestGate(r)
	missing := filepath.Join(t.TempDir(), "gone", "caddy")
	ctx := context.Background()
	g.check(ctx, 0, missing)
	for i := range 2 {
		var order []string
		edgeLaunchPush(ctx, g, missing, func(context.Context) { order = append(order, "push") })
		if got := strings.Join(order, " "); got != "push push" || r.n != i+2 {
			t.Fatalf("launch %d: pushes %q, reads %d; want two pushes and a read each time", i, got, r.n)
		}
		if c := g.caps(); c.Known {
			t.Fatalf("caps %+v from a file that can't be read", c)
		}
	}
}

func TestCaddyCapsGateTimesOutTheRead(t *testing.T) {
	g, _ := newTestGate(&versionReads{})
	var deadline time.Duration
	g.version = func(ctx context.Context, _ string) (edge.Version, error) {
		d, ok := ctx.Deadline()
		if !ok {
			t.Fatal("the version read has no deadline")
		}
		deadline = time.Until(d)
		return v211, nil
	}
	g.check(context.Background(), 0, capsBin(t, "x"))
	if deadline <= 0 || deadline > caddyCapsVersionTimeout {
		t.Fatalf("deadline %v, want within %v", deadline, caddyCapsVersionTimeout)
	}
}

// changed is told each change in order: unknown at the launch of a file not read yet, then what the
// read found; nothing at the launch of the file read last.
func TestCaddyCapsGateLaunchUnknownUntilRead(t *testing.T) {
	r := &versionReads{v: v2119}
	g, _ := newTestGate(r)
	var told []edge.CaddyCaps
	g.changed = func(c edge.CaddyCaps, _ edge.Version, _ error) { told = append(told, c) }
	ctx := context.Background()
	owned, system := capsBin(t, "owned build"), capsBin(t, "system caddy")
	g.check(ctx, 0, owned)
	full := edge.CaddyCaps{Known: true, GuardLog: true, Refuse0RTT: true}

	n, known := g.launched(owned)
	g.check(ctx, n, owned)
	if !known || g.caps() != full || len(told) != 1 {
		t.Fatalf("the boot binary relaunched: known %v, caps %+v, told %+v", known, g.caps(), told)
	}

	r.v = v276
	n, known = g.launched(system)
	if known || g.caps() != (edge.CaddyCaps{}) {
		t.Fatalf("a fallback not read yet: known %v, caps %+v; want unknown", known, g.caps())
	}
	g.check(ctx, n, system)
	want := []edge.CaddyCaps{full, {}, {Known: true}}
	if len(told) != len(want) {
		t.Fatalf("told %+v, want %+v", told, want)
	}
	for i := range want {
		if told[i] != want[i] {
			t.Fatalf("told %+v, want %+v", told, want)
		}
	}
}

// A read for a launch that another launch has followed is dropped, also when that launch lands while
// the read runs: the later launch's own check decides.
func TestCaddyCapsGateDropsAStaleLaunchRead(t *testing.T) {
	r := &versionReads{v: v211}
	g, _ := newTestGate(r)
	ctx := context.Background()
	a, b, c := capsBin(t, "a"), capsBin(t, "b"), capsBin(t, "c")
	first, _ := g.launched(a)
	second, _ := g.launched(b)
	g.check(ctx, first, a)
	if r.n != 0 || g.caps() != (edge.CaddyCaps{}) {
		t.Fatalf("a stale launch read: reads %d, caps %+v", r.n, g.caps())
	}
	g.version = func(context.Context, string) (edge.Version, error) {
		g.launched(c) // the child dies and a relaunch onto c lands during the read
		return v211, nil
	}
	g.check(ctx, second, b)
	if got := g.caps(); got != (edge.CaddyCaps{}) {
		t.Fatalf("a read overtaken by a launch set %+v, want unknown", got)
	}
}

// A check that ends because serve stops leaves the caps as they were.
func TestCaddyCapsGateStopping(t *testing.T) {
	g, _ := newTestGate(&versionReads{v: v211})
	g.check(context.Background(), 0, capsBin(t, "a"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g.version = func(ctx context.Context, string string) (edge.Version, error) { return edge.Version{}, ctx.Err() }
	bin := capsBin(t, "b")
	g.cur.Store(&edge.CaddyCaps{Known: true, GuardLog: true})
	g.check(ctx, 0, bin)
	if got := g.caps(); got != (edge.CaddyCaps{Known: true, GuardLog: true}) {
		t.Fatalf("caps after a cancelled read: %+v", got)
	}
}

func TestCaddyRunningFallsBack(t *testing.T) {
	if got := caddyRunning(0, "/usr/bin/caddy"); got != "/usr/bin/caddy" {
		t.Fatalf("no child: got %q", got)
	}
	if got := caddyRunning(1<<30, "/usr/bin/caddy"); got != "/usr/bin/caddy" {
		t.Fatalf("no such process: got %q", got)
	}
}

// On Linux the running child's file is read through /proc/<pid>/exe and keys as the file it was
// started from, so a relaunch of the binary read at boot is known without running it again.
func TestCaddyRunningLiveChild(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc/<pid>/exe is Linux's")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary:", err)
	}
	cmd := exec.Command(sleep, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	got := caddyRunning(cmd.Process.Pid, "/nonexistent/caddy")
	if want := "/proc/" + strconv.Itoa(cmd.Process.Pid) + "/exe"; got != want {
		t.Fatalf("caddyRunning = %q, want %q", got, want)
	}
	_, live := caddyFile(got)
	_, started := caddyFile(sleep)
	if live == "" || live != started {
		t.Fatalf("the child's file keys as %q, the file it was started from as %q", live, started)
	}
	r := &versionReads{v: v211}
	g, _ := newTestGate(r)
	g.check(context.Background(), 0, sleep)
	if _, known := g.launched(got); !known || r.n != 1 {
		t.Fatalf("the running child of the file read at boot: known %v, reads %d", known, r.n)
	}
}

// A launch onto a file not read yet pushes the routes before the read (rendered for any version)
// and again after it; onto the file read last, once with its caps.
func TestEdgeLaunchPushOrder(t *testing.T) {
	r := &versionReads{v: v2119}
	g, _ := newTestGate(r)
	ctx := context.Background()
	var pushed []string
	reload := func(context.Context) { pushed = append(pushed, "push:"+strconv.FormatBool(g.caps().Known)) }
	g.version = func(c context.Context, bin string) (edge.Version, error) {
		pushed = append(pushed, "read")
		return r.read(c, bin)
	}
	owned, system := capsBin(t, "owned"), capsBin(t, "system")
	g.check(ctx, 0, owned)
	pushed = nil

	edgeLaunchPush(ctx, g, owned, reload)
	if got := strings.Join(pushed, " "); got != "push:true" {
		t.Errorf("relaunch of the file read at boot: %s, want one push with its caps", got)
	}
	pushed = nil
	edgeLaunchPush(ctx, g, system, reload)
	if got := strings.Join(pushed, " "); got != "push:false read push:true" {
		t.Errorf("relaunch onto another file: %s, want a push before the read and one after", got)
	}
}

// serve reads the running Caddy's caps at boot and gives them to the reconciler, and asks for the
// 0-RTT refusal by the response mode alone; a (re)launched Caddy is fed through edgeLaunchPush with the
// file the child runs, before the DNS plugins' Sync.
func TestServeCaddyCapsWiring(t *testing.T) {
	src, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	if msg := checkCaddyCapsWiring(string(src)); msg != "" {
		t.Fatal(msg)
	}
}

func TestCheckCaddyCapsWiringRefusesMutants(t *testing.T) {
	src, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	const launch = "edgeLaunchPush(ctx, capsGate, caddyRunning(sup.PID(), caddyBin()), edgeRecon.ReloadAfterRestart)\n"
	const sync = "if read, enabled := dnsInstaller.Sync(ctx, gen); read {"
	for name, m := range map[string]string{
		"no SetCaddyCaps":       strings.Replace(s, "edgeRecon.SetCaddyCaps(capsGate.caps)", "", 1),
		"interim caps":          strings.Replace(s, "edgeRecon.SetCaddyCaps(capsGate.caps)", "edgeRecon.SetCaddyCaps(func() edge.CaddyCaps { return edge.CaddyCaps{Known: true, GuardLog: true, Refuse0RTT: true} })", 1),
		"no boot read":          strings.Replace(s, "capsGate := serveCaddyCaps(ctx, cfg, caddyBin(), late, log)", "capsGate := newCaddyCapsGate(log)", 1),
		"0-RTT fixed at boot":   strings.Replace(s, "base.Refuse0RTT = cfg.SecurityResponseMode() != siem.ResponseModeOff", "base.Refuse0RTT = capsGate.caps().Refuse0RTT", 1),
		"no launch push":        strings.Replace(s, launch, "edgeRecon.ReloadAfterRestart(ctx)\n", 1),
		"launch file unchecked": strings.Replace(s, launch, "edgeLaunchPush(ctx, capsGate, caddyBin(), edgeRecon.ReloadAfterRestart)\n", 1),
		"launch after Sync":     strings.Replace(strings.Replace(s, launch, "", 1), sync, sync+"\n"+launch, 1),
	} {
		if m == s {
			t.Fatalf("%s: mutant equals the source", name)
		}
		if checkCaddyCapsWiring(m) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// checkCaddyCapsWiring returns what is wrong with src (cmd_serve.go)'s caps wiring, "" when nothing.
func checkCaddyCapsWiring(src string) string {
	for _, want := range []string{
		"base.Refuse0RTT = cfg.SecurityResponseMode() != siem.ResponseModeOff\n",
		"capsGate := serveCaddyCaps(ctx, cfg, caddyBin(), late, log)\n",
		"edgeRecon.SetCaddyCaps(capsGate.caps)\n",
	} {
		if strings.Count(src, want) != 1 {
			return "cmd_serve.go doesn't have exactly one " + strings.TrimSpace(want)
		}
	}
	if strings.Count(src, "Refuse0RTT") != 1 || strings.Count(src, "SetCaddyCaps") != 1 {
		return "cmd_serve.go sets the 0-RTT refusal or the caps somewhere else too"
	}
	_, launch, ok := strings.Cut(src, "sup.OnLaunch = func() {")
	if !ok {
		return "cmd_serve.go has no sup.OnLaunch"
	}
	push := strings.Index(launch, "edgeLaunchPush(ctx, capsGate, caddyRunning(sup.PID(), caddyBin()), edgeRecon.ReloadAfterRestart)")
	sync := strings.Index(launch, "dnsInstaller.Sync(ctx, gen)")
	first := strings.Index(launch, "edgeRecon.ReloadAfterRestart(ctx)")
	if push < 0 || sync < 0 || push > sync || (first >= 0 && first < push) {
		return "OnLaunch doesn't feed the launched Caddy through edgeLaunchPush before the DNS plugins' Sync"
	}
	return ""
}
