package main

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/siem"
)

// caddyCapsVersionTimeout bounds one `caddy version` run of the gate.
const caddyCapsVersionTimeout = 10 * time.Second

// caddyUnreadHTTP3 is said when the running Caddy's version couldn't be read while the edge is to
// refuse QUIC 0-RTT: with the version unknown, the edge serves no HTTP/3 (edge.CaddyCaps).
const caddyUnreadHTTP3 = "off until the next Caddy launch reads its version"

// caddyCapsGate is what the running Caddy takes (edge.CaddyCaps), from its version: the path guard's
// access-log marker (log_append, edge.GuardLogMinCaddy) and the QUIC 0-RTT refusal (allow_0rtt,
// edge.MinCaddyVersion). An older Caddy refuses a document with either as a whole. The binary can
// change at every launch (the Mooring-owned build lands, or a crash relaunch falls back to caddy.bak
// or the system caddy), so each launch is recorded (launched) and its file read (check). A file
// already read (same path, size and modification time) isn't run again.
type caddyCapsGate struct {
	version func(ctx context.Context, bin string) (edge.Version, error)
	log     *slog.Logger
	// noHTTP3Unread: the edge is to refuse QUIC 0-RTT, so it serves no HTTP/3 while the version is
	// unknown; a failed read says so.
	noHTTP3Unread bool
	// changed, when set, is told the caps after each read of a version and at the launch of a Caddy
	// not read yet (Known false, no error), in that order. Called holding mu.
	changed func(c edge.CaddyCaps, v edge.Version, err error)

	cur atomic.Pointer[edge.CaddyCaps] // read per render: never waits for a version read

	mu     sync.Mutex
	launch uint64 // launches recorded; 0 is the boot read
	seen   string // the file cur was read from, "" when it must be read again
	said   string // the marker state last logged, so a line is written only when it changes
}

func newCaddyCapsGate(log *slog.Logger) *caddyCapsGate {
	return &caddyCapsGate{version: edge.CaddyVersion, log: log, said: "on"}
}

// serveCaddyCaps is serve's gate for the edge: read at boot from bin, and again at every launch
// (edgeLaunchPush). Each read also decides whether automatic blocks may be made (late.edgeCaps).
// Neither security_logs.response.mode nor edge.trusted_proxies changes at a reload.
func serveCaddyCaps(ctx context.Context, cfg *config.Config, bin string, late *lateBound, log *slog.Logger) *caddyCapsGate {
	mode, trusted := cfg.SecurityResponseMode(), len(cfg.Edge.TrustedProxies) > 0
	g := newCaddyCapsGate(log)
	g.noHTTP3Unread = mode != siem.ResponseModeOff
	g.changed = func(c edge.CaddyCaps, v edge.Version, err error) { late.edgeCaps(mode, trusted, c, v, err, log) }
	g.check(ctx, 0, bin)
	return g
}

// caps is the last verdict; the edge reconciler consults it per render. Unknown before any read.
func (g *caddyCapsGate) caps() edge.CaddyCaps {
	if c := g.cur.Load(); c != nil {
		return *c
	}
	return edge.CaddyCaps{}
}

// caddyRunning returns the file the Caddy child with pid runs (/proc/<pid>/exe), or fallback when that
// can't be read (no child yet, no /proc, or the child runs as another user).
func caddyRunning(pid int, fallback string) string {
	if exe := procExe(pid); exe != "" {
		if _, err := os.Stat(exe); err == nil {
			return exe
		}
	}
	return fallback
}

// caddyFile is bin as the gate reads it ("" or a bare name: looked up on PATH) and its cache key:
// the file it resolves to, its size and its modification time; "" when it can't be stat'ed.
func caddyFile(bin string) (path, key string) {
	if bin == "" {
		bin = "caddy"
	}
	path = bin
	if p, err := exec.LookPath(bin); err == nil {
		path = p
	}
	fi, err := os.Stat(path)
	if err != nil {
		return path, ""
	}
	name := path
	if r, err := filepath.EvalSymlinks(path); err == nil {
		name = r // /proc/<pid>/exe and the path it was launched from read as one file
	}
	return path, name + "\x00" + strconv.FormatInt(fi.Size(), 10) + "\x00" + strconv.FormatInt(fi.ModTime().UnixNano(), 10)
}

// launched records a (re)launched Caddy child running file bin and returns the launch's number for
// check. known reports that bin is the file read last, whose caps stand; otherwise the caps read as
// unknown until check has read it.
func (g *caddyCapsGate) launched(bin string) (launch uint64, known bool) {
	_, key := caddyFile(bin)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.launch++
	if key != "" && key == g.seen {
		return g.launch, true
	}
	g.seen = ""
	g.set(edge.CaddyCaps{}, edge.Version{}, nil)
	return g.launch, false
}

// check reads the version of bin for launch (0: the boot read) unless it is the file read last, and
// sets the caps. A version that can't be read gives no caps; it is read again at the next launch. The
// result of a launch that another has followed meanwhile is dropped: that one's check decides.
func (g *caddyCapsGate) check(ctx context.Context, launch uint64, bin string) {
	path, key := caddyFile(bin)
	g.mu.Lock()
	stale := launch != g.launch || (key != "" && key == g.seen)
	g.mu.Unlock()
	if stale {
		return
	}
	vctx, cancel := context.WithTimeout(ctx, caddyCapsVersionTimeout)
	v, err := g.version(vctx, path)
	cancel()
	if ctx.Err() != nil {
		return // serve is stopping
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if launch != g.launch {
		return
	}
	c := edge.CaddyCaps{Known: err == nil}
	if err == nil {
		c.GuardLog, c.Refuse0RTT = v.AtLeast(edge.GuardLogMinCaddy), v.AtLeast(edge.MinCaddyVersion)
	}
	g.seen = ""
	if err == nil {
		g.seen = key
	}
	g.set(c, v, err)
	g.logMarker(c, v, err)
}

// set stores c and tells changed. Called holding mu.
func (g *caddyCapsGate) set(c edge.CaddyCaps, v edge.Version, err error) {
	g.cur.Store(&c)
	if g.changed != nil {
		g.changed(c, v, err)
	}
}

// logMarker logs a change of the marker's state after a read. Called holding mu.
func (g *caddyCapsGate) logMarker(c edge.CaddyCaps, v edge.Version, err error) {
	state, why := "on", ""
	switch {
	case err != nil:
		state, why = "unknown", "the running Caddy's version couldn't be read: "+err.Error()
	case !c.GuardLog:
		state, why = "old:"+v.String(), "the running Caddy is "+v.String()+", older than "+edge.GuardLogMinCaddy.String()+"; run sudo mooring setup to upgrade it"
	}
	if state == g.said || g.log == nil {
		g.said = state
		return
	}
	g.said = state
	if state == "on" {
		g.log.Info("edge: path-guard answers are marked in the access log again")
		return
	}
	args := []any{"why", why}
	if err != nil && g.noHTTP3Unread {
		args = append(args, "http3", caddyUnreadHTTP3)
	}
	g.log.Warn("edge: path-guard answers are not marked in the access log, so the edge.guarded_path rule can't see them; the guard still answers 404", args...)
}

// edgeLaunchPush feeds a (re)launched Caddy child that runs file running (sup.OnLaunch): the gate
// records the launch, then the routes are pushed (reload: Reconciler.ReloadAfterRestart). When the
// file is not the one read last, the routes go first, rendered for a Caddy of any version (no marker,
// no 0-RTT setting, no HTTP/3 while 0-RTT is to be refused), then its version is read and they are
// pushed again with what it takes: a swapped binary adds no time on the boot floor (every app 404).
func edgeLaunchPush(ctx context.Context, g *caddyCapsGate, running string, reload func(context.Context)) {
	launch, known := g.launched(running)
	if !known {
		reload(ctx)
	}
	g.check(ctx, launch, running)
	reload(ctx)
}
