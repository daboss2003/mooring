package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/siem"
)

// ccCaddy writes a fake caddy at path that reports ver and, in `caddy validate`, refuses a config
// holding any of refuse (exit 1, Caddy's message for an unknown field). Shell builtins only: validate
// runs in the edge's environment, which has no PATH.
func ccCaddy(t *testing.T, path, ver string, refuse ...string) {
	t.Helper()
	var checks strings.Builder
	for _, f := range refuse {
		checks.WriteString("      *'\"" + f + "\"'*) echo 'Error: loading http app module: decoding module config: http: json: unknown field \"" + f + "\"' >&2; exit 1 ;;\n")
	}
	script := "#!/bin/sh\ncase \"$1\" in\n" +
		"  version) echo '" + ver + "' ;;\n" +
		"  validate)\n    while IFS= read -r l || [ -n \"$l\" ]; do\n      case \"$l\" in\n" + checks.String() + "      esac\n    done\n" +
		"    echo 'Valid configuration' ;;\n" +
		"  *) exit 1 ;;\nesac\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// ccAdmin is a running Caddy's admin API as /load answers it: a Caddy older than 2.11 refuses a
// document with allow_0rtt, one older than 2.8 one with the log_append handler (as Caddy does: the
// whole /load).
type ccAdmin struct {
	mu      sync.Mutex
	version edge.Version
	loads   []string
	refused []string
}

func newCCAdmin(t *testing.T) (*ccAdmin, string) {
	a := &ccAdmin{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		defer a.mu.Unlock()
		doc := string(body)
		switch {
		case r.URL.Path != "/load":
			http.NotFound(w, r)
			return
		case !a.version.AtLeast(edge.MinCaddyVersion) && strings.Contains(doc, `"allow_0rtt"`):
			a.refused = append(a.refused, doc)
			http.Error(w, `loading http app module: json: unknown field "allow_0rtt"`, http.StatusBadRequest)
			return
		case !a.version.AtLeast(edge.GuardLogMinCaddy) && strings.Contains(doc, `"log_append"`):
			a.refused = append(a.refused, doc)
			http.Error(w, `unknown module: http.handlers.log_append`, http.StatusBadRequest)
			return
		}
		a.loads = append(a.loads, doc)
	}))
	t.Cleanup(srv.Close)
	return a, strings.TrimPrefix(srv.URL, "http://")
}

// runs makes the admin API answer as Caddy v does; take returns the documents it took since the last call.
func (a *ccAdmin) runs(v edge.Version) { a.mu.Lock(); a.version = v; a.mu.Unlock() }
func (a *ccAdmin) take() (loads, refused []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	loads, refused, a.loads, a.refused = a.loads, a.refused, nil, nil
	return loads, refused
}

// ccDoc says what a rendered edge document asks of Caddy.
type ccDoc struct{ refuse0RTT, noHTTP3, marker bool }

func ccRead(doc string) ccDoc {
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(doc)); err != nil {
		panic(err)
	}
	c := b.String()
	return ccDoc{refuse0RTT: strings.Contains(c, `"allow_0rtt":false`), noHTTP3: strings.Contains(c, `"protocols":["h1","h2"]`),
		marker: strings.Contains(c, `"handler":"log_append"`)}
}

// QUIC 0-RTT is refused, and the path guard's answers marked, per launch from the Caddy that runs, with
// automatic blocks allowed only while 0-RTT is refused: a crash relaunch onto an older fallback (2.7.6)
// is fed a document it takes and automatic blocks stop, the owned build landing later brings both back —
// no restart of Mooring in between. A Caddy not read yet gets the routes first without HTTP/3.
func TestServeZeroRTTPerLaunch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	owned, fallback := filepath.Join(dir, "caddy"), filepath.Join(dir, "caddy.bak")
	ccCaddy(t, owned, "v2.11.9 h1:abc=")
	ccCaddy(t, fallback, "v2.7.6 h1:def=")
	cfg := &config.Config{}
	cfg.Edge.Mode = config.EdgeManaged
	if cfg.SecurityResponseMode() == siem.ResponseModeOff {
		t.Fatal("test setup: the default response mode must be on")
	}
	db := openTestDB(t, t.TempDir())
	t.Cleanup(func() { _ = db.Close() })
	routes := edge.NewRouteStore(db)
	if err := routes.ReplaceProject(ctx, "shop", []edge.Route{{Hostname: "shop.example.com", Upstream: "web:8080", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	running, addr := newCCAdmin(t)
	running.runs(v2119)
	log, buf := textLog()
	late := &lateBound{}

	// As serve's edge block wires it.
	base := edge.BaseConfig{AdminListen: "unix//run/mooring/caddy-admin.sock", ACMEEmail: "ops@example.com"}
	base.Refuse0RTT = cfg.SecurityResponseMode() != siem.ResponseModeOff
	recon := edge.NewReconciler(routes, edge.NewAdmin(addr), base, log)
	gate := serveCaddyCaps(ctx, cfg, owned, late, log)
	recon.SetCaddyCaps(gate.caps)
	floor, err := edge.Render(edge.BootFloor(base), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := ccRead(string(floor)); !d.noHTTP3 || d.refuse0RTT || d.marker {
		t.Fatalf("boot floor = %+v, want no HTTP/3, nothing a version may refuse", d)
	}
	reload := func(c context.Context) {
		rc, cancel := context.WithTimeout(c, 3*time.Second)
		defer cancel()
		recon.ReloadAfterRestart(rc)
	}
	launch := func(name, bin string, v edge.Version, want []ccDoc, ok bool, why string) {
		t.Helper()
		running.runs(v)
		edgeLaunchPush(ctx, gate, bin, reload)
		loads, refused := running.take()
		if len(refused) != 0 {
			t.Fatalf("%s: Caddy %s refused %d documents", name, v, len(refused))
		}
		if len(loads) != len(want) {
			t.Fatalf("%s: %d documents loaded, want %d", name, len(loads), len(want))
		}
		for i := range want {
			if got := ccRead(loads[i]); got != want[i] {
				t.Errorf("%s: document %d = %+v, want %+v", name, i, got, want[i])
			}
		}
		gotOK, gotWhy := late.caddyOK()
		if gotOK != ok || !strings.Contains(gotWhy, why) || (ok && gotWhy != "") {
			t.Errorf("%s: caddyOK = %v %q, want %v %q", name, gotOK, gotWhy, ok, why)
		}
	}
	if ok, why := late.caddyOK(); !ok {
		t.Fatalf("boot on 2.11.9: caddyOK false: %s", why)
	}
	full := ccDoc{refuse0RTT: true, marker: true}
	launch("the boot binary", owned, v2119, []ccDoc{full}, true, "")
	launch("crash relaunch onto the fallback", fallback, v276, []ccDoc{{noHTTP3: true}, {}}, false, "the running Caddy is 2.7.6, older than 2.11.0; run sudo mooring setup to upgrade it")
	launch("the fallback again", fallback, v276, []ccDoc{{}}, false, "older than 2.11.0")
	launch("the owned build lands", owned, v2119, []ccDoc{{noHTTP3: true, marker: false}, full}, true, "")

	out := buf.String()
	if n := strings.Count(out, "automatic blocks are refused until the edge can refuse QUIC 0-RTT"); n != 1 || !strings.Contains(out, "2.7.6, older than 2.11.0") {
		t.Errorf("want one WARN when automatic blocks stop, naming the version:\n%s", out)
	}
	if n := strings.Count(out, "automatic blocks are made again"); n != 1 {
		t.Errorf("want one INFO when automatic blocks come back:\n%s", out)
	}
}

// The reasons automatic blocks are refused while automated response is on, and the log lines: one
// WARN when they stop, one INFO when they come back, nothing while a launched Caddy isn't read yet or
// with automated response off; trusted proxies refuse 0-RTT whatever the Caddy.
func TestEdgeCapsReasons(t *testing.T) {
	full := edge.CaddyCaps{Known: true, GuardLog: true, Refuse0RTT: true}
	for _, tc := range []struct {
		name    string
		mode    string
		trusted bool
		c       edge.CaddyCaps
		v       edge.Version
		err     error
		ok      bool
		why     string
	}{
		{"2.11", siem.ResponseModeBlock, false, full, v2119, nil, true, ""},
		{"old", siem.ResponseModeEnforce, false, edge.CaddyCaps{Known: true, GuardLog: true}, edge.Version{Major: 2, Minor: 10}, nil, false,
			"the running Caddy is 2.10.0, older than 2.11.0; run sudo mooring setup to upgrade it"},
		{"unreadable", siem.ResponseModeRecommend, false, edge.CaddyCaps{}, edge.Version{}, errors.New("timeout"), false,
			"the running Caddy's version couldn't be read: timeout"},
		{"not read yet", siem.ResponseModeBlock, false, edge.CaddyCaps{}, edge.Version{}, nil, false, "the running Caddy's version hasn't been read yet"},
		{"caps not read count for nothing", siem.ResponseModeBlock, false, edge.CaddyCaps{Refuse0RTT: true}, edge.Version{}, nil, false, "hasn't been read yet"},
		{"off", siem.ResponseModeOff, false, full, v2119, nil, false, "while automated response is off"},
		{"trusted, old", siem.ResponseModeBlock, true, edge.CaddyCaps{Known: true}, v276, nil, true, ""},
		{"trusted, off", siem.ResponseModeOff, true, edge.CaddyCaps{}, edge.Version{}, nil, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &lateBound{}
			log, buf := textLog()
			l.edgeCaps(tc.mode, tc.trusted, tc.c, tc.v, tc.err, log)
			ok, why := l.caddyOK()
			if ok != tc.ok || !strings.Contains(why, tc.why) || (tc.ok && why != "") {
				t.Errorf("caddyOK = %v %q, want %v %q", ok, why, tc.ok, tc.why)
			}
			warns := logLines(buf.String(), "WARN")
			if wantWarn := !tc.ok && tc.mode != siem.ResponseModeOff && (tc.c.Known || tc.err != nil); (len(warns) == 1) != wantWarn || len(warns) > 1 {
				t.Errorf("WARN lines = %q, want one: %v", warns, wantWarn)
			}
			// A version that couldn't be read leaves the edge without HTTP/3 until the next launch.
			if http3 := `http3="` + caddyUnreadHTTP3 + `"`; len(warns) == 1 && strings.Contains(warns[0], http3) != (tc.err != nil) {
				t.Errorf("WARN = %q, want %q only after a failed read", warns[0], http3)
			}
		})
	}

	l := &lateBound{}
	log, buf := textLog()
	old := edge.CaddyCaps{Known: true, GuardLog: true}
	for _, step := range []struct {
		c edge.CaddyCaps
		v edge.Version
	}{{full, v2119}, {old, v276}, {edge.CaddyCaps{}, edge.Version{}}, {old, v276}, {edge.CaddyCaps{}, edge.Version{}}, {full, v211}, {full, v2119}} {
		l.edgeCaps(siem.ResponseModeBlock, false, step.c, step.v, nil, log)
	}
	if w, i := logLines(buf.String(), "WARN"), logLines(buf.String(), "INFO"); len(w) != 1 || len(i) != 1 {
		t.Errorf("one change each way, logged as WARN %q and INFO %q", w, i)
	}
}

// While the edge serves a document with allow_0rtt (automated response on, Caddy ≥ 2.11), a candidate
// Caddy older than 2.11 (a downloaded build, a package-replaced binary) is held back with Caddy's own
// error; a 2.11 candidate passes.
func TestCaddyBuildCheckHoldsBackACaddyWithout0RTT(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cur, old, running := filepath.Join(dir, "caddy-2.11"), filepath.Join(dir, "caddy-2.10"), filepath.Join(dir, "caddy-running")
	ccCaddy(t, cur, "v2.11.9 h1:abc=")
	ccCaddy(t, old, "v2.10.2 h1:def=", "allow_0rtt")
	ccCaddy(t, running, "v2.11.9 h1:abc=")
	base := edge.BaseConfig{AdminListen: "unix//run/mooring/caddy-admin.sock", ACMEEmail: "ops@example.com", Refuse0RTT: true}
	floor, err := edge.Render(edge.BootFloor(base), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	render, err := edge.Render(base, []edge.Route{{Hostname: "shop.example.com", Upstream: "web:8080", Pool: []string{"172.18.0.5:8080"}, UpstreamScheme: "http", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ccRead(string(render)).refuse0RTT || ccRead(string(floor)).refuse0RTT {
		t.Fatal("test setup: the render must carry allow_0rtt and the boot floor must not")
	}
	validate := func(c context.Context, bin string, cfg []byte) error { return edge.ValidateConfig(c, bin, cfg, nil) }
	served := edgeRenders{Initial: floor, LastApplied: render}
	err = caddyBuildCheck(ctx, old, procExe(0), served, validate)
	if err == nil || !errors.Is(err, edge.ErrValidateRefused) || !strings.Contains(err.Error(), "refused the edge config") || !strings.Contains(err.Error(), `unknown field "allow_0rtt"`) {
		t.Fatalf("a Caddy 2.10 candidate: %v, want it held back with Caddy's allow_0rtt error", err)
	}
	if err := caddyBuildCheck(ctx, cur, running, served, validate); err != nil {
		t.Fatalf("a Caddy 2.11 candidate: %v", err)
	}
}
