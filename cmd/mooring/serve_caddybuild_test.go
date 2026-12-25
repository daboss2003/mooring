//go:build unix

package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/store"
)

// caddyAlertRow is one caddy_build_refused outbox row.
type caddyAlertRow struct{ transition, level, target, key, summary string }

type caddyPinRig struct {
	t      *testing.T
	cfg    *config.Config
	sys    string // the system caddy on PATH
	owned  string
	db     *store.DB
	alerts *alertstore.Store
	logs   *lockedBuf
	log    *slog.Logger
}

func newCaddyPinRig(t *testing.T) *caddyPinRig {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("as root the service never uses a Mooring-owned build")
	}
	dir, cfg := keyedCaddyHost(t)
	r := &caddyPinRig{t: t, cfg: cfg, sys: filepath.Join(dir, "caddy"), owned: edge.OwnedCaddyPath(cfg.DataDir), logs: &lockedBuf{}}
	fakeCaddy(t, r.sys, "v2.11.2 h1:sys")
	r.db, r.alerts = serveAlerts(t)
	r.log = slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return r
}

// anyOSEdge makes edgeAvailable answer as on Linux: whether the caddy it is given exists.
func anyOSEdge(t *testing.T) {
	t.Helper()
	orig := edgeAvailable
	t.Cleanup(func() { edgeAvailable = orig })
	edgeAvailable = func(bin string) (bool, string) {
		if bin == "" {
			bin = "caddy"
		}
		if _, err := exec.LookPath(bin); err != nil {
			return false, "caddy binary not found on PATH"
		}
		return true, ""
	}
}

// start is the service's start: the guard, with the settings row as the adoption marker.
func (r *caddyPinRig) start() *edge.BinPin {
	return serveCaddyPin(context.Background(), r.cfg, cfgPrevious(r.cfg), edge.NewSettingsAdoptionMarker(r.db), r.alerts, r.log)
}

func (r *caddyPinRig) rows() []caddyAlertRow {
	r.t.Helper()
	q, err := r.db.Query(`SELECT transition, level, target, dedupe_key, summary FROM alert_outbox WHERE kind = ? ORDER BY id`, kindCaddyBuildRefused)
	if err != nil {
		r.t.Fatal(err)
	}
	defer q.Close()
	var out []caddyAlertRow
	for q.Next() {
		var x caddyAlertRow
		if err := q.Scan(&x.transition, &x.level, &x.target, &x.key, &x.summary); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, x)
	}
	return out
}

// waitRows waits for the guard's hooks (they run on their own goroutine) to have recorded n rows, then
// a little longer for one too many.
func (r *caddyPinRig) waitRows(n int) []caddyAlertRow {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(r.rows()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	rows := r.rows()
	if len(rows) != n {
		r.t.Fatalf("%d alert rows, want %d: %+v", len(rows), n, rows)
	}
	return rows
}

func (r *caddyPinRig) open() map[string]string {
	r.t.Helper()
	open, err := r.alerts.OpenInfraAlerts(context.Background(), kindCaddyBuildRefused)
	if err != nil {
		r.t.Fatal(err)
	}
	return open
}

// A refused file raises ONE critical alert, however often the edge resolves its Caddy; another file is
// another alert; both end when the recorded build is back. No text carries key material.
func TestCaddyBuildRefusedAlertFiresOncePerFileAndResolves(t *testing.T) {
	r := newCaddyPinRig(t)
	good, evil, evil2 := caddyBody(t, "good", "v2.11.2 h1:x"), caddyBody(t, "evil", "v2.11.2 h1:x"), caddyBody(t, "evil2", "v2.11.2 h1:x")
	installRecorded(t, r.cfg, good)
	pin := r.start()
	if pin == nil || pin.Resolve() != r.owned {
		t.Fatalf("a recorded build must resolve (pin=%v)", pin)
	}
	r.waitRows(0)

	replaceFile(t, r.owned, evil)
	for i := 0; i < 5; i++ {
		if got := pin.Resolve(); got != r.sys {
			t.Fatalf("resolve = %q; a refused file is never run, want the system caddy", got)
		}
	}
	rows := r.waitRows(1)
	want := "Mooring refuses to run the file at " + r.owned + ": " + edge.RefusedNotRecorded + " (sha256 " + sha256Hex(evil) + "). The edge uses " + r.sys +
		" instead; a running Caddy is not stopped. If you did not replace this file, treat the server as compromised. To install a fresh build: sudo mooring setup --yes"
	if x := rows[0]; x.transition != "firing" || x.level != alert.LevelCritical || x.target != "caddy" || x.key != "caddybin:"+sha256Hex(evil) || x.summary != want {
		t.Fatalf("alert = %+v\nwant summary %q", x, want)
	}

	replaceFile(t, r.owned, evil2)
	pin.Resolve()
	pin.Resolve()
	rows = r.waitRows(2)
	if rows[1].key != "caddybin:"+sha256Hex(evil2) || rows[1].transition != "firing" {
		t.Fatalf("a second file is a second alert, got %+v", rows[1])
	}

	replaceFile(t, r.owned, good)
	if got := pin.Resolve(); got != r.owned {
		t.Fatalf("the recorded build is back: resolve = %q", got)
	}
	rows = r.waitRows(4)
	for _, x := range rows[2:] {
		if x.transition != "resolved" || x.summary != "The Mooring-owned Caddy build is a recorded build again (or was removed)." || x.target != "caddy" {
			t.Errorf("resolve row = %+v", x)
		}
	}
	if open := r.open(); len(open) != 0 {
		t.Errorf("alerts still open: %v", open)
	}
	for _, x := range rows {
		noKeyMaterial(t, "the alert", x.summary+x.key, r.cfg)
	}
	noKeyMaterial(t, "the log", r.logs.String(), r.cfg)
}

// The alert's other wordings: a file that was not hashed, the previous build in use, no Caddy at all.
func TestCaddyBuildRefusedAlertText(t *testing.T) {
	const p = "/var/lib/mooring/bin/caddy"
	o := caddyBuildRefusedAlert(edge.BinRefusal{Path: p, Reason: edge.RefusedNotRegular, Using: p + ".bak"})
	if o.DedupeKey != "caddybin:"+edge.RefusedNotRegular || o.Kind != "caddy_build_refused" || o.Level != alert.LevelCritical || o.Target != "caddy" ||
		o.Summary != "Mooring refuses to run the file at "+p+": "+edge.RefusedNotRegular+". The edge uses the previous build ("+p+".bak) instead; a running Caddy is not stopped. "+
			"If you did not replace this file, treat the server as compromised. To install a fresh build: sudo mooring setup --yes" {
		t.Errorf("not hashed, previous build in use: %+v", o)
	}
	o = caddyBuildRefusedAlert(edge.BinRefusal{Path: p, Digest: strings.Repeat("a", 64), Reason: edge.RefusedNoRecord})
	if !strings.Contains(o.Summary, "There is no other Caddy on this server for the edge to start; a running Caddy is not stopped.") {
		t.Errorf("no Caddy to fall back to: %s", o.Summary)
	}
}

// An alert left open by an earlier process ends at the start that finds nothing refused; one for the
// file that is still there is not raised a second time.
func TestCaddyBuildAlertAcrossRestarts(t *testing.T) {
	t.Run("nothing refused at start: resolved", func(t *testing.T) {
		r := newCaddyPinRig(t)
		if err := r.alerts.EnqueueInfra(context.Background(), alert.Outbox{Target: "caddy", Kind: kindCaddyBuildRefused, Level: alert.LevelCritical,
			Transition: "firing", Summary: "from the last process", DedupeKey: "caddybin:" + strings.Repeat("b", 64)}); err != nil {
			t.Fatal(err)
		}
		if pin := r.start(); pin == nil {
			t.Fatal("no pin")
		}
		rows := r.waitRows(2)
		if rows[1].transition != "resolved" || rows[1].key != "caddybin:"+strings.Repeat("b", 64) || len(r.open()) != 0 {
			t.Fatalf("rows = %+v, open = %v", rows, r.open())
		}
	})
	t.Run("same file still refused: not raised again", func(t *testing.T) {
		r := newCaddyPinRig(t)
		good, evil := caddyBody(t, "good", "v2.11.2 h1:x"), caddyBody(t, "evil", "v2.11.2 h1:x")
		installRecorded(t, r.cfg, good)
		replaceFile(t, r.owned, evil)
		first := r.start()
		first.Resolve()
		r.waitRows(1)
		// The alert was delivered: only then would a second "firing" row be a second notification (an
		// unsent identical row is merged by the outbox itself).
		if _, err := r.db.Exec(`UPDATE alert_outbox SET sent_at = 1 WHERE kind = ?`, kindCaddyBuildRefused); err != nil {
			t.Fatal(err)
		}
		second := r.start() // the service restarted
		if got := second.Resolve(); got != r.sys {
			t.Fatalf("resolve after the restart = %q", got)
		}
		rows := r.waitRows(1)
		if _, still := r.open()[rows[0].key]; !still {
			t.Error("the alert must stay open while the file is refused")
		}
	})
	t.Run("edge no longer managed: resolved", func(t *testing.T) {
		r := newCaddyPinRig(t)
		good, evil := caddyBody(t, "good", "v2.11.2 h1:x"), caddyBody(t, "evil", "v2.11.2 h1:x")
		installRecorded(t, r.cfg, good)
		replaceFile(t, r.owned, evil)
		r.start().Resolve()
		r.waitRows(1)
		r.cfg.Edge.Mode = config.EdgeExternal
		if pin := r.start(); pin != nil {
			t.Fatal("no guard without a managed edge")
		}
		if rows := r.waitRows(2); rows[1].transition != "resolved" {
			t.Fatalf("rows = %+v", rows)
		}
	})
}

type failingMarker struct{ marked bool }

func (m *failingMarker) Initialised(context.Context) (bool, error) {
	return false, errors.New("database is locked")
}
func (m *failingMarker) MarkInitialised(context.Context) error { m.marked = true; return nil }

// When the database can't say whether this installation had a record, the start logs it and KEEPS the
// guard: the unrecorded build is refused, never run unchecked, and nothing is recorded.
func TestServeCaddyPinKeepsTheGuardWhenInitFails(t *testing.T) {
	r := newCaddyPinRig(t)
	anyOSEdge(t)
	fakeCaddy(t, r.owned, "v2.11.2 h1:x") // installed before records existed; no record
	m := &failingMarker{}
	pin := serveCaddyPin(context.Background(), r.cfg, cfgPrevious(r.cfg), m, r.alerts, r.log)
	if pin == nil {
		t.Fatal("an Init error must not drop the guard")
	}
	if got := pin.Resolve(); got != r.sys {
		t.Fatalf("resolve = %q; want the system caddy (the build is not in a record)", got)
	}
	if !edgeOwnedOnHost(r.cfg, pin) {
		t.Error("the system caddy still makes this an owned edge")
	}
	log := r.logs.String()
	if !strings.Contains(log, `level=ERROR msg="edge: the record of Caddy builds Mooring installed could not be prepared; a Mooring-owned build that is not already in it is not run"`) ||
		!strings.Contains(log, "database is locked") {
		t.Errorf("the Init error must be logged:\n%s", log)
	}
	if _, err := os.Lstat(edge.CaddySumsPath(r.cfg.DataDir)); !os.IsNotExist(err) || m.marked {
		t.Errorf("nothing may be recorded (record err=%v, marker set=%v)", err, m.marked)
	}
	rows := r.waitRows(1)
	if !strings.Contains(rows[0].summary, edge.RefusedNoRecord) {
		t.Errorf("the refusal is alerted: %+v", rows[0])
	}
}

// The first start after the upgrade, on an installation with an owned build and no record: the build is
// recorded once (one INFO line), runs, and no alert is raised. Deleting the record later adopts nothing.
func TestServeCaddyPinFirstStartAfterUpgrade(t *testing.T) {
	r := newCaddyPinRig(t)
	fakeCaddy(t, r.owned, "v2.11.2 h1:x")
	body, _ := os.ReadFile(r.owned)
	pin := r.start()
	if got := pin.Resolve(); got != r.owned {
		t.Fatalf("resolve = %q; want the adopted build", got)
	}
	sums := edge.CaddySumsPath(r.cfg.DataDir)
	want := `level=INFO msg="edge: recorded the Caddy build installed before this release; from now on only recorded builds are run" files=caddy sha256=` +
		sha256Hex(body) + " record=" + sums
	if log := r.logs.String(); strings.Count(log, "recorded the Caddy build") != 1 || !strings.Contains(log, want) {
		t.Errorf("want one line %q, got:\n%s", want, log)
	}
	r.waitRows(0)
	if err := os.Remove(sums); err != nil {
		t.Fatal(err)
	}
	again := r.start()
	if got := again.Resolve(); got != r.sys {
		t.Fatalf("after the record was deleted: resolve = %q; nothing is adopted twice", got)
	}
	r.waitRows(1)
}

// No guard, and so no owned build, when the key can't be decoded; the reason is logged.
func TestServeCaddyPinWithoutAUsableKey(t *testing.T) {
	r := newCaddyPinRig(t)
	fakeCaddy(t, r.owned, "v2.11.2 h1:x")
	r.cfg.EncryptionKey = "not base64 !!"
	if pin := r.start(); pin != nil {
		t.Fatal("want no guard")
	}
	if !strings.Contains(r.logs.String(), "the edge runs only the system caddy") {
		t.Errorf("the reason must be logged:\n%s", r.logs.String())
	}
	var none *edge.BinPin
	if got := none.Resolve(); got != r.sys {
		t.Errorf("without a guard the edge resolves %q; want the system caddy", got)
	}
}

// edgeOwnedOnHost asks the guard: a refused file with no other Caddy is no Caddy to run.
func TestEdgeOwnedOnHostUsesTheGuard(t *testing.T) {
	r := newCaddyPinRig(t)
	anyOSEdge(t)
	if err := os.Remove(r.sys); err != nil {
		t.Fatal(err)
	}
	fakeCaddy(t, r.owned, "v2.11.2 h1:x")
	// The marker is set (the installation had a record), so the start adopts nothing.
	if err := edge.NewSettingsAdoptionMarker(r.db).MarkInitialised(context.Background()); err != nil {
		t.Fatal(err)
	}
	pin := r.start()
	if edgeOwnedOnHost(r.cfg, pin) {
		t.Error("an unrecorded build and no system caddy: there is no Caddy to run")
	}
	installRecorded(t, r.cfg, caddyBody(t, "good", "v2.11.2 h1:x"))
	if !edgeOwnedOnHost(r.cfg, pin) {
		t.Error("a recorded build is a Caddy to run")
	}
	r.cfg.Edge.Mode = config.EdgeExternal
	if edgeOwnedOnHost(r.cfg, pin) {
		t.Error("external edge: Mooring runs no Caddy")
	}
}

// The stale-child watcher's check: on a recorded build it is caddyRelaunchCheck on that build; while
// the file at the path is refused the restart is held back — the watcher keeps the old process — and
// edge_child_stale gets the advice instead of "the updated files fail the start check".
func TestPinnedRelaunchCheck(t *testing.T) {
	r := newCaddyPinRig(t)
	good, evil := caddyBody(t, "good", "v2.11.2 h1:x"), caddyBody(t, "evil", "v2.11.2 h1:x")
	installRecorded(t, r.cfg, good)
	pin := r.start()
	var checked []string
	validate := func(_ context.Context, bin string) error { checked = append(checked, bin); return nil }
	if err := pinnedRelaunchCheck(context.Background(), pin, "", r.cfg, validate); err != nil || len(checked) != 1 || checked[0] != r.owned {
		t.Fatalf("recorded build: err=%v checked=%v; want the owned build checked", err, checked)
	}
	replaceFile(t, r.owned, evil)
	checked = nil
	err := pinnedRelaunchCheck(context.Background(), pin, "", r.cfg, validate)
	if err == nil || len(checked) != 0 {
		t.Fatalf("refused file: err=%v checked=%v; want the restart held back and no Caddy checked", err, checked)
	}
	if want := "Mooring refuses to run the file at " + r.owned + ": " + edge.RefusedNotRecorded; err.Error() != want {
		t.Errorf("error = %q; want %q", err, want)
	}
	var held interface{ StaleAdvice() string }
	if !errors.As(err, &held) {
		t.Fatalf("the error must carry the advice for edge_child_stale: %v", err)
	}
	advice := held.StaleAdvice()
	for _, want := range []string{caddyBuildCompromised, "sudo mooring setup --yes"} {
		if !strings.Contains(advice, want) {
			t.Errorf("advice lacks %q: %s", want, advice)
		}
	}
	for _, s := range []string{err.Error(), advice} {
		if strings.Contains(s, "would not start") || strings.Contains(s, "dpkg") {
			t.Errorf("a refused build is not a broken upgrade: %q", s)
		}
		noKeyMaterial(t, "the stale advice", s, r.cfg)
	}
	// Without a guard (as root): the system caddy, checked as before.
	checked = nil
	if err := pinnedRelaunchCheck(context.Background(), nil, "", r.cfg, validate); err != nil || len(checked) != 1 || checked[0] != r.sys {
		t.Errorf("no guard: err=%v checked=%v; want the system caddy checked", err, checked)
	}
}

// Both installers the service builds (the DNS plugin install loop, the refresh) get the guard, and the
// service has no other way to build one or to resolve a Caddy.
func TestServeCaddyWiringGoesThroughTheGuard(t *testing.T) {
	r := newCaddyPinRig(t)
	pin := r.start()
	state := edge.NewDNSPlugins([]string{"cloudflare"})
	inst := ownedCaddyInstaller(r.cfg.DataDir, pin, "", state, r.log)
	if inst.Pin != pin || inst.DataDir != r.cfg.DataDir || inst.State != state || inst.Log != r.log {
		t.Fatalf("installer = %+v", inst)
	}
	// An installer with the guard treats an unrecorded build as absent: the module it "has" doesn't count.
	fakeCaddy(t, r.owned, "v2.11.2 h1:x", "dns.providers.cloudflare")
	inst.Providers = []string{"cloudflare"}
	if missing := inst.Check(context.Background()); len(missing) != 1 {
		t.Errorf("missing = %v; the unrecorded build's modules must not count", missing)
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`edge\.DNSPluginInstaller\{`)
	unverified := regexp.MustCompile(`edge\.ResolveCaddy\w*\(`)
	var literals, resolves []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for range literal.FindAll(src, -1) {
			literals = append(literals, f)
		}
		for range unverified.FindAll(src, -1) {
			resolves = append(resolves, f)
		}
	}
	if len(literals) != 1 || literals[0] != "cmd_serve.go" {
		t.Errorf("edge.DNSPluginInstaller is built in %v; want only ownedCaddyInstaller in cmd_serve.go", literals)
	}
	if len(resolves) != 1 || resolves[0] != "cmd_doctor_caddybuild.go" {
		t.Errorf("an unverified Caddy resolve in %v; want only doctorCaddyBin's (no config loaded)", resolves)
	}
	serve, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"dnsInstaller = ownedCaddyInstaller(ownedDir, caddyPin, cfg.Edge.CaddySHA256, dnsPlugins, log)",
		"refresher = ownedCaddyInstaller(ownedDir, caddyPin, cfg.Edge.CaddySHA256, edge.NewDNSPlugins(nil), log)",
		"caddyBin := caddyPin.Resolve",
		"pinnedRelaunchCheck(c, caddyPin, procExe(sup.PID()), cfg, checkBuild)",
		"openBlocker(ctx, cfg, db, alertStore, late, caddyPin, log)",
		"if caddyPin == nil {\n\t\t\t// No guard (as root, or encryption_key can't be decoded): no owned build either, as when root.\n\t\t\townedDir = \"\"",
	} {
		if !strings.Contains(string(serve), want) {
			t.Errorf("cmd_serve.go lacks %q", want)
		}
	}
}

// cfgPrevious is cfg's encryption_key_previous, decoded; nil when it is not set or doesn't decode.
func cfgPrevious(cfg *config.Config) []byte {
	if cfg == nil || cfg.EncryptionKeyPrevious == "" {
		return nil
	}
	prev, err := config.DecodeKey(cfg.EncryptionKeyPrevious)
	if err != nil {
		return nil
	}
	return prev
}
