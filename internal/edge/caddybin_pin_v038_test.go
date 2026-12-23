package edge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// markerCaddy is fakeCaddy that creates marker whenever anything runs it (shell builtins only: the edge
// runs a build with no PATH).
func markerCaddy(marker, version string, modules []string) []byte {
	return []byte(strings.Replace(string(fakeCaddy(version, modules, nil)), "#!/bin/sh\n", "#!/bin/sh\n: > '"+marker+"'\n", 1))
}

func ranMarker(t *testing.T, marker string) bool {
	t.Helper()
	_, err := os.Stat(marker)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// A download whose SHA-256 is not edge.caddy_sha256 is deleted before anything runs or reads it: no
// command runs from it (`version`, `list-modules`, the config check), no install stage is reached, and
// bin/caddy, bin/caddy.bak and the record are left exactly as they were. The comparison is exact (config
// validation takes lower-case hex only). The error wraps ErrDigestMismatch and names both digests. A
// download that has the pinned digest installs as before.
func TestInstallPluginBuildRefusesADigestMismatch(t *testing.T) {
	r := newPinRig(t)
	ctx := context.Background()
	current := build("current")
	r.install(current)
	sumsBefore, err := os.ReadFile(r.sums())
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "ran")
	mods := []string{"dns.providers.cloudflare"}
	download := markerCaddy(marker, "v2.11.2 h1:new", mods)
	srv, hits := buildServer(t, http.StatusOK, download)
	got := digestOf(download)
	opt := func(want string, checks *int, stages *[]string) InstallOptions {
		return InstallOptions{DataDir: r.dataDir, Packages: []string{"github.com/caddy-dns/cloudflare"}, WantModules: mods,
			BuildServer: srv.URL, Client: srv.Client(), GOOS: "linux", GOARCH: "amd64", Pin: r.pin, ExpectSHA256: want,
			Check: func(context.Context, string) error { *checks++; return nil },
			fault: func(stage string) bool { *stages = append(*stages, stage); return false }}
	}
	for _, want := range []string{digestOf(current), strings.Repeat("0", 64), strings.ToUpper(got), got[:63], got + "0", " " + got} {
		checks, stages := 0, []string(nil)
		_, err := InstallPluginBuild(ctx, opt(want, &checks, &stages))
		if !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("pin %q: err = %v; want ErrDigestMismatch", want, err)
		}
		wantMsg := fmt.Sprintf("the downloaded build's SHA-256 is %s, edge.caddy_sha256 is %s; keeping the current Caddy", got, want)
		if !strings.Contains(err.Error(), wantMsg) {
			t.Errorf("pin %q: error %q; want it to say %q", want, err, wantMsg)
		}
		if ranMarker(t, marker) || checks != 0 || len(stages) != 0 {
			t.Fatalf("pin %q: the refused download ran (marker=%v), was checked %d times, reached stages %v", want, ranMarker(t, marker), checks, stages)
		}
		if b, _ := os.ReadFile(r.owned()); !bytes.Equal(b, current) {
			t.Errorf("pin %q: bin/caddy changed", want)
		}
		if b, _ := os.ReadFile(r.sums()); !bytes.Equal(b, sumsBefore) {
			t.Errorf("pin %q: caddy.sums changed", want)
		}
		if _, err := os.Stat(r.bak()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("pin %q: a refused download must not make a .bak", want)
		}
		if left := leftoverDownloads(t, r.dataDir); len(left) != 0 {
			t.Errorf("pin %q: downloads left behind: %v", want, left)
		}
	}
	if n := hits.Load(); n != 6 {
		t.Fatalf("downloads = %d, want 6", n)
	}

	// The pinned build installs, recorded, with every check as before.
	checks, stages := 0, []string(nil)
	if _, err := InstallPluginBuild(ctx, opt(got, &checks, &stages)); err != nil {
		t.Fatalf("a download with the pinned digest: %v", err)
	}
	if b, _ := os.ReadFile(r.owned()); !bytes.Equal(b, download) || checks != 1 || !ranMarker(t, marker) {
		t.Errorf("the pinned build must be checked and installed (checks=%d)", checks)
	}
	if !sameSet(r.recorded(), []string{digestOf(current), got}) {
		t.Errorf("record = %v", r.recorded())
	}
	// No pin: as before.
	srv2, _ := buildServer(t, http.StatusOK, build("unpinned"))
	if _, err := InstallPluginBuild(ctx, InstallOptions{DataDir: r.dataDir, WantModules: mods, BuildServer: srv2.URL, Client: srv2.Client(),
		GOOS: "linux", GOARCH: "amd64", Pin: r.pin}); err != nil {
		t.Fatalf("no pin: %v", err)
	}
}

// The service's install loop with a pin that the build server's build doesn't have downloads once and
// then holds until Mooring restarts: no backoff timer, no retry however long it runs, no download from a
// later Start (a lost module), nothing run or installed. The provider shows the failure with both digests
// and edge.caddy_sha256 (no next retry), and the hold is logged once, at Error.
func TestDNSPluginInstallerHoldsAfterADigestMismatch(t *testing.T) {
	skipNoShell(t)
	t.Setenv("PATH", t.TempDir()) // no system caddy
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dataDir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	download := markerCaddy(marker, "v2.11.2 h1:new", []string{"dns.providers.cloudflare"})
	srv, hits := buildServer(t, http.StatusOK, download)
	state := NewDNSPlugins([]string{"cloudflare"})
	var logMu sync.Mutex
	var logBuf bytes.Buffer
	var swaps atomic.Int32
	pin := strings.Repeat("ab", 32)
	tm := newFakeTimer()
	inst := &DNSPluginInstaller{DataDir: dataDir, Providers: []string{"cloudflare"}, State: state,
		Log:         slog.New(slog.NewTextHandler(&lockedWriter{mu: &logMu, w: &logBuf}, nil)),
		BuildServer: srv.URL, Client: srv.Client(), OnSwap: func() { swaps.Add(1) }, ExpectSHA256: pin,
		MinBackoff: time.Minute, MaxBackoff: 6 * time.Hour}
	inst.after = tm.after
	if missing := inst.Check(ctx); len(missing) != 1 {
		t.Fatalf("missing = %v", missing)
	}
	inst.Start(ctx)
	waitFor(t, "the download", func() bool { return hits.Load() >= 1 && state.Status("cloudflare").Err != "" })
	waitFor(t, "the install loop to stop", func() bool { return !inst.running.Load() })
	if w := tm.started(); len(w) != 0 {
		t.Errorf("the loop waited %v for a retry; a mismatch must hold until restart", w)
	}
	// A later Start (Sync finding a module missing) doesn't download again.
	inst.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	if n := hits.Load(); n != 1 {
		t.Errorf("downloads = %d, want exactly 1", n)
	}
	if len(inst.pending()) != 0 {
		t.Errorf("pending = %v while held", inst.pending())
	}
	st := state.Status("cloudflare")
	known, why := state.KnownMissing("cloudflare")
	if !known || !strings.Contains(why, "edge.caddy_sha256") || !strings.Contains(why, digestOf(download)) || !strings.Contains(why, pin) ||
		!st.NextAttempt.IsZero() || st.Installing || st.OnDisk || st.OK || st.Attempts != 1 {
		t.Errorf("provider = %+v; want a failure naming edge.caddy_sha256 and both digests, no next retry", st)
	}
	if ranMarker(t, marker) || swaps.Load() != 0 {
		t.Errorf("the refused build ran (%v) or the edge restarted (%d)", ranMarker(t, marker), swaps.Load())
	}
	if _, err := os.Stat(OwnedCaddyPath(dataDir)); !errors.Is(err, os.ErrNotExist) {
		t.Error("nothing may be installed")
	}
	if left := leftoverDownloads(t, dataDir); len(left) != 0 {
		t.Errorf("downloads left behind: %v", left)
	}
	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if n := strings.Count(logged, "level=ERROR"); n != 1 || !strings.Contains(logged, "edge.caddy_sha256") || strings.Contains(logged, "retrying with backoff") {
		t.Errorf("want one Error line naming edge.caddy_sha256 and no retry message, got:\n%s", logged)
	}
	cancel()
	inst.Wait()
}

// Refresh with a pin the downloaded build doesn't have returns the mismatch, keeps the current build and
// its record, runs nothing from the download and doesn't restart the edge; the provider state is unchanged.
func TestRefreshDigestMismatchKeepsTheBuild(t *testing.T) {
	r := newPinRig(t)
	ctx := context.Background()
	current := build("current")
	r.install(current)
	sumsBefore, _ := os.ReadFile(r.sums())
	marker := filepath.Join(t.TempDir(), "ran")
	download := markerCaddy(marker, "v2.11.3 h1:new", []string{"dns.providers.cloudflare"})
	srv, hits := buildServer(t, http.StatusOK, download)
	t.Setenv("PATH", t.TempDir()) // no system caddy
	state := NewDNSPlugins([]string{"cloudflare"})
	var swaps atomic.Int32
	inst := &DNSPluginInstaller{DataDir: r.dataDir, Providers: []string{"cloudflare"}, State: state, Pin: r.pin, Log: quietLog(),
		BuildServer: srv.URL, Client: srv.Client(), OnSwap: func() { swaps.Add(1) }, ExpectSHA256: digestOf(current)}
	if missing := inst.Check(ctx); len(missing) != 0 {
		t.Fatalf("missing = %v", missing)
	}
	before := state.Status("cloudflare")
	swapped, err := inst.Refresh(ctx)
	if swapped || !errors.Is(err, ErrDigestMismatch) || !strings.Contains(err.Error(), digestOf(download)) {
		t.Fatalf("swapped=%v err=%v; want the mismatch", swapped, err)
	}
	if hits.Load() != 1 || swaps.Load() != 0 || ranMarker(t, marker) {
		t.Errorf("downloads=%d swaps=%d ran=%v; want one download, no restart, nothing run", hits.Load(), swaps.Load(), ranMarker(t, marker))
	}
	if b, _ := os.ReadFile(r.owned()); !bytes.Equal(b, current) {
		t.Error("bin/caddy changed")
	}
	if b, _ := os.ReadFile(r.sums()); !bytes.Equal(b, sumsBefore) {
		t.Error("caddy.sums changed")
	}
	if left := leftoverDownloads(t, r.dataDir); len(left) != 0 {
		t.Errorf("downloads left behind: %v", left)
	}
	if got := state.Status("cloudflare"); got != before {
		t.Errorf("provider after the refused refresh = %+v; want it unchanged (%+v)", got, before)
	}
}

// Every build the installer downloads carries the pin (install loop and Refresh), and a mismatch is not
// downloaded again without the carried plugins: the pin names one build.
func TestDNSPluginInstallerPassesTheDigestPin(t *testing.T) {
	pin := strings.Repeat("cd", 32)
	mismatch := fmt.Errorf("%w: the downloaded build's SHA-256 is %s, edge.caddy_sha256 is %s; keeping the current Caddy", ErrDigestMismatch, strings.Repeat("ef", 32), pin)
	r := newRefreshRig(t, []string{"cloudflare"}, true, func(InstallOptions) (string, error) { return "", mismatch })
	r.inst.ExpectSHA256 = pin
	if _, err := r.inst.Refresh(context.Background()); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("refresh: %v", err)
	}
	calls := r.calls()
	if len(calls) != 1 || calls[0].ExpectSHA256 != pin {
		t.Fatalf("refresh installs = %+v; want one, with the pin (no retry without the carried plugins)", calls)
	}
	// The install loop's attempt (no build on disk, so it downloads one).
	if err := os.Remove(OwnedCaddyPath(r.dataDir)); err != nil {
		t.Fatal(err)
	}
	r.state.update("cloudflare", func(s *ProviderStatus) { s.OK, s.OnDisk = false, false })
	if err := r.inst.attempt(context.Background(), []string{"cloudflare"}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("attempt: %v", err)
	}
	calls = r.calls()
	if len(calls) != 2 || calls[1].ExpectSHA256 != pin {
		t.Fatalf("attempt installs = %+v; want one more, with the pin", calls[1:])
	}
}
