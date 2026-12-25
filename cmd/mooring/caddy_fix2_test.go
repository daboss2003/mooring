//go:build unix

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/edge"
)

// caddyNextKeyWindow is the service between `sudo mooring setup --yes` and the restart after a key change
// after a leak: the guard runs with the leaked key K1 and reads K2 from config.yaml as the next key, and
// setup has installed fresh, recorded under K2.
func caddyNextKeyWindow(t *testing.T, fresh []byte) (*caddyPinRig, *edge.BinPin) {
	t.Helper()
	r := newCaddyPinRig(t)
	installRecorded(t, r.cfg, caddyBody(t, "good", "v2.11.2 h1:x")) // under K1, the key the service runs with
	cfgPath := caddyNextConfig(t, caddyNewRaw, caddyLeakedRaw)
	restoreLeakFlag(t, cfgPath)
	pin := serveCaddyPinWith(context.Background(), r.cfg, nil, caddyNextKey(cfgPath, r.db), edge.NewSettingsAdoptionMarker(r.db), r.alerts, r.log)
	caddySetupUnder(t, r.cfg, caddyTestKey(8), fresh)
	if st := pin.Status(); st.State != edge.BinRefused || st.Reason != edge.RefusedRecordNextKey {
		t.Fatalf("after setup: %+v; want refused with %q", st, edge.RefusedRecordNextKey)
	}
	return r, pin
}

// ABUSE: between `sudo mooring setup --yes` and the restart, a file at the owned build's path that the
// record setup wrote does not list (swapped in after setup) raises caddy_build_refused as not recorded,
// and the stale-child check does not treat its hold as expected. The build setup recorded stays quiet,
// before the swap and after it is put back.
func TestServeCaddyPinNextKeyUnlistedFileAlerts(t *testing.T) {
	fresh, evil := caddyBody(t, "fresh", "v2.11.3 h1:x"), caddyBody(t, "evil", "v2.11.3 h1:x")
	r, pin := caddyNextKeyWindow(t, fresh)
	relaunch := func() *caddyBuildRefusedError {
		t.Helper()
		err := pinnedRelaunchCheck(context.Background(), pin, "", r.cfg, func(context.Context, string) error { return nil })
		var held *caddyBuildRefusedError
		if !errors.As(err, &held) {
			t.Fatalf("relaunch check = %v; want held back by the guard", err)
		}
		return held
	}
	r.waitRows(0)
	if !relaunch().StaleExpected() {
		t.Fatal("setup's build: the hold is expected")
	}

	replaceFile(t, r.owned, evil)
	if got := pin.Resolve(); got != r.sys {
		t.Fatalf("resolve = %q; want the system caddy", got)
	}
	rows := r.waitRows(1)
	if rows[0].transition != "firing" || !strings.Contains(rows[0].summary, edge.RefusedNotRecorded) ||
		!strings.Contains(rows[0].summary, sha256Hex(evil)) || !strings.Contains(rows[0].summary, caddyBuildCompromised) {
		t.Errorf("alert = %+v; want the not-recorded alert for the swapped-in file", rows[0])
	}
	held := relaunch()
	if held.StaleExpected() {
		t.Error("a file the record doesn't list: the hold is not expected (edge_child_stale is raised)")
	}
	if a := held.StaleAdvice(); !strings.Contains(a, caddyBuildCompromised) {
		t.Errorf("advice = %q", a)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, "refusing to run the file") {
		t.Errorf("want a warning for the swapped-in file:\n%s", logs)
	}
	noCaddyKeys(t, "the log", logs)
	noCaddyKeys(t, "the alert", rows[0].summary)

	// setup's build put back: refused until the restart again, with no new alert.
	replaceFile(t, r.owned, fresh)
	if st := pin.Status(); st.Reason != edge.RefusedRecordNextKey {
		t.Fatalf("status = %+v; want %q", st, edge.RefusedRecordNextKey)
	}
	r.waitRows(1)
	if !relaunch().StaleExpected() {
		t.Error("setup's build put back: the hold is expected again")
	}
}

// caddy_build_refresh_failed between `sudo mooring setup --yes` and the restart: the refresh (the serve
// installer, through the guard) fails because the record is the next key's, and the text says to restart
// Mooring, not to remove the build and run setup again.
func TestCaddyRefreshFailedSummaryNextKeyWindow(t *testing.T) {
	r, pin := caddyNextKeyWindow(t, caddyBody(t, "fresh", "v2.11.3 h1:x"))
	dl := caddyDownload(t, caddyBody(t, "current", "v2.11.4 h1:x"))
	inst := ownedCaddyInstaller(r.cfg.DataDir, pin, "", edge.NewDNSPlugins(nil), r.log)
	inst.BuildServer, inst.Client = dl.BuildServer, dl.Client
	swapped, err := inst.Refresh(context.Background())
	if swapped || !errors.Is(err, edge.ErrRecordNextKey) {
		t.Fatalf("refresh = %v, %v; want edge.ErrRecordNextKey", swapped, err)
	}
	const retry = ". Restart Mooring so it runs with the encryption_key config.yaml holds now: " + restartCommand +
		". Mooring tries again after the next scan (at most once a day)"
	lead := "The Mooring-owned Caddy build (" + r.owned + ") has a vulnerability with a fix available, but installing a current build failed: "
	for _, e := range []error{err, fmt.Errorf("edge: refresh: %w", edge.ErrRecordNextKey)} {
		got := caddyRefreshFailedSummary(r.owned, e)
		if want := lead + e.Error() + retry; got != want {
			t.Errorf("summary:\n got %q\nwant %q", got, want)
		}
		if strings.Contains(got, "sudo rm") || strings.Contains(got, "setup") {
			t.Errorf("summary %q tells the operator to remove the build or run setup again", got)
		}
		noCaddyKeys(t, "the summary", got)
	}
}
