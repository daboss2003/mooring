package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/edge"
)

const testCaddySHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// setup hands config.yaml's edge.caddy_sha256 to the install, says so in the plan, and on a download
// with another SHA-256 says how to go on. Unset: no pin and no plan line.
func TestSetupPassesTheCaddyPin(t *testing.T) {
	const planLine = "       check its SHA-256 equals edge.caddy_sha256 before running it\n"
	const hint = "The current Caddy stays in use. Check the download, then set edge.caddy_sha256 to its SHA-256 or remove the key, and run `sudo mooring setup --yes` again."
	install := func(t *testing.T, err error) *[]edge.InstallOptions {
		t.Helper()
		var got []edge.InstallOptions
		origInstall, origOwner := installPluginBuild, serviceUserOwner
		installPluginBuild = func(_ context.Context, opt edge.InstallOptions) (string, error) {
			got = append(got, opt)
			return "", err
		}
		serviceUserOwner = func() (*edge.Owner, error) { return &edge.Owner{Uid: os.Getuid(), Gid: os.Getgid()}, nil }
		t.Cleanup(func() { installPluginBuild, serviceUserOwner = origInstall, origOwner })
		return &got
	}
	mismatch := fmt.Errorf("edge: install: %w (got 1111…, want 0123…)", edge.ErrDigestMismatch)

	for _, c := range []struct {
		name string
		pin  string
	}{{"pinned", testCaddySHA256}, {"unpinned", ""}} {
		t.Run(c.name, func(t *testing.T) {
			stubValidateEdgeConfig(t, nil)
			dir, cfg := caddyHost(t)
			fakeCaddy(t, filepath.Join(dir, "caddy"), "v2.11.2 h1:x")
			withDNS01(cfg, "cloudflare")
			cfg.Edge.CaddySHA256 = c.pin
			stubUnits(t)
			stubRunCmd(t, nil)

			// The dry run prints the check only when there is a pin.
			s, i := ownedStep(planned(false, false, cfg))
			if i < 0 {
				t.Fatal("no owned-build step")
			}
			if out := captureStdout(t, func() { _ = s.do() }); strings.Contains(out, planLine) != (c.pin != "") {
				t.Errorf("dry run:\n%s\nwant the line %q only with a pin", out, planLine)
			}

			opts := install(t, mismatch)
			done, out, err := applyEdgeSteps(t, false, cfg)
			if err != nil || done != (applied{}) || len(*opts) != 1 {
				t.Fatalf("err=%v done=%+v installs=%d; want one failed install", err, done, len(*opts))
			}
			if got := (*opts)[0].ExpectSHA256; got != c.pin {
				t.Errorf("InstallOptions.ExpectSHA256 = %q, want %q", got, c.pin)
			}
			if !strings.Contains(out, "WARNING: the Caddy build wasn't installed: ") || !strings.Contains(out, "\n       "+hint) {
				t.Errorf("output %q: want the warning and %q", out, hint)
			}
		})
	}

	// Another failure keeps its own hint.
	stubValidateEdgeConfig(t, nil)
	dir, cfg := caddyHost(t)
	fakeCaddy(t, filepath.Join(dir, "caddy"), "v2.11.2 h1:x")
	withDNS01(cfg, "cloudflare")
	cfg.Edge.CaddySHA256 = testCaddySHA256
	stubUnits(t)
	stubRunCmd(t, nil)
	install(t, errors.New("download: no route to host"))
	if _, out, _ := applyEdgeSteps(t, false, cfg); strings.Contains(out, hint) || !strings.Contains(out, "Mooring retries it at startup") {
		t.Errorf("a download failure: %q; want the startup-retry hint, not the SHA-256 one", out)
	}
}

// Both installers the service builds carry config.yaml's pin.
func TestServeInstallersCarryTheCaddyPin(t *testing.T) {
	state := edge.NewDNSPlugins(nil)
	if inst := ownedCaddyInstaller("/data", nil, testCaddySHA256, state, nil); inst.ExpectSHA256 != testCaddySHA256 || inst.DataDir != "/data" || inst.State != state {
		t.Errorf("installer = %+v; want ExpectSHA256 %q", inst, testCaddySHA256)
	}
	if inst := ownedCaddyInstaller("/data", nil, "", state, nil); inst.ExpectSHA256 != "" {
		t.Errorf("unpinned installer has ExpectSHA256 %q", inst.ExpectSHA256)
	}
	serve, err := os.ReadFile("cmd_serve.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"dnsInstaller = ownedCaddyInstaller(ownedDir, caddyPin, cfg.Edge.CaddySHA256, dnsPlugins, log)",
		"refresher = ownedCaddyInstaller(ownedDir, caddyPin, cfg.Edge.CaddySHA256, edge.NewDNSPlugins(nil), log)",
	} {
		if !strings.Contains(string(serve), want) {
			t.Errorf("cmd_serve.go lacks %q", want)
		}
	}
}

// caddy_build_refresh_failed says what to do for each kind of failure; a download refused by the pin
// keeps the running build and names the key.
func TestCaddyRefreshFailedSummary(t *testing.T) {
	const owned = "/var/lib/mooring/bin/caddy"
	const lead = "The Mooring-owned Caddy build (" + owned + ") has a vulnerability with a fix available, but installing a current build failed: "
	for _, c := range []struct {
		name      string
		err       error
		want, not string
	}{
		{"pin", fmt.Errorf("edge: refresh: %w", edge.ErrDigestMismatch),
			". The current build keeps running. To install a newer build, check it, set edge.caddy_sha256 to its SHA-256 and run `sudo systemctl restart mooring`; Mooring tries again after the next scan (at most once a day)", "sudo rm"},
		{"held by the config", fmt.Errorf("x: %w", edge.ErrHeldByConfig),
			". The current build keeps running; Mooring tries again after a scan once Caddy accepts the edge config", "caddy_sha256"},
		{"check failed", fmt.Errorf("x: %w", edge.ErrBuildCheckFailed),
			". The current build keeps running; Mooring tries again after the next scan (at most once a day)", "sudo rm"},
		{"download", errors.New("download: no route to host"),
			". Mooring tries again after the next scan (at most once a day); to retry now: sudo rm " + owned + " && sudo mooring setup --yes", "caddy_sha256"},
	} {
		got := caddyRefreshFailedSummary(owned, c.err)
		if want := lead + c.err.Error() + c.want; got != want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, want)
		}
		if strings.Contains(got, c.not) {
			t.Errorf("%s: %q has %q", c.name, got, c.not)
		}
	}
}
