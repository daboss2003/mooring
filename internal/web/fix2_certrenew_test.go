package web

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
)

// A renewal that can't read the held services recreates nothing and records no digest (any changed service
// may be one the operator stopped). The next renewal check finds the same leaf changed and recreates it.
func TestCertRenewWithUnreadableHoldsRecreatesNothingAndRetries(t *testing.T) {
	for _, paced := range []bool{true, false} {
		t.Run(fmt.Sprint("paced=", paced), func(t *testing.T) {
			calls := lcDocker(t, "")
			e, _ := lcEnv(t, paced)
			var logs bytes.Buffer
			e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			ctx := context.Background()
			yaml := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n  compose:\n    source: generated\n    services:\n" +
				"      broker:\n        image: emqx/emqx:5.8.3\n        cert_bindings:\n          - {hostname: mqtt.example.com, mount: /etc/certs}\n"
			sha := gitObjStoreFixture(t, e.srv.gitObjectDir("shop"), yaml)
			configureRepo(t, e, "shop", sha)
			e.srv.gitStore.SetDeployed(ctx, "shop", sha)
			cfg, _, err := e.srv.gitStore.Get(context.Background(), "shop")
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			leaf := filepath.Join(root, "acme-v02.api.letsencrypt.org-directory", "mqtt.example.com")
			if err := os.MkdirAll(leaf, 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(leaf, "mqtt.example.com.crt"), []byte("RENEWED"), 0o600)
			_ = os.WriteFile(filepath.Join(leaf, "mqtt.example.com.key"), []byte("KEY"), 0o600)
			e.srv.caddyCertRoot = root
			rd := e.srv.appRunDir("shop")
			if err := os.MkdirAll(rd, 0o700); err != nil {
				t.Fatal(err)
			}
			lcCertSnapshots(e, calls, rd)
			if err := e.srv.writeDigestState(rd, map[string]string{"broker": "before-renewal"}); err != nil {
				t.Fatal(err)
			}
			def, err := definition.Parse([]byte(yaml))
			if err != nil {
				t.Fatal(err)
			}
			storeRenewable(t, e, "shop", def) // as the deploy left it

			if _, err := e.srv.db.Exec(`ALTER TABLE service_held RENAME TO service_held_away`); err != nil {
				t.Fatal(err)
			}
			e.srv.refreshCertsForApp(ctx, cfg)
			if got := calls(); len(got) != 0 {
				t.Fatalf("recreated with the held services unreadable: %q", got)
			}
			if got := readDigestState(rd)["broker"]; got != "before-renewal" {
				t.Fatalf("the renewal was recorded as done (digest %q): the next check would not retry it", got)
			}
			if !strings.Contains(logs.String(), `level=WARN msg="cert-renew: renewed certificate not applied: the held services can't be read; the next check retries"`) {
				t.Fatalf("want a warning; log:\n%s", logs.String())
			}

			if _, err := e.srv.db.Exec(`ALTER TABLE service_held_away RENAME TO service_held`); err != nil {
				t.Fatal(err)
			}
			e.srv.refreshCertsForApp(ctx, cfg)
			want := "up -d --no-build --force-recreate -- broker"
			if paced {
				want = "up -d --no-deps --no-build --force-recreate -- broker"
			}
			if got := calls(); len(got) != 1 || !strings.HasSuffix(got[0], " "+want) {
				t.Fatalf("the next check: docker calls = %q, want one ending in %q", got, want)
			}
			if readDigestState(rd)["broker"] == "before-renewal" {
				t.Fatal("the retried renewal's digest must be recorded")
			}
		})
	}
}
