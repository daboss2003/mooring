package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/settingsstore"
)

// A hidden value (alerting.dead_mans_url) sent together with a removal gets the same answer whether it
// equals the stored value or not, also while a value config.yaml overrides breaks a rule: a request
// without the password and 2FA code can't tell a right guess from a wrong one.
func TestWebFix5HiddenGuessWithRemoval(t *testing.T) {
	const stored = "https://hc.example/ping/0f1e2d3c-stored"
	w := webSetup(t, webSetOpts{totp: true,
		edge: "  trusted_proxies: [\"10.0.0.0/8\"]\n  client_ip_header: X-Real-IP\n"})
	doc := "edge:\n  trusted_proxies: []\nalerting:\n  dead_mans_url: " + stored + "\n  dead_mans_interval: 10m\n"
	if _, err := w.store.Append(context.Background(), []byte(doc), "root", settingsstore.SourceCLI, "", 0); err != nil {
		t.Fatal(err)
	}
	owner := w.session(t, "operator")
	answer := func(guess string) string {
		resp, body := w.post(t, "/settings/alerts", owner, webForm(1, "v.alerting.dead_mans_url", guess, "unset", "alerting.dead_mans_interval"))
		var msg []string
		for _, m := range []string{"needs your password", "configuration is not valid", "incorrect"} {
			if strings.Contains(body, m) {
				msg = append(msg, m)
			}
		}
		return http.StatusText(resp.StatusCode) + ": " + strings.Join(msg, ", ")
	}
	right, wrong := answer(stored), answer("https://hc.example/ping/wrong-guess")
	if right != wrong {
		t.Errorf("a right guess answers %q, a wrong one %q", right, wrong)
	}
	if n := w.versions(t); n != 1 {
		t.Errorf("versions: %d", n)
	}
	if n := w.failures(t); n != 0 {
		t.Errorf("sign-in failures counted: %d", n)
	}
}
