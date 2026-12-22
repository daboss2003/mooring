package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// App delete tells a 2FA code this session just used apart from a wrong one: its own message, not
// counted toward the lockout; a wrong password still counts.
func TestAppDeleteReusedCodeMessage(t *testing.T) {
	w := webSetup(t, webSetOpts{totp: true})
	c, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	w.srv.gitStore = gitstore.New(w.srv.db, c)
	if err := w.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://github.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	owner := w.session(t, "operator")
	code := w.code(t)
	w.restartErr = errors.New("the service would not start")
	w.post(t, "/settings/restart", owner, webForm(0, "password", testPassword, "totp", code)) // refused after the check

	resp, body := w.post(t, "/apps/shop/delete", owner, url.Values{"password": {testPassword}, "totp": {code}})
	if want := reauthCodeUsed + " App not deleted."; resp.StatusCode != http.StatusUnprocessableEntity || strings.TrimSpace(body) != want {
		t.Fatalf("same code again: %d %q, want 422 %q", resp.StatusCode, strings.TrimSpace(body), want)
	}
	if n := w.failures(t); n != 0 {
		t.Fatalf("failures = %d after a reused code, want 0", n)
	}
	resp, _ = w.post(t, "/apps/shop/delete", owner, url.Values{"password": {"wrong-password-x"}, "totp": {code}})
	if resp.StatusCode != http.StatusForbidden || w.failures(t) != 1 {
		t.Fatalf("wrong password: %d, failures %d; want 403 and 1", resp.StatusCode, w.failures(t))
	}
}
