package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// The delete of an app deployed without mooring.yaml (Provisioned apps on the home page) asks for the password, and
// the 2FA code when two-factor sign-in is set up for the account, as an app delete does: the same answers, behind the
// sign-in lockout.

const (
	fix7PDCSRF  = "fix7-csrf-token"
	fix7PDWrong = "password or 2FA code incorrect — app not deleted"
)

// fix7PDEnv is a server with the provisioned app "shop" (fix5SeedProv) whose docker calls go to the stand-in
// (lcDocker), and a session of the owner "operator".
type fix7PDEnv struct {
	*testEnv
	sess  *http.Cookie
	calls func() []string
}

// newFix7PDEnv builds a fix7PDEnv; totpSecret "" = the owner has no 2FA.
func newFix7PDEnv(t *testing.T, totpSecret string) *fix7PDEnv {
	t.Helper()
	calls := lcDocker(t, "")
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, totpSecret)
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), true, "")
	fix5SeedProv(t, e, "shop")
	// A session of its own, not a sign-in: a sign-in would use up the 2FA code of this step.
	raw, err := e.srv.sessions.Create(context.Background(), "operator", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	return &fix7PDEnv{testEnv: e, sess: &http.Cookie{Name: e.srv.cookieName(), Value: raw}, calls: calls}
}

func (f *fix7PDEnv) cookies() []*http.Cookie {
	return []*http.Cookie{f.sess, {Name: f.srv.csrfCookieName(), Value: fix7PDCSRF}}
}

// del posts the provisioned delete of slug with form through the whole middleware chain, as the home page's form
// does, and returns the answer and its trimmed body.
func (f *fix7PDEnv) del(t *testing.T, slug string, form url.Values) (*http.Response, string) {
	t.Helper()
	form.Set("csrf_token", fix7PDCSRF)
	resp := f.req(t, "POST", "/apps/"+slug+"/provision-delete", secPeer, map[string]string{"Origin": "https://example.com"}, f.cookies(), form)
	return resp, strings.TrimSpace(readBody(resp))
}

// failures is the sign-in lockout's count of failures for "operator".
func (f *fix7PDEnv) failures(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.srv.db.QueryRow(`SELECT COALESCE(SUM(failures), 0) FROM login_attempts WHERE scope = 'user' AND key = 'operator'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// intact fails the test unless slug is whole (fix5ProvIntact) and no docker command ran in its run dir.
func (f *fix7PDEnv) intact(t *testing.T, slug string) {
	t.Helper()
	fix5ProvIntact(t, f.testEnv, slug)
	if c := fix5CallsOf(f.testEnv, slug, f.calls); len(c) != 0 {
		t.Errorf("docker calls %q, want none", c)
	}
}

// gone fails the test unless slug was deleted: its one `down`, then its run dir, compose directory and registry row.
func (f *fix7PDEnv) gone(t *testing.T, slug string) {
	t.Helper()
	if c := fix5CallsOf(f.testEnv, slug, f.calls); len(c) != 1 || !strings.HasSuffix(c[0], " down --remove-orphans") {
		t.Errorf("docker calls %q, want the one down", c)
	}
	if _, err := os.Stat(f.srv.appRunDir(slug)); !os.IsNotExist(err) {
		t.Errorf("the run dir is still there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(f.srv.cfg.DataDir, "compose", slug)); !os.IsNotExist(err) {
		t.Errorf("the compose directory is still there: %v", err)
	}
	if _, ok, err := f.srv.provStore.Get(slug); ok || err != nil {
		t.Errorf("the registry row is still there (%v, %v)", ok, err)
	}
}

// Without a password the delete is refused as a wrong password: 403, nothing deleted, no docker command, a
// provision_delete audit entry, and a failure counted toward the sign-in lockout.
func TestFix7ProvisionDeleteWithoutThePasswordDeletesNothing(t *testing.T) {
	f := newFix7PDEnv(t, "")
	resp, body := f.del(t, "shop", url.Values{})
	if resp.StatusCode != http.StatusForbidden || body != fix7PDWrong {
		t.Fatalf("answer %d %q, want 403 %q", resp.StatusCode, body, fix7PDWrong)
	}
	f.intact(t, "shop")
	rows := secAuditRows(t, f.testEnv, "provision_delete")
	if len(rows) != 1 || rows[0].Outcome != string(audit.Deny) || rows[0].Level != string(audit.Security) || rows[0].Detail != "re-auth failed" ||
		rows[0].Actor != "operator" || rows[0].IP != "127.0.0.1" || rows[0].Target != "shop" {
		t.Fatalf("audit rows %+v, want one deny/security %q", rows, "re-auth failed")
	}
	if n := f.failures(t); n != 1 {
		t.Fatalf("failures = %d, want 1", n)
	}
}

// Wrong passwords are refused and counted as failed sign-ins: after peerMaxFailures of them the delete answers 429
// even with the right password, and signing in from the same address is refused too. Nothing is deleted.
func TestFix7ProvisionDeleteWrongPasswordsLockOutAsSignInDoes(t *testing.T) {
	f := newFix7PDEnv(t, "")
	for i := range peerMaxFailures {
		resp, body := f.del(t, "shop", url.Values{"password": {"not-the-password"}})
		if resp.StatusCode != http.StatusForbidden || body != fix7PDWrong {
			t.Fatalf("wrong password %d: %d %q, want 403 %q", i+1, resp.StatusCode, body, fix7PDWrong)
		}
	}
	f.intact(t, "shop")
	if n := f.failures(t); n != peerMaxFailures {
		t.Fatalf("failures = %d, want %d", n, peerMaxFailures)
	}
	resp, body := f.del(t, "shop", url.Values{"password": {testPassword}})
	if want := "too many attempts — try again later"; resp.StatusCode != http.StatusTooManyRequests || body != want {
		t.Fatalf("the right password once locked out: %d %q, want 429 %q", resp.StatusCode, body, want)
	}
	f.intact(t, "shop")
	if rows := secAuditRows(t, f.testEnv, "provision_delete"); len(rows) != peerMaxFailures+1 || rows[len(rows)-1].Detail != "locked out" {
		t.Fatalf("audit rows %+v, want %d failures then %q", rows, peerMaxFailures, "locked out")
	}
	sess, post := f.login(t, secPeer, testPassword, "")
	if sess != nil || !strings.Contains(readBody(post), "Too many attempts. Try again later.") {
		t.Fatal("signing in from the same address was not refused by the lockout")
	}
}

// With 2FA set up for the account, the delete also needs a valid code: the right password without one, or with a
// wrong one, is refused and counted; with a valid one the app is removed. The same code sent again by this session
// is refused as already used, not counted, and the other app is kept.
func TestFix7ProvisionDeleteAsksForThe2FACode(t *testing.T) {
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	f := newFix7PDEnv(t, secret)
	fix5SeedProv(t, f.testEnv, "shop2")
	for i, form := range []url.Values{
		{"password": {testPassword}},
		{"password": {testPassword}, "totp": {invalidTOTP(t, secret)}},
	} {
		resp, body := f.del(t, "shop", form)
		if resp.StatusCode != http.StatusForbidden || body != fix7PDWrong {
			t.Fatalf("attempt %d: %d %q, want 403 %q", i+1, resp.StatusCode, body, fix7PDWrong)
		}
		if n := f.failures(t); n != i+1 {
			t.Fatalf("attempt %d: failures = %d, want %d", i+1, n, i+1)
		}
	}
	f.intact(t, "shop")

	code, err := crypto.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, body := f.del(t, "shop", url.Values{"password": {testPassword}, "totp": {code}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("the right password and code: %d %q (Location %q), want 303 to /", resp.StatusCode, body, resp.Header.Get("Location"))
	}
	f.gone(t, "shop")

	before := f.failures(t)
	resp, body = f.del(t, "shop2", url.Values{"password": {testPassword}, "totp": {code}})
	if want := reauthCodeUsed + " App not deleted."; resp.StatusCode != http.StatusUnprocessableEntity || body != want {
		t.Fatalf("the same code again: %d %q, want 422 %q", resp.StatusCode, body, want)
	}
	f.intact(t, "shop2")
	if n := f.failures(t); n != before {
		t.Fatalf("failures = %d after a reused code, want %d", n, before)
	}
}

// With the right password the app is removed, as before: 303 to the home page, its `down`, its run dir, compose
// directory and registry row gone, an ok audit entry, no failure counted.
func TestFix7ProvisionDeleteWithThePasswordRemovesTheApp(t *testing.T) {
	f := newFix7PDEnv(t, "")
	resp, body := f.del(t, "shop", url.Values{"password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("answer %d %q (Location %q), want 303 to /", resp.StatusCode, body, resp.Header.Get("Location"))
	}
	f.gone(t, "shop")
	if rows := secAuditRows(t, f.testEnv, "provision_delete"); len(rows) != 1 || rows[0].Outcome != string(audit.OK) {
		t.Fatalf("audit rows %+v, want one ok", rows)
	}
	if n := f.failures(t); n != 0 {
		t.Fatalf("failures = %d, want 0", n)
	}
}

// The password is checked before the refusals that read more of Mooring's state or take the deploy gate: a wrong
// password is answered as such while a deploy holds the gate and when a repository app has the same name, with no
// "aborted before teardown" entry, and nothing is deleted.
func TestFix7ProvisionDeleteChecksThePasswordFirst(t *testing.T) {
	for _, c := range []struct {
		name string
		prep func(*testing.T, *fix7PDEnv) (done func())
	}{
		{"a deploy holds the gate", func(t *testing.T, f *fix7PDEnv) func() {
			if !f.srv.gitDeploy.TryAcquire() {
				t.Fatal("gate")
			}
			return f.srv.gitDeploy.Release
		}},
		{"a repository app has the same name", func(t *testing.T, f *fix7PDEnv) func() {
			if err := f.srv.gitStore.Save(context.Background(), gitstore.SaveInput{Project: "shop", RepoURL: "https://example.com/o/r.git", Ref: "refs/heads/main", BuildPolicy: "never"}); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFix7PDEnv(t, "")
			done := c.prep(t, f)
			resp, body := f.del(t, "shop", url.Values{"password": {"not-the-password"}})
			done()
			if resp.StatusCode != http.StatusForbidden || body != fix7PDWrong {
				t.Fatalf("answer %d %q, want 403 %q", resp.StatusCode, body, fix7PDWrong)
			}
			f.intact(t, "shop")
			if rows := secAuditRows(t, f.testEnv, "provision_delete"); len(rows) != 1 || rows[0].Detail != "re-auth failed" {
				t.Fatalf("audit rows %+v, want only the re-auth failure", rows)
			}
		})
	}
}

// The home page's Provisioned apps row has the delete form: behind a "delete" summary, posting to the app's
// provision-delete with the CSRF token and the password, plus the 2FA code when 2FA is set up for the account.
func TestFix7HomePageDeleteAsksForThePassword(t *testing.T) {
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, secret string
	}{{"without 2FA", ""}, {"with 2FA", secret}} {
		t.Run(c.name, func(t *testing.T) {
			f := newFix7PDEnv(t, c.secret)
			resp := f.req(t, "GET", "/", secPeer, nil, f.cookies(), nil)
			body := readBody(resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET / = %d", resp.StatusCode)
			}
			const summary = `<summary class="link">delete</summary>`
			const open = `<form method="post" action="/apps/shop/provision-delete" class="stack"`
			i, j := strings.Index(body, summary), strings.Index(body, open)
			if i < 0 || j < i {
				t.Fatalf("no delete form behind the summary in the home page:\n%s", body)
			}
			end := strings.Index(body[j:], "</form>")
			if end < 0 {
				t.Fatal("the delete form is not closed")
			}
			form := body[j : j+end]
			for _, want := range []string{
				`data-confirm="Delete shop? Its containers, run folder, env values and secrets, config files, setup script and every other record of it are removed; its data volumes are kept. This cannot be undone."`,
				`<input type="hidden" name="csrf_token" value="` + fix7PDCSRF + `">`,
				`<input type="password" name="password" autocomplete="off" required>`,
				`<button type="submit" class="btn btn-sm btn-danger">Delete shop</button>`,
			} {
				if !strings.Contains(form, want) {
					t.Errorf("the delete form has no %s:\n%s", want, form)
				}
			}
			const totp = `<input type="text" name="totp" inputmode="numeric" autocomplete="off" pattern="[0-9]*" required>`
			if got, want := strings.Contains(form, totp), c.secret != ""; got != want {
				t.Errorf("2FA field shown = %v, want %v:\n%s", got, want, form)
			}
		})
	}
}
