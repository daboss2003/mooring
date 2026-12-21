package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// mintMeanwhile makes a deploy mint a generate: secret (MINTED, saved through envstore.Update as
// mintGeneratedSecrets saves it) at the moment an Env page change of project has read the app's environment
// and not yet saved it (envChangeHook). The mint starts there and the hook returns once the mint has saved, or
// is waiting for the database's only connection, which the change's transaction holds. The returned func
// waits for the mint to have saved and returns its error.
func mintMeanwhile(t *testing.T, e *testEnv, project string) (wait func() error) {
	t.Helper()
	done := make(chan error, 1)
	envChangeHook = func(p string) {
		if p != project {
			return
		}
		before := e.srv.db.Stats().WaitCount
		go func() {
			_, err := e.srv.envStore.Update(context.Background(), project, "generate", func(cur []envstore.Entry) ([]envstore.Entry, bool) {
				for _, x := range cur {
					if x.Key == "MINTED" {
						return nil, false
					}
				}
				return append(append([]envstore.Entry(nil), cur...), envstore.Entry{Key: "MINTED", Value: secret.New("first-password"), Secret: true}), true
			})
			done <- err
		}()
		deadline := time.Now().Add(10 * time.Second)
		for e.srv.db.Stats().WaitCount == before {
			select {
			case err := <-done:
				done <- err
				return
			default:
			}
			if time.Now().After(deadline) {
				t.Error("the mint neither saved nor waited for the database")
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	t.Cleanup(func() { envChangeHook = nil })
	return func() error {
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("the mint never saved (the change never reached envChangeHook)")
		}
	}
}

type envValue struct {
	value  string
	secret bool
}

func storedEnv(t *testing.T, e *testEnv, project string) map[string]envValue {
	t.Helper()
	entries, _, err := e.srv.envStore.Current(project)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]envValue, len(entries))
	for _, x := range entries {
		out[x.Key] = envValue{x.Value.Reveal(), x.Secret}
	}
	return out
}

// Every Env page change reads the app's environment and saves the result in one transaction: a deploy that
// mints a generate: secret while the change is worked out keeps it (MINTED), and the change is made as well.
// A change saved over an earlier read would drop the minted value, and the next deploy would mint another
// one, which breaks a database initialised with the first.
func TestEnvChangesKeepAMintSavedMeanwhile(t *testing.T) {
	type form = url.Values
	cases := []struct {
		name   string
		path   string
		form   form   // nil: the .env upload below
		upload string // the uploaded .env (path is the import)
		action string
		want   map[string]envValue // the environment after the change, MINTED aside
	}{
		{"bulk edit", "/apps/shop/env", form{"literals": {"LOG_LEVEL=debug\nNEW=1"}}, "", "env_save_literals",
			map[string]envValue{"S": {"stored-secret", true}, "LOG_LEVEL": {"debug", false}, "NEW": {"1", false}}},
		{"set secret", "/apps/shop/env/secret", form{"key": {"T"}, "value": {"t-value"}}, "", "env_set_secret",
			map[string]envValue{"A": {"1", false}, "LOG_LEVEL": {"info", false}, "S": {"stored-secret", true}, "T": {"t-value", true}}},
		{"remove secret", "/apps/shop/env/secret/remove", form{"key": {"S"}}, "", "env_remove_secret",
			map[string]envValue{"A": {"1", false}, "LOG_LEVEL": {"info", false}}},
		{"add variable", "/apps/shop/env/literal", form{"key": {"B"}, "value": {"2"}}, "", "env_add_literal",
			map[string]envValue{"A": {"1", false}, "B": {"2", false}, "LOG_LEVEL": {"info", false}, "S": {"stored-secret", true}}},
		{"remove variable", "/apps/shop/env/literal/remove", form{"key": {"A"}}, "", "env_remove_literal",
			map[string]envValue{"LOG_LEVEL": {"info", false}, "S": {"stored-secret", true}}},
		{"import", "/apps/shop/env/import", nil, "A=9\nB=2\n", "env_import_file",
			map[string]envValue{"A": {"9", false}, "B": {"2", false}, "LOG_LEVEL": {"info", false}, "S": {"stored-secret", true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			saveEntries(t, e, "shop",
				envstore.Entry{Key: "A", Value: secret.New("1")},
				envstore.Entry{Key: "LOG_LEVEL", Value: secret.New("info")},
				envstore.Entry{Key: "S", Value: secret.New("stored-secret"), Secret: true})
			sess, csrf := e.authed(t)
			cookies := []*http.Cookie{sess, csrf}
			wait := mintMeanwhile(t, e, "shop")

			var resp *http.Response
			if c.form == nil {
				resp = e.reqUpload(t, c.path, "127.0.0.1:1", csrf.Value, "envfile", ".env", c.upload, cookies)
			} else {
				c.form.Set("csrf_token", csrf.Value)
				resp = e.req(t, "POST", c.path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"}, cookies, c.form)
			}
			if body := readBody(resp); resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("POST %s = %d %q, want 303", c.path, resp.StatusCode, body)
			}
			if err := wait(); err != nil {
				t.Fatalf("mint: %v", err)
			}

			got := storedEnv(t, e, "shop")
			if m := got["MINTED"]; m != (envValue{"first-password", true}) {
				t.Errorf("the minted secret saved meanwhile was lost: %+v (environment %v)", m, keysOf(got))
			}
			delete(got, "MINTED")
			if len(got) != len(c.want) {
				t.Errorf("environment = %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Errorf("%s = %+v, want %+v", k, got[k], v)
				}
			}
			var n int
			if err := e.srv.db.QueryRow(`SELECT COUNT(*) FROM events WHERE action = ? AND target = 'shop' AND outcome = 'ok'`, c.action).Scan(&n); err != nil || n != 1 {
				t.Errorf("audit rows for %s = %d (%v), want 1", c.action, n, err)
			}
		})
	}
}

func keysOf(m map[string]envValue) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The History panel says how many versions the store keeps; the numbers are written in env.html, so this pins
// them to envstore.KeepVersions and previewKeepVersions.
func TestEnvHistorySaysHowManyVersionsAreKept(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	saveEntries(t, e, "shop", envstore.Entry{Key: "A", Value: secret.New("1")})
	sess, csrf := e.authed(t)
	page := readBody(e.req(t, "GET", "/apps/shop/env", "127.0.0.1:1", nil, []*http.Cookie{sess, csrf}, nil))
	want := `<h2>History</h2>
    <p class="muted">Mooring keeps the last ` + strconv.Itoa(envstore.KeepVersions) + ` versions (` + strconv.Itoa(previewKeepVersions) + ` for a pull request preview).</p>`
	if !strings.Contains(page, want) {
		t.Errorf("env page lacks %q:\n%s", want, page)
	}
}

// A change of an environment that doesn't decrypt says so with the fixed sentence (the cause goes to the log),
// answers 500 and saves nothing; the mint hook is never reached.
func TestEnvChangesOfAnUndecryptableStoreSaveNothing(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	saveEntries(t, e, "shop", envstore.Entry{Key: "A", Value: secret.New("1")})
	undecryptableEnvVersion(t, e, "shop")
	sess, csrf := e.authed(t)
	cookies := []*http.Cookie{sess, csrf}
	hdr := map[string]string{"Origin": "https://example.com"}
	envChangeHook = func(string) { t.Error("a change of an unreadable environment was worked out") }
	t.Cleanup(func() { envChangeHook = nil })
	const want = "env not changed: " + storeUnreadable
	check := func(name string, r *http.Response) {
		t.Helper()
		body := strings.ReplaceAll(readBody(r), "&#39;", "'")
		if r.StatusCode != http.StatusInternalServerError || !strings.Contains(body, want) || strings.Contains(body, "decrypt") {
			t.Errorf("%s: %d %q\nwant 500 and %q", name, r.StatusCode, body, want)
		}
	}
	for _, c := range []struct{ path, key, value string }{
		{"/apps/shop/env", "literals", "B=2"},
		{"/apps/shop/env/literal", "key", "B"},
		{"/apps/shop/env/literal/remove", "key", "A"},
		{"/apps/shop/env/secret", "key", "T"},
		{"/apps/shop/env/secret/remove", "key", "A"},
	} {
		check(c.path, e.req(t, "POST", c.path, "127.0.0.1:1", hdr, cookies, url.Values{c.key: {c.value}, "value": {"x"}, "csrf_token": {csrf.Value}}))
	}
	check("import", e.reqUpload(t, "/apps/shop/env/import", "127.0.0.1:1", csrf.Value, "envfile", ".env", "B=2\n", cookies))
	if vs, err := e.srv.envStore.Versions("shop"); err != nil || len(vs) != 2 {
		t.Errorf("versions = %v (%v), want the 2 there were", vs, err)
	}
}
