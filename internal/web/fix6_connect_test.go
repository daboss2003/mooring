package web

import (
	"context"
	"html"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/daboss2003/mooring/internal/provstore"
)

// The Skipped line of a mooring file whose metadata.slug "shop" is an app deployed without mooring.yaml.
const fix6SkippedShop = `mooring.yaml <span class="muted">— &#34;shop&#34; is already an app deployed without mooring.yaml — delete it first, or give this file another metadata.slug</span>`

const fix6Generic = "found mooring files but none has a valid metadata.slug"

var fix6Handle = regexp.MustCompile(`name="handle" value="([^"]+)"`)

// fix6Provisioned makes each of slugs an app deployed without mooring.yaml.
func fix6Provisioned(slugs ...string) func(*testing.T, *testEnv) {
	return func(t *testing.T, e *testEnv) {
		t.Helper()
		if e.srv.provStore == nil {
			e.srv.provStore = provstore.New(e.srv.db)
		}
		for _, slug := range slugs {
			if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: slug, Source: "generated", ComposePath: "docker-compose.yml",
				SpecJSON: `{"slug":"` + slug + `","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// fix6Connect is one connect, by URL or with Connect with GitHub, of a repository whose mooring files are files, with
// the names made what they are by prepare.
type fix6Connect struct {
	e        *testEnv
	gh       bool
	code     int
	body     string
	keyCalls *atomic.Int32 // GitHub's deploy-key calls; nil by URL
	cookies  []*http.Cookie
	csrf     string
}

func fix6Run(t *testing.T, gh bool, prepare func(*testing.T, *testEnv), files ...discoveredFile) *fix6Connect {
	t.Helper()
	c := &fix6Connect{gh: gh}
	if gh {
		c.e = buildGitHubServer(t)
		c.keyCalls = fix5GitHub(t, c.e)
	} else {
		c.e = buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	}
	prepare(t, c.e)
	fix4Discover(t, files...)
	sess, csrf := c.e.authed(t)
	c.cookies, c.csrf = []*http.Cookie{sess, csrf}, csrf.Value
	path, form := "/git", fix5Form(c.csrf, "repo_url", "https://github.com/o/other.git", "git_ref", "refs/heads/dev")
	if gh {
		path, form = "/github/connect-repo", fix5Form(c.csrf, "full_name", "octocat/storefront", "branch", "dev")
	}
	resp := c.e.req(t, "POST", path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"}, c.cookies, form)
	c.code, c.body = resp.StatusCode, readBody(resp)
	return c
}

// fix6Flows runs fn once by URL and once with Connect with GitHub.
func fix6Flows(t *testing.T, fn func(t *testing.T, gh bool)) {
	t.Run("by URL", func(t *testing.T) { fn(t, false) })
	t.Run("GitHub", func(t *testing.T) { fn(t, true) })
}

// repoApps is the sorted list of the repo apps saved.
func (c *fix6Connect) repoApps(t *testing.T) []string {
	t.Helper()
	cfgs, err := c.e.srv.gitStore.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, cfg := range cfgs {
		out = append(out, cfg.Project)
	}
	sort.Strings(out)
	return out
}

// nothingSaved fails the test when the connect saved an app or called GitHub's deploy keys.
func (c *fix6Connect) nothingSaved(t *testing.T) {
	t.Helper()
	if apps := c.repoApps(t); len(apps) != 0 {
		t.Errorf("repo apps saved: %v", apps)
	}
	fix5NoRepoApp(t, c.e)
	if c.keyCalls != nil {
		if n := c.keyCalls.Load(); n != 0 {
			t.Errorf("%d calls to GitHub's deploy keys", n)
		}
	}
}

// refusedWith fails the test unless the connect was refused with the text want: on the connect page (HTML-escaped)
// by URL, with status ghCode from Connect with GitHub.
func (c *fix6Connect) refusedWith(t *testing.T, want string, ghCode int) {
	t.Helper()
	code := http.StatusOK
	if c.gh {
		code = ghCode
	} else {
		want = html.EscapeString(want)
	}
	if c.code != code || !strings.Contains(c.body, want) {
		t.Errorf("status %d, want %d with %q:\n%.600s", c.code, code, want, c.body)
	}
	if strings.Contains(c.body, "Choose a configuration") {
		t.Error("the chooser was shown")
	}
	if strings.Contains(c.body, fix6Generic) {
		t.Errorf("the generic refusal %q was shown", fix6Generic)
	}
}

const fix6ProvisionedShop = `"shop" is already an app deployed without mooring.yaml; nothing was saved — delete it first, or connect the repository under another name`

// --- A connect with several mooring files lists a file whose slug is an app deployed without mooring.yaml under
// Skipped and offers the rest ---

// discoveryCandidates skips a file whose slug is an app deployed without mooring.yaml, with the reason, and the slug
// still counts as claimed: a later file with it is a duplicate.
func TestFix6DiscoveryCandidatesSkipsAProvisionedSlug(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	fix6Provisioned("shop")(t, e)
	cands, skipped, err := e.srv.discoveryCandidates(context.Background(), []discoveredFile{
		{Path: "mooring.yaml", Slug: "shop"},
		{Path: "mooring.prod.yaml", Slug: "shop"},
		{Path: "mooring.staging.yaml", Slug: "shop-staging"},
	})
	if err != nil {
		t.Fatalf("err %v, want none", err)
	}
	if len(cands) != 1 || cands[0].Slug != "shop-staging" || cands[0].Invalid || cands[0].Exists {
		t.Errorf("candidates %+v, want shop-staging only", cands)
	}
	want := []struct{ path, reason string }{
		{"mooring.yaml", `"shop" is already an app deployed without mooring.yaml — delete it first, or give this file another metadata.slug`},
		{"mooring.prod.yaml", "duplicate slug — give each file a distinct metadata.slug"},
	}
	if len(skipped) != len(want) {
		t.Fatalf("skipped %+v, want %d", skipped, len(want))
	}
	for i, w := range want {
		if s := skipped[i]; s.Path != w.path || s.Reason != w.reason || !s.Invalid || s.Exists {
			t.Errorf("skipped[%d] = %+v, want %s: %q", i, s, w.path, w.reason)
		}
	}
}

// Several mooring files, one whose slug is an app deployed without mooring.yaml: the chooser lists that file under
// Skipped with the reason and offers the other; the connect saves nothing and installs no deploy key until the
// offered file is chosen, and the skipped file can't be chosen.
func TestFix6ConnectSkipsAProvisionedSlug(t *testing.T) {
	fix6Flows(t, func(t *testing.T, gh bool) {
		c := fix6Run(t, gh, fix6Provisioned("shop"),
			discoveredFile{Path: "mooring.yaml", Slug: "shop"}, discoveredFile{Path: "mooring.staging.yaml", Slug: "shop-staging"})
		if c.code != http.StatusOK || !strings.Contains(c.body, "<h1>Choose a configuration</h1>") {
			t.Fatalf("status %d, want the chooser:\n%.600s", c.code, c.body)
		}
		if !strings.Contains(c.body, "<h2>Skipped</h2>") || !strings.Contains(c.body, fix6SkippedShop) {
			t.Errorf("mooring.yaml is not under Skipped with its reason:\n%s", c.body)
		}
		if !strings.Contains(c.body, "Create shop-staging →") {
			t.Errorf("shop-staging is not offered:\n%s", c.body)
		}
		if strings.Contains(c.body, "Create shop →") || strings.Contains(c.body, "Open shop →") {
			t.Errorf("shop is offered:\n%s", c.body)
		}
		c.nothingSaved(t)

		m := fix6Handle.FindStringSubmatch(c.body)
		if m == nil {
			t.Fatal("no chooser handle")
		}
		c.e.srv.discoFlash.mu.Lock()
		st := c.e.srv.discoFlash.m[m[1]]
		c.e.srv.discoFlash.mu.Unlock()
		if st == nil || len(st.candidates) != 1 || st.candidates[0].Path != "mooring.staging.yaml" {
			t.Fatalf("the chooser's choices %+v, want mooring.staging.yaml only", st)
		}

		// The offered file is created.
		resp := c.e.req(t, "POST", "/git/choose", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"}, c.cookies,
			fix5Form(c.csrf, "handle", m[1], "path", "mooring.staging.yaml"))
		body := readBody(resp)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/apps/shop-staging/git" {
			t.Fatalf("choosing mooring.staging.yaml: %d %q %.400s", resp.StatusCode, resp.Header.Get("Location"), body)
		}
		if apps := c.repoApps(t); len(apps) != 1 || apps[0] != "shop-staging" {
			t.Errorf("repo apps %v, want [shop-staging]", apps)
		}
		if cfg, ok, err := c.e.srv.gitStore.Get(context.Background(), "shop-staging"); err != nil || !ok || cfg.MooringFile != "mooring.staging.yaml" {
			t.Errorf("shop-staging: %+v %v %v", cfg, ok, err)
		}
		fix5NoRepoApp(t, c.e)
		if c.keyCalls != nil {
			if n := c.keyCalls.Load(); n != 1 {
				t.Errorf("%d calls to GitHub's deploy keys, want 1", n)
			}
		}
	})
}

// Several mooring files, none left to offer and at least one whose slug is an app deployed without mooring.yaml: the
// connect is refused with that refusal (of the first such file), not the generic "none has a valid metadata.slug";
// HTTP 409 from Connect with GitHub.
func TestFix6ConnectRefusedWhenNoFileIsLeft(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, *testEnv)
		files   []discoveredFile
	}{
		{"every slug is an app deployed without mooring.yaml", fix6Provisioned("shop", "shop-staging"),
			[]discoveredFile{{Path: "mooring.yaml", Slug: "shop"}, {Path: "mooring.staging.yaml", Slug: "shop-staging"}}},
		{"the other file has no valid slug", fix6Provisioned("shop"),
			[]discoveredFile{{Path: "mooring.broken.yaml", Slug: ""}, {Path: "mooring.yaml", Slug: "shop"}}},
		{"the other file repeats the slug", fix6Provisioned("shop"),
			[]discoveredFile{{Path: "mooring.yaml", Slug: "shop"}, {Path: "mooring.staging.yaml", Slug: "shop"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fix6Flows(t, func(t *testing.T, gh bool) {
				c := fix6Run(t, gh, tc.prepare, tc.files...)
				c.refusedWith(t, fix6ProvisionedShop, http.StatusConflict)
				c.nothingSaved(t)
			})
		})
	}
}

// Several mooring files and a failed read of whether one file's slug is already an app: the whole connect is
// refused, also after a file whose slug is an app deployed without mooring.yaml (HTTP 503 from Connect with GitHub).
func TestFix6ConnectRefusedOnAFailedReadAmongSeveralFiles(t *testing.T) {
	unreadableAPI := func(t *testing.T, e *testEnv) {
		t.Helper()
		fix6Provisioned("shop", "api")(t, e)
		if _, err := e.srv.db.Exec(`UPDATE app_provisioned SET created_at = 'x' WHERE slug = 'api'`); err != nil {
			t.Fatal(err)
		}
		if _, _, err := e.srv.provStore.Get("api"); err == nil {
			t.Fatal("premise: the registry row can be read")
		}
	}
	shop, api, staging := discoveredFile{Path: "mooring.yaml", Slug: "shop"}, discoveredFile{Path: "mooring.api.yaml", Slug: "api"},
		discoveredFile{Path: "mooring.staging.yaml", Slug: "shop-staging"}
	for _, tc := range []struct {
		name  string
		files []discoveredFile
	}{
		{"after the skipped file", []discoveredFile{shop, api, staging}},
		{"before the skipped file", []discoveredFile{api, shop, staging}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fix6Flows(t, func(t *testing.T, gh bool) {
				c := fix6Run(t, gh, unreadableAPI, tc.files...)
				c.refusedWith(t, `could not check whether "api" is already an app (Mooring's database could not be read); nothing was saved — try again`, http.StatusServiceUnavailable)
				c.nothingSaved(t)
			})
		})
	}
}
