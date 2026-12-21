package web

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// deployDefinition stores def as project's deployed definition (a git deploy's version).
func deployDefinition(t *testing.T, e *testEnv, project string, def *definition.Definition) {
	t.Helper()
	if e.srv.defStore == nil {
		e.srv.defStore = definition.NewStore(e.srv.db, make([]byte, 32))
	}
	def.Metadata.Slug = project
	if _, err := e.srv.defStore.SaveCanonical(context.Background(), def, definition.NoteGitDeploy+"aaaaaaa", strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
}

// rollbackGenDef declares DB_PASSWORD (hex), the keypair JWT, SALT (hex) and API_KEY (no generate:).
func rollbackGenDef() *definition.Definition {
	def := genDef("shop",
		definition.Secret{Name: "DB_PASSWORD", Generate: "hex:16"},
		definition.Secret{Name: "JWT", Generate: "ed25519"},
		definition.Secret{Name: "SALT", Generate: "hex:16"},
		definition.Secret{Name: "API_KEY"},
	)
	def.Spec.Compose = definition.Compose{Source: definition.SourceGenerated, Services: map[string]definition.Service{"api": {Image: "nginx:1.27"}}}
	return def
}

// envClient posts to the Env page as the logged-in operator.
type envClient struct {
	t       *testing.T
	e       *testEnv
	cookies []*http.Cookie
	csrf    string
}

func newEnvClient(t *testing.T, e *testEnv) *envClient {
	sess, csrf := e.authed(t)
	return &envClient{t: t, e: e, cookies: []*http.Cookie{sess, csrf}, csrf: csrf.Value}
}

func (c *envClient) post(path string, form url.Values) (int, string) {
	c.t.Helper()
	form.Set("csrf_token", c.csrf)
	r := c.e.req(c.t, "POST", path, "127.0.0.1:1", map[string]string{"Origin": "https://example.com"}, c.cookies, form)
	return r.StatusCode, strings.TrimSpace(readBody(r))
}

func (c *envClient) rollback(project string, version int) (int, string) {
	c.t.Helper()
	return c.post("/apps/"+project+"/env/rollback", url.Values{"version": {strconv.Itoa(version)}})
}

func (c *envClient) page(project string) string {
	c.t.Helper()
	return strings.ReplaceAll(readBody(c.e.req(c.t, "GET", "/apps/"+project+"/env", "127.0.0.1:1", nil, c.cookies, nil)), "&#39;", "'")
}

// lastRollbackAudit is the detail of project's newest env_rollback audit row.
func lastRollbackAudit(t *testing.T, e *testEnv, project string) string {
	t.Helper()
	var detail string
	if err := e.srv.db.QueryRow(`SELECT detail FROM events WHERE action = 'env_rollback' AND target = ? ORDER BY seq DESC LIMIT 1`, project).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	return detail
}

// A rollback to a version from before a deploy minted the app's generate: secrets restores that version's
// values and keeps the minted ones it lacks (a keypair's both halves), so the next deploy mints nothing; the
// History row and the audit row name them. A generate: secret the old version has keeps the old value; a secret
// that isn't generate: is not kept.
func TestEnvRollbackKeepsTheMintedSecrets(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	def := rollbackGenDef()
	deployDefinition(t, e, "shop", def)
	saveEnvEntries(t, e, "shop", histLit("LOG", "info"), histSecret("SALT", "old-salt")) // v1
	var lines []string
	if err := e.srv.mintGeneratedSecrets(ctx, "shop", def, func(l string) { lines = append(lines, l) }); err != nil || mintedLines(lines) != 2 {
		t.Fatalf("mint: %v (%d minted)", err, mintedLines(lines))
	} // v2: DB_PASSWORD, JWT, JWT_PUB
	minted, err := e.srv.envStore.Render("shop")
	if err != nil {
		t.Fatal(err)
	}
	saveEnvEntries(t, e, "shop", append(withoutKey(currentEntries(t, e, "shop"), "SALT"),
		histSecret("SALT", "new-salt"), histSecret("API_KEY", "set-later"))...) // v3

	c := newEnvClient(t, e)
	if code, body := c.rollback("shop", 1); code != http.StatusSeeOther {
		t.Fatalf("rollback = %d: %s", code, body)
	}
	wantEnv(t, e, "shop", map[string]string{"LOG": "info", "SALT": "old-salt",
		"DB_PASSWORD": minted["DB_PASSWORD"], "JWT": minted["JWT"], "JWT_PUB": minted["JWT_PUB"]})
	for k, enc := range map[string]string{"DB_PASSWORD": "", "JWT": "b64", "JWT_PUB": "b64"} {
		if ent, _, _ := e.srv.envStore.Get("shop", k); !ent.Secret || ent.Enc != enc {
			t.Errorf("%s kept with secret=%v enc=%q", k, ent.Secret, ent.Enc)
		}
	}
	const note = "kept 3 generated secret(s) the old version didn't have: DB_PASSWORD, JWT, JWT_PUB"
	if page := c.page("shop"); !strings.Contains(page, "operator (rollback to v1; "+note+")") {
		t.Errorf("the page doesn't say which secrets were kept:\n%s", page)
	}
	if d := lastRollbackAudit(t, e, "shop"); d != "to v1; "+note {
		t.Errorf("audit detail = %q", d)
	}
	lines = nil
	if err := e.srv.mintGeneratedSecrets(ctx, "shop", def, func(l string) { lines = append(lines, l) }); err != nil || mintedLines(lines) != 0 {
		t.Fatalf("the next deploy minted %d secret(s) (%v)", mintedLines(lines), err)
	}
}

// A keypair is kept whole, never half of one key with half of another: both halves when the old version has
// neither; one half only when the old version holds the other half with the current value (the same key).
// A literal under a generate: name is kept as well (a deploy would mint over it otherwise).
func TestKeepGeneratedKeepsAKeypairWhole(t *testing.T) {
	gen := generatedSecrets(genDef("x", definition.Secret{Name: "K", Generate: "ed25519"}, definition.Secret{Name: "P", Generate: "hex:16"}, definition.Secret{Name: "N"}))
	cur := []envstore.Entry{histSecret("K", "k1"), histSecret("K_PUB", "p1"), histLit("P", "cur-literal"), histSecret("N", "n")}
	for _, c := range []struct {
		name string
		old  []envstore.Entry
		cur  []envstore.Entry
		want string // the result, KEY=value sorted; and the names kept after "|"
	}{
		{"neither half", nil, cur, "K=k1 K_PUB=p1 P=cur-literal|K K_PUB P"},
		{"the same private half", []envstore.Entry{histSecret("K", "k1")}, cur, "K=k1 K_PUB=p1 P=cur-literal|K_PUB P"},
		{"another private half", []envstore.Entry{histSecret("K", "k0")}, cur, "K=k0 P=cur-literal|P"},
		{"the same public half", []envstore.Entry{histSecret("K_PUB", "p1")}, cur, "K=k1 K_PUB=p1 P=cur-literal|K P"},
		{"another public half", []envstore.Entry{histSecret("K_PUB", "p0")}, cur, "K_PUB=p0 P=cur-literal|P"},
		{"both halves", []envstore.Entry{histSecret("K", "k0"), histSecret("K_PUB", "p0"), histSecret("P", "old")}, cur, "K=k0 K_PUB=p0 P=old|"},
		{"a current half missing", nil, []envstore.Entry{histSecret("K", "k1")}, "K=k1|K"},
	} {
		t.Run(c.name, func(t *testing.T) {
			next, kept := keepGenerated(c.old, c.cur, gen)
			var kv []string
			for _, e := range next {
				kv = append(kv, e.Key+"="+e.Value.Reveal())
			}
			if !sort.StringsAreSorted(kv) {
				t.Errorf("the result is not sorted: %v", kv)
			}
			if got := strings.Join(kv, " ") + "|" + strings.Join(kept, " "); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// The deployed definition can't be read: the rollback restores the old version alone, and the page and the
// audit row say no generated secret was kept and why; the cause goes to the log.
func TestEnvRollbackKeepsNothingWithoutTheDeployedDefinition(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := context.Background()
	def := rollbackGenDef()
	deployDefinition(t, e, "shop", def)
	saveEnvEntries(t, e, "shop", histLit("LOG", "info"))
	if err := e.srv.mintGeneratedSecrets(ctx, "shop", def, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.db.Exec(`UPDATE definition_versions SET yaml = yaml || '#' WHERE slug = 'shop'`); err != nil {
		t.Fatal(err)
	}
	c := newEnvClient(t, e)
	if code, body := c.rollback("shop", 1); code != http.StatusSeeOther {
		t.Fatalf("rollback = %d: %s", code, body)
	}
	wantEnv(t, e, "shop", map[string]string{"LOG": "info"})
	const note = "no generated secret kept: the deployed mooring.yaml can't be read"
	if page := c.page("shop"); !strings.Contains(page, "operator (rollback to v1; "+note+")") {
		t.Errorf("the page doesn't say why nothing was kept:\n%s", page)
	}
	if d := lastRollbackAudit(t, e, "shop"); d != "to v1; "+note {
		t.Errorf("audit detail = %q", d)
	}
	if !strings.Contains(logs.String(), "env rollback: the deployed definition can't be read") || !strings.Contains(logs.String(), "app=shop") {
		t.Errorf("the cause isn't logged:\n%s", logs.String())
	}
}

// A current version too large to read doesn't stop the rollback (the way out of it): the old version is
// restored, and the page says no generated secret was kept because the current version can't be read. An app
// with no deployed definition rolls back as before: no note.
func TestEnvRollbackOverAnUnreadableCurrentVersion(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	deployDefinition(t, e, "shop", rollbackGenDef())
	saveEnvEntries(t, e, "shop", histLit("LOG", "info"))
	tooLargeEnvVersion(t, e, "shop") // v2
	c := newEnvClient(t, e)
	if code, body := c.rollback("shop", 1); code != http.StatusSeeOther {
		t.Fatalf("rollback = %d: %s", code, body)
	}
	wantEnv(t, e, "shop", map[string]string{"LOG": "info"})
	if page := c.page("shop"); !strings.Contains(page, "operator (rollback to v1; no generated secret kept: the current version can't be read)") {
		t.Errorf("the page doesn't say why nothing was kept:\n%s", page)
	}

	saveEnvEntries(t, e, "plain", histLit("A", "1"))
	saveEnvEntries(t, e, "plain", histLit("A", "2"))
	if code, body := c.rollback("plain", 1); code != http.StatusSeeOther {
		t.Fatalf("rollback = %d: %s", code, body)
	}
	if vs, _ := e.srv.envStore.Versions("plain"); vs[0].Actor != "operator (rollback to v1)" {
		t.Errorf("actor = %q", vs[0].Actor)
	}
	if d := lastRollbackAudit(t, e, "plain"); d != "to v1" {
		t.Errorf("audit detail = %q", d)
	}
}

// The keep note lists at most 20 names, then how many more.
func TestKeptNoteNamesAtMostTwenty(t *testing.T) {
	var names []string
	for i := 0; i < 23; i++ {
		names = append(names, "S"+strconv.Itoa(100+i))
	}
	got := keptNote(names)
	want := "kept 23 generated secret(s) the old version didn't have: " + strings.Join(names[:20], ", ") + " and 3 more"
	if got != want {
		t.Fatalf("note = %q\nwant   %q", got, want)
	}
	if keptNote(nil) != "" {
		t.Fatal("nothing kept: a note")
	}
}

// A version deleted between the History check and the rollback (another save pruned it) is refused with the
// same 400 as one that was never kept, not a 500; nothing is saved.
func TestEnvRollbackOfAVersionDeletedMeanwhile(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	saveEntries(t, e, "shop", envstore.Entry{Key: "A", Value: secret.New("1")})
	saveEntries(t, e, "shop", envstore.Entry{Key: "A", Value: secret.New("2")})
	envRollbackHook = func(project string) {
		for i := 0; i < envstore.KeepVersions; i++ {
			saveEntries(t, e, project, envstore.Entry{Key: "A", Value: secret.New(strconv.Itoa(3 + i))})
		}
	}
	t.Cleanup(func() { envRollbackHook = nil })
	c := newEnvClient(t, e)
	code, body := c.rollback("shop", 1)
	if code != http.StatusBadRequest || body != "rollback failed: "+envRollbackNoVersion {
		t.Fatalf("rollback = %d %q", code, body)
	}
	if _, v, _ := e.srv.envStore.Current("shop"); v != 2+envstore.KeepVersions {
		t.Fatalf("a refused rollback saved (current v%d)", v)
	}
}

// A panic while the record of what keeps the app from running is worked out again after an Env page change
// or a rollback is logged; the change is saved and answered as usual, and the deploy gate is free again.
func TestEnvChangeAnswersWhenTheAppRulesRecordPanics(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	e.srv.gitStore = nil
	e.srv.provStore = provstore.New(nil) // its first read panics
	c := newEnvClient(t, e)
	if code, body := c.post("/apps/shop/env/secret", url.Values{"key": {"K"}, "value": {"v"}}); code != http.StatusSeeOther {
		t.Fatalf("env change = %d: %s", code, body)
	}
	if code, body := c.rollback("shop", 1); code != http.StatusSeeOther {
		t.Fatalf("rollback = %d: %s", code, body)
	}
	if _, v, _ := e.srv.envStore.Current("shop"); v != 2 {
		t.Fatalf("current v%d, want v2", v)
	}
	if n := strings.Count(logs.String(), "app rules record after an environment change"); n != 2 {
		t.Fatalf("%d panic log lines, want 2:\n%s", n, logs.String())
	}
	if !e.srv.gitDeploy.TryAcquire() {
		t.Fatal("the deploy gate is still held")
	}
	e.srv.gitDeploy.Release()
}
