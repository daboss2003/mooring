package web

import (
	"context"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/secret"
)

func envVersionCount(t *testing.T, e *testEnv, project string) int {
	t.Helper()
	vs, err := e.srv.envStore.Versions(project)
	if err != nil {
		t.Fatal(err)
	}
	return len(vs)
}

func saveEnvEntries(t *testing.T, e *testEnv, project string, es ...envstore.Entry) {
	t.Helper()
	if _, err := e.srv.envStore.Save(context.Background(), project, es, "op"); err != nil {
		t.Fatal(err)
	}
}

func histLit(k, v string) envstore.Entry { return envstore.Entry{Key: k, Value: secret.New(v)} }
func histSecret(k, v string) envstore.Entry {
	return envstore.Entry{Key: k, Value: secret.New(v), Secret: true}
}

// A push to a preview keeps the secrets the preview holds that its mooring.yaml declares (minted by its
// deploys, or set on its Env page) and replaces only its literals with the base's; a push that changes
// nothing writes no version and mints nothing.
func TestPreviewPushKeepsThePreviewsSecrets(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	const base, slug = "shop", "shop-pr-1"
	saveEnvEntries(t, e, base, histLit("LOG", "info"), histSecret("API_TOKEN", "base-only"))
	def := genDef(slug, definition.Secret{Name: "DB_PASSWORD", Generate: "hex:16"}, definition.Secret{Name: "PREVIEW_ONLY"})
	named := definitionSecretNames(def)
	var lines []string
	onLine := func(l string) { lines = append(lines, l) }

	// First push: the base's literals, then the deploy mints the preview's own DB_PASSWORD.
	if err := e.srv.inheritPreviewEnv(ctx, base, slug, named, onLine); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.mintGeneratedSecrets(ctx, slug, def, onLine); err != nil || mintedLines(lines) != 1 {
		t.Fatalf("first mint: %v (%d minted)", err, mintedLines(lines))
	}
	pw, ok, _ := e.srv.envStore.Reveal(slug, "DB_PASSWORD")
	if !ok || len(pw) != 32 {
		t.Fatalf("DB_PASSWORD not minted (%d chars)", len(pw))
	}
	saveEnvEntries(t, e, slug, append(currentEntries(t, e, slug), histSecret("PREVIEW_ONLY", "set-on-its-env-page"))...)
	versions := envVersionCount(t, e, slug)

	// Second push, nothing changed: no version, nothing minted, the same password.
	lines = nil
	if err := e.srv.inheritPreviewEnv(ctx, base, slug, named, onLine); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.mintGeneratedSecrets(ctx, slug, def, onLine); err != nil || mintedLines(lines) != 0 {
		t.Fatalf("second mint: %v (%d minted)", err, mintedLines(lines))
	}
	if n := envVersionCount(t, e, slug); n != versions {
		t.Fatalf("a push that changed nothing wrote %d version(s)", n-versions)
	}
	wantEnv(t, e, slug, map[string]string{"LOG": "info", "DB_PASSWORD": pw, "PREVIEW_ONLY": "set-on-its-env-page"})

	// The base changes a literal, adds one, and adds a literal named like the preview's minted secret: the
	// preview takes the literals and keeps its secret.
	saveEnvEntries(t, e, base, histLit("LOG", "debug"), histLit("NEW", "1"), histLit("DB_PASSWORD", "base-literal"), histSecret("API_TOKEN", "base-only"))
	if err := e.srv.inheritPreviewEnv(ctx, base, slug, named, onLine); err != nil {
		t.Fatal(err)
	}
	if n := envVersionCount(t, e, slug); n != versions+1 {
		t.Fatalf("a push that changed the literals wrote %d version(s), want 1", n-versions)
	}
	wantEnv(t, e, slug, map[string]string{"LOG": "debug", "NEW": "1", "DB_PASSWORD": pw, "PREVIEW_ONLY": "set-on-its-env-page"})
	if ent, _, _ := e.srv.envStore.Get(slug, "DB_PASSWORD"); !ent.Secret {
		t.Fatal("the preview's DB_PASSWORD is no longer a secret")
	}

	// The base drops its literals: so does the preview; its secrets stay.
	saveEnvEntries(t, e, base, histSecret("API_TOKEN", "base-only"))
	if err := e.srv.inheritPreviewEnv(ctx, base, slug, named, onLine); err != nil {
		t.Fatal(err)
	}
	wantEnv(t, e, slug, map[string]string{"DB_PASSWORD": pw, "PREVIEW_ONLY": "set-on-its-env-page"})
}

// A preview store that can't be read is never saved over: the push fails and the store keeps its version.
func TestPreviewPushNeverSavesOverAnUnreadablePreviewStore(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	saveEnvEntries(t, e, "shop", histLit("LOG", "info"))
	if _, err := e.srv.db.Exec(`INSERT INTO env_blobs(project, version, created_at, actor, blob_enc) VALUES('shop-pr-2', 1, 0, 'old', ?)`, []byte("not-a-sealed-blob-at-all-just-bytes")); err != nil {
		t.Fatal(err)
	}
	err := e.srv.inheritPreviewEnv(context.Background(), "shop", "shop-pr-2", nil, func(string) {})
	if err == nil || !strings.HasPrefix(err.Error(), `preview: read the env of "shop-pr-2": `) {
		t.Fatalf("a push over an unreadable preview store = %v", err)
	}
	if n := envVersionCount(t, e, "shop-pr-2"); n != 1 {
		t.Fatalf("the push saved over the unreadable store (%d versions)", n)
	}
}

// A change saved while minting runs (an Env page save) is kept: the minted values are added to the store as
// it is then, and a name the change gave a value keeps that value.
func TestMintKeepsAnEnvChangeSavedWhileMinting(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	saveEnvEntries(t, e, "app", histLit("KEEP", "1"))
	onLine := func(l string) {
		if l != "minted secret A" {
			return
		}
		// What an Env page save does meanwhile: read the store, change it, save it.
		var next []envstore.Entry
		for _, en := range currentEntries(t, e, "app") {
			if en.Key != "KEEP" {
				next = append(next, en)
			}
		}
		saveEnvEntries(t, e, "app", append(next, histLit("OPERATOR", "yes"), histSecret("B", "operator-value"))...)
	}
	if err := e.srv.mintGeneratedSecrets(ctx, "app", genDef("app", hexSecrets("A", "B", "C")...), onLine); err != nil {
		t.Fatal(err)
	}
	r, err := e.srv.envStore.Render("app")
	if err != nil {
		t.Fatal(err)
	}
	if r["OPERATOR"] != "yes" || r["B"] != "operator-value" {
		t.Fatalf("the change saved while minting was lost: OPERATOR=%q, B is the operator's: %v", r["OPERATOR"], r["B"] == "operator-value")
	}
	if _, ok := r["KEEP"]; ok {
		t.Fatal("a variable removed while minting ran came back")
	}
	if len(r["A"]) != 2048 || len(r["C"]) != 2048 {
		t.Fatalf("the minted values were not saved (A %d, C %d chars)", len(r["A"]), len(r["C"]))
	}
}

// A minted value whose every name was given a value while minting ran saves nothing.
func TestMintSavesNothingWhenEveryNameWasSetMeanwhile(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	onLine := func(string) { saveEnvEntries(t, e, "app", histSecret("A", "operator-value")) }
	if err := e.srv.mintGeneratedSecrets(ctx, "app", genDef("app", hexSecrets("A")...), onLine); err != nil {
		t.Fatal(err)
	}
	if n := envVersionCount(t, e, "app"); n != 1 {
		t.Fatalf("%d versions, want only the operator's", n)
	}
	if v, _, _ := e.srv.envStore.Reveal("app", "A"); v != "operator-value" {
		t.Fatal("the minted value replaced the operator's")
	}
}

func currentEntries(t *testing.T, e *testEnv, project string) []envstore.Entry {
	t.Helper()
	cur, _, err := e.srv.envStore.Current(project)
	if err != nil {
		t.Fatal(err)
	}
	return cur
}

// wantEnv checks the project's whole environment by key → value (a mismatch names keys, never values).
func wantEnv(t *testing.T, e *testEnv, project string, want map[string]string) {
	t.Helper()
	got, err := e.srv.envStore.Render(project)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%s holds %d entries (%s), want %d", project, len(got), keysOfEnv(got), len(want))
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Fatalf("%s: %s is wrong or missing", project, k)
		}
	}
}

func keysOfEnv(m map[string]string) string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	return strings.Join(ks, ",")
}
