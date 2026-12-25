package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/sandbox"
)

// registerPreview makes slug a registered pull request preview of base (base gets a git config with
// previews on).
func registerPreview(t *testing.T, e *testEnv, base, slug string) {
	t.Helper()
	ctx := context.Background()
	if _, ok, _ := e.srv.gitStore.Get(context.Background(), base); !ok {
		if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: base, RepoURL: "https://nonexistent.invalid/o/r.git",
			Ref: "refs/heads/main", ComposePath: "docker-compose.yml", BuildPolicy: "never"}); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.gitStore.SetPreviewEnabled(ctx, base, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.srv.gitStore.RegisterPreview(ctx, base, slug, "refs/pull/1/head"); err != nil {
		t.Fatal(err)
	}
}

// wireEnvKeep sets the env store's keep count the way web.New wires it (server.go).
func wireEnvKeep(e *testEnv) { e.srv.envStore.SetKeepVersions(EnvKeepVersions(e.srv.gitStore)) }

// previewHeadDef is a pull request head's mooring.yaml as a definition: DB_PASSWORD and the keypair JWT are
// generated, STRIPE_KEY and SIGN are declared without generate:.
func previewHeadDef() *definition.Definition {
	return genDef("shop-pr1",
		definition.Secret{Name: "DB_PASSWORD", Generate: "hex:16"},
		definition.Secret{Name: "JWT", Generate: "ed25519"},
		definition.Secret{Name: "STRIPE_KEY"},
		definition.Secret{Name: "SIGN"},
	)
}

// A push removes the preview's secrets the pull request's mooring.yaml neither declares nor uses (minted for a
// name the pull request renamed, or set by hand on the preview's Env page), says how many on the deploy log
// (never a name's value), and keeps every declared one; the literals are the base's, as before. A head whose
// mooring.yaml can't be read (nil) removes nothing.
func TestPreviewPushRemovesSecretsThePullRequestDoesNotName(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	const base, slug = "shop", "shop-pr1"
	saveEnvEntries(t, e, base, histLit("LOG", "info"), histLit("HAND", "base-literal"), histSecret("API_TOKEN", "base-only"))
	saveEnvEntries(t, e, slug,
		histLit("OLD_LITERAL", "x"),
		histSecret("DB_PASSWORD", "kept-generated"),
		histSecret("JWT", "kept-private"), histSecret("JWT_PUB", "kept-public"),
		histSecret("STRIPE_KEY", "kept-declared"),
		histSecret("OLD_NAME", "stale-minted"),
		histSecret("HAND", "set-on-its-env-page"),
		histSecret("SIGN_PUB", "stale-half"),
	)
	var lines []string
	onLine := func(l string) { lines = append(lines, l) }
	if err := e.srv.inheritPreviewEnv(ctx, base, slug, definitionSecretNames(previewHeadDef()), onLine); err != nil {
		t.Fatal(err)
	}
	// HAND: its secret is removed, so the base's literal of that name comes in.
	wantEnv(t, e, slug, map[string]string{"LOG": "info", "HAND": "base-literal",
		"DB_PASSWORD": "kept-generated", "JWT": "kept-private", "JWT_PUB": "kept-public", "STRIPE_KEY": "kept-declared"})
	for _, k := range []string{"DB_PASSWORD", "JWT", "JWT_PUB", "STRIPE_KEY"} {
		if ent, _, _ := e.srv.envStore.Get(slug, k); !ent.Secret {
			t.Errorf("%s is no longer a secret", k)
		}
	}
	want := "removed 3 secret(s) from the preview's environment that the pull request's mooring.yaml neither declares nor uses"
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("deploy log = %q, want %q", lines, want)
	}

	// A second push with nothing stale: nothing removed, no line, no version.
	versions := envVersionCount(t, e, slug)
	lines = nil
	if err := e.srv.inheritPreviewEnv(ctx, base, slug, definitionSecretNames(previewHeadDef()), onLine); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 0 || envVersionCount(t, e, slug) != versions {
		t.Fatalf("a push with nothing to change: lines %q, %d new version(s)", lines, envVersionCount(t, e, slug)-versions)
	}

	// A head whose mooring.yaml can't be read: every secret stays.
	saveEnvEntries(t, e, slug, append(currentEntries(t, e, slug), histSecret("OLD_NAME", "stale-minted"))...)
	if err := e.srv.inheritPreviewEnv(ctx, base, slug, nil, onLine); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := e.srv.envStore.Reveal(slug, "OLD_NAME"); !ok || v != "stale-minted" || len(lines) != 0 {
		t.Fatalf("an unknown head removed a secret (lines %q)", lines)
	}
}

// Every way a definition names a secret: spec.secrets (a keypair's _PUB half with it), a service env
// {secret:}, secret_files, a config-file {secret:} binding, an ops_interface secret (app and service).
func TestDefinitionSecretNames(t *testing.T) {
	def := genDef("app",
		definition.Secret{Name: "PLAIN"},
		definition.Secret{Name: "GEN", Generate: "hex:16"},
		definition.Secret{Name: "PAIR", Generate: "rsa:2048"},
		definition.Secret{Name: "SOLO", Generate: "ed25519"},
	)
	def.Spec.OpsInterface = &definition.OpsInterface{Secret: "APP_OPS"}
	def.Spec.Compose.Services = map[string]definition.Service{
		"api": {
			Env:          map[string]definition.EnvValue{"A": {Secret: "ENV_REF"}, "B": {Value: "literal"}, "C": {Secret: "OPTIONAL_REF", Optional: true}},
			SecretFiles:  []string{"FILE_REF"},
			ConfigFiles:  []definition.ConfigFile{{Bindings: map[string]definition.Binding{"K": {Secret: "BINDING_REF"}, "E": {Env: "A"}, "V": {Value: "x"}}}},
			OpsInterface: &definition.OpsInterface{Secret: "SVC_OPS"},
		},
		"web": {},
	}
	got := definitionSecretNames(def)
	var names []string
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	want := "APP_OPS BINDING_REF ENV_REF FILE_REF GEN OPTIONAL_REF PAIR PAIR_PUB PLAIN SOLO SOLO_PUB SVC_OPS"
	if strings.Join(names, " ") != want {
		t.Fatalf("names = %s\nwant    %s", strings.Join(names, " "), want)
	}
	// A definition that names nothing is an empty set, not "unknown".
	if n := definitionSecretNames(genDef("app")); n == nil || len(n) != 0 {
		t.Fatalf("an empty definition = %v", n)
	}
}

// The names come from the mooring file at the pull request's head commit: the app's mooring file (a variant
// when it was connected to one), the scaffolded default when the repo has none (it names nothing), and none
// (nil: nothing is removed) when the file can't be read.
func TestPreviewHeadSecretsReadsThePullRequestsMooringFile(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	const head = `apiVersion: mooring/v1
kind: App
metadata: {slug: shop}
spec:
  compose:
    source: generated
    services:
      api:
        image: nginx:1.27
        env:
          DB: {secret: DB_PASSWORD}
        config_files:
          - template: "key = {{hm.KEY}}\n"
            mount: /etc/app.conf
            bindings: {KEY: {secret: APP_KEY}}
  secrets: [{name: DB_PASSWORD, generate: "hex:16"}, {name: APP_KEY}]
`
	names := func(slug string, files map[string]string, mooringFile string) map[string]bool {
		t.Helper()
		sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir(slug), files)
		return e.srv.previewHeadSecrets(ctx, gitstore.Config{Project: slug, MooringFile: mooringFile}, sha)
	}
	if got := names("a-pr1", map[string]string{"mooring.yaml": head}, ""); len(got) != 2 || !got["DB_PASSWORD"] || !got["APP_KEY"] {
		t.Fatalf("mooring.yaml: %v", got)
	}
	if got := names("b-pr1", map[string]string{"mooring.yaml": "kind: App\n", "mooring.staging.yaml": head}, "mooring.staging.yaml"); len(got) != 2 || !got["APP_KEY"] {
		t.Fatalf("a variant: %v", got)
	}
	if got := names("c-pr1", map[string]string{"go.mod": "module example.com/x\n\ngo 1.22\n", "main.go": "package main\n"}, ""); got == nil || len(got) != 0 {
		t.Fatalf("no mooring.yaml (the scaffolded default) = %v, want an empty set", got)
	}
	if got := names("d-pr1", map[string]string{"mooring.yaml": "spec: [not a definition\n"}, ""); got != nil {
		t.Fatalf("an unreadable mooring.yaml = %v, want nil", got)
	}
	if got := names("e-pr1", map[string]string{"mooring.yaml": head}, "mooring.gone.yaml"); got != nil {
		t.Fatalf("a missing variant = %v, want nil", got)
	}
}

// A pull request preview keeps its last 3 environment versions whatever writes them — a push, a deploy's
// minting, the Env page, a rollback, a setup capture — pruned in the save itself; any other app keeps 20.
func TestPreviewKeepsItsLastThreeEnvVersions(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	wireEnvKeep(e)
	ctx := context.Background()
	const base, slug = "shop", "shop-pr1"
	registerPreview(t, e, base, slug)
	for i := 0; i < envstore.KeepVersions+2; i++ {
		saveEnvEntries(t, e, base, histLit("LOG", strings.Repeat("i", i+1)))
	}
	if n := envVersionCount(t, e, base); n != envstore.KeepVersions {
		t.Fatalf("the base app keeps %d versions, want %d", n, envstore.KeepVersions)
	}
	if got := EnvKeepVersions(e.srv.gitStore)(context.Background(), slug); got != previewKeepVersions || previewKeepVersions != 3 {
		t.Fatalf("a preview's keep count = %d (previewKeepVersions %d), the owner's number is 3", got, previewKeepVersions)
	}
	atMostThree := func(step string) {
		t.Helper()
		if n := envVersionCount(t, e, slug); n > 3 {
			t.Fatalf("after %s the preview keeps %d versions", step, n)
		}
	}
	sess, csrf := e.authed(t)
	cookies := []*http.Cookie{sess, csrf}
	hdr := map[string]string{"Origin": "https://example.com"}
	post := func(path string, form url.Values) {
		t.Helper()
		form.Set("csrf_token", csrf.Value)
		if r := e.req(t, "POST", path, "127.0.0.1:1", hdr, cookies, form); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s = %d: %s", path, r.StatusCode, readBody(r))
		}
	}
	scratch := t.TempDir()
	if err := os.WriteFile(filepath.Join(scratch, ".mooring.env"), []byte("TOKEN=abc123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ss := sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{"env:TOKEN"}}
	for i := 0; i < 4; i++ {
		saveEnvEntries(t, e, base, histLit("LOG", "push"+strings.Repeat("x", i)))
		if err := e.srv.inheritPreviewEnv(ctx, base, slug, nil, func(string) {}); err != nil {
			t.Fatal(err)
		}
		atMostThree("a push")
		if err := e.srv.mintGeneratedSecrets(ctx, slug, genDef(slug, definition.Secret{Name: "GEN" + strings.Repeat("X", i), Generate: "hex:16"}), func(string) {}); err != nil {
			t.Fatal(err)
		}
		atMostThree("a mint")
		post("/apps/"+slug+"/env/secret", url.Values{"key": {"OPERATOR"}, "value": {"v" + strings.Repeat("x", i)}})
		atMostThree("an Env page change")
		vs, _ := e.srv.envStore.Versions(slug)
		post("/apps/"+slug+"/env/rollback", url.Values{"version": {strconv.Itoa(vs[len(vs)-1].Version)}})
		atMostThree("a rollback")
		if _, err := e.srv.captureSetupOutputs(scratch, slug, ss, "op"); err != nil {
			t.Fatal(err)
		}
		atMostThree("a setup capture")
	}
	if n := envVersionCount(t, e, slug); n != 3 {
		t.Fatalf("the preview keeps %d versions, want 3", n)
	}
	if n := envVersionCount(t, e, base); n != envstore.KeepVersions {
		t.Fatalf("the base app keeps %d versions, want %d", n, envstore.KeepVersions)
	}
}
