package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/cfgfile"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/secret"
)

func hexSecrets(names ...string) []definition.Secret {
	out := make([]definition.Secret, 0, len(names))
	for _, n := range names {
		out = append(out, definition.Secret{Name: n, Generate: "hex:1024"})
	}
	return out
}

func mintedLines(lines []string) int {
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(l, "minted secret ") {
			n++
		}
	}
	return n
}

// A cancelled deploy stops minting at the next key and saves nothing it minted.
func TestMintStopsWhenTheDeployIsCancelled(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var lines []string
	onLine := func(l string) {
		lines = append(lines, l)
		cancel() // the deploy is cancelled right after the first key is minted
	}
	err := e.srv.mintGeneratedSecrets(ctx, "app", genDef("app", hexSecrets("A", "B", "C")...), onLine)
	want := `minting stopped before secret "B": the deploy was cancelled; nothing this deploy minted was saved`
	if !errors.Is(err, context.Canceled) || err.Error() != want {
		t.Fatalf("mint after a cancel = %v, want %q", err, want)
	}
	if n := mintedLines(lines); n != 1 {
		t.Fatalf("%d keys minted after the cancel, want 1 (the one before it)", n-1)
	}
	if vs, _ := e.srv.envStore.Versions("app"); len(vs) != 0 {
		t.Fatalf("a stopped mint saved %d version(s)", len(vs))
	}

	// A deadline already past: nothing minted.
	dctx, dcancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer dcancel()
	lines = nil
	err = e.srv.mintGeneratedSecrets(dctx, "app", genDef("app", hexSecrets("A")...), func(l string) { lines = append(lines, l) })
	want = `minting stopped before secret "A": the deploy ran out of time; nothing this deploy minted was saved`
	if !errors.Is(err, context.DeadlineExceeded) || err.Error() != want || mintedLines(lines) != 0 {
		t.Fatalf("mint past the deadline = %v (%d minted), want %q", err, mintedLines(lines), want)
	}
}

// fillEnv saves one literal FILL whose value brings the app's stored environment to exactly size bytes.
func fillEnv(t *testing.T, e *testEnv, project string, size int) {
	t.Helper()
	g := envstore.GrowthFrom(0, 0)
	g.Add("FILL", 0, "", false)
	if _, err := e.srv.envStore.Save(context.Background(), project, []envstore.Entry{{Key: "FILL", Value: secret.New(strings.Repeat("a", size-g.Size()))}}, "op"); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.srv.envStore.Size(project); got != size {
		t.Fatalf("filled to %d bytes, want %d", got, size)
	}
}

// Minting that would take the store past envstore.MaxBytes is refused before any key is minted; minting
// that brings it to exactly the limit works.
func TestMintRefusesUpFrontPastTheStoreLimit(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	def := genDef("app", hexSecrets("TOKEN_A", "TOKEN_B")...)
	g := envstore.GrowthFrom(1, 1) // what the two entries add to a store holding one entry
	g.Add("TOKEN_A", 2048, "", true)
	g.Add("TOKEN_B", 2048, "", true)
	added := g.Size() - 1

	fillEnv(t, e, "fits", envstore.MaxBytes-added)
	if err := e.srv.mintGeneratedSecrets(ctx, "fits", def, func(string) {}); err != nil {
		t.Fatalf("minting up to exactly the limit = %v", err)
	}
	if got, _ := e.srv.envStore.Size("fits"); got != envstore.MaxBytes {
		t.Fatalf("after minting the store is %d bytes, want exactly %d", got, envstore.MaxBytes)
	}

	fillEnv(t, e, "over", envstore.MaxBytes-added+1)
	var lines []string
	err := e.srv.mintGeneratedSecrets(ctx, "over", def, func(l string) { lines = append(lines, l) })
	want := "minting 2 new generate: secrets could bring the app's environment to 16.1 MiB in Mooring's store, more than the 16 MiB it keeps per app (env values and secrets together); remove secrets the app no longer uses on its Env page: a generate: secret that was renamed or removed from mooring.yaml stays in the store until it is removed there"
	if !errors.Is(err, envstore.ErrTooLarge) || err.Error() != want {
		t.Fatalf("minting past the limit = %v, want %q", err, want)
	}
	if n := mintedLines(lines); n != 0 {
		t.Fatalf("%d key(s) minted before the refusal", n)
	}
	if vs, _ := e.srv.envStore.Versions("over"); len(vs) != 1 {
		t.Fatalf("the refused mint wrote a version (%d)", len(vs))
	}
}

// putOldEnv writes a version the way an earlier Mooring with no size limit did: straight into the table,
// sealed under the test server's key.
func putOldEnv(t *testing.T, e *testEnv, project string, secretFlag bool, entries map[string]string) {
	t.Helper()
	type row struct {
		K string `json:"k"`
		V string `json:"v"`
		S bool   `json:"s"`
	}
	var rows []row
	for k, v := range entries {
		rows = append(rows, row{k, v, secretFlag})
	}
	pt, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	c, err := secret.NewCipher(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := c.Seal(pt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.db.Exec(`INSERT INTO env_blobs(project, version, created_at, actor, blob_enc) VALUES(?, (SELECT COALESCE(MAX(version),0)+1 FROM env_blobs WHERE project = ?), 0, 'old', ?)`, project, project, blob); err != nil {
		t.Fatal(err)
	}
}

// A store already over the limit (saved by an earlier Mooring) still deploys when there is nothing new
// to mint; anything new to mint is refused.
func TestMintWithAnOversizedStore(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	putOldEnv(t, e, "app", true, map[string]string{"TOKEN": "t", "FILL": strings.Repeat("a", envstore.MaxBytes)})
	if err := e.srv.ensureGeneratedSecrets(context.Background(), "app", genDef("app", hexSecrets("TOKEN")...), func(string) {}); err != nil {
		t.Fatalf("nothing to mint, an oversized store = %v", err)
	}
	if err := e.srv.mintGeneratedSecrets(context.Background(), "app", genDef("app", hexSecrets("TOKEN", "NEW")...), func(string) {}); !errors.Is(err, envstore.ErrTooLarge) {
		t.Fatalf("minting into an oversized store = %v, want ErrTooLarge", err)
	}
}

// Every {{hm.KEY}} token of a config file used to decrypt the whole store (twice for an optional secret
// with no value). The store is now read once per file, however many tokens and keys it has, and the
// 4 MiB bound still counts every use.
func TestConfigBindingReadsTheStoreOncePerFile(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{
		{Key: "DB_PASSWORD", Value: secret.New("pw"), Secret: true},
		{Key: "BIG", Value: secret.New(strings.Repeat("b", 1024)), Secret: true},
	}, "op"); err != nil {
		t.Fatal(err)
	}
	d, err := definition.Parse([]byte(envRefDef("          SENTRY: {secret: SENTRY_DSN, optional: true}\n")))
	if err != nil {
		t.Fatal(err)
	}
	svc := d.Spec.Compose.Services["web"]
	bindings := map[string]definition.Binding{
		"S": {Secret: "DB_PASSWORD"}, "O": {Env: "SENTRY"}, "E": {Env: "DB_PASSWORD"}, "B": {Secret: "BIG"}, "L": {Value: "lit"},
	}
	before := e.srv.envStore.Decrypts()
	out, bearing, err := cfgfile.Render([]byte(strings.Repeat("{{hm.S}}{{hm.O}}{{hm.E}}{{hm.L}};", 20000)), e.srv.configBindingResolver("shop", "web", svc, bindings))
	if err != nil || !bearing || string(out) != strings.Repeat("pwpwlit;", 20000) {
		t.Fatalf("render = %d bytes, %v, %v", len(out), bearing, err)
	}
	if n := e.srv.envStore.Decrypts() - before; n != 1 {
		t.Fatalf("a file with 80000 tokens decrypted the store %d times, want 1", n)
	}
	// 5000 uses of a 1 KiB value: over the 4 MiB bound although the key resolves once.
	before = e.srv.envStore.Decrypts()
	_, _, err = cfgfile.Render([]byte(strings.Repeat("{{hm.B}}", 5000)), e.srv.configBindingResolver("shop", "web", svc, bindings))
	if !errors.Is(err, errBindingsTooLarge) {
		t.Fatalf("5000 × 1 KiB = %v, want errBindingsTooLarge", err)
	}
	if n := e.srv.envStore.Decrypts() - before; n != 1 {
		t.Fatalf("decrypted %d times, want 1", n)
	}
	// An optional secret with no value still renders ""; a required one still fails, naming it.
	if _, _, err := cfgfile.Render([]byte("{{hm.R}}"), e.srv.configBindingResolver("shop", "web", svc, map[string]definition.Binding{"R": {Secret: "MISSING"}})); err == nil || !strings.Contains(err.Error(), `secret "MISSING" has no value`) {
		t.Fatalf("a missing required secret = %v", err)
	}
}

// A deploy's config files and secret files read the store once between them.
func TestMaterializeReadsTheStoreOnce(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{
		{Key: "DB_PASS", Value: secret.New("pw"), Secret: true},
		{Key: "API_TOKEN", Value: secret.New("tk"), Secret: true},
	}, "op"); err != nil {
		t.Fatal(err)
	}
	var files []string
	for i := 0; i < 6; i++ {
		files = append(files, fmt.Sprintf("{template: \"a = {{hm.p}} {{hm.t}}\\n\", mount: /etc/c%d.conf, bindings: {p: {secret: DB_PASS}, t: {secret: API_TOKEN}}}", i))
	}
	def, err := definition.Parse([]byte("apiVersion: mooring/v1\nkind: App\nmetadata: {slug: shop}\nspec:\n" +
		"  secrets: [{name: DB_PASS}, {name: API_TOKEN}]\n" +
		"  compose:\n    source: generated\n    services:\n" +
		"      web:\n        image: nginx:1.27\n" +
		"        config_files: [" + strings.Join(files, ", ") + "]\n" +
		"        secret_files: [DB_PASS, API_TOKEN]\n" +
		"      api:\n        image: nginx:1.27\n" +
		"        config_files: [" + strings.Join(files[:2], ", ") + "]\n" +
		"        secret_files: [API_TOKEN]\n"))
	if err != nil {
		t.Fatal(err)
	}
	rd := filepath.Join(t.TempDir(), "shop")
	before := e.srv.envStore.Decrypts()
	if err := e.srv.materializeManaged(ctx, nil, "", rd, "shop", def); err != nil {
		t.Fatal(err)
	}
	if n := e.srv.envStore.Decrypts() - before; n != 1 {
		t.Fatalf("8 config files and 3 secret files decrypted the store %d times, want 1", n)
	}
	got, err := os.ReadFile(filepath.Join(rd, filepath.FromSlash(definition.ManagedConfigPath("web", 5))))
	if err != nil || string(got) != "a = pw tk\n" {
		t.Fatalf("config file = %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(rd, filepath.FromSlash(definition.ManagedSecretPath("api", "API_TOKEN")))); err != nil || string(got) != "tk" {
		t.Fatalf("secret file = %q, %v", got, err)
	}
}

// A setup capture that would grow the store past the limit fails with the store's message, and a store
// that can't be read is never replaced by the captured values alone.
func TestSetupCaptureShowsTheStoreRefusal(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	scratch := t.TempDir()
	if err := os.WriteFile(filepath.Join(scratch, ".mooring.env"), []byte("TOKEN=abc123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ss := sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{"env:TOKEN"}}

	fillEnv(t, e, "full", envstore.MaxBytes)
	_, err := e.srv.captureSetupOutputs(scratch, "full", ss, "op")
	want := "persist captured env: the app's environment would take 16.1 MiB in Mooring's store, more than the 16 MiB it keeps per app (env values and secrets together); remove variables or secrets the app no longer uses"
	if !errors.Is(err, envstore.ErrTooLarge) || err.Error() != want {
		t.Fatalf("capture into a full store = %v, want %q", err, want)
	}

	// Over the read limit (written by an earlier Mooring): the capture fails and the store keeps its version.
	putOldEnv(t, e, "unreadable", true, map[string]string{"KEEP": strings.Repeat("k", 2*envstore.MaxBytes+1)})
	if _, err := e.srv.captureSetupOutputs(scratch, "unreadable", ss, "op"); !errors.Is(err, envstore.ErrTooLarge) || !strings.HasPrefix(err.Error(), "read env store: ") {
		t.Fatalf("capture over an unreadable store = %v, want the read refusal", err)
	}
	if vs, _ := e.srv.envStore.Versions("unreadable"); len(vs) != 1 {
		t.Fatalf("the capture saved over a store it could not read (%d versions)", len(vs))
	}
}

// A preview copies its base's literals; a copy the store refuses fails the preview instead of
// deploying it with an env it didn't get.
func TestPreviewEnvCopyShowsTheStoreRefusal(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	ctx := context.Background()
	if _, err := e.srv.envStore.Save(ctx, "shop", []envstore.Entry{{Key: "LOG", Value: secret.New("info")}, {Key: "PW", Value: secret.New("x"), Secret: true}}, "op"); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.inheritPreviewEnv(ctx, "shop", "shop-pr-1", nil, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.srv.envStore.Render("shop-pr-1"); r["LOG"] != "info" || r["PW"] != "" || len(r) != 1 {
		t.Fatalf("preview env = %v, want the literals only", r)
	}
	putOldEnv(t, e, "big", false, map[string]string{"FILL": strings.Repeat("a", envstore.MaxBytes)})
	err := e.srv.inheritPreviewEnv(ctx, "big", "big-pr-1", nil, func(string) {})
	if !errors.Is(err, envstore.ErrTooLarge) || !strings.HasPrefix(err.Error(), `preview: copy the env of "big": the app's environment would take`) {
		t.Fatalf("a refused copy = %v", err)
	}
}
