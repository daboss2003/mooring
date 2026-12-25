package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/provstore"
)

// A pull request's preview slug (<base>-pr<N>) that a provisioned app already has is refused: registering the
// preview would make that app a preview (its environment would then keep 3 versions, and a push would remove its
// secrets the pull request doesn't name). Nothing is registered, and the provisioned app is left as it was. A
// pull request of another number gets past the check.
func TestPreviewRefusesTheSlugOfAProvisionedApp(t *testing.T) {
	lcDocker(t, "")
	e, _ := lcEnv(t, false)
	ctx := context.Background()
	if err := e.srv.gitStore.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://nonexistent.invalid/o/r.git",
		Ref: "refs/heads/main", ComposePath: "docker-compose.yml", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.gitStore.SetPreviewEnabled(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	legacy := provstore.App{Slug: "shop-pr7", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop-pr7","services":[{"name":"web","image":"nginx:1.27"}]}`}
	if err := e.srv.provStore.Save(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	err := e.srv.createOrUpdatePreview(ctx, "shop", 7, func(string) {})
	want := `preview: "shop-pr7" is already a provisioned app, so pull request #7 gets no preview`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if _, ok, _ := e.srv.gitStore.Get(context.Background(), "shop-pr7"); ok {
		t.Fatal("the provisioned app's slug was registered as a preview")
	}
	if a, ok, _ := e.srv.provStore.Get("shop-pr7"); !ok || a.SpecJSON != legacy.SpecJSON {
		t.Fatalf("the provisioned app changed: %+v %v", a, ok)
	}
	// Another number: registered. A file where its git object store goes ends the fetch that follows at once.
	if err := os.MkdirAll(filepath.Dir(e.srv.gitObjectDir("shop-pr8")), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.srv.gitObjectDir("shop-pr8"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.createOrUpdatePreview(ctx, "shop", 8, func(string) {}); err == nil || strings.Contains(err.Error(), "provisioned") {
		t.Fatalf("pull request 8: %v", err)
	}
	if cfg, ok, _ := e.srv.gitStore.Get(context.Background(), "shop-pr8"); !ok || cfg.PreviewOf != "shop" {
		t.Fatalf("pull request 8's preview must be registered: %+v %v", cfg, ok)
	}
}
