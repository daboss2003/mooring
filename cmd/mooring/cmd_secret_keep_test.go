package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// `mooring secret import` into a pull request preview keeps the preview's last 3 environment versions, as
// the service does.
func TestSecretImportKeepsAPreviewsThreeVersions(t *testing.T) {
	cfgPath, dataDir := cliHost(t)
	db, err := store.Open(filepath.Join(dataDir, "mooring.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cipher, err := secret.NewCipher(make([]byte, 32), nil) // cliHost's key
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	gs := gitstore.New(db, cipher)
	if err := gs.Save(ctx, gitstore.SaveInput{Project: "shop", RepoURL: "https://nonexistent.invalid/o/r.git",
		Ref: "refs/heads/main", ComposePath: "docker-compose.yml", BuildPolicy: "never"}); err != nil {
		t.Fatal(err)
	}
	if err := gs.SetPreviewEnabled(ctx, "shop", true); err != nil {
		t.Fatal(err)
	}
	if err := gs.RegisterPreview(ctx, "shop", "shop-pr1", "refs/pull/1/head"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		envPath := filepath.Join(t.TempDir(), "app.env")
		if err := os.WriteFile(envPath, []byte(fmt.Sprintf("LOG_LEVEL=level%d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		captureStdout(t, func() {
			if err := cmdSecretImport([]string{"--config", cfgPath, "--slug", "shop-pr1", "--from", envPath}); err != nil {
				t.Fatalf("import %d: %v", i, err)
			}
		})
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM env_blobs WHERE project = ?`, "shop-pr1").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("the preview keeps %d environment versions after 5 imports, want 3", n)
	}
}
