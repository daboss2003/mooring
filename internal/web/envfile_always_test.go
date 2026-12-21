package web

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/secret"
)

// With an empty store the env file is a copy of the project's .env, its bytes unchanged: docker compose
// reads it with its own dotenv rules (`PORT=8080 # http` is 8080 to compose), so the values containers get
// stay what they were before Mooring had an env store. With entries in the store it is the merged env.
func TestEnvFileIsACopyOrTheMergedEnv(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.DataDir = t.TempDir()
	app := &monitor.App{Project: "shop", WorkingDir: t.TempDir()}
	writeFile(t, filepath.Join(app.WorkingDir, ".env"), "PORT=8080 # http\n", 0o644)
	path, cleanup, err := e.srv.renderEnvFile(app, compose.Env{"PORT": "8080 # http"})
	defer cleanup()
	if err != nil || path == "" {
		t.Fatalf("empty store: want the copy, got %q %v", path, err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "PORT=8080 # http\n" {
		t.Errorf("the copy = %q %v", b, err)
	}

	if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "K", Value: secret.New("v")}}, "op"); err != nil {
		t.Fatal(err)
	}
	path, cleanup2, err := e.srv.renderEnvFile(app, compose.Env{"K": "v", "COMPOSE_PROFILES": "evil"})
	defer cleanup2()
	if err != nil || path == "" {
		t.Fatalf("a store with entries: want an env file, got %q %v", path, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "K='v'\n" || strings.Contains(string(b), "COMPOSE_PROFILES") {
		t.Errorf("env file = %q", b)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("env file mode = %v, %v", fi.Mode().Perm(), err)
	}
}
