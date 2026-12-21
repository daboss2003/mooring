package rekey

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sealers is every source file outside internal/secret that calls a Seal method, and where what it seals
// is kept. A value sealed with the master key and stored in the database must be in columns (or be the
// key check, which the caller of Columns stores last); a settings row or a column not named *_enc is
// caught only here.
var sealers = map[string]string{
	"cmd/mooring/keycheck.go":           "settings key_check_enc (the key check: the caller's)",
	"internal/alertstore/alertstore.go": "alert_channels.config_enc",
	"internal/backup/stream.go":         "backup archives (.mbk files), not the database",
	"internal/cfgstore/cfgstore.go":     "app_config_files.template_enc",
	"internal/envstore/envstore.go":     "env_blobs.blob_enc",
	"internal/gitstore/githubconn.go":   "github_connection.token_enc",
	"internal/gitstore/gitstore.go":     "app_git.cred_enc, known_hosts_enc, webhook_secret_enc",
	"internal/ops/config.go":            "app_ops.secret_enc",
	"internal/setupstore/setupstore.go": "setup_scripts.script_enc",
}

func TestEverySealCallerIsKnown(t *testing.T) {
	root := repoRoot(t)
	found := map[string]bool{}
	for _, sub := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, sub), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if name := d.Name(); name == "testdata" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/secret/") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Seal" {
						found[rel] = true
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for rel := range found {
		if _, ok := sealers[rel]; !ok {
			t.Errorf("%s seals a value: if it is stored in the database, add its column to columns; then add the file to sealers", rel)
		}
	}
	if !found["internal/envstore/envstore.go"] {
		t.Fatal("the walk found no known Seal call: the detector is broken")
	}
}

// repoRoot is the directory holding go.mod, above the test's working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test directory")
		}
		dir = parent
	}
}
