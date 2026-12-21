package compose_test

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden (only to pin a deliberate change)")

// goldenEnvs are the env shapes a deploy validates with: nothing set, and every declared secret set
// to an ordinary value.
var goldenEnvs = []struct {
	name string
	env  compose.Env
}{
	{"empty", compose.Env{}},
	{"set", compose.Env{"DB_PASSWORD": "example-value-1", "OPTIONAL_KEY": "example-value-2", "DATABASE_URL": "postgres://app:example@db:5432/app", "UNRELATED": "x"}},
}

// TestExistingDefinitionsValidateUnchanged pins, for a representative set of definitions (every
// complete example in docs/app-guide.md plus a stack that uses each generated compose key), the
// generated compose bytes and the validator's whole answer. The golden files were written by the
// code before the validator stopped interpolating the compose text, so a diff here means an app
// that deployed before would now deploy differently.
func TestExistingDefinitionsValidateUnchanged(t *testing.T) {
	files, err := filepath.Glob("testdata/definitions/*.yaml")
	if err != nil || len(files) < 10 {
		t.Fatalf("definitions: %v (%d files)", err, len(files))
	}
	sort.Strings(files)
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".yaml")
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			def, err := definition.Parse(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := definition.ValidateForSubmit(def); err != nil {
				t.Fatalf("submit: %v", err)
			}
			const sha = "0123456789abcdef0123456789abcdef01234567"
			gen, err := definition.ComposeBytesAt(def, sha)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			var report strings.Builder
			runDir := "/var/lib/mooring-apps/" + def.Metadata.Slug
			for _, e := range goldenEnvs {
				res := compose.ValidateBytes(gen, e.env, runDir, compose.Options{ProtectedPaths: []string{"/var/lib/mooring", "/etc/mooring"}})
				res.SortViolations()
				fmt.Fprintf(&report, "env=%s ok=%v violations=%d\n%s\n", e.name, res.OK(), len(res.Violations), res.Error())
				fmt.Fprintf(&report, "file_secrets=%v\n", compose.FileSecrets(gen, e.env))
			}
			checkGolden(t, filepath.Join("testdata", "golden", name+".compose.yml"), gen)
			checkGolden(t, filepath.Join("testdata", "golden", name+".result.txt"), []byte(report.String()))
		})
	}
}

func checkGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden missing: %v", err)
	}
	if string(want) != string(got) {
		t.Errorf("%s differs from the pinned output\n--- want\n%s\n--- got\n%s", path, want, got)
	}
}
