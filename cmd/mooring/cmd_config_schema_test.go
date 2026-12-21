package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
)

// schemaFiles are the committed schemas by the name `config schema` takes.
var schemaFiles = map[string]string{
	"config":  "config.schema.json",
	"mooring": "mooring.schema.json",
	"host":    "host.schema.json",
}

func committedSchema(t *testing.T, file string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "site", "schema", file))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// `mooring config schema [name]` prints the committed file byte for byte: the schema an editor
// fetches from the site, the one in the package and the one the binary prints are the same.
func TestConfigSchemaPrintsTheCommittedFile(t *testing.T) {
	for name, file := range schemaFiles {
		want := committedSchema(t, file)
		var out bytes.Buffer
		if err := cmdConfigSchema([]string{name}, &out); err != nil {
			t.Fatalf("config schema %s: %v", name, err)
		}
		if !bytes.Equal(out.Bytes(), want) {
			t.Errorf("config schema %s differs from site/schema/%s (refresh: go test ./internal/schemas -run TestGolden -update)", name, file)
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Errorf("config schema %s: not JSON: %v", name, err)
		}
		if want := "https://daboss2003.github.io/mooring/schema/" + file; doc["$id"] != want {
			t.Errorf("config schema %s: $id = %v, want %s", name, doc["$id"], want)
		}
	}
	// No name: config.yaml's.
	var out bytes.Buffer
	if err := cmdConfigSchema(nil, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), committedSchema(t, "config.schema.json")) {
		t.Error("config schema (no name) is not config.schema.json")
	}
	if bytes.Equal(committedSchema(t, "config.schema.json"), committedSchema(t, "mooring.schema.json")) ||
		bytes.Equal(committedSchema(t, "mooring.schema.json"), committedSchema(t, "host.schema.json")) {
		t.Error("two schemas are the same file")
	}
}

func TestConfigSchemaUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"compose"}, {"Config"}, {""}, {"config.schema.json"}, {"--help"}, {"config", "mooring"}, {"mooring", "extra"},
	} {
		var out, errw bytes.Buffer
		err := cmdConfigSchema(args, &out)
		if code := exitStatus("config", err, &errw); code != 2 {
			t.Errorf("config schema %q: exit %d, want 2 (err %v)", args, code, err)
		}
		if out.Len() != 0 {
			t.Errorf("config schema %q printed to stdout: %s", args, out.String())
		}
		if !strings.Contains(errw.String(), "usage: mooring config schema [config|mooring|host]") {
			t.Errorf("config schema %q: stderr %q has no usage line", args, errw.String())
		}
	}
}

// `mooring init` starts the file with the editor's schema line, and the file it writes is one
// `mooring validate` accepts.
func TestInitWritesTheSchemaModeline(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := cmdInit([]string{"--slug", "demo", "--port", "8080"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("mooring.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const modeline = "# yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/mooring.schema.json\n"
	if !strings.HasPrefix(string(raw), modeline+"apiVersion: mooring/v1\n") {
		t.Errorf("mooring.yaml starts with:\n%s", raw)
	}
	if n := strings.Count(string(raw), "yaml-language-server"); n != 1 {
		t.Errorf("%d schema lines", n)
	}
	var out, errw bytes.Buffer
	if err := runValidate("mooring.yaml", "", false, &out, &errw); err != nil {
		t.Fatalf("validate refuses the scaffold: %v\n%s", err, errw.String())
	}
	if !strings.Contains(out.String(), "OK: demo") {
		t.Errorf("validate printed %q", out.String())
	}
	d, err := definition.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if d.Metadata.Slug != "demo" || d.Spec.Compose.Services["web"].Ports[0].Internal != 8080 {
		t.Errorf("scaffold = %+v", d)
	}
	// A second run never overwrites the file.
	if err := cmdInit([]string{"--slug", "other"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("second init: %v", err)
	}
}
