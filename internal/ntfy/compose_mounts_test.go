package ntfy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The managed ntfy's compose file must stay out of its container's reach, as an app's does: the only host
// path the container gets is server.yml, read-only, and never the directory that holds the compose file.
// Everything else it mounts is a named volume.
func TestNtfyContainerCannotReachItsComposeFile(t *testing.T) {
	dataDir := t.TempDir()
	composePath, err := Materialize(dataDir, validParams(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]struct {
			Volumes []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Services) != 1 {
		t.Fatalf("want one service, got %d", len(doc.Services))
	}
	serverPath := filepath.Join(dataDir, "ntfy", "server.yml")
	binds := 0
	for _, v := range doc.Services[Service].Volumes {
		src, rest, _ := strings.Cut(v, ":")
		if !strings.HasPrefix(src, "/") && !strings.HasPrefix(src, ".") {
			continue // a named volume
		}
		binds++
		if src != serverPath || !strings.HasSuffix(rest, ":ro") {
			t.Errorf("the only host path may be server.yml, read-only; got %q", v)
		}
		if rel, err := filepath.Rel(src, composePath); err == nil && !strings.HasPrefix(rel, "..") {
			t.Errorf("bind %q covers the compose file %s", v, composePath)
		}
	}
	if binds != 1 {
		t.Errorf("want exactly one host path mounted (server.yml), got %d", binds)
	}
}
