package main

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The package installs the three JSON Schemas under /usr/share/mooring/schema/, from the committed
// files the site publishes, so an editor on a host without network access can point at them.
func TestPackageShipsSchemas(t *testing.T) {
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Nfpms []struct {
			ID       string `yaml:"id"`
			Contents []struct {
				Src  string `yaml:"src"`
				Dst  string `yaml:"dst"`
				Type string `yaml:"type"`
			} `yaml:"contents"`
		} `yaml:"nfpms"`
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Nfpms) == 0 {
		t.Fatal("no nfpms in .goreleaser.yaml")
	}
	const dir = "/usr/share/mooring/schema"
	for _, p := range cfg.Nfpms {
		shipped := map[string]string{} // dst → src
		for _, c := range p.Contents {
			if c.Dst != dir && !strings.HasPrefix(c.Dst, dir+"/") {
				continue
			}
			if _, dup := shipped[c.Dst]; dup {
				t.Errorf("%s: %s is installed twice", p.ID, c.Dst)
			}
			shipped[c.Dst] = c.Src
			if c.Type != "" {
				t.Errorf("%s: %s has type %q; a schema is a plain file (replaced on upgrade)", p.ID, c.Dst, c.Type)
			}
		}
		if len(shipped) != len(schemaFiles) {
			t.Errorf("%s: %d files under %s, want %d: %v", p.ID, len(shipped), dir, len(schemaFiles), shipped)
		}
		for _, file := range schemaFiles {
			src, ok := shipped[path.Join(dir, file)]
			if !ok {
				t.Errorf("%s: %s/%s is not installed", p.ID, dir, file)
				continue
			}
			// The source is the committed file the site publishes, not a second copy.
			if src != "site/schema/"+file {
				t.Errorf("%s: %s/%s comes from %q, want site/schema/%s", p.ID, dir, file, src, file)
			}
			raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(src)))
			if err != nil {
				t.Errorf("%s: %v", p.ID, err)
				continue
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil || doc["$id"] != "https://daboss2003.github.io/mooring/schema/"+file {
				t.Errorf("%s: %s is not the schema published as %s (err %v, $id %v)", p.ID, src, file, err, doc["$id"])
			}
		}
	}
}
