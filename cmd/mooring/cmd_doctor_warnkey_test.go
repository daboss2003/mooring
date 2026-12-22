package main

import (
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/config"
)

// A load warning written as "<key>: …" (the v0.37.0 range warnings) gets the key's own fix: a key a
// reload applies says reload.
func TestConfigWarningsNameTheKeyBeforeAColon(t *testing.T) {
	cfg := &config.Config{LoadWarnings: []string{"session.idle_timeout: must be between 1m and 7d; using 7d"}}
	src := config.Sources{"session.idle_timeout": {Kind: config.SourceFile, Line: 4}}
	got := configWarnings(cfg, src)
	if len(got) != 1 || !strings.HasSuffix(got[0].fix, ", then "+reloadCommand) {
		t.Fatalf("configWarnings = %+v; want the key's fix ending with the reload command", got)
	}
}
