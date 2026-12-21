package web

import (
	"strings"
	"testing"
)

// New wires the env store's keep count: a server built the way the service builds it (no test wiring) keeps
// a preview's last 3 environment versions.
func TestNewWiresThePreviewKeepCount(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	const base, slug = "shop", "shop-pr1"
	registerPreview(t, e, base, slug)
	for i := 0; i < 5; i++ {
		saveEnvEntries(t, e, slug, histLit("LOG", strings.Repeat("i", i+1)))
	}
	if n := envVersionCount(t, e, slug); n != previewKeepVersions {
		t.Fatalf("a preview built through New keeps %d versions, want %d", n, previewKeepVersions)
	}
}
