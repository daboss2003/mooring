package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/sandbox"
)

// A setup capture is written into the app directory. One over a file Mooring writes there (the
// generated Dockerfiles, their .dockerignore files and the image digests under .mooring, the
// .dockerignore at the top) would change what the next deploy builds; it is refused when the
// script runs, also for a script set stored before the rule existed (it is read without the rule).
func TestSetupCaptureRefusesMooringFiles(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	rd := e.srv.appRunDir("shop")
	for _, rel := range []string{".mooring/state/digests", ".mooring/Dockerfile.web", ".mooring/Dockerfile.web.dockerignore", ".dockerignore", "docker-compose.yml"} {
		writeFile(t, filepath.Join(rd, rel), "mooring's own\n", 0o600)
	}
	for _, rel := range []string{".mooring/state/digests", "./.mooring/Dockerfile.web", ".mooring/Dockerfile.web.dockerignore", ".dockerignore", "docker-compose.yml", ".mooring/new"} {
		t.Run(rel, func(t *testing.T) {
			scratch := t.TempDir()
			writeFile(t, filepath.Join(scratch, rel), "planted by the script\n", 0o644)
			same := unchanged(t, rd)
			ss := sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{"file:" + rel}}
			_, err := e.srv.captureSetupOutputs(scratch, "shop", ss, "op")
			if err == nil || !strings.Contains(err.Error(), "capture the file to another path") {
				t.Fatalf("want the refusal with its advice, got %v", err)
			}
			same()
		})
	}
	// The set is refused before anything of it is captured: no env value is saved either.
	scratch := t.TempDir()
	writeFile(t, filepath.Join(scratch, ".mooring.env"), "TOKEN=from-the-script\n", 0o644)
	writeFile(t, filepath.Join(scratch, ".dockerignore"), "*\n", 0o644)
	writeFile(t, filepath.Join(scratch, "out.sql"), "x\n", 0o644)
	same := unchanged(t, rd)
	ss := sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{"env:TOKEN", "file:out.sql", "file:.dockerignore"}}
	if _, err := e.srv.captureSetupOutputs(scratch, "shop", ss, "op"); err == nil {
		t.Fatal("accepted")
	}
	if cur, _, _ := e.srv.envStore.Current("shop"); len(cur) != 0 {
		t.Errorf("env captured from a refused set: %d entries", len(cur))
	}
	same()
	// .env stays a capture target.
	scratch = t.TempDir()
	writeFile(t, filepath.Join(scratch, ".env"), "A=1\n", 0o644)
	ss = sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{"file:.env"}}
	if _, err := e.srv.captureSetupOutputs(scratch, "shop", ss, "op"); err != nil {
		t.Fatalf(".env capture refused: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(rd, ".env")); err != nil || string(b) != "A=1\n" {
		t.Errorf(".env not captured: %q %v", b, err)
	}
}

// The sandbox package keeps its own list of Mooring's files (it can't import this one): every path
// mooringOwnedPath protects from the checkout is also refused as a capture target.
func TestCaptureRuleCoversMooringOwnedPaths(t *testing.T) {
	for _, rel := range []string{".mooring", ".mooring/", ".mooring/state/digests", ".mooring/Dockerfile.web", "./.mooring/x", "docker-compose.yml", "./docker-compose.yml", "data/x", ".env", ".mooringx", "data/docker-compose.yml", ".dockerignore", "./.dockerignore",
		".dockerignore/x", "./.dockerignore/a/b", ".dockerignore/", "docker-compose.yml/x", "./docker-compose.yml/a/b", ".dockerignorex", "docker-compose.ymlx/a"} {
		ss := sandbox.ScriptSet{Script: "x", Trigger: "on_demand", Produces: []string{"file:" + rel}}
		if mooringOwnedPath(rel) && ss.Validate(false) == nil {
			t.Errorf("mooringOwnedPath(%q) is true but the capture is accepted", rel)
		}
	}
}
