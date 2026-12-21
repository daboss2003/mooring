package sandbox

import (
	"strings"
	"testing"
)

// The files Mooring writes in an app directory: the generated Dockerfiles and their .dockerignore
// files and the image digests under .mooring/, the .dockerignore at the top, and docker-compose.yml
// (where earlier versions wrote the compose file).
var reservedCaptures = map[string]string{
	".mooring/state/digests":               "inside .mooring",
	".mooring/Dockerfile.web":              "inside .mooring",
	".mooring/Dockerfile.web.dockerignore": "inside .mooring",
	"./.mooring/cfg/web/0":                 "inside .mooring",
	".//.mooring/x":                        "inside .mooring",
	".mooring":                             "inside .mooring",
	".mooring/":                            "inside .mooring",
	"a/./../.mooring/x":                    "",
	".dockerignore":                        ".dockerignore",
	"./.dockerignore":                      ".dockerignore",
	"docker-compose.yml":                   "docker-compose.yml",
	"docker-compose.yml/":                  "docker-compose.yml",
	"docker-compose.yml/x":                 "docker-compose.yml",
	"./docker-compose.yml/a/b":             "docker-compose.yml",
	".dockerignore/x":                      ".dockerignore",
	"./.dockerignore/a/b":                  ".dockerignore",
	".dockerignore/":                       ".dockerignore",
}

func TestCaptureOverMooringFilesRefused(t *testing.T) {
	for rel, want := range reservedCaptures {
		ss := ScriptSet{Script: "x", Trigger: TriggerOnDemand, Produces: []string{"env:A", "file:" + rel}}
		err := ss.Validate(false)
		if err == nil {
			t.Errorf("file:%s accepted", rel)
			continue
		}
		if want != "" && (!strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "capture the file to another path")) {
			t.Errorf("file:%s: %v, want %q and the advice", rel, err, want)
		}
		if _, err := ConfineCapturePath("/srv/apps/shop", rel); err == nil {
			t.Errorf("ConfineCapturePath accepted %s", rel)
		}
	}
	for _, rel := range []string{".env", ".mooring.env", ".mooringx/a", "data/.dockerignore", "out/docker-compose.yml", "docker-compose.yaml", "certs/tls.pem", ".dockerignorex/a", "docker-compose.ymlx/a", "data/.dockerignore/x"} {
		ss := ScriptSet{Script: "x", Trigger: TriggerOnDemand, Produces: []string{"file:" + rel}}
		if err := ss.Validate(false); err != nil {
			t.Errorf("file:%s refused: %v", rel, err)
		}
		if _, err := ConfineCapturePath("/srv/apps/shop", rel); err != nil {
			t.Errorf("ConfineCapturePath refused %s: %v", rel, err)
		}
	}
}

// ValidateShape is the check a stored definition was accepted under: a set saved before the rule
// on Mooring's files existed stays readable (the capture itself is refused when the script runs).
func TestValidateShapeKeepsStoredSetsReadable(t *testing.T) {
	ss := ScriptSet{Script: "x", Trigger: TriggerOnDemand, Produces: []string{"file:.mooring/state/digests", "file:.dockerignore"}}
	if err := ss.ValidateShape(false); err != nil {
		t.Errorf("ValidateShape: %v", err)
	}
	if err := ss.ValidateCaptureTargets(); err == nil {
		t.Error("ValidateCaptureTargets accepted a capture over Mooring's files")
	}
	bad := ScriptSet{Script: "x", Trigger: TriggerOnDemand, Produces: []string{"file:../x"}}
	if err := bad.ValidateShape(false); err == nil {
		t.Error("ValidateShape lost the shape rules")
	}
}
