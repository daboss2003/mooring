package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `mooring validate --run-dir` accepts a cert binding written with subdomain:, as a deploy does
// (the deploy names its certificate directory after the full hostname).
func TestValidateRunDirAcceptsSubdomainCertBinding(t *testing.T) {
	const doc = `apiVersion: mooring/v1
kind: App
metadata:
  slug: demo
spec:
  compose:
    services:
      web:
        image: nginx:1.27
        ports:
          - internal: 8443
        cert_bindings:
          - subdomain: api
            mount: /etc/tls
  edge:
    routes:
      - subdomain: api
        service: web
        port: 8443
`
	file := filepath.Join(t.TempDir(), "mooring.yaml")
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, runDir := range []string{"", "/var/lib/mooring-apps/demo"} {
		var out, errb bytes.Buffer
		if err := runValidate(file, runDir, false, &out, &errb); err != nil || !strings.HasPrefix(out.String(), "OK: demo") {
			t.Errorf("--run-dir %q: %v\n%s%s", runDir, err, out.String(), errb.String())
		}
	}
}
