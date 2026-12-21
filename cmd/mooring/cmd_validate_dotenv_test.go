package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const validateDotEnvDef = `apiVersion: mooring/v1
kind: App
metadata:
  slug: demo
spec:
  compose:
    services:
      web:
        image: nginx:1.27
`

// `mooring validate` reads the .env next to the definition file to fill in variables: only a regular
// file of at most 1 MiB. A FIFO used to hold validate until something wrote to it and /dev/zero (or a
// huge file) to read without end; both are now "can't be read" (exit 2) at once. A link to a regular
// file is fine: the operator's own file. No .env at all is fine.
func TestValidateReadsTheSiblingDotEnvCapped(t *testing.T) {
	cases := map[string]struct {
		plant func(t *testing.T, p string)
		ok    bool
		why   string
	}{
		"none":            {func(t *testing.T, p string) {}, true, ""},
		"a regular file":  {func(t *testing.T, p string) { write(t, p, "A=1\n") }, true, ""},
		"exactly the cap": {func(t *testing.T, p string) { write(t, p, "A=1\n#"+strings.Repeat("x", maxSiblingEnv-6)+"\n") }, true, ""},
		"a link to a regular file": {func(t *testing.T, p string) {
			target := filepath.Join(t.TempDir(), "shared.env")
			write(t, target, "A=1\n")
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		}, true, ""},
		"one byte over the cap": {func(t *testing.T, p string) { write(t, p, strings.Repeat("x", maxSiblingEnv+1)) }, false, "larger than 1 MiB"},
		"a FIFO": {func(t *testing.T, p string) {
			if err := syscall.Mkfifo(p, 0o666); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
		}, false, "not a regular file"},
		"a link to /dev/zero": {func(t *testing.T, p string) {
			if err := os.Symlink("/dev/zero", p); err != nil {
				t.Fatal(err)
			}
		}, false, "not a regular file"},
		"a directory": {func(t *testing.T, p string) {
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}, false, "not a regular file"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "mooring.yaml")
			write(t, file, validateDotEnvDef)
			c.plant(t, filepath.Join(dir, ".env"))
			for _, asJSON := range []bool{false, true} {
				var out, errb bytes.Buffer
				done := make(chan error, 1)
				go func() { done <- runValidate(file, "", asJSON, &out, &errb) }()
				var err error
				select {
				case err = <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("validate blocked on the .env")
				}
				if c.ok {
					if err != nil {
						t.Errorf("json=%v: %v\n%s%s", asJSON, err, out.String(), errb.String())
					}
					continue
				}
				var ee *exitError
				if !errors.As(err, &ee) || ee.code != 2 || !strings.Contains(err.Error(), filepath.Join(dir, ".env")) || !strings.Contains(err.Error(), c.why) {
					t.Errorf("json=%v: want exit 2 naming .env and %q, got %v", asJSON, c.why, err)
				}
				if asJSON && !strings.Contains(out.String(), `"ok":false`) {
					t.Errorf("json: %s", out.String())
				}
			}
		})
	}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}
