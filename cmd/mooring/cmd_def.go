package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/schemas"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// cmdValidate is the read-plane `mooring validate` — parse + reconcile a
// mooring.yaml through the SAME §5.6/§6.2 chokepoints an apply uses, with NO DB and
// NO write plane (safe to run in CI, below the §0 floor). Exit non-zero on any
// violation. This is the CLI/dashboard parity guarantee: a def that validates here
// is one the dashboard would accept, because both go through the one reconciler.
func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	from := fs.String("from", "mooring.yaml", "path to the definition file")
	runDir := fs.String("run-dir", "", "app run directory bind mounts must stay under (optional)")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: 2, err: err, printed: true} // a wrong invocation, as `config check`; flag already printed it
	}
	return runValidate(*from, *runDir, *asJSON, os.Stdout, os.Stderr)
}

// validateReport is `validate --json` for a file that is valid. A refused file prints the
// diagnostics' own JSON; the exit status tells the two apart.
type validateReport struct {
	OK   bool   `json:"ok"`
	File string `json:"file"`
	Kind string `json:"kind"`
	Slug string `json:"slug,omitempty"`
	Apps *int   `json:"apps,omitempty"`
}

// validateUnreadable is `validate --json` for a file that can't be read (exit 2).
type validateUnreadable struct {
	OK    bool   `json:"ok"`
	File  string `json:"file"`
	Error string `json:"error"`
}

// runValidate checks the definition at from. A refusal is printed with the offending line (or as
// JSON) and exits 1. A file that is missing or can't be read exits 2, as `config check` does: the
// file was not judged.
func runValidate(from, runDir string, asJSON bool, stdout, stderr io.Writer) error {
	raw, err := os.ReadFile(from) // #nosec G304 -- the definition file the operator names with --from; it is only read and parsed
	if err != nil {
		err = fmt.Errorf("read %s: %w", from, err)
		if !asJSON {
			return &exitError{code: 2, err: err}
		}
		b, jerr := json.Marshal(validateUnreadable{File: from, Error: err.Error()})
		if jerr != nil {
			return jerr
		}
		fmt.Fprintf(stdout, "%s\n", b)
		return &exitError{code: 2, err: err, printed: true}
	}
	refused := func(err error) error {
		if asJSON {
			fmt.Fprintf(stdout, "%s\n", refusalJSON(from, err, ""))
			return &exitError{code: 1, err: err, printed: true}
		}
		var d *yamldiag.Diagnostics
		if errors.As(err, &d) && strings.TrimSpace(d.Terminal()) != "" {
			fmt.Fprintln(stderr, strings.TrimRight(d.Terminal(), "\n"))
			return &exitError{code: 1, err: err, printed: true}
		}
		return err
	}
	ok := func(rep validateReport, text string) error {
		if asJSON {
			rep.OK, rep.File = true, from
			b, jerr := json.Marshal(rep)
			if jerr != nil {
				return jerr
			}
			fmt.Fprintf(stdout, "%s\n", b)
			return nil
		}
		fmt.Fprintln(stdout, text)
		return nil
	}
	kind, err := definition.Kind(raw)
	if err != nil {
		// Kind doesn't know the file's name: a syntax error it finds is shown under it too.
		var d *yamldiag.Diagnostics
		if errors.As(err, &d) && d.File == "" {
			d.File = from
		}
		return refused(err)
	}
	if kind == "Host" {
		h, err := definition.ParseHostNamed(raw, from)
		if err != nil {
			return refused(err) // envelope + Tier-1 + registry + deploy-order cycle checks
		}
		n := len(h.Spec.Apps)
		return ok(validateReport{Kind: "Host", Apps: &n}, fmt.Sprintf("OK: host definition is valid (%d apps registered)", n))
	}
	d, err := definition.ParseNamed(raw, from)
	if err != nil {
		return refused(err) // parse + envelope + parser-differential rejections
	}
	// Resolve ${VAR} for an inline compose from a sibling .env, never Mooring's env.
	env := compose.Env{}
	envPath := filepath.Join(filepath.Dir(from), ".env")
	data, derr := readSiblingEnv(envPath)
	if derr != nil {
		derr = fmt.Errorf("read %s: %w", envPath, derr)
		if !asJSON {
			return &exitError{code: 2, err: derr}
		}
		b, jerr := json.Marshal(validateUnreadable{File: envPath, Error: derr.Error()})
		if jerr != nil {
			return jerr
		}
		fmt.Fprintf(stdout, "%s\n", b)
		return &exitError{code: 2, err: derr, printed: true}
	}
	if data != nil {
		env = compose.ParseEnvFile(data)
	}
	if err := definition.Validate(d, runDir, env, nil); err != nil {
		return refused(err)
	}
	return ok(validateReport{Kind: d.Kind, Slug: d.Metadata.Slug},
		fmt.Sprintf("OK: %s (kind=%s, compose.source=%s) is valid", d.Metadata.Slug, d.Kind, d.Spec.Compose.Source))
}

// maxSiblingEnv bounds the .env validate reads next to the definition file: the most Mooring reads of an
// app's .env.
const maxSiblingEnv = 1 << 20

// readSiblingEnv reads the .env at path, the one next to the definition file: nil and no error when there
// is none. It must be a regular file (through a link is fine: it is the operator's own file) of at most
// maxSiblingEnv bytes. Anything else is an error: a FIFO would hold validate until something writes to
// it, and a device such as /dev/zero never ends. The open doesn't block, and the file opened must be the
// regular file checked.
func readSiblingEnv(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- the .env next to the definition file the operator named; checked as the regular file stat'd above and read capped
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if got, err := f.Stat(); err != nil || !got.Mode().IsRegular() || !os.SameFile(fi, got) {
		return nil, errors.New("not a regular file (it changed while it was opened)")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSiblingEnv+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSiblingEnv {
		return nil, fmt.Errorf("larger than %d MiB, the most Mooring reads of an app's .env", maxSiblingEnv>>20)
	}
	return b, nil
}

// relPath rejects an absolute or parent-traversing path (a CLI fail-fast guard so a
// scaffold never reads/writes outside the operator's working directory).
func relPath(flag, p string) error {
	clean := filepath.Clean(p)
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s must be a repo-relative path, not absolute or traversing (got %q)", flag, p)
	}
	return nil
}

// schemaModeline is the comment that tells the YAML language server (VS Code and other editors)
// which published schema describes the file.
func schemaModeline(name string) string {
	return "# yaml-language-server: $schema=" + schemas.BaseURL + schemas.File(name)
}

// cmdInit scaffolds a generated mooring.yaml skeleton (Mooring owns the compose —
// there is no compose/Dockerfile to point at). The operator edits the seed service
// (image: or build:) and fills in env/secrets/edge.
func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	slug := fs.String("slug", "", "app slug (immutable after first apply)")
	image := fs.String("image", "nginx:1.27", "image for the seed service (replace, or switch to build:)")
	port := fs.Int("port", 0, "internal container port for the seed service (optional)")
	out := fs.String("out", "mooring.yaml", "output path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *slug == "" {
		return fmt.Errorf("usage: mooring init --slug <slug> [--image <image>] [--port <n>] [--out mooring.yaml]")
	}
	// --out must be repo-relative + non-traversing — never write outside the
	// operator's working directory.
	if err := relPath("--out", *out); err != nil {
		return err
	}
	svc := definition.Service{Image: *image}
	if *port > 0 {
		svc.Ports = []definition.Port{{Internal: *port}}
	}
	d := &definition.Definition{
		APIVersion: definition.APIVersion,
		Kind:       "App",
		Metadata:   definition.Metadata{Slug: *slug},
		Spec: definition.Spec{
			Compose: definition.Compose{Source: definition.SourceGenerated, Services: map[string]definition.Service{"web": svc}},
		},
	}
	// Round-trip through Parse so the scaffold is guaranteed valid before it's written.
	canon, err := definition.Canonical(d)
	if err != nil {
		return err
	}
	if _, err := definition.ParseStored(canon); err != nil {
		return fmt.Errorf("scaffold invalid: %w", err)
	}
	// The file starts with the editor's schema line (a YAML comment: the parser reads past it).
	file := append([]byte(schemaModeline(schemas.NameMooring)+"\n"), canon...)
	if _, err := definition.ParseStored(file); err != nil {
		return fmt.Errorf("scaffold invalid: %w", err)
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists (refusing to overwrite)", *out)
	}
	if err := os.WriteFile(*out, file, 0o644); err != nil { // #nosec G306 -- a mooring.yaml scaffold to commit to the repo (only the slug, image and port): 0644 like any source file
		return err
	}
	fmt.Printf("wrote %s — edit spec.compose.services (each service's image:/build:, env, ports), spec.secrets, and spec.edge.routes, then `mooring validate`\n", *out)
	return nil
}
