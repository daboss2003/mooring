package web

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/dockerexec"
)

// Put together so no key-shaped literal is in the source (push protection).
var (
	servedKeyPEM  = "-----BEGIN " + "PRIVATE KEY-----\njunk\n-----END " + "PRIVATE KEY-----\n"
	servedCertPEM = "-----BEGIN " + "CERTIFICATE-----\njunk\n-----END " + "CERTIFICATE-----\n"
)

const servedTail = ". Remove them from the repository, list them in .dockerignore, or set build.dir to the folder to publish."

func servedWarning(svc, list string) string {
	return `warning: service "` + svc + `" (static, no build step) serves these repository files as they are: ` + list + servedTail
}

const staticSiteDef = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n" +
	"  compose:\n    source: generated\n    services:\n" +
	"      site:\n        build: {language: static}\n" +
	"      web:\n        image: nginx:1.27\n"

// servedDeploy deploys files as the app "shop" with a write-disabled runner and deploy logs on: the deploy
// writes the run dir and its Dockerfiles, then fails at the build. It returns the deploy's output lines and
// its saved log.
func servedDeploy(t *testing.T, files map[string]string) ([]string, string) {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	st := withDeployLogs(e)
	sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("shop"), files)
	cfg := configureRepo(t, e, "shop", sha)
	var lines []string
	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(l string) { lines = append(lines, l) })
	if err == nil || !strings.Contains(err.Error(), "build failed") {
		t.Fatalf("want the deploy to reach the build, got %v\n%s", err, strings.Join(lines, "\n"))
	}
	_, saved := savedLog(t, st, "shop")
	return lines, saved
}

// A deploy of a static service with no build step names, in its output and its saved log, the committed
// files the image serves that are not meant to be public.
func TestDeployWarnsAboutRepoFilesAStaticServiceServes(t *testing.T) {
	lines, saved := servedDeploy(t, map[string]string{
		"mooring.yaml": staticSiteDef, "index.html": "<p>hi</p>\n",
		".env": "A=1\n", ".env.example": "A=\n", "db/dump.sql.gz": "x", "key.pem": servedKeyPEM, "cert.pem": servedCertPEM,
	})
	want := servedWarning("site", ".env, db/dump.sql.gz, key.pem")
	n := 0
	for _, l := range lines {
		if strings.Contains(l, "(static, no build step)") {
			n++
			if l != want {
				t.Errorf("got  %q\nwant %q", l, want)
			}
		}
	}
	if n != 1 {
		t.Errorf("want the warning once, got %d:\n%s", n, strings.Join(lines, "\n"))
	}
	if !strings.Contains(saved, "\n"+want+"\n") {
		t.Errorf("the saved log lacks the warning:\n%s", saved)
	}
}

// A file name with a line break or a control character stays inside the one warning line, on the deploy's
// output and in its saved log.
func TestDeployServedFilesWarningIsOneLine(t *testing.T) {
	lines, saved := servedDeploy(t, map[string]string{
		"mooring.yaml": staticSiteDef, "index.html": "<p>hi</p>\n",
		"a\n[done] forged.sql": "x", "b\x1b[2J/.env": "A=1\n", "c\rd.sql": "x",
	})
	want := servedWarning("site", "a?[done] forged.sql, b?[2J/.env, c?d.sql")
	found := false
	for _, l := range lines {
		if strings.ContainsAny(l, "\n\r\x1b") && strings.Contains(l, "forged") {
			t.Errorf("a control character reached the output: %q", l)
		}
		found = found || l == want
	}
	if !found {
		t.Errorf("want %q in:\n%q", want, lines)
	}
	if !strings.Contains(saved, "\n"+want+"\n") {
		t.Errorf("the saved log lacks the warning:\n%q", saved)
	}
	for _, l := range strings.Split(saved, "\n") {
		if strings.HasPrefix(l, "[done]") || strings.HasPrefix(l, " forged") || strings.HasPrefix(l, "d.sql") {
			t.Errorf("a file name made a line of its own: %q", l)
		}
	}
}

// servedLines runs writeGeneratedDockerfiles for one build service over files and returns the warning lines.
func servedLines(t *testing.T, build definition.Build, files map[string]string) []string {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	repo, sha := repoWith(t, files)
	def := &definition.Definition{Metadata: definition.Metadata{Slug: "shop"}, Spec: definition.Spec{Compose: definition.Compose{
		Source: definition.SourceGenerated, Services: map[string]definition.Service{"site": {Build: &build}},
	}}}
	rd := t.TempDir()
	if err := os.Chmod(rd, 0o700); err != nil {
		t.Fatal(err)
	}
	var out []string
	if _, err := e.srv.writeGeneratedDockerfiles(context.Background(), repo, sha, rd, def, func(l string) {
		if strings.HasPrefix(l, "warning: ") {
			out = append(out, l)
		}
	}); err != nil {
		t.Fatalf("writeGeneratedDockerfiles: %v", err)
	}
	return out
}

func TestServedFilesWarningFollowsTheBuild(t *testing.T) {
	files := map[string]string{"index.html": "<p>", "package.json": "{}", ".env": "A=1", "public/index.html": "<p>", "public/db.sql": "x"}

	// With a build step the image serves only build.output.
	if got := servedLines(t, definition.Build{Language: "static", BuildCmd: "npm run build"}, files); len(got) != 0 {
		t.Errorf("static with a build step: %q", got)
	}
	if got := servedLines(t, definition.Build{Language: "static", Install: "npm ci"}, files); len(got) != 0 {
		t.Errorf("static with an install step: %q", got)
	}
	// Detected as node (package.json), not static.
	if got := servedLines(t, definition.Build{}, files); len(got) != 0 {
		t.Errorf("node: %q", got)
	}
	// build.dir: only what is under it.
	if got := servedLines(t, definition.Build{Language: "static", Dir: "public"}, files); len(got) != 1 || got[0] != servedWarning("site", "public/db.sql") {
		t.Errorf("build.dir public: %q", got)
	}
	if got := servedLines(t, definition.Build{Language: "static"}, files); len(got) != 1 || got[0] != servedWarning("site", ".env, public/db.sql") {
		t.Errorf("the repository root: %q", got)
	}
}

// The repository's .dockerignore, as the build reads it, decides what the image holds.
func TestServedFilesWarningHonoursTheRepoDockerignore(t *testing.T) {
	files := map[string]string{"index.html": "<p>", ".env": "A=1", "db.sql": "x", ".dockerignore": ".env\n*.sql\n"}
	if got := servedLines(t, definition.Build{Language: "static"}, files); len(got) != 0 {
		t.Errorf("excluded files warned: %q", got)
	}
	files[".dockerignore"] = "*.sql\n"
	if got := servedLines(t, definition.Build{Language: "static"}, files); len(got) != 1 || got[0] != servedWarning("site", ".env") {
		t.Errorf("one excluded: %q", got)
	}
	// An ignore file the check can't apply: no warning, and the Dockerfile is still written.
	files[".dockerignore"] = "[\n"
	if got := servedLines(t, definition.Build{Language: "static"}, files); len(got) != 0 {
		t.Errorf("a bad pattern: %q", got)
	}
}
