package web

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/safefs"
)

// ignorePatterns is a .dockerignore as Docker reads it (moby/patternmatcher ignorefile.ReadAll): one
// pattern per line, `#` lines are comments, surrounding white space is trimmed, empty lines dropped.
func ignorePatterns(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// wantMooringLast fails unless the ignore file b keeps the repository's own text in front and ends with
// `.mooring` then `.mooring/**`. Docker applies the LAST pattern that matches a path, so nothing the
// repository wrote can re-include anything under .mooring. Both lines are needed: BuildKit and the classic
// builder evaluate a path's patterns using its parent directory's results, and with
// `.mooring` + `!.mooring/secrets` in front a trailing `.mooring` alone lets .mooring/secrets/* through
// (reproduced with a real build); `.mooring/**` matches every path under it by itself.
func wantMooringLast(t *testing.T, b []byte, repo string) {
	t.Helper()
	if !bytes.HasPrefix(b, []byte(repo)) {
		t.Errorf("the repository's patterns must come first, unchanged:\n%s", b)
	}
	p := ignorePatterns(b)
	if len(p) < 2 || p[len(p)-2] != ".mooring" || p[len(p)-1] != ".mooring/**" {
		t.Errorf("the last two patterns must be .mooring and .mooring/**, got %q in:\n%s", p, b)
	}
	if !bytes.HasSuffix(b, []byte("\n.mooring\n.mooring/**\n")) {
		t.Errorf("Mooring's lines must end the file:\n%q", b)
	}
	// Mooring's lines start on a line of their own, whatever the repository's last line was.
	tail := b[len(repo):]
	if len(repo) > 0 && !strings.HasSuffix(repo, "\n") && !bytes.HasPrefix(tail, []byte("\n")) {
		t.Errorf("Mooring's lines were joined to the repository's last line:\n%q", b)
	}
}

// The repository .dockerignore variants that try to undo the exclusion. Each was also built for real
// (BuildKit through buildx bake, and the classic builder) with the generated file: nothing under .mooring
// reached the build context.
var negationVariants = map[string]string{
	"none":                     "",
	"re-include the dir":       ".mooring\n!.mooring\n",
	"re-include one file":      ".mooring\n!.mooring/secrets/app/x\n",
	"re-include everything":    "!**\n",
	"re-include a subdir":      ".mooring\n!.mooring/secrets\n",
	"re-include under it":      "!.mooring/**\n",
	"star then re-include":     "*\n!*\n!.mooring/**\n",
	"wildcards":                ".mooring\n!.m*\n!.moorin?/**\n",
	"suffix match":             ".mooring\n!**/x\n!**/tls.key\n",
	"leading slash and dot":    ".mooring\n!/.mooring/secrets/app/x\n!./.mooring/certs\n",
	"depth wildcards":          ".mooring/\n!.mooring/*/*/*\n",
	"subtree":                  ".mooring\n!.mooring/secrets/**\n",
	"no final newline":         ".mooring\n!.mooring/secrets",
	"CRLF":                     ".mooring\r\n!.mooring/secrets\r\n",
	"byte order mark":          "\xef\xbb\xbf!.mooring/**\n",
	"trailing backslash":       "!.mooring\\",
	"old Mooring stop line":    "node_modules\n.mooring/\n!.mooring/secrets/**\n",
	"comment lookalike at end": "!.mooring/**\n# added by Mooring",
}

// repoWith commits files to a new git object store and returns it opened, with the commit.
func repoWith(t *testing.T, files map[string]string) (*git.Repo, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "x.git")
	sha := gitObjStoreFixtureFiles(t, dir, files)
	repo, err := git.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return repo, sha
}

// The ignore file is the repository's .dockerignore at the commit, read from git, then Mooring's lines:
// whatever the repository wrote, nothing under .mooring is let through.
func TestDockerignoreKeepsMooringLinesLast(t *testing.T) {
	for name, repoText := range negationVariants {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"main.go": "package main\n"}
			if repoText != "" {
				files[".dockerignore"] = repoText
			}
			repo, sha := repoWith(t, files)
			b, err := buildIgnore(context.Background(), repo, sha)
			if err != nil {
				t.Fatal(err)
			}
			wantMooringLast(t, b, repoText)
			if !bytes.Equal(b, withMooringIgnoreLines([]byte(repoText))) {
				t.Errorf("buildIgnore differs from the repository's file plus Mooring's lines:\n%q", b)
			}
		})
	}
}

// The run dir's own root .dockerignore is never read: whatever is there (the repository's file an
// earlier version's checkout wrote, an earlier version's block, anything planted) is replaced by the
// ignore file made from git.
func TestDockerignoreIsMadeFromGitNotTheRunDir(t *testing.T) {
	repo, sha := repoWith(t, map[string]string{".dockerignore": "node_modules\n", "main.go": "package main\n"})
	want := withMooringIgnoreLines([]byte("node_modules\n"))
	for name, planted := range map[string]string{
		"the repository's raw file":  ".mooring\n!.mooring/secrets\n",
		"an earlier version's block": "node_modules\n# added by Mooring — never send rendered config/secrets into the build context\n.mooring\n",
		"re-include everything":      "!**\n",
	} {
		t.Run(name, func(t *testing.T) {
			rd := t.TempDir()
			writeFile(t, filepath.Join(rd, ".dockerignore"), planted, 0o644)
			b, err := buildIgnore(context.Background(), repo, sha)
			if err != nil {
				t.Fatal(err)
			}
			if err := writeRootDockerignore(rd, b, nil); err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(filepath.Join(rd, ".dockerignore"))
			if !bytes.Equal(got, want) {
				t.Errorf("root .dockerignore:\n%q\nwant\n%q", got, want)
			}
		})
	}
}

// The repository's .dockerignore is read with cat-file's 1 MiB cap: the unit's memory limit covers
// Mooring and the Caddy and nginx it supervises, and a 32 MiB file cost 831 MiB of allocations. One that
// is not a regular file is refused too: building without the repository's patterns would put into the
// image what the repository keeps out.
func TestAbuseDockerignoreOverTheCapIsRefused(t *testing.T) {
	exact := strings.Repeat("a", runDirReadCap-1) + "\n"
	repo, sha := repoWith(t, map[string]string{".dockerignore": exact})
	if b, err := buildIgnore(context.Background(), repo, sha); err != nil || !bytes.HasPrefix(b, []byte(exact)) {
		t.Fatalf("a file of exactly 1 MiB: %v", err)
	}
	repo2, sha2 := repoWith(t, map[string]string{".dockerignore": strings.Repeat("a", runDirReadCap) + "\n"})
	_, err := buildIgnore(context.Background(), repo2, sha2)
	if err == nil || !strings.HasPrefix(err.Error(), "read the repository's .dockerignore (Mooring reads a regular file of at most 1 MiB): ") {
		t.Fatalf("want the size refusal, got %v", err)
	}
	repo3, sha3 := repoWith(t, map[string]string{".dockerignore/x": "a\n"})
	if _, err := buildIgnore(context.Background(), repo3, sha3); err == nil {
		t.Fatal("a .dockerignore directory in the commit was read as no patterns")
	}
	if _, err := buildIgnore(context.Background(), nil, sha3); err == nil {
		t.Fatal("no git store was read as no patterns")
	}
}

// deployFixture deploys files as the app "shop" with a write-disabled runner: the deploy writes the run
// dir (checkout, Dockerfiles, ignore files) and then fails at the build. pre runs on the run dir first.
func deployFixture(t *testing.T, files map[string]string, pre func(rd string)) (*testEnv, string, error, string) {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	slug := "shop"
	sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir(slug), files)
	cfg := configureRepo(t, e, slug, sha)
	rd := e.srv.appRunDir(slug)
	if pre != nil {
		if err := os.MkdirAll(rd, 0o700); err != nil {
			t.Fatal(err)
		}
		pre(rd)
	}
	var out strings.Builder
	_, err := e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(l string) { out.WriteString(l + "\n") })
	return e, rd, err, out.String()
}

const twoBuildsDef = "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n" +
	"  compose:\n    source: generated\n    services:\n" +
	"      api:\n        build: {language: go}\n" +
	"      worker:\n        build: {language: go}\n" +
	"      web:\n        image: nginx:1.27\n"

// BuildKit reads <Dockerfile>.dockerignore next to the Dockerfile in preference to the context root's
// .dockerignore (verified with a real build: a planted .mooring/Dockerfile.app.dockerignore of `!**`
// put every secret into the image although the root file excluded .mooring). So every build service gets
// its own, holding the repository's patterns and Mooring's lines last; and the root file is kept the same
// for a builder that reads only the root (the classic builder, which compose falls back to without buildx).
func TestDeployWritesAnIgnoreFileForEveryBuildService(t *testing.T) {
	const repoIgnore = ".mooring\n!.mooring\n"
	_, rd, err, _ := deployFixture(t, map[string]string{
		"mooring.yaml": twoBuildsDef, "go.mod": "module x\n\ngo 1.23\n", "main.go": "package main\nfunc main(){}\n",
		".dockerignore": repoIgnore,
	}, func(rd string) {
		// Planted before this version: a per-Dockerfile file that undoes the exclusion.
		writeFile(t, filepath.Join(rd, ".mooring", "Dockerfile.api.dockerignore"), "!**\n", 0o644)
	})
	if err == nil || !strings.Contains(err.Error(), "build failed") {
		t.Fatalf("expected the build to fail (write disabled) after generation, got %v", err)
	}
	root, rerr := os.ReadFile(filepath.Join(rd, ".dockerignore"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	wantMooringLast(t, root, repoIgnore)
	for _, svc := range []string{"api", "worker"} {
		b, err := os.ReadFile(filepath.Join(rd, ".mooring", "Dockerfile."+svc+".dockerignore"))
		if err != nil {
			t.Fatalf("%s: %v", svc, err)
		}
		if !bytes.Equal(b, root) {
			t.Errorf("%s's ignore file differs from the root one:\n%s\nroot:\n%s", svc, b, root)
		}
		if fi, err := os.Lstat(filepath.Join(rd, ".mooring", "Dockerfile."+svc+".dockerignore")); err != nil || fi.Mode() != 0o644 {
			t.Errorf("%s's ignore file mode: %v %v", svc, fi.Mode(), err)
		}
	}
	if _, err := os.Lstat(filepath.Join(rd, ".mooring", "Dockerfile.web.dockerignore")); !os.IsNotExist(err) {
		t.Errorf("an image service got an ignore file: %v", err)
	}
}

// Every .mooring/Dockerfile.* the deploy did not write is removed (a service that no longer builds, a
// removed service), without following a link; Mooring's other files under .mooring are left alone.
func TestDeployRemovesDockerfilesItDidNotWrite(t *testing.T) {
	outside := outsideState(t)
	var stale = []string{"Dockerfile.web", "Dockerfile.web.dockerignore", "Dockerfile.gone", "Dockerfile.gone.dockerignore", "Dockerfile.x.y"}
	_, rd, err, out := deployFixture(t, map[string]string{
		"mooring.yaml": twoBuildsDef, "go.mod": "module x\n\ngo 1.23\n", "main.go": "package main\nfunc main(){}\n",
	}, func(rd string) {
		for _, n := range stale {
			writeFile(t, filepath.Join(rd, ".mooring", n), "!**\n", 0o644)
		}
		writeFile(t, filepath.Join(rd, ".mooring", "state", "digests"), "web abc\n", 0o600)
		writeFile(t, filepath.Join(rd, ".mooring", "Dockerfiles-notes"), "kept\n", 0o644)
		symlink(t, filepath.Join(outside, "mooring.db"), filepath.Join(rd, ".mooring", "Dockerfile.linked.dockerignore"))
	})
	if err == nil || !strings.Contains(err.Error(), "build failed") {
		t.Fatalf("expected the build to fail (write disabled) after generation, got %v", err)
	}
	for _, n := range stale {
		if _, err := os.Lstat(filepath.Join(rd, ".mooring", n)); !os.IsNotExist(err) {
			t.Errorf("%s was not removed: %v", n, err)
		}
	}
	for _, n := range []string{"Dockerfile.api", "Dockerfile.api.dockerignore", "Dockerfile.worker", "Dockerfile.worker.dockerignore", "state/digests", "Dockerfiles-notes"} {
		if _, err := os.Lstat(filepath.Join(rd, ".mooring", filepath.FromSlash(n))); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	// The link is not followed (its target is untouched) and is reported, not removed.
	if fi, err := os.Lstat(filepath.Join(rd, ".mooring", "Dockerfile.linked.dockerignore")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(outside, "mooring.db")); err != nil || string(b) != "database\n" {
		t.Errorf("the link's target changed: %q %v", b, err)
	}
	if !strings.Contains(out, "warning: .mooring/Dockerfile.linked.dockerignore in the app directory is a symbolic link") {
		t.Errorf("the link was not reported:\n%s", out)
	}
}

// A deploy whose app has no build service removes every generated Dockerfile and ignore file.
func TestDeployWithoutBuildsRemovesEveryDockerfile(t *testing.T) {
	def := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n"
	e, rd, _, _ := deployFixture(t, map[string]string{"mooring.yaml": def}, func(rd string) {
		writeFile(t, filepath.Join(rd, ".mooring", "Dockerfile.api"), "FROM scratch\n", 0o644)
		writeFile(t, filepath.Join(rd, ".mooring", "Dockerfile.api.dockerignore"), "!**\n", 0o644)
	})
	_ = e
	names, err := safefs.ReadDirNames(rd, ".mooring")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for _, n := range names {
		if strings.HasPrefix(n, "Dockerfile.") {
			t.Errorf("%s was left", n)
		}
	}
}

// A repository .dockerignore over the cap fails the deploy before anything is built, with a plain message.
func TestAbuseDeployRefusesADockerignoreOverTheCap(t *testing.T) {
	_, _, err, _ := deployFixture(t, map[string]string{
		"mooring.yaml": twoBuildsDef, "go.mod": "module x\n\ngo 1.23\n", "main.go": "package main\nfunc main(){}\n",
		".dockerignore": strings.Repeat("#", runDirReadCap) + "\n",
	}, nil)
	if err == nil || strings.Contains(err.Error(), "build failed") || !strings.Contains(err.Error(), "read the repository's .dockerignore (Mooring reads a regular file of at most 1 MiB)") {
		t.Fatalf("want the deploy refused for the .dockerignore size before the build, got %v", err)
	}
}
