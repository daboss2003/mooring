package web

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// leakyIgnore is a repository .dockerignore that re-includes Mooring's secret files: read as the root
// .dockerignore by a builder (with an earlier version's `.mooring` line, or none), .mooring/secrets goes
// into the build context.
const leakyIgnore = ".mooring\n!.mooring/secrets\n"

// A deploy whose checkout fails halfway leaves the run dir's root .dockerignore as Mooring last wrote it,
// never as the repository's own file: a build outside a deploy (a redeploy, a scheduled task building a
// missing image) reads it, and the classic builder reads only that file.
func TestFailedCheckoutLeavesNoRawRepoDockerignore(t *testing.T) {
	first := map[string]string{"mooring.yaml": twoBuildsDef, "go.mod": "module x\n\ngo 1.23\n", "main.go": "package main\nfunc main(){}\n",
		".dockerignore": "node_modules\n"}
	e, rd, _, err := deployFixture(t, first, nil)
	if err == nil || !strings.Contains(err.Error(), "build failed") {
		t.Fatalf("first deploy: expected the build to fail (write disabled) after generation, got %v", err)
	}
	before, rerr := os.ReadFile(filepath.Join(rd, ".dockerignore"))
	if rerr != nil || !bytes.Equal(before, withMooringIgnoreLines([]byte("node_modules\n"))) {
		t.Fatalf("after the first deploy: %q %v", before, rerr)
	}

	// The next commit has a leaky .dockerignore, and a tracked file whose directory a container swapped
	// for a link: the checkout stops there, after .dockerignore (which sorts first) was reached.
	next := map[string]string{"mooring.yaml": twoBuildsDef, "go.mod": "module x\n\ngo 1.23\n", "main.go": "package main\nfunc main(){}\n",
		".dockerignore": leakyIgnore, "zz/f.txt": "x\n"}
	sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("shop")+".next", next)
	// Point the app's store at the new commit (a second clone, as a fetch would leave it).
	if err := os.RemoveAll(e.srv.gitObjectDir("shop")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(e.srv.gitObjectDir("shop")+".next", e.srv.gitObjectDir("shop")); err != nil {
		t.Fatal(err)
	}
	symlink(t, t.TempDir(), filepath.Join(rd, "zz"))
	cfg := configureRepo(t, e, "shop", sha)
	_, err = e.srv.deployRepoApp(context.Background(), cfg, sha, "manual", "operator", false, false, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "checkout:") {
		t.Fatalf("want the checkout to fail, got %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(rd, ".dockerignore"))
	if bytes.Equal(got, []byte(leakyIgnore)) || !bytes.Equal(got, before) {
		t.Errorf("the run dir's root .dockerignore after a failed checkout:\n%q\nwant Mooring's from the last deploy:\n%q", got, before)
	}
}

// A run dir an earlier version deployed into: the repository's own root file with that version's line
// (left out because a line already said .mooring), and no file next to the Dockerfiles. refreshBuildIgnores
// writes every ignore file a build can read from the deployed commit, before anything is built there.
func TestRefreshBuildIgnoresRewritesAnEarlierVersionsRunDir(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	// The deployed commit's own .dockerignore is not what the earlier version left in the run dir: the
	// repository changed it, or a checkout that failed halfway wrote another commit's.
	sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("shop"), map[string]string{"mooring.yaml": twoBuildsDef, ".dockerignore": "node_modules\n"})
	rd := e.srv.appRunDir("shop")
	writeFile(t, filepath.Join(rd, ".dockerignore"), leakyIgnore, 0o644)
	writeFile(t, filepath.Join(rd, ".mooring", "Dockerfile.api"), "FROM scratch\n", 0o644)
	writeFile(t, filepath.Join(rd, ".mooring", "Dockerfile.worker"), "FROM scratch\n", 0o644)
	writeFile(t, filepath.Join(rd, ".mooring", "Dockerfile.worker.dockerignore"), "!**\n", 0o644)
	writeFile(t, filepath.Join(rd, ".mooring", "Dockerfiles-notes"), "kept\n", 0o644)
	if err := e.srv.refreshBuildIgnores(context.Background(), "shop", sha); err != nil {
		t.Fatal(err)
	}
	want := withMooringIgnoreLines([]byte("node_modules\n"))
	for _, rel := range []string{".dockerignore", ".mooring/Dockerfile.api.dockerignore", ".mooring/Dockerfile.worker.dockerignore"} {
		b, err := os.ReadFile(filepath.Join(rd, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(b, want) {
			t.Errorf("%s = %q %v\nwant %q", rel, b, err, want)
		}
	}
	for _, n := range []string{"Dockerfile.api.dockerignore.dockerignore", "Dockerfiles-notes.dockerignore"} {
		if _, err := os.Lstat(filepath.Join(rd, ".mooring", n)); !os.IsNotExist(err) {
			t.Errorf("%s was written: %v", n, err)
		}
	}

	// No generated Dockerfile: nothing is built there, nothing is written.
	rd2 := e.srv.appRunDir("other")
	writeFile(t, filepath.Join(rd2, ".dockerignore"), "x\n", 0o644)
	if err := e.srv.refreshBuildIgnores(context.Background(), "other", sha); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(rd2, ".dockerignore")); string(b) != "x\n" {
		t.Errorf("a run dir without Dockerfiles was rewritten: %q", b)
	}
	// No run dir at all.
	if err := e.srv.refreshBuildIgnores(context.Background(), "none", sha); err != nil {
		t.Fatal(err)
	}
}

// At start-up, a git app deployed by an earlier version gets its build ignore files rewritten from the
// deployed commit (MigrateComposeFiles): the run dir no longer holds the repository's raw root .dockerignore,
// and each generated Dockerfile has its own file, before a build outside a deploy can read them. An app with
// no deployed commit is left alone; one whose files can't be rewritten gets an ERROR line.
func TestStartupRewritesAnEarlierVersionsBuildIgnores(t *testing.T) {
	ctx := context.Background()
	e, _ := lcEnv(t, false)
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	def := func(slug string) string { return strings.Replace(twoBuildsDef, "slug: app", "slug: "+slug, 1) }
	earlierRunDir := func(slug string) string {
		rd := e.srv.appRunDir(slug)
		writeFile(t, filepath.Join(rd, ".dockerignore"), leakyIgnore, 0o644)
		writeFile(t, filepath.Join(rd, ".mooring", "Dockerfile.api"), "FROM scratch\n", 0o644)
		return rd
	}

	sha := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("shop"), map[string]string{"mooring.yaml": def("shop"), ".dockerignore": "node_modules\n"})
	configureRepo(t, e, "shop", sha)
	e.srv.gitStore.SetDeployed(ctx, "shop", sha)
	rd := earlierRunDir("shop")

	// Connected, never deployed: nothing of a deploy to rewrite from.
	staged := gitObjStoreFixtureFiles(t, e.srv.gitObjectDir("staged"), map[string]string{"mooring.yaml": def("staged"), ".dockerignore": "node_modules\n"})
	configureRepo(t, e, "staged", staged)
	stagedRD := earlierRunDir("staged")

	// Deployed, but its git store is gone: the files can't be rewritten.
	configureRepo(t, e, "gone", sha)
	e.srv.gitStore.SetDeployed(ctx, "gone", sha)
	goneRD := earlierRunDir("gone")

	e.srv.MigrateComposeFiles(ctx)

	want := withMooringIgnoreLines([]byte("node_modules\n"))
	for _, rel := range []string{".dockerignore", ".mooring/Dockerfile.api.dockerignore"} {
		b, err := os.ReadFile(filepath.Join(rd, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(b, want) {
			t.Errorf("%s = %q %v\nwant %q\n%s", rel, b, err, want, logs.String())
		}
	}
	for _, dir := range []string{stagedRD, goneRD} {
		if b, _ := os.ReadFile(filepath.Join(dir, ".dockerignore")); string(b) != leakyIgnore {
			t.Errorf("%s: root .dockerignore = %q, want it left as it was", dir, b)
		}
	}
	out := logs.String()
	if !strings.Contains(out, `level=ERROR msg="build ignore files not rewritten from the deployed commit" app=gone`) {
		t.Errorf("want an ERROR line for the app whose files can't be rewritten; log:\n%s", out)
	}
	if strings.Contains(out, `msg="build ignore files not rewritten from the deployed commit" app=shop`) ||
		strings.Contains(out, `msg="build ignore files not rewritten from the deployed commit" app=staged`) {
		t.Errorf("only the app that couldn't be rewritten is logged; log:\n%s", out)
	}
}
