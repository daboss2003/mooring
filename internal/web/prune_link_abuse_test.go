package web

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/dockerexec"
)

// twoCommitStore commits files, then a second commit that removes each path of drop and adds add, into a
// bare clone at objDir. The first commit is the deployed one, the second is staged. It returns both shas.
func twoCommitStore(t *testing.T, objDir string, files map[string]string, drop []string, add map[string]string) (deployed, staged string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	env := append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	run := func(dir string, args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(work string, fs map[string]string) {
		for name, body := range fs {
			p := filepath.Join(work, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	work := t.TempDir()
	run(work, "init", "-q", "-b", "main")
	write(work, files)
	run(work, "add", "-A")
	run(work, "commit", "-q", "-m", "first")
	deployed = run(work, "rev-parse", "HEAD")
	for _, rel := range drop {
		run(work, "rm", "-q", "--", rel)
	}
	write(work, add)
	run(work, "add", "-A")
	run(work, "commit", "-q", "-m", "second")
	staged = run(work, "rev-parse", "HEAD")
	if err := os.MkdirAll(filepath.Dir(objDir), 0o700); err != nil {
		t.Fatal(err)
	}
	run(work, "clone", "--bare", "-q", work, objDir)
	run(work, "--git-dir="+objDir, "update-ref", "refs/mooring/staged", staged)
	run(work, "--git-dir="+objDir, "update-ref", "refs/mooring/deployed", deployed)
	return deployed, staged
}

// Abuse: a container with the data bind replaced data/in with a link to the app's secret files, and the
// next commit deletes data/in/DB_PASS (a file it used to track there). The prune of deleted files must not
// delete through the link — the secret file stays — and the deploy says which link it refused, in plain
// words. (The checkout then refuses to extract through the same link, so nothing rewrites the secret.)
func TestAbuseDeletedFilePruneDoesNotFollowAPlantedLink(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	slug := "shop"
	_, staged := twoCommitStore(t, e.srv.gitObjectDir(slug),
		map[string]string{"mooring.yaml": repoMooringYAML, "data/in/DB_PASS": "tracked once\n"},
		[]string{"data/in/DB_PASS"}, map[string]string{"data/in/new.txt": "new\n"})
	cfg := configureRepo(t, e, slug, staged)

	rd := e.srv.appRunDir(slug)
	secretDir := filepath.Join(rd, ".mooring", "secrets", "web")
	if err := os.MkdirAll(secretDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(secretDir, "DB_PASS")
	if err := os.WriteFile(secretFile, []byte("s3cr3t"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rd, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../.mooring/secrets/web", filepath.Join(rd, "data", "in")); err != nil {
		t.Fatal(err)
	}

	var lines []string
	_, err := e.srv.deployRepoApp(context.Background(), cfg, staged, "manual", "operator", false, false, func(l string) { lines = append(lines, l) })
	out := strings.Join(lines, "\n")
	if b, rerr := os.ReadFile(secretFile); rerr != nil || string(b) != "s3cr3t" {
		t.Fatalf("the secret file was deleted or changed through the planted link: %q %v\n%s", b, rerr, out)
	}
	want := "warning: a file deleted since the last deploy was not removed: data/in in the app directory is a symbolic link"
	if !strings.Contains(out, want) || !strings.Contains(out, "Remove it, or stop the container that created it.") {
		t.Fatalf("the deploy must name the refused link:\n%s", out)
	}
	if err == nil || !strings.Contains(err.Error(), "checkout") {
		t.Fatalf("the checkout must refuse the same link, got %v\n%s", err, out)
	}
}

// A commit that drops paths Mooring keeps for itself (.mooring/…, the top-level docker-compose.yml) — a repo
// that once tracked them — never makes the deploy's prune delete Mooring's own files of those names.
func TestDeletedFilePruneSkipsMooringsOwnFiles(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.runner = dockerexec.NewRunner(dockerexec.NewSemaphore(), false, "disabled for test")
	slug := "shop"
	_, staged := twoCommitStore(t, e.srv.gitObjectDir(slug),
		map[string]string{"mooring.yaml": repoMooringYAML, ".mooring/state/digests": "repo\n", "old.txt": "x\n"},
		[]string{".mooring/state/digests", "old.txt"}, nil)
	cfg := configureRepo(t, e, slug, staged)
	rd := e.srv.appRunDir(slug)
	own := filepath.Join(rd, ".mooring", "state", "digests")
	if err := os.MkdirAll(filepath.Dir(own), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(own, []byte("web abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rd, "old.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var lines []string
	_, _ = e.srv.deployRepoApp(context.Background(), cfg, staged, "manual", "operator", false, false, func(l string) { lines = append(lines, l) })
	if b, err := os.ReadFile(own); err != nil || string(b) != "web abc\n" {
		t.Fatalf("Mooring's own file was pruned: %q %v\n%s", b, err, strings.Join(lines, "\n"))
	}
	if _, err := os.Stat(filepath.Join(rd, "old.txt")); !os.IsNotExist(err) {
		t.Fatalf("the dropped repo file must be pruned: %v\n%s", err, strings.Join(lines, "\n"))
	}
}
