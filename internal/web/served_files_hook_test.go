package web

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/git"
)

// servedRun is servedLines with the server handed to prep first: the warning lines, the run dir and
// the deploy step's error.
func servedRun(t *testing.T, build definition.Build, files map[string]string, prep func(e *testEnv)) ([]string, string, error) {
	t.Helper()
	repo, sha := repoWith(t, files)
	return servedRunIn(t, build, repo, sha, prep)
}

// indexedRepo is repoWith made through git's index alone (no work tree): a commit of thousands of files in well
// under a second.
func indexedRepo(t *testing.T, files map[string]string) (*git.Repo, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := filepath.Join(t.TempDir(), "x.git")
	repo, err := git.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(t.TempDir(), "index")
	gitc := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"--git-dir=" + dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_INDEX_FILE="+index,
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	blobs := map[string]string{}
	var info strings.Builder
	for name, content := range files {
		b, ok := blobs[content]
		if !ok {
			b = gitc(content, "hash-object", "-w", "--stdin")
			blobs[content] = b
		}
		fmt.Fprintf(&info, "100644 %s\t%s\x00", b, name)
	}
	gitc(info.String(), "update-index", "-z", "--add", "--index-info")
	return repo, gitc("", "commit-tree", gitc("", "write-tree"), "-m", "init")
}

// servedRunIn is servedRun on a commit already made.
func servedRunIn(t *testing.T, build definition.Build, repo *git.Repo, sha string, prep func(e *testEnv)) ([]string, string, error) {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	if prep != nil {
		prep(e)
	}
	def := &definition.Definition{Metadata: definition.Metadata{Slug: "shop"}, Spec: definition.Spec{Compose: definition.Compose{
		Source: definition.SourceGenerated, Services: map[string]definition.Service{"site": {Build: &build}},
	}}}
	rd := t.TempDir()
	if err := os.Chmod(rd, 0o700); err != nil {
		t.Fatal(err)
	}
	var out []string
	_, err := e.srv.writeGeneratedDockerfiles(context.Background(), repo, sha, rd, def, func(l string) {
		if strings.HasPrefix(l, "warning: ") {
			out = append(out, l)
		}
	})
	return out, rd, err
}

// The builder is the one detected from build.dir's own files: language auto serves the folder as-is when the
// folder holds an index.html and nothing a stack builder detects, whatever the repository root holds.
func TestServedFilesWarningFollowsTheDetectedBuilder(t *testing.T) {
	if got := servedLines(t, definition.Build{}, map[string]string{"index.html": "<p>", ".env": "A=1"}); len(got) != 1 || got[0] != servedWarning("site", ".env") {
		t.Errorf("detected static: %q", got)
	}
	files := map[string]string{"package.json": "{}", "src/index.js": "", "public/index.html": "<p>", "public/.env": "A=1", "app/package.json": "{}", "app/index.html": "<p>", "app/.env": "A=1"}
	if got := servedLines(t, definition.Build{Dir: "public"}, files); len(got) != 1 || got[0] != servedWarning("site", "public/.env") {
		t.Errorf("a static build.dir in a node repository: %q", got)
	}
	if got := servedLines(t, definition.Build{Dir: "app"}, files); len(got) != 0 {
		t.Errorf("a node build.dir: %q", got)
	}
}

// servedOutOfTime is the warning of a check that ran out of time with no file to name.
const servedOutOfTime = `warning: service "site" (static, no build step) serves repository files as they are, and Mooring's check of which ` +
	`of them should not be public is incomplete (it ran out of time). Remove secrets from the repository, or set build.dir to the folder to publish.`

// The scan has its own time bound, the listing of the files included. When it cuts the check off, the warning says
// the check is not complete and lists the files found by then: none when the listing did not finish, else every
// file named like a secret, the .dockerignore not applied yet. The deploy step goes on.
func TestServedFilesWarningTimeBound(t *testing.T) {
	defer func(w time.Duration) { servedFilesWait = w }(servedFilesWait)
	servedFilesWait = time.Nanosecond
	files := map[string]string{"index.html": "<p>", ".env": "A=1", ".dockerignore": ".env\n"}
	got, rd, err := servedRun(t, definition.Build{Language: "static"}, files, nil)
	if err != nil || len(got) != 1 || got[0] != servedOutOfTime {
		t.Errorf("the listing ran out of time: %q %v\nwant %q", got, err, servedOutOfTime)
	}
	if _, err := os.Stat(filepath.Join(rd, ".mooring", "Dockerfile.site")); err != nil {
		t.Error(err)
	}

	// Listed in time, then out of time in the check.
	servedFilesWait = time.Minute
	defer func() { servedFilesChecked = nil }()
	servedFilesChecked = func(ctx context.Context) context.Context {
		ctx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		t.Cleanup(cancel)
		return ctx
	}
	got, _, err = servedRun(t, definition.Build{Language: "static"}, files, nil)
	want := `warning: service "site" (static, no build step) may serve these repository files as they are: .env. ` +
		`Mooring's check is incomplete (it ran out of time), so there may be others. ` +
		`Remove them and any other secrets from the repository, or set build.dir to the folder to publish.`
	if err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("got %q %v\nwant %q", got, err, want)
	}
	// Only key-named files, none read in time: no file to name, the warning still says the check did not finish.
	got, _, err = servedRun(t, definition.Build{Language: "static"}, map[string]string{"index.html": "<p>", "id_rsa": "x"}, nil)
	if err != nil || len(got) != 1 || got[0] != servedOutOfTime {
		t.Errorf("key files only: %q %v\nwant %q", got, err, servedOutOfTime)
	}
	// Past an ignore-file limit too: both are said.
	got, _, err = servedRun(t, definition.Build{Language: "static"}, map[string]string{"index.html": "<p>", ".env": "A=1", "id_rsa": "x", ".dockerignore": "\\pL\n"}, nil)
	want = `warning: service "site" (static, no build step) may serve these repository files as they are: .env. ` +
		`Mooring could not check them against the .dockerignore: a pattern uses a Unicode class (\p or \P). ` +
		`Mooring's check is incomplete (it ran out of time), so there may be others. ` +
		`Remove them and any other secrets from the repository, or set build.dir to the folder to publish.`
	if err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("past a limit: %q %v\nwant %q", got, err, want)
	}
}

// When the deploy itself ends (cancelled, or past its own deadline: not the scan's bound), the scan says
// nothing: the deploy fails anyway.
func TestServedFilesWarningDeployCancelled(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	files := map[string]string{"index.html": "<p>", ".env": "A=1", "id_rsa": "x"}
	repo, sha := repoWith(t, files)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancel2 := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel2()
	var got []string
	for _, ctx := range []context.Context{cancelled, expired} {
		e.srv.warnServedRepoFiles(ctx, repo, sha, "shop", "site", "", nil, func(l string) { got = append(got, l) })
		if len(got) != 0 {
			t.Errorf("a deploy that ended (%v): %q", ctx.Err(), got)
		}
	}
	e.srv.warnServedRepoFiles(context.Background(), repo, sha, "shop", "site", "", nil, func(l string) { got = append(got, l) })
	if len(got) != 1 || got[0] != servedWarning("site", ".env") {
		t.Errorf("the same scan, not cancelled: %q", got)
	}
}

// A panic in the scan is logged and never fails the deploy step.
func TestServedFilesWarningPanicKeepsTheDeploy(t *testing.T) {
	var logs bytes.Buffer
	got, rd, err := servedRun(t, definition.Build{Language: "static"}, map[string]string{"index.html": "<p>", ".env": "A=1", ".dockerignore": "[\n"}, func(e *testEnv) {
		e.srv.log = slog.New(panicOnMsg{Handler: slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}), msg: "served files warning skipped"})
	})
	if err != nil || len(got) != 0 {
		t.Fatalf("a panic in the scan: %q %v", got, err)
	}
	if !strings.Contains(logs.String(), "deploy panic recovered") || !strings.Contains(logs.String(), `where="served files warning"`) {
		t.Errorf("the panic must be logged:\n%s", logs.String())
	}
	if _, err := os.Stat(filepath.Join(rd, ".mooring", "Dockerfile.site")); err != nil {
		t.Error(err)
	}
}

// A 1 MiB .dockerignore of `*` lines (in a pushed commit or a fork's PR) cost ~900 MB in the deploy step and got
// Mooring killed under its unit's 1G limit; now reading it stops at 1000 patterns, and the warning names every
// file it would have listed, saying the .dockerignore could not be checked.
func TestServedFilesWarningHugeDockerignore(t *testing.T) {
	files := map[string]string{"index.html": "<p>", ".env": "A=1", "db.sql": "x", ".dockerignore": strings.Repeat("*\n", (1<<20)/2-8)}
	var m0, m1 runtime.MemStats
	var got []string
	var err error
	_, _, _ = servedRun(t, definition.Build{Language: "static"}, map[string]string{"index.html": "<p>"}, nil) // warm up
	got, _, err = servedRun(t, definition.Build{Language: "static"}, files, func(*testEnv) {
		runtime.GC()
		runtime.ReadMemStats(&m0)
	})
	runtime.ReadMemStats(&m1)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d MiB allocated", (m1.TotalAlloc-m0.TotalAlloc)>>20)
	if n := m1.TotalAlloc - m0.TotalAlloc; n > 64<<20 {
		t.Errorf("allocated %d MiB", n>>20)
	}
	want := `warning: service "site" (static, no build step) may serve these repository files as they are: .env, db.sql. ` +
		`Mooring could not check them against the .dockerignore: it has more than 1000 patterns. ` +
		`Remove them from the repository, make the .dockerignore smaller, or set build.dir to the folder to publish.`
	if len(got) != 1 || got[0] != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// A stored definition with white space, $, \ or a quote in build.dir or build.output, or a build.dir that starts
// with "--" (accepted before the rule), fails its next deploy at the Dockerfile, before any build:
// `COPY public . /usr/share/nginx/html`, `COPY ${NOPE:-.} /usr/share/nginx/html` or `COPY '.' /usr/share/nginx/html`
// would serve the whole repository, `COPY --from=build /app/dist /app /usr/share/nginx/html` the whole build stage.
func TestServedFilesBuildDirWithSpaceFailsTheDeploy(t *testing.T) {
	for _, tc := range []struct {
		build definition.Build
		want  string
	}{
		{definition.Build{Language: "static", Dir: "public ."}, `service "site": build.dir "public ." contains white space`},
		{definition.Build{Language: "static", BuildCmd: "npm run build", Output: "dist /app"}, `service "site": build.output "dist /app" contains white space`},
		{definition.Build{Language: "static", Dir: "--chown=0:0"}, `service "site": build.dir "--chown=0:0" starts with "--"`},
		{definition.Build{Language: "static", Dir: "'.'"}, `service "site": build.dir "'.'" contains a quote`},
		{definition.Build{Language: "static", Dir: "${NOPE:-.}"}, `service "site": build.dir "${NOPE:-.}" contains $`},
		{definition.Build{Language: "static", BuildCmd: "npm run build", Output: `\.`}, `service "site": build.output "\\." contains \`},
	} {
		got, rd, err := servedRun(t, tc.build, map[string]string{"index.html": "<p>", "package.json": "{}", "public/index.html": "<p>", ".env": "A=1"}, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v", tc.build, err)
			continue
		}
		if len(got) != 0 {
			t.Errorf("%+v: warnings: %q", tc.build, got)
		}
		if _, err := os.Stat(filepath.Join(rd, ".mooring", "Dockerfile.site")); err == nil {
			t.Errorf("%+v: a Dockerfile was written", tc.build)
		}
	}
}

// A build.dir that starts with a single "-" is a folder to Docker: the deploy writes its Dockerfile.
func TestServedFilesBuildDirWithOneDash(t *testing.T) {
	got, rd, err := servedRun(t, definition.Build{Language: "static", Dir: "-site"}, map[string]string{"-site/index.html": "<p>", "-site/.env": "A=1"}, nil)
	if err != nil || len(got) != 1 || got[0] != servedWarning("site", "-site/.env") {
		t.Fatalf("%q %v", got, err)
	}
	b, err := os.ReadFile(filepath.Join(rd, ".mooring", "Dockerfile.site"))
	if err != nil || !strings.Contains(string(b), "COPY -site /usr/share/nginx/html\n") {
		t.Errorf("%v\n%s", err, b)
	}
}

// git lists at most 5000 files (git.Repo.LsFilesIn): with more, the check can't tell it saw them all, and the
// warning says it is incomplete. Here the .env is past the cut. Exactly 5000 files is a whole list.
func TestServedFilesWarningListCap(t *testing.T) {
	files := map[string]string{"index.html": "<p>", "zz/.env": "A=1"}
	for i := 0; i < git.LsFilesCap; i++ {
		files[fmt.Sprintf("a/f%04d.txt", i)] = ""
	}
	repo, sha := indexedRepo(t, files)
	got, _, err := servedRunIn(t, definition.Build{Language: "static"}, repo, sha, nil)
	want := `warning: service "site" (static, no build step) serves repository files as they are, and Mooring's check of which ` +
		`of them should not be public is incomplete (it looks at the first 5000 of the repository's files only). ` +
		`Remove secrets from the repository, or set build.dir to the folder to publish.`
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("%q %v\nwant %q", got, err, want)
	}
	for _, n := range []int{git.LsFilesCap, git.LsFilesCap + 1} {
		files := map[string]string{".env": "A=1"}
		for i := 1; i < n; i++ {
			files[fmt.Sprintf("a/f%04d.txt", i)] = ""
		}
		repo, sha := indexedRepo(t, files)
		got, _, err := servedRunIn(t, definition.Build{Language: "static"}, repo, sha, nil)
		want := servedWarning("site", ".env")
		if n > git.LsFilesCap {
			want = `warning: service "site" (static, no build step) may serve these repository files as they are: .env. ` +
				`Mooring's check is incomplete (it looks at the first 5000 of the repository's files only), so there may be others. ` +
				`Remove them and any other secrets from the repository, or set build.dir to the folder to publish.`
		}
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("%d files: %q %v\nwant %q", n, got, err, want)
		}
	}
}

// With build.dir the check lists the files in that folder only: a small folder in a repository of more than 5000
// files is checked whole. A build.dir with a COPY wildcard is listed from the folder above the wildcard.
func TestServedFilesWarningFolderInABigRepository(t *testing.T) {
	files := map[string]string{
		"public/index.html": "<p>", "public/.env": "A=1", "public/sub/.env.local": "B=2",
		"public2/.env": "A=1", "public.sql": "x", "zz/.env": "A=1",
	}
	for i := 0; i <= git.LsFilesCap; i++ {
		files[fmt.Sprintf("a/f%05d.txt", i)] = ""
	}
	repo, sha := indexedRepo(t, files)
	for _, dir := range []string{"public", "./public/", "x/../public", "public/*"} {
		got, _, err := servedRunIn(t, definition.Build{Language: "static", Dir: dir}, repo, sha, nil)
		if want := servedWarning("site", "public/.env, public/sub/.env.local"); err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("build.dir %q: %q %v\nwant %q", dir, got, err, want)
		}
	}
	// A wildcard in the first segment: the whole repository is listed, cut at 5000 before the files under public.
	got, _, err := servedRunIn(t, definition.Build{Language: "static", Dir: "p*"}, repo, sha, nil)
	want := `warning: service "site" (static, no build step) serves repository files as they are, and Mooring's check of which ` +
		`of them should not be public is incomplete (it looks at the first 5000 of the repository's files only). ` +
		`Remove secrets from the repository, or set build.dir to the folder to publish.`
	if err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("build.dir p*: %q %v\nwant %q", got, err, want)
	}
}

// A folder of more than 5000 files: the warning says the check is incomplete, naming the folder, and that reason
// comes first.
func TestServedFilesWarningBigFolder(t *testing.T) {
	files := map[string]string{"index.html": "<p>", "public/index.html": "<p>", "public/.env": "A=1"}
	for i := 0; i < 21; i++ {
		files[fmt.Sprintf("public/a/k%02d.pem", i)] = servedCertPEM
	}
	for i := 0; i <= git.LsFilesCap; i++ {
		files[fmt.Sprintf("public/f%05d.txt", i)] = ""
	}
	repo, sha := indexedRepo(t, files)
	got, _, err := servedRunIn(t, definition.Build{Language: "static", Dir: "public"}, repo, sha, nil)
	want := `warning: service "site" (static, no build step) may serve these repository files as they are: public/.env. ` +
		`Mooring's check is incomplete (it looks at the first 5000 of the files in "public" only; ` +
		`it reads at most 20 of the 21 files that may hold a private key), so there may be others. ` +
		`Remove them and any other secrets from the repository, or set build.dir to the folder to publish.`
	if err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("%q %v\nwant %q", got, err, want)
	}
}

// build.dir may name a file: COPY serves that one file, and the check looks at it alone.
func TestServedFilesWarningBuildDirNamesAFile(t *testing.T) {
	files := map[string]string{"index.html": "<p>", "dumps/all.sql": "x", "dumps/other.sql": "x", ".env": "A=1"}
	got, _, err := servedRun(t, definition.Build{Language: "static", Dir: "dumps/all.sql"}, files, nil)
	if err != nil || len(got) != 1 || got[0] != servedWarning("site", "dumps/all.sql") {
		t.Errorf("%q %v", got, err)
	}
	// A folder the commit doesn't have: nothing is served from the repository, no warning.
	if got, _, err := servedRun(t, definition.Build{Language: "static", Dir: "nope"}, files, nil); err != nil || len(got) != 0 {
		t.Errorf("a missing folder: %q %v", got, err)
	}
}

// At most 20 files that may hold a private key are read: with more, the warning says the check is incomplete.
func TestServedFilesWarningKeyCap(t *testing.T) {
	files := map[string]string{"index.html": "<p>", "zz.pem": "-----BEGIN " + "PRIVATE KEY-----\nx\n"}
	for i := 0; i < 20; i++ {
		files[fmt.Sprintf("k%02d.pem", i)] = "-----BEGIN " + "CERTIFICATE-----\nx\n"
	}
	got, _, err := servedRun(t, definition.Build{Language: "static"}, files, nil)
	want := `warning: service "site" (static, no build step) serves repository files as they are, and Mooring's check of which ` +
		`of them should not be public is incomplete (it reads at most 20 of the 21 files that may hold a private key). ` +
		`Remove secrets from the repository, or set build.dir to the folder to publish.`
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("%q %v\nwant %q", got, err, want)
	}
	delete(files, "k00.pem")
	if got, _, err := servedRun(t, definition.Build{Language: "static"}, files, nil); err != nil || len(got) != 1 || got[0] != servedWarning("site", "zz.pem") {
		t.Errorf("20 key files: %q %v", got, err)
	}
}

// git's 8 MiB output limit cuts a list of long names before 5000 of them: the reason gives how many the check looked
// at, not 5000.
func TestServedFilesWarningOutputCapCount(t *testing.T) {
	files := map[string]string{"site/.env": "A=1"}
	long := strings.Repeat("x", 2000)
	for i := 0; i < 4300; i++ {
		files[fmt.Sprintf("site/%s%04d", long, i)] = ""
	}
	repo, sha := indexedRepo(t, files)
	names, cut, err := repo.LsFilesIn(context.Background(), sha, "site")
	if err != nil || !cut || len(names) >= git.LsFilesCap {
		t.Fatalf("listing: %d names, cut %v, %v", len(names), cut, err)
	}
	got, _, err := servedRunIn(t, definition.Build{Language: "static", Dir: "site"}, repo, sha, nil)
	want := fmt.Sprintf(`Mooring's check is incomplete (it looks at the first %d of the files in "site" only)`, len(names))
	if err != nil || len(got) != 1 || !strings.Contains(got[0], want) || !strings.Contains(got[0], "site/.env") {
		t.Fatalf("%q %v\nwant it to contain %q", got, err, want)
	}
}

// The check lists the folder above the first segment with a COPY wildcard (*, ? or [): a partial-segment wildcard
// below a folder, "?" and "[...]" find the files Docker serves (checked on BuildKit).
func TestServedFilesWarningWildcardForms(t *testing.T) {
	files := map[string]string{
		"public/index.html": "<p>", "public/xa/.env": "A=1", "public/ya/.env": "A=1",
		"pxblic/.env": "A=1", "zz/.env": "A=1",
	}
	repo, sha := indexedRepo(t, files)
	for dir, want := range map[string]string{
		"public/x*":   "public/xa/.env",
		"p?blic":      "public/xa/.env, public/ya/.env, pxblic/.env",
		"p[u]blic":    "public/xa/.env, public/ya/.env",
		"public/[x]a": "public/xa/.env",
		"public/?a":   "public/xa/.env, public/ya/.env",
	} {
		got, _, err := servedRunIn(t, definition.Build{Language: "static", Dir: dir}, repo, sha, nil)
		if w := servedWarning("site", want); err != nil || len(got) != 1 || got[0] != w {
			t.Errorf("build.dir %q: %q %v\nwant %q", dir, got, err, w)
		}
	}
}

// build.dir names a file and the check's bound ends while Mooring looks the file up: the warning says the check ran
// out of time, as for every other step of the check.
func TestServedFilesWarningFileLookupTimeBound(t *testing.T) {
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available")
	}
	repo, sha := repoWith(t, map[string]string{"index.html": "<p>", "dumps/all.sql": "x", ".env": "A=1"})
	// A git that is slow only for the non-recursive ls-tree FileExists runs.
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \" $* \" in *' ls-tree '*) case \" $* \" in *' -r '*) ;; *) sleep 2;; esac;; esac\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	defer func(w time.Duration) { servedFilesWait = w }(servedFilesWait)
	servedFilesWait = 700 * time.Millisecond
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	var got []string
	e.srv.warnServedRepoFiles(context.Background(), repo, sha, "shop", "site", "dumps/all.sql", nil, func(l string) { got = append(got, l) })
	if len(got) != 1 || !strings.Contains(got[0], "incomplete (it ran out of time)") {
		t.Fatalf("got %q, want the out-of-time warning", got)
	}
}
