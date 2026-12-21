package web

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/secret"
)

// trickyDotEnv holds what Mooring's own .env reader and docker compose's read differently: inline
// comments, quotes, escapes, a multi-line value, a reference, `export`, CRLF.
const trickyDotEnv = "# a comment\n" +
	"PORT=8080 # http\n" +
	"SQ='single # not a comment'\n" +
	"DQ=\"double\\nline\"\n" +
	"ESC=a$$b\n" +
	"REF=${PORT}/x\n" +
	"export EXP=1\n" +
	"SPACED = padded \n" +
	"MULTI=\"one\ntwo\"\n" +
	"CR=crlf\r\n" +
	"EMPTY=\n"

// envCopyDocker puts a fake docker on PATH that logs each argv as one line and, for an --env-file, the
// file's bytes as it was handed over, into a file next to the log (one per call). It returns the
// argvs and the copies.
func envCopyDocker(t *testing.T) func() ([]string, [][]byte) {
	t.Helper()
	dir := t.TempDir()
	logf := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> '" + logf + "'\n" +
		"n=$(wc -l < '" + logf + "' | tr -d ' ')\nprev=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = --env-file ]; then cp \"$a\" '" + dir + "'/copy.$n; fi\n  prev=$a\ndone\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() ([]string, [][]byte) {
		b, _ := os.ReadFile(logf)
		s := strings.TrimSpace(string(b))
		if s == "" {
			return nil, nil
		}
		lines := strings.Split(s, "\n")
		copies := make([][]byte, len(lines))
		for i := range lines {
			copies[i], _ = os.ReadFile(filepath.Join(dir, "copy."+strconv.Itoa(i+1)))
		}
		return lines, copies
	}
}

var envFileArg = regexp.MustCompile(` --env-file (\S+) `)

// With an empty env store Mooring reads .env once and hands docker compose that copy, byte for byte, as
// its --env-file: compose never opens the run dir's .env, so a container that grows it after the read
// changes nothing. The copy is a 0600 file under data_dir/envfiles, removed after the call.
func TestEmptyStoreComposeGetsACopyOfDotEnv(t *testing.T) {
	calls := envCopyDocker(t)
	e, wd := lcEnv(t, false)
	e.srv.snapFn = lcSnapshots(func() []string { c, _ := calls(); return c }, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
	writeFile(t, filepath.Join(wd, ".env"), trickyDotEnv, 0o644)
	out := lcDo(e, "", "restart", "")
	argv, copies := calls()
	if len(argv) != 1 {
		t.Fatalf("docker calls = %q\n%s", argv, out)
	}
	m := envFileArg.FindStringSubmatch(argv[0] + " ")
	if m == nil {
		t.Fatalf("no --env-file in %q", argv[0])
	}
	if dir := filepath.Dir(m[1]); dir != filepath.Join(e.srv.cfg.DataDir, "envfiles") {
		t.Errorf("the copy is at %s", m[1])
	}
	if want := "compose -p shop --project-directory " + wd + " -f " + lcComposeFile(wd) + " --env-file " + m[1] + " restart"; argv[0] != want {
		t.Errorf("argv:\n got %s\nwant %s", argv[0], want)
	}
	if !bytes.Equal(copies[0], []byte(trickyDotEnv)) {
		t.Errorf("the copy differs from .env:\n%q\n%q", copies[0], trickyDotEnv)
	}
	if _, err := os.Lstat(m[1]); !os.IsNotExist(err) {
		t.Errorf("the copy was not removed after the call: %v", err)
	}
}

// The copy is what was read: .env growing (or being swapped) afterwards doesn't reach it.
func TestDotEnvCopyIsTheBytesRead(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.DataDir = t.TempDir()
	wd := t.TempDir()
	writeFile(t, filepath.Join(wd, ".env"), trickyDotEnv, 0o644)
	app := &monitor.App{Project: "shop", WorkingDir: wd}
	path, cleanup, err := e.srv.renderEnvFile(app, e.srv.composeEnv(app))
	defer cleanup()
	if err != nil || path == "" {
		t.Fatalf("want a copy, got %q %v", path, err)
	}
	f, err := os.OpenFile(filepath.Join(wd, ".env"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Repeat("GROWN=1\n", 1<<17)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != trickyDotEnv {
		t.Fatalf("the copy changed with .env: %d bytes, %v", len(b), err)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != 0o600 || !strings.HasPrefix(path, filepath.Join(e.srv.cfg.DataDir, "envfiles")+string(filepath.Separator)) {
		t.Errorf("copy %s: %v %v", path, fi.Mode(), err)
	}
	cleanup()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("cleanup left the copy: %v", err)
	}
}

// docker compose resolves the copy exactly as it resolves the original .env read from the project
// directory: every value (comments, quotes, escapes, a multi-line value, a reference) comes out the same,
// and so does the rest of the rendered project. Compose's own settings in the file (a profile, a project
// name, another compose file) have the same (no) effect either way under the process environment Mooring
// gives compose. Skipped without docker compose; runs only `config`, which starts nothing.
func TestComposeResolvesTheCopyAsTheOriginal(t *testing.T) {
	requireDockerCompose(t)
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.DataDir = t.TempDir()
	dotenv := trickyDotEnv + "COMPOSE_PROFILES=mooring-scheduled\nCOMPOSE_PROJECT_NAME=other\nCOMPOSE_FILE=elsewhere.yml\n"
	proj := t.TempDir()
	writeFile(t, filepath.Join(proj, ".env"), dotenv, 0o644)
	keys := []string{"PORT", "SQ", "DQ", "ESC", "REF", "EXP", "SPACED", "MULTI", "CR", "EMPTY"}
	var b strings.Builder
	b.WriteString("services:\n  probe:\n    image: alpine:3\n    environment:\n")
	for _, k := range keys {
		b.WriteString("      " + k + ": ${" + k + "}\n")
	}
	b.WriteString("  sched:\n    image: alpine:3\n    profiles: [mooring-scheduled]\n")
	cf := filepath.Join(t.TempDir(), "docker-compose.yml")
	writeFile(t, cf, b.String(), 0o600)

	app := &monitor.App{Project: "shop", WorkingDir: proj}
	copyPath, cleanup, err := e.srv.renderEnvFile(app, e.srv.composeEnv(app))
	defer cleanup()
	if err != nil || copyPath == "" {
		t.Fatalf("want a copy, got %q %v", copyPath, err)
	}
	config := func(envFile string) map[string]any {
		t.Helper()
		args := []string{"compose", "-p", "mooring-envprobe", "--project-directory", proj, "-f", cf}
		if envFile != "" {
			args = append(args, "--env-file", envFile)
		}
		cmd := exec.Command("docker", append(args, "config", "--format", "json")...)
		// The process environment dockerexec gives compose (minimalEnv), so its pins apply as in production.
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "BUILDX_NO_DEFAULT_ATTESTATIONS=1",
			"COMPOSE_PROFILES=", "COMPOSE_COMPATIBILITY=false", "COMPOSE_IGNORE_ORPHANS=false", "DOCKER_DEFAULT_PLATFORM="}
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("docker compose config: %v\n%s", err, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	orig, copied := config(""), config(copyPath)
	ob, _ := json.Marshal(orig)
	cb, _ := json.Marshal(copied)
	if !bytes.Equal(ob, cb) {
		t.Fatalf("compose read the copy differently:\noriginal %s\ncopy     %s", ob, cb)
	}
	env := orig["services"].(map[string]any)["probe"].(map[string]any)["environment"].(map[string]any)
	// What compose's dotenv rules give (not Mooring's own reader): the comment is cut, the quotes go,
	// \n is a newline in double quotes, the multi-line value spans two lines.
	for k, want := range map[string]string{"PORT": "8080", "SQ": "single # not a comment", "DQ": "double\nline", "MULTI": "one\ntwo", "REF": "8080/x", "EXP": "1"} {
		if got, _ := env[k].(string); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if _, ok := orig["services"].(map[string]any)["sched"]; ok {
		t.Error("COMPOSE_PROFILES from .env enabled the scheduled profile")
	}
	if orig["name"] != "mooring-envprobe" {
		t.Errorf("project name %v", orig["name"])
	}
}

// With entries in the store nothing changes: Mooring writes the merged env itself (values encoded so
// compose reads them literally) and the run dir's .env is not copied.
func TestStoreEntriesStillRenderTheMergedEnv(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.DataDir = t.TempDir()
	if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "K", Value: secret.New("v")}}, "op"); err != nil {
		t.Fatal(err)
	}
	wd := t.TempDir()
	writeFile(t, filepath.Join(wd, ".env"), "A=1 # c\n", 0o644)
	app := &monitor.App{Project: "shop", WorkingDir: wd}
	path, cleanup, err := e.srv.renderEnvFile(app, e.srv.composeEnv(app))
	defer cleanup()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "A='1 # c'\nK='v'\n" {
		t.Errorf("env file = %q", b)
	}
}
