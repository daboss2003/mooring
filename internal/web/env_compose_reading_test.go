package web

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/monitor"
)

// composeDoubling is a .env of n+1 values, the first 64 bytes and each later one naming the one before it
// twice, in a shape Mooring's own reader (ParseEnvFile, resolveEnv) doesn't read the way docker compose does:
// it sees no line at all (colon), no reference (a nested default it doesn't expand, a multi-line value it
// reads as two broken lines, an escape that makes a '$').
func composeDoubling(shape string, n int) string {
	var b strings.Builder
	for i := 0; i <= n; i++ {
		p := fmt.Sprintf("A%d", i-1)
		switch {
		case i == 0 && shape == "colon":
			b.WriteString("A0: " + strings.Repeat("x", 64) + "\n")
		case i == 0:
			b.WriteString("A0=" + strings.Repeat("x", 64) + "\n")
		case shape == "colon":
			fmt.Fprintf(&b, "A%d: ${%s}${%s}\n", i, p, p)
		case shape == "nested default":
			fmt.Fprintf(&b, "A%d=${UNSET:-$%s$%s}\n", i, p, p)
		case shape == "multi-line double quotes":
			fmt.Fprintf(&b, "A%d=\"${%s}\n${%s}\"\n", i, p, p)
		case shape == "escaped dollars":
			fmt.Fprintf(&b, "A%d=\"\\0044{%s}\\0044{%s}\"\n", i, p, p)
		}
	}
	return b.String()
}

var composeDoublingShapes = []string{"colon", "nested default", "multi-line double quotes", "escaped dollars"}

// The reproduced bombs: a few hundred bytes Mooring's own reader finds harmless (418 bytes of the colon form
// took docker compose to 1.14 GB). The copy of .env is refused as docker compose would read it, naming the
// key and never a value, before any compose call; a stop still runs (by project name).
func TestAbuse_DotEnvCopyIsBoundedAsComposeReadsIt(t *testing.T) {
	for _, shape := range composeDoublingShapes {
		t.Run(shape, func(t *testing.T) {
			dotenv := composeDoubling(shape, 22)
			if _, err := resolveEnv(compose.ParseEnvFile([]byte(dotenv)), nil); err != nil {
				t.Fatalf("the test's premise: Mooring's own reader refuses it already: %v", err)
			}
			calls := rawDocker(t)
			e, wd := lcEnv(t, false)
			e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
			writeFile(t, filepath.Join(wd, ".env"), dotenv, 0o644)
			var code int
			var out string
			within(t, func() { code, out = lcDoStatus(e, "", "restart") })
			if got := calls(); len(got) != 0 {
				t.Fatalf("a compose call ran: %q\n%s", got, out)
			}
			if code != http.StatusConflict || !strings.Contains(out, "restart blocked: the .env value A") ||
				!strings.Contains(out, "can be larger than 1 MiB as docker compose reads the file and fills in its variables") {
				t.Fatalf("status %d:\n%s", code, out)
			}
			if strings.Contains(out, "xxxxxxxx") {
				t.Errorf("a value reached the output:\n%s", out)
			}
			within(t, func() { code, out = lcDoStatus(e, "", "stop") })
			if got := calls(); code != http.StatusOK || len(got) != 1 || got[0] != "compose -p shop --env-file "+os.DevNull+" stop" {
				t.Fatalf("stop: status %d calls %q\n%s", code, got, out)
			}
		})
	}
}

// The compose file names .env's values too: each reference inserts the whole value, and the validator counted
// them with the values as Mooring reads them (a colon line is no value to it; `${U:-${X}}` is not X to it).
// The copy is refused when the compose file can come to more than the validator's 16 MiB with compose's
// values; fewer references pass.
func TestAbuse_DotEnvCopyBoundsTheComposeFilesReferences(t *testing.T) {
	big := strings.Repeat("v", runDirReadCap-16)
	cases := map[string]struct{ dotenv, ref string }{
		"colon line":     {"X: " + big + "\n", "${X}"},
		"nested default": {"X=" + big + "\n", "${U:-${X}}"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for _, n := range []int{12, 20} {
				calls := rawDocker(t)
				e, wd := lcEnv(t, false)
				e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
				var b strings.Builder
				b.WriteString("services:\n  api:\n    image: nginx:1.27\n    environment:\n")
				for i := 0; i < n; i++ {
					fmt.Fprintf(&b, "      - Y%d=%s\n", i, c.ref)
				}
				if err := e.srv.writeComposeFile("shop", []byte(b.String())); err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(wd, ".env"), c.dotenv, 0o644)
				app, _ := e.srv.composeApp("shop", nil)
				_, cleanup, err := e.srv.renderEnvFile(app, e.srv.composeEnv(app))
				cleanup()
				switch {
				case n == 12 && err != nil:
					t.Fatalf("%d references to a 1 MiB value refused: %v", n, err)
				case n == 20 && (err == nil || !strings.Contains(err.Error(), "the app's compose file can come to more than 16 MiB once docker compose fills in the .env values it refers to")):
					t.Fatalf("%d references to a 1 MiB value: %v", n, err)
				}
			}
		})
	}
}

// A stop runs by project name with the empty env file, whatever the app's compose file and .env: compose
// then reads neither (with the compose file it would fill in its variables and refuse the stop for a
// required one, `${X:?…}`, that only .env sets). The output says nothing about the env: a stop doesn't read it.
func TestStopNeverReadsTheEnvOrTheComposeFile(t *testing.T) {
	calls := rawDocker(t)
	e, wd := lcEnv(t, false)
	e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
	if err := e.srv.writeComposeFile("shop", []byte("services:\n  api:\n    image: nginx:1.27\n    command: [\"sh\", \"-c\", \"echo ${X:?set X in .env}\"]\n")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(wd, ".env"), "X=1\nnot a line compose can read\n", 0o644)
	for _, svc := range []string{"", "api"} {
		code, out := lcDoStatus(e, svc, "stop")
		want := "compose -p shop --env-file " + os.DevNull + " stop" + serviceSuffix(svc)
		if c := calls(); code != http.StatusOK || len(c) == 0 || c[len(c)-1] != want || !strings.Contains(out, "[done]") {
			t.Fatalf("stop %q: status %d calls %q, want the last %q\n%s", svc, code, c, want, out)
		}
		if strings.Contains(out, ".env") || strings.Contains(out, "env file") || strings.Contains(out, "no compose file") {
			t.Errorf("stop %q: the output speaks of the env or a missing file:\n%s", svc, out)
		}
	}
	// No compose file: still by project name, and the output says so.
	if err := os.Remove(lcComposeFile(wd)); err != nil {
		t.Fatal(err)
	}
	code, out := lcDoStatus(e, "", "stop")
	if c := calls(); code != http.StatusOK || c[len(c)-1] != "compose -p shop --env-file "+os.DevNull+" stop" || !strings.Contains(out, "this app has no compose file: stopping its containers by project name") {
		t.Fatalf("no compose file: status %d calls %q\n%s", code, c, out)
	}
}

// Why a stop goes by project name: with the compose file and the empty env file, docker compose refuses a stop
// for a required variable; by project name it reads no compose file. Real docker compose, a project with no
// containers: nothing is started or stopped.
func TestComposeRefusesAStopForARequiredVariableWithTheFile(t *testing.T) {
	requireDockerCompose(t)
	dir := t.TempDir()
	cf := filepath.Join(dir, "c.yml")
	writeFile(t, cf, "services:\n  api:\n    image: nginx:1.27\n    command: [\"sh\", \"-c\", \"echo ${X:?set X in .env}\"]\n", 0o600)
	run := func(argv ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", argv...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("compose", "-p", "mooring-stopprobe", "--project-directory", dir, "-f", cf, "--env-file", emptyEnvFile, "stop"); err == nil || !strings.Contains(out, "required variable X is missing a value") {
		t.Fatalf("the test's premise: with the file compose refuses the stop (%v):\n%s", err, out)
	}
	if out, err := run("compose", "-p", "mooring-stopprobe", "--env-file", emptyEnvFile, "stop", "--", "api"); err != nil {
		t.Fatalf("by project name: %v\n%s", err, out)
	}
}

// With no .env to copy (and no stored variables) compose is still handed an env file, the empty one, so it
// never reads a .env that appears in the run dir after Mooring looked (or one a container plants there).
func TestNoDotEnvPassesTheEmptyEnvFile(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.DataDir = t.TempDir()
	for name, app := range map[string]*monitor.App{
		"no .env":    {Project: "shop", WorkingDir: t.TempDir()},
		"no run dir": {Project: "shop"},
	} {
		path, cleanup, err := e.srv.renderEnvFile(app, e.srv.composeEnv(app))
		cleanup()
		if err != nil || path != emptyEnvFile {
			t.Errorf("%s: env file %q %v, want %s", name, path, err, emptyEnvFile)
		}
	}
	if _, err := os.Lstat(os.DevNull); err != nil {
		t.Fatal(err)
	}
}

// SweepEnvFiles removes the env files a previous run left, and nothing else: not a file named otherwise, not a
// link named like one (nor what it points to), not a directory, and nothing when envfiles is itself a link.
func TestSweepEnvFilesRemovesOnlyLeftOverEnvFiles(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.DataDir = t.TempDir()
	// Files writeEnvFile wrote (as a crash leaves them).
	var left []string
	for _, p := range []string{"shop", "my-app_2"} {
		path, _, err := e.srv.writeEnvFile(p, []byte("SECRET=v\n"))
		if err != nil {
			t.Fatal(err)
		}
		left = append(left, path)
	}
	dir := e.srv.envFilesDir()
	outside := filepath.Join(t.TempDir(), "target")
	writeFile(t, outside, "keep", 0o600)
	keep := map[string]string{
		"notes.txt":       "file",
		"shop-12.env.bak": "file",
		"shop.env":        "file",
		"link-123.env":    "link",
		"dir-456.env":     "dir",
	}
	for name, kind := range keep {
		p := filepath.Join(dir, name)
		switch kind {
		case "file":
			writeFile(t, p, "x", 0o600)
		case "link":
			symlink(t, outside, p)
		case "dir":
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	e.srv.SweepEnvFiles()
	for _, p := range left {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s is still there (%v)", p, err)
		}
	}
	for name := range keep {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was removed: %v", name, err)
		}
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Errorf("the link's target: %q %v", b, err)
	}

	// envfiles itself a link: nothing under its target is touched.
	e2 := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e2.srv.cfg.DataDir = t.TempDir()
	elsewhere := t.TempDir()
	victim := filepath.Join(elsewhere, "shop-1.env")
	writeFile(t, victim, "x", 0o600)
	symlink(t, elsewhere, e2.srv.envFilesDir())
	e2.srv.SweepEnvFiles()
	if _, err := os.Lstat(victim); err != nil {
		t.Errorf("a file behind a linked envfiles was removed: %v", err)
	}
	// No envfiles directory: nothing to do.
	e3 := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e3.srv.cfg.DataDir = t.TempDir()
	e3.srv.SweepEnvFiles()
}
