package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/secret"
)

// dotEnvOfSize is a .env defining A=1 padded with a comment to exactly n bytes.
func dotEnvOfSize(n int) string {
	head := "A=1\n#"
	return head + strings.Repeat("x", n-len(head)-1) + "\n"
}

// unsafeDotEnvs plants each kind of .env Mooring refuses to read (or to let compose read) in a new run dir.
var unsafeDotEnvs = map[string]func(t *testing.T, wd string){
	"link": func(t *testing.T, wd string) {
		outside := t.TempDir()
		writeFile(t, filepath.Join(outside, "elsewhere"), "A=from-the-link-target\n", 0o644)
		symlink(t, filepath.Join(outside, "elsewhere"), filepath.Join(wd, ".env"))
	},
	"directory": func(t *testing.T, wd string) {
		if err := os.MkdirAll(filepath.Join(wd, ".env"), 0o755); err != nil {
			t.Fatal(err)
		}
	},
	"fifo": func(t *testing.T, wd string) {
		if err := syscall.Mkfifo(filepath.Join(wd, ".env"), 0o666); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
	},
	"over the cap": func(t *testing.T, wd string) {
		writeFile(t, filepath.Join(wd, ".env"), dotEnvOfSize(runDirReadCap+1), 0o644)
	},
}

// within runs f, failing the test if it takes more than 10s (a FIFO open that blocks).
func within(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("blocked (a FIFO opened for reading?)")
	}
}

// composeEnv (self-heal, scaling, cron, lifecycle, the Environment page, the start-up compose migration)
// reads the run dir's .env with a 1 MiB cap, never through a link and never a special file. Anything
// else: none of its values are used, and a warning says why. The store's values still are.
func TestAbuseComposeEnvRefusesAnUnsafeDotEnv(t *testing.T) {
	for name, plant := range unsafeDotEnvs {
		t.Run(name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			var logs bytes.Buffer
			e.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
			if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "S", Value: secret.New("stored")}}, "op"); err != nil {
				t.Fatal(err)
			}
			wd := t.TempDir()
			plant(t, wd)
			var env compose.Env
			within(t, func() { env = e.srv.composeEnv(&monitor.App{Project: "shop", WorkingDir: wd}) })
			if _, ok := env["A"]; ok {
				t.Errorf("a value of the refused .env was used: A=%q", env["A"])
			}
			if env["S"] != "stored" {
				t.Errorf("the store's values must still be used: %v", env)
			}
			if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "app=shop") || !strings.Contains(logs.String(), ".env in the app directory") {
				t.Errorf("no warning naming the app and the file:\n%s", logs.String())
			}
		})
	}
}

func TestComposeEnvReadsADotEnvUpToTheCap(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	var logs bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	wd := t.TempDir()
	writeFile(t, filepath.Join(wd, ".env"), dotEnvOfSize(runDirReadCap), 0o644)
	if env := e.srv.composeEnv(&monitor.App{Project: "shop", WorkingDir: wd}); env["A"] != "1" {
		t.Errorf("a .env of exactly 1 MiB must be read: A=%q", env["A"])
	}
	// No .env, or no run dir at all: nothing to read, nothing to warn about.
	e.srv.composeEnv(&monitor.App{Project: "shop", WorkingDir: t.TempDir()})
	e.srv.composeEnv(&monitor.App{Project: "shop", WorkingDir: filepath.Join(wd, "missing")})
	if logs.Len() != 0 {
		t.Errorf("unexpected log output:\n%s", logs.String())
	}
}

// With an empty store renderEnvFile hands compose a copy of .env, read once by Mooring (docker compose
// itself would follow a link, read any size, and block on a FIFO while it holds the one docker slot). A
// .env that is a link, not a regular file, or over 1 MiB is not copied: the compose call is refused with
// a plain message.
func TestAbuseRenderEnvFileRefusesADotEnvComposeWouldRead(t *testing.T) {
	want := map[string]string{
		"link":         ".env in the app directory is a symbolic link. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Remove the link, or add the app's variables on the Environment page.",
		"directory":    ".env in the app directory is not a regular file. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Remove it (a service that mounts .env must mount a file), or add the app's variables on the Environment page.",
		"fifo":         ".env in the app directory is not a regular file. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Remove it (a service that mounts .env must mount a file), or add the app's variables on the Environment page.",
		"over the cap": ".env in the app directory is larger than 1 MiB. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Make it smaller (if a service writes to it, mount it read-only), or add the app's variables on the Environment page.",
	}
	for name, plant := range unsafeDotEnvs {
		t.Run(name, func(t *testing.T) {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			e.srv.cfg.DataDir = t.TempDir()
			wd := t.TempDir()
			plant(t, wd)
			app := &monitor.App{Project: "shop", WorkingDir: wd}
			var (
				path    string
				cleanup func()
				err     error
			)
			within(t, func() { path, cleanup, err = e.srv.renderEnvFile(app, compose.Env{}) })
			cleanup()
			if path != "" || err == nil || !errors.Is(err, errDotEnvUnsafe) {
				t.Fatalf("want the refusal, got %q %v", path, err)
			}
			if err.Error() != want[name] {
				t.Errorf("message:\n got %s\nwant %s", err, want[name])
			}
			// No env store at all: the same copy, the same refusal.
			store := e.srv.envStore
			e.srv.envStore = nil
			within(t, func() { path, cleanup, err = e.srv.renderEnvFile(app, compose.Env{}) })
			cleanup()
			e.srv.envStore = store
			if path != "" || !errors.Is(err, errDotEnvUnsafe) {
				t.Errorf("no env store: want the refusal, got %q %v", path, err)
			}

			// With entries in the store Mooring passes its own env file and compose never opens .env.
			if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "S", Value: secret.New("v")}}, "op"); err != nil {
				t.Fatal(err)
			}
			within(t, func() { path, cleanup, err = e.srv.renderEnvFile(app, compose.Env{"S": "v"}) })
			defer cleanup()
			if err != nil || path == "" {
				t.Errorf("with stored variables: want an env file, got %q %v", path, err)
			}
		})
	}
}

func TestRenderEnvFileCopiesASafeDotEnv(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.cfg.DataDir = t.TempDir()
	exact := t.TempDir()
	writeFile(t, filepath.Join(exact, ".env"), dotEnvOfSize(runDirReadCap), 0o644)
	path, cleanup, err := e.srv.renderEnvFile(&monitor.App{Project: "shop", WorkingDir: exact}, compose.Env{})
	if b, rerr := os.ReadFile(path); err != nil || rerr != nil || string(b) != dotEnvOfSize(runDirReadCap) {
		t.Errorf("exactly 1 MiB: want a copy of it, got %q %v %v", path, err, rerr)
	}
	cleanup()
	for name, wd := range map[string]string{"no .env": t.TempDir(), "no run dir": filepath.Join(t.TempDir(), "x")} {
		path, cleanup, err := e.srv.renderEnvFile(&monitor.App{Project: "shop", WorkingDir: wd}, compose.Env{})
		cleanup()
		if path != emptyEnvFile || err != nil {
			t.Errorf("%s: want the empty env file and no error, got %q %v", name, path, err)
		}
	}
}

// rawDocker is lcDocker keeping each invocation's argv whole (the --env-file flag included).
func rawDocker(t *testing.T) func() []string {
	t.Helper()
	dir := t.TempDir()
	logf := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> '" + logf + "'\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() []string {
		b, _ := os.ReadFile(logf)
		if s := strings.TrimSpace(string(b)); s != "" {
			return strings.Split(s, "\n")
		}
		return nil
	}
}

// The compose argv for an app with an empty env store and no .env has the empty env file (so compose reads
// no .env of its own, not even one that appears after Mooring looked); with a .env it has the copy, and with
// stored entries the merged env file. With an unsafe .env and an empty store the call never reaches docker.
func TestEmptyStoreComposeCallEnvFile(t *testing.T) {
	restart := func(t *testing.T, setup func(e *testEnv, wd string)) ([]string, string, *testEnv, string) {
		calls := rawDocker(t)
		e, wd := lcEnv(t, false)
		e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
		if setup != nil {
			setup(e, wd)
		}
		out := lcDo(e, "", "restart", "")
		return calls(), out, e, wd
	}
	t.Run("empty store, no .env", func(t *testing.T) {
		got, out, _, wd := restart(t, nil)
		if want := strings.Replace(lcCompose(wd, "restart"), " restart", " --env-file "+emptyEnvFile+" restart", 1); len(got) != 1 || got[0] != want {
			t.Fatalf("docker calls = %q\nwant [%q]\n%s", got, want, out)
		}
	})
	t.Run("empty store", func(t *testing.T) {
		got, out, e, wd := restart(t, func(e *testEnv, wd string) {
			writeFile(t, filepath.Join(wd, ".env"), "PORT=8080 # http\n", 0o644)
		})
		prefix := "compose -p shop --project-directory " + wd + " -f " + lcComposeFile(wd) + " --env-file " + filepath.Join(e.srv.cfg.DataDir, "envfiles", "shop-")
		if len(got) != 1 || !strings.HasPrefix(got[0], prefix) || !strings.HasSuffix(got[0], ".env restart") {
			t.Fatalf("docker calls = %q, want one restart with the copy of .env\n%s", got, out)
		}
	})
	t.Run("stored entries", func(t *testing.T) {
		got, out, _, wd := restart(t, func(e *testEnv, wd string) {
			if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "K", Value: secret.New("v")}}, "op"); err != nil {
				t.Fatal(err)
			}
		})
		prefix := "compose -p shop --project-directory " + wd + " -f " + lcComposeFile(wd) + " --env-file "
		if len(got) != 1 || !strings.HasPrefix(got[0], prefix) || !strings.HasSuffix(got[0], " restart") {
			t.Fatalf("docker calls = %q, want one restart with an env file\n%s", got, out)
		}
	})
	t.Run("unsafe .env", func(t *testing.T) {
		got, out, _, _ := restart(t, func(e *testEnv, wd string) {
			writeFile(t, filepath.Join(wd, ".env"), dotEnvOfSize(runDirReadCap+1), 0o644)
		})
		if len(got) != 0 {
			t.Fatalf("a compose call ran with an oversized .env: %q", got)
		}
		if !strings.Contains(out, "restart blocked: .env in the app directory is larger than 1 MiB.") {
			t.Errorf("output: %q (want the reason, with a %d)", out, http.StatusConflict)
		}
	})
}
