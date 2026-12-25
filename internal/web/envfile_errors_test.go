package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/secret"
)

// lcDoStatus is lcDo returning the status code too.
func lcDoStatus(e *testEnv, service, action string) (int, string) {
	path := "/apps/shop/" + action
	if service != "" {
		path = "/apps/shop/services/" + service + "/" + action
	}
	w := httptest.NewRecorder()
	e.srv.runLifecycle(w, httptest.NewRequest(http.MethodPost, path, nil), "shop", service, action)
	return w.Code, w.Body.String()
}

// A stop is never refused. An app with an empty env store and a .env Mooring won't let docker compose read
// (a link, not a regular file, over 1 MiB) is stopped by project name with the empty env file, as every stop
// is, so compose reads neither the compose file nor any .env; a stop doesn't read .env either, so a FIFO
// there can't block it. The app's and a service's stop alike.
func TestStopWithAnUnsafeDotEnvRunsByProjectName(t *testing.T) {
	for name, plant := range unsafeDotEnvs {
		t.Run(name, func(t *testing.T) {
			calls := rawDocker(t)
			e, wd := lcEnv(t, false)
			e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
			plant(t, wd)
			for _, svc := range []string{"", "api"} {
				var code int
				var out string
				within(t, func() { code, out = lcDoStatus(e, svc, "stop") })
				want := "compose -p shop --env-file /dev/null stop" + serviceSuffix(svc)
				if c := calls(); len(c) == 0 || c[len(c)-1] != want || code != http.StatusOK || !strings.Contains(out, "[done]") {
					t.Fatalf("stop %q: status %d calls=%q, want the last one %q\n%s", svc, code, c, want, out)
				}
				if strings.Contains(out, ".env") {
					t.Fatalf("stop %q: a stop doesn't read .env, its output can't speak of it:\n%s", svc, out)
				}
			}
		})
	}
}

// Every other action is refused with the reason itself, not a bare "could not render env file". The reason
// names a file or a key, never a value: neither a stored value nor a .env value reaches the output.
func TestLifecycleShowsWhyTheEnvFileCantBeWritten(t *testing.T) {
	t.Run("unsafe .env", func(t *testing.T) {
		calls := rawDocker(t)
		e, wd := lcEnv(t, false)
		e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
		outside := t.TempDir()
		writeFile(t, filepath.Join(outside, "elsewhere"), "A=from-the-link-target\n", 0o644)
		symlink(t, filepath.Join(outside, "elsewhere"), filepath.Join(wd, ".env"))
		for _, action := range []string{"start", "restart", "redeploy"} {
			code, out := lcDoStatus(e, "", action)
			want := action + " blocked: .env in the app directory is a symbolic link. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Remove the link, or add the app's variables on the Environment page."
			if code != http.StatusConflict || !strings.Contains(out, want) || len(calls()) != 0 {
				t.Fatalf("%s: status %d calls=%q\n got %s\nwant %s", action, code, calls(), out, want)
			}
			if strings.Contains(out, "from-the-link-target") {
				t.Fatalf("%s: a value reached the output: %s", action, out)
			}
		}
	})
	t.Run("a value the env file can't carry", func(t *testing.T) {
		calls := rawDocker(t)
		e, wd := lcEnv(t, false)
		e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
		if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "K", Value: secret.New("stored-secret-value"), Secret: true}}, "op"); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(wd, ".env"), "FROM_DOTENV=dotenv-secret\x00tail\n", 0o644)
		code, out := lcDoStatus(e, "", "restart")
		want := "restart blocked: could not write the env file: env FROM_DOTENV: the value contains a NUL byte, which an env file can't carry"
		if code != http.StatusInternalServerError || !strings.Contains(out, want) || len(calls()) != 0 {
			t.Fatalf("status %d calls=%q\n got %s\nwant %s", code, calls(), out, want)
		}
		// The stop still runs, by project name.
		code, stopOut := lcDoStatus(e, "", "stop")
		if c := calls(); code != http.StatusOK || len(c) != 1 || c[0] != "compose -p shop --env-file /dev/null stop" ||
			strings.Contains(stopOut, "FROM_DOTENV") {
			t.Fatalf("stop: status %d calls=%q\n%s", code, c, stopOut)
		}
		for _, v := range []string{"stored-secret-value", "dotenv-secret", "tail"} {
			if strings.Contains(out+stopOut, v) {
				t.Fatalf("the value %q reached the output:\n%s\n%s", v, out, stopOut)
			}
		}
	})
}

// A scheduled task whose env file can't be written is recorded as a run that was not run, with the reason.
func TestScheduledTaskRecordsWhyTheEnvFileCantBeWritten(t *testing.T) {
	calls := lcDocker(t, "")
	e := cronEnv(t)
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "elsewhere"), "A=1\n", 0o644)
	symlink(t, filepath.Join(outside, "elsewhere"), filepath.Join(e.srv.appRunDir("shop"), ".env"))
	e.srv.runScheduledTask(context.Background(), "shop", nightly, time.Now().Unix())
	runs, err := cronRuns(e, "nightly")
	want := "service report: not run: .env in the app directory is a symbolic link. Mooring passes .env to docker compose only as a regular file"
	if err != nil || len(calls()) != 0 || len(runs) != 1 || runs[0].OK || !strings.HasPrefix(runs[0].Detail, want) {
		t.Fatalf("calls %q runs %+v (%v), want one refused run starting %q", calls(), runs, err, want)
	}
}

// The legacy provisioned-app deploy streams the reason too.
func TestProvisionDeployShowsWhyTheEnvFileCantBeWritten(t *testing.T) {
	calls := lcDocker(t, "")
	e, wd := lcEnv(t, false)
	if err := e.srv.provStore.Save(context.Background(), provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(wd, ".env"), 0o755); err != nil {
		t.Fatal(err)
	}
	sess, csrf := e.authed(t)
	resp := e.req(t, "POST", "/apps/shop/provision-deploy", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}})
	body := readBody(resp)
	want := "deploy blocked: .env in the app directory is not a regular file. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Remove it (a service that mounts .env must mount a file), or add the app's variables on the Environment page."
	if !strings.Contains(body, want) || strings.Contains(body, "[done]") {
		t.Fatalf("body:\n%s\nwant %q", body, want)
	}
	for _, c := range calls() {
		if strings.Contains(c, " up ") {
			t.Fatalf("nothing may be brought up: %q", calls())
		}
	}
}

// A teardown (app delete, PR preview teardown, the reaper, the legacy provisioned-app delete) needs no
// variables: `down` gets the empty env file, so compose never opens the run dir's .env (which a container can
// turn into a link, a FIFO or a huge file). With the compose file and by project name alike.
func TestTeardownPassesTheEmptyEnvFile(t *testing.T) {
	ctx := context.Background()
	calls := rawDocker(t)
	e, _ := lcEnv(t, false)
	rd, file := cpLayout(e.srv, "shop")
	if err := syscall.Mkfifo(filepath.Join(rd, ".env"), 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if gateErr, errs := e.srv.teardownApp(ctx, "shop"); gateErr != nil || len(errs) != 0 {
		t.Fatalf("teardown: %v %v", gateErr, errs)
	}
	want := "compose -p shop --project-directory " + rd + " -f " + file + " --env-file /dev/null down --volumes --remove-orphans"
	if c := calls(); len(c) != 1 || c[0] != want {
		t.Fatalf("calls = %q, want %q", c, want)
	}

	calls = rawDocker(t)
	e, _ = lcEnv(t, false)
	if err := os.Remove(appComposeFile(e.srv, "shop")); err != nil {
		t.Fatal(err)
	}
	if gateErr, _ := e.srv.teardownApp(ctx, "shop"); gateErr != nil {
		t.Fatal(gateErr)
	}
	if c := calls(); len(c) != 1 || c[0] != "compose -p shop --env-file /dev/null down --volumes --remove-orphans" {
		t.Fatalf("calls = %q, want `down` by project name with the empty env file", c)
	}

	calls = rawDocker(t)
	e, _ = lcEnv(t, false)
	rd, file = cpLayout(e.srv, "shop")
	if err := e.srv.provStore.Save(ctx, provstore.App{Slug: "shop", Source: "generated", ComposePath: "docker-compose.yml",
		SpecJSON: `{"slug":"shop","services":[{"name":"web","image":"nginx:1.27"}]}`}); err != nil {
		t.Fatal(err)
	}
	sess, csrf := e.authed(t)
	resp := e.req(t, "POST", "/apps/shop/provision-delete", "127.0.0.1:1", map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf}, url.Values{"csrf_token": {csrf.Value}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("provision delete: %d %s", resp.StatusCode, readBody(resp))
	}
	want = "compose -p shop --project-directory " + rd + " -f " + file + " --env-file /dev/null down --remove-orphans"
	if c := calls(); len(c) != 1 || c[0] != want {
		t.Fatalf("legacy delete calls = %q, want %q", c, want)
	}
}

// What the teardown relies on, against the real docker compose: with --env-file set to the empty env file it
// reads no .env in the project directory — a FIFO there doesn't block it and a link there isn't followed.
// Without it, compose reads the link's target. Skipped without docker compose; needs no daemon.
func TestComposeWithTheEmptyEnvFileReadsNoDotEnv(t *testing.T) {
	requireDockerCompose(t)
	dir := t.TempDir()
	proj := filepath.Join(dir, "run")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "c.yml")
	writeFile(t, file, "services:\n  web:\n    image: busybox:1.36\n    environment:\n      - X=${FOO:-unset}\n", 0o644)
	config := func(envFile bool) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		argv := []string{"compose", "-p", "mooring-envprobe", "--project-directory", proj, "-f", file}
		if envFile {
			argv = append(argv, "--env-file", emptyEnvFile)
		}
		out, err := exec.CommandContext(ctx, "docker", append(argv, "config")...).CombinedOutput()
		return string(out), err
	}
	writeFile(t, filepath.Join(dir, "target"), "FOO=from-the-link\n", 0o644)
	symlink(t, filepath.Join(dir, "target"), filepath.Join(proj, ".env"))
	if out, err := config(false); err != nil || !strings.Contains(out, "X: from-the-link") {
		t.Fatalf("test setup: without an env file compose reads the link (%v):\n%s", err, out)
	}
	if out, err := config(true); err != nil || !strings.Contains(out, "X: unset") {
		t.Fatalf("with the empty env file compose must read no .env (%v):\n%s", err, out)
	}
	if err := os.Remove(filepath.Join(proj, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(proj, ".env"), 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if out, err := config(true); err != nil || !strings.Contains(out, "X: unset") {
		t.Fatalf("a FIFO .env must not block compose with the empty env file (%v):\n%s", err, out)
	}
}
