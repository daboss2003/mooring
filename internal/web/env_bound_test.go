package web

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/secret"
)

// doublingDotEnv is the audit's .env: X0 is 64 bytes and each later line doubles the one before it, so
// line n is 64 * 2^n bytes once filled in: 24 lines would be 1 GiB from a file of about 400 bytes.
func doublingDotEnv(lines int) string {
	var b strings.Builder
	b.WriteString("X0=" + strings.Repeat("a", 64) + "\n")
	for i := 1; i < lines; i++ {
		fmt.Fprintf(&b, "X%d=${X%d}${X%d}\n", i, i-1, i-1)
	}
	return b.String()
}

// allocatedBy is what fn allocates, in bytes.
func allocatedBy(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

const doublingRefusal = "the .env value X15 is larger than 1 MiB once its variables are filled in; Mooring refuses a value that large. Make it smaller, or make it refer to fewer or smaller variables."

// The resolved length of every .env value is worked out before the value is built, and a value over
// 1 MiB, or values over 4 MiB together, refuse the whole env with a message naming the key, never the
// value. The audit's file (a 379-byte .env gave one 64 MiB value and 220 MiB allocated) costs a few MiB.
func TestAbuseMergeEnvRefusesAnExpansionBomb(t *testing.T) {
	bomb := doublingDotEnv(24)
	if len(bomb) > 512 {
		t.Fatalf("the bomb is %d bytes", len(bomb))
	}
	var env compose.Env
	n := allocatedBy(func() { within(t, func() { env = mergeEnv(compose.ParseEnvFile([]byte(bomb)), nil) }) })
	if n > 16<<20 {
		t.Errorf("refusing it allocated %d MiB", n>>20)
	}
	err := envError(env)
	if err == nil || !errors.Is(err, errDotEnvUnsafe) {
		t.Fatalf("want the refusal, got %v (%d keys)", err, len(env))
	}
	if err.Error() != doublingRefusal {
		t.Errorf("message:\n got %s\nwant %s", err, doublingRefusal)
	}
	for k := range env {
		if strings.HasPrefix(k, "X") {
			t.Errorf("a value of the refused .env is in the env: %s", k)
		}
	}

	// At the limit: X14 is exactly 1 MiB, and X0..X14 are 2 MiB together.
	ok := mergeEnv(compose.ParseEnvFile([]byte(doublingDotEnv(15))), nil)
	if err := envError(ok); err != nil || len(ok["X14"]) != 1<<20 {
		t.Fatalf("a .env within the limits: %v, X14 is %d bytes", err, len(ok["X14"]))
	}
}

// Values from the env store are literal and never expanded, but a .env value that names one inserts it
// whole: a stored value is the other way to make one reference large.
func TestAbuseMergeEnvCountsStoredValues(t *testing.T) {
	store := map[string]string{"S": strings.Repeat("s", 600<<10), "BIG": strings.Repeat("b", 3<<20)}
	cases := map[string]struct{ dotenv, want string }{
		"two references to a stored value": {"A=${S}${S}\n",
			"the .env value A is larger than 1 MiB once its variables are filled in; Mooring refuses a value that large. Make it smaller, or make it refer to fewer or smaller variables."},
		"over 4 MiB together": {"A=${S}\nB=${S}\nC=${S}\nD=${S}\nE=${S}\nF=${S}\nG=${S}\n",
			"the .env values come to more than 4 MiB together once their variables are filled in (the limit is passed at G); Mooring refuses that much. Make them smaller, or make them refer to fewer or smaller variables."},
		"a key that is not a variable name": {"\"bad key\"=${S}${S}\n",
			"the .env value \"\\\"bad key\\\"\" is larger than 1 MiB once its variables are filled in; Mooring refuses a value that large. Make it smaller, or make it refer to fewer or smaller variables."},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			env := mergeEnv(compose.ParseEnvFile([]byte(c.dotenv)), store)
			err := envError(env)
			if err == nil || err.Error() != c.want {
				t.Fatalf("got %v\nwant %s", err, c.want)
			}
			if strings.Contains(err.Error(), "sss") {
				t.Error("the value is in the message")
			}
			// The store's own values stay, whatever their size: they are not resolved.
			if len(env["BIG"]) != 3<<20 || len(env["S"]) != 600<<10 {
				t.Error("the store's values were dropped")
			}
		})
	}
	// A stored value referenced once, however large, is the stored value.
	env := mergeEnv(compose.ParseEnvFile([]byte("A=${S}\n")), store)
	if err := envError(env); err != nil || env["A"] != store["S"] {
		t.Fatalf("one reference: %v", err)
	}
	// A stored value of 3 MiB, never referenced from .env, is not limited.
	if err := envError(mergeEnv(compose.Env{"X": "1"}, store)); err != nil {
		t.Fatal(err)
	}
}

// A .env line can't forge the refusal: the key that carries it is dropped from the file's values.
func TestMergeEnvIgnoresTheErrorKeyFromAFile(t *testing.T) {
	env := mergeEnv(compose.Env{envErrorKey: "forged", "A": "1"}, nil)
	if err := envError(env); err != nil {
		t.Fatalf("a .env key made the env an error: %v", err)
	}
	if env["A"] != "1" {
		t.Errorf("env = %v", env)
	}
}

// The resolution is the one mergeEnv had before its bound (references in any order, store first,
// a cycle back to an ancestor resolves as unset, one pass). oldMergeEnv is that implementation.
func TestMergeEnvResolvesAsBefore(t *testing.T) {
	store := map[string]string{"PW": "pa$$word", "S": "${A}", "E": ""}
	files := []string{
		"A=1\nB=${A}\nC=${B}${B}\n",
		"A=x${B}\nB=y${A}\nSELF=${SELF}z\n",
		"URL=pg://u:${PW}@db\nPW=file\nESC=x$$y\nD=${E:-def}\nF=${E-def}\nG=${NOPE:-${A}}\nH=$A$B\n",
		"A=${S}\nB=${C:+alt}\nC=1\nD=${C+alt}${NOPE+alt}\nE=${A:?m}\n",
		"A=${B}\nB=${C}\nC=${D}\nD=${A}\n",
		"A=$\nB=${\nC=${A\nD=$$$A\nE=${}\nF=$9x\n",
	}
	for _, f := range files {
		file := compose.ParseEnvFile([]byte(f))
		want := oldMergeEnv(file, store)
		got := mergeEnv(file, store)
		if err := envError(got); err != nil {
			t.Fatalf("%q: %v", f, err)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%q:\n got %v\nwant %v", f, got, want)
		}
	}
}

func oldMergeEnv(file compose.Env, store map[string]string) compose.Env {
	out := make(compose.Env, len(file)+len(store))
	state := map[string]int{}
	var resolve func(k string) string
	resolve = func(k string) string {
		if state[k] == 2 {
			return out[k]
		}
		state[k] = 1
		raw := file[k]
		look := compose.Env{}
		for _, ref := range oldEnvRefs(raw) {
			if v, ok := store[ref]; ok {
				look[ref] = v
			} else if _, ok := file[ref]; ok && state[ref] != 1 {
				look[ref] = resolve(ref)
			}
		}
		v := compose.Interpolate(raw, look)
		out[k] = v
		state[k] = 2
		return v
	}
	// Intentional: sorted, where the old code ranged over the map. A cycle's result depends on which of its
	// keys is resolved first, so the old order made it random; mergeEnv now sorts, and the reference
	// must too or the cycle case compares two different orders.
	keys := make([]string, 0, len(file))
	for k := range file {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, ok := store[k]; !ok {
			resolve(k)
		}
	}
	for k, v := range store {
		out[k] = v
	}
	return out
}

func oldEnvRefs(raw string) []string {
	var refs []string
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] != '$' {
			continue
		}
		switch c := raw[i+1]; {
		case c == '$':
			i++
		case c == '{':
			end := strings.IndexByte(raw[i+2:], '}')
			if end < 0 {
				continue
			}
			expr := raw[i+2 : i+2+end]
			if j := strings.IndexAny(expr, ":-?+"); j >= 0 {
				expr = expr[:j]
			}
			refs = append(refs, expr)
			i += 2 + end
		case c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
			j := i + 2
			for j < len(raw) && (raw[j] == '_' || raw[j] >= 'A' && raw[j] <= 'Z' || raw[j] >= 'a' && raw[j] <= 'z' || raw[j] >= '0' && raw[j] <= '9') {
				j++
			}
			refs = append(refs, raw[i+1:j])
			i = j - 1
		}
	}
	return refs
}

// Every path that resolves an app's env refuses the bomb, at a bounded cost, with the message.
func TestAbuseExpansionBombEveryCaller(t *testing.T) {
	bomb := doublingDotEnv(24)

	t.Run("composeEnv and renderEnvFile (lifecycle, scaling, self-healing, scheduled tasks, provision)", func(t *testing.T) {
		for _, stored := range []bool{false, true} {
			e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
			e.srv.cfg.DataDir = t.TempDir()
			if stored {
				if _, err := e.srv.envStore.Save(context.Background(), "shop", []envstore.Entry{{Key: "S", Value: secret.New("v")}}, "op"); err != nil {
					t.Fatal(err)
				}
			}
			wd := t.TempDir()
			writeFile(t, filepath.Join(wd, ".env"), bomb, 0o644)
			app := &monitor.App{Project: "shop", WorkingDir: wd}
			var (
				path    string
				cleanup func()
				err     error
			)
			n := allocatedBy(func() {
				within(t, func() { path, cleanup, err = e.srv.renderEnvFile(app, e.srv.composeEnv(app)) })
			})
			cleanup()
			if path != "" || !errors.Is(err, errDotEnvUnsafe) || err.Error() != doublingRefusal {
				t.Fatalf("store entries %v: want the refusal, got %q %v", stored, path, err)
			}
			if n > 16<<20 {
				t.Errorf("store entries %v: allocated %d MiB", stored, n>>20)
			}
			if es, _ := os.ReadDir(filepath.Join(e.srv.cfg.DataDir, "envfiles")); len(es) != 0 {
				t.Errorf("an env file was left: %v", es)
			}
		}
	})

	t.Run("a container grows .env between composeEnv and renderEnvFile", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		e.srv.cfg.DataDir = t.TempDir()
		wd := t.TempDir()
		writeFile(t, filepath.Join(wd, ".env"), "A=1\n", 0o644)
		app := &monitor.App{Project: "shop", WorkingDir: wd}
		env := e.srv.composeEnv(app)
		writeFile(t, filepath.Join(wd, ".env"), bomb, 0o644)
		path, cleanup, err := e.srv.renderEnvFile(app, env)
		cleanup()
		if path != "" || err == nil || err.Error() != doublingRefusal {
			t.Fatalf("the copy compose would read is the bomb: want the refusal, got %q %v", path, err)
		}
	})

	t.Run("deploy (the repository's .env at the commit)", func(t *testing.T) {
		def := "apiVersion: mooring/v1\nkind: App\nmetadata: {slug: app}\nspec:\n  compose:\n    source: generated\n    services:\n      web:\n        image: nginx:1.27\n"
		var err error
		var out string
		n := allocatedBy(func() {
			within(t, func() { _, _, out, err = deployFixture(t, map[string]string{"mooring.yaml": def, ".env": bomb}, nil) })
		})
		if err == nil || !strings.Contains(err.Error(), doublingRefusal) {
			t.Fatalf("want the deploy refused with the message, got %v\n%s", err, out)
		}
		if n > 64<<20 {
			t.Errorf("the deploy allocated %d MiB", n>>20)
		}
	})

	t.Run("lifecycle: restart refused, stop by project name", func(t *testing.T) {
		calls := rawDocker(t)
		e, wd := lcEnv(t, false)
		e.srv.snapFn = lcSnapshots(calls, wd, []monitor.ServiceStatus{{Service: "api", ContainerID: lcAPI1, State: "running"}})
		writeFile(t, filepath.Join(wd, ".env"), bomb, 0o644)
		var out string
		within(t, func() { out = lcDo(e, "", "restart", "") })
		if got := calls(); len(got) != 0 {
			t.Fatalf("a compose call ran: %q", got)
		}
		if !strings.Contains(out, "restart blocked: "+doublingRefusal) {
			t.Errorf("output: %q", out)
		}
		within(t, func() { out = lcDo(e, "", "stop", "") })
		if got := calls(); len(got) != 1 || got[0] != "compose -p shop --env-file "+os.DevNull+" stop" {
			t.Errorf("stop: %q\n%s", got, out)
		}
	})

	t.Run("the Environment page", func(t *testing.T) {
		e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
		wd := t.TempDir()
		writeFile(t, filepath.Join(wd, ".env"), bomb, 0o644)
		e.srv.snapFn = func() *monitor.Snapshot {
			return &monitor.Snapshot{Apps: []monitor.App{{Project: "shop", WorkingDir: wd, ConfigFiles: []string{filepath.Join(wd, "c.yml")}}}}
		}
		writeFile(t, filepath.Join(wd, "c.yml"), "services:\n  web:\n    image: nginx:1.27\n    environment: [\"X=${X20}\"]\nsecrets:\n  s:\n    file: ./s\n", 0o644)
		n := allocatedBy(func() { within(t, func() { e.srv.fileSecretsForApp("shop") }) })
		if n > 16<<20 {
			t.Errorf("the page allocated %d MiB", n>>20)
		}
	})
}

// A .env over the expansion caps fails a deploy as soon as the env is read: before the stop step stops a
// running container that conflicts with the new release, before anything is extracted into the run dir and
// before any certificate wait. The update is marked blocked.
func TestDeployRefusesAnExpansionBombBeforeItStopsOrWrites(t *testing.T) {
	web := &fakeCtr{ID: webID, Name: "shop-web-1", Project: "shop", Service: "web", State: "running"}
	m := newMountDeploy(t, web)
	web.Mounts = []fakeMount{m.bind("data", true)} // the new release's data/sub is under it: a deploy would stop web
	yaml := mountReleaseYAML("          - {source: data/sub, target: /sub}\n")
	m.sha = gitObjStoreFixtureFiles(t, m.e.srv.gitObjectDir("shop"), map[string]string{"mooring.yaml": yaml, ".env": doublingDotEnv(24)})
	m.cfg = configureRepo(t, m.e, "shop", m.sha)
	_, err := m.e.srv.deployRepoApp(context.Background(), m.cfg, m.sha, "manual", "operator", false, true, func(l string) {
		m.mu.Lock()
		m.lines = append(m.lines, l)
		m.mu.Unlock()
	})
	if err == nil || err.Error() != doublingRefusal {
		t.Fatalf("want the deploy refused with %q, got %v\n%s", doublingRefusal, err, m.output())
	}
	if got := m.docker.calls(); len(got) != 0 {
		t.Fatalf("no docker call may run (no stop, no start again): %q", got)
	}
	if strings.Contains(m.output(), "extracting ") {
		t.Fatalf("nothing may be extracted:\n%s", m.output())
	}
	if _, err := os.Lstat(filepath.Join(m.rd, "mooring.yaml")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the commit was extracted into the run dir: %v", err)
	}
	if cfg, _, err := m.e.srv.gitStore.Get(context.Background(), "shop"); err != nil || cfg.UpdateState != "update_blocked" {
		t.Fatalf("state = %q %v, want update_blocked", cfg.UpdateState, err)
	}
}
