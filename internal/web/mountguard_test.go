package web

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

const guardRoot = "/apps/shop"

func svcUser(name string, binds ...mountBind) mountUser {
	return mountUser{name: name, service: name, binds: binds}
}

func ctrUser(id, name, service string, binds ...mountBind) mountUser {
	return mountUser{id: id, name: name, service: service, binds: binds}
}

func rw(rel string) mountBind { return mountBind{src: filepath.Join(guardRoot, rel), rw: true} }
func ro(rel string) mountBind { return mountBind{src: filepath.Join(guardRoot, rel)} }

func TestMountConflictRule(t *testing.T) {
	cases := []struct {
		name         string
		start, live  []mountUser
		want         bool
		writer, what string // expected writer label and inner source (relative) of the first conflict
	}{
		{"live writer contains a started bind", []mountUser{svcUser("worker", rw("data/sub"))},
			[]mountUser{ctrUser("a1", "web-1", "web", rw("data"))}, true, "container web-1", "data/sub"},
		{"started writer contains a live bind", []mountUser{svcUser("web", rw("data"))},
			[]mountUser{ctrUser("a1", "worker-1", "worker", ro("data/sub"))}, true, "service web", "data/sub"},
		{"deeper nesting counts", []mountUser{svcUser("worker", ro("data/a/b/c"))},
			[]mountUser{ctrUser("a1", "web-1", "web", rw("data"))}, true, "container web-1", "data/a/b/c"},
		{"equal sources are allowed", []mountUser{svcUser("worker", rw("data"))},
			[]mountUser{ctrUser("a1", "web-1", "web", rw("data"))}, false, "", ""},
		{"a read-only outer bind is no conflict", []mountUser{svcUser("worker", rw("data/sub"))},
			[]mountUser{ctrUser("a1", "web-1", "web", ro("data"))}, false, "", ""},
		{"a read-only started outer bind is no conflict", []mountUser{svcUser("web", ro("data"))},
			[]mountUser{ctrUser("a1", "worker-1", "worker", rw("data/sub"))}, false, "", ""},
		{"siblings are no conflict", []mountUser{svcUser("worker", rw("data2"))},
			[]mountUser{ctrUser("a1", "web-1", "web", rw("data"))}, false, "", ""},
		{"a name prefix is not a parent", []mountUser{svcUser("worker", rw("data-old/x"))},
			[]mountUser{ctrUser("a1", "web-1", "web", rw("data"))}, false, "", ""},
		{"a writable run dir conflicts with everything", []mountUser{svcUser("worker", ro(".mooring/cfg/worker/0"))},
			[]mountUser{ctrUser("a1", "web-1", "web", mountBind{src: guardRoot, rw: true})}, true, "container web-1", ".mooring/cfg/worker/0"},
		{"sources outside the run dir are not judged", []mountUser{svcUser("worker", mountBind{src: "/srv/x/y", rw: true})},
			[]mountUser{ctrUser("a1", "web-1", "web", mountBind{src: "/srv/x", rw: true})}, false, "", ""},
		{"a live writer of an ancestor of the run dir conflicts", []mountUser{svcUser("worker", ro("data"))},
			[]mountUser{ctrUser("a1", "web-1", "web", mountBind{src: "/apps", rw: true})}, true, "container web-1", "data"},
		{"two live containers are not judged", nil,
			[]mountUser{ctrUser("a1", "web-1", "web", rw("data")), ctrUser("b2", "worker-1", "worker", rw("data/sub"))}, false, "", ""},
		{"two started users nested", []mountUser{svcUser("web", rw("data")), svcUser("worker", ro("data/sub"))}, nil, true, "service web", "data/sub"},
		{"one started user nesting its own binds", []mountUser{svcUser("web", rw("data"), ro("data/sub"))}, nil, true, "service web", "data/sub"},
		{"nothing live", []mountUser{svcUser("worker", rw("data/sub"))}, nil, false, "", ""},
	}
	for _, tc := range cases {
		got := mountConflicts(guardRoot, tc.start, tc.live)
		if (len(got) > 0) != tc.want {
			t.Errorf("%s: conflicts = %+v, want conflict=%v", tc.name, got, tc.want)
			continue
		}
		if !tc.want {
			continue
		}
		c := got[0]
		if c.writer.label() != tc.writer || relToRoot(guardRoot, c.innerSrc) != tc.what {
			t.Errorf("%s: first conflict: writer %q inner %q, want %q %q", tc.name, c.writer.label(), relToRoot(guardRoot, c.innerSrc), tc.writer, tc.what)
		}
	}
}

// The refusal names both paths relative to the run dir, the container, and what to do.
func TestMountConflictMessages(t *testing.T) {
	live := []mountUser{ctrUser("a1", "web-1", "web", rw("data"))}
	got := mountConflicts(guardRoot, []mountUser{svcUser("worker", ro("data/sub"))}, live)
	want := "not started: container web-1 of this app can write data, which contains data/sub that service worker mounts; deploy the app again (a deploy stops such containers first) or stop web-1"
	if len(got) != 1 || got[0].refusal(guardRoot) != want {
		t.Fatalf("message:\n got %q\nwant %q", got[0].refusal(guardRoot), want)
	}
	got = mountConflicts(guardRoot, []mountUser{svcUser("web", rw("data"))}, []mountUser{ctrUser("b2", "worker-1", "worker", ro("data/sub"))})
	want = "not started: service web would be able to write data, which contains data/sub that container worker-1 of this app mounts; deploy the app again (a deploy stops such containers first) or stop worker-1"
	if len(got) != 1 || got[0].refusal(guardRoot) != want {
		t.Fatalf("message:\n got %q\nwant %q", got[0].refusal(guardRoot), want)
	}
	got = mountConflicts(guardRoot, []mountUser{svcUser("web", mountBind{src: guardRoot, rw: true}), svcUser("worker", ro("data"))}, nil)
	want = "not started: service web can write the app directory, which contains data that service worker mounts; bind directories of one app must not be inside each other"
	if len(got) == 0 || got[0].refusal(guardRoot) != want {
		t.Fatalf("message: %+v", got)
	}
	// A container from another release started together with the file's services.
	got = mountConflicts(guardRoot, []mountUser{svcUser("web", rw("data")), ctrUser("b2", "worker-1", "worker", ro("data/sub"))}, nil)
	want = "not started: service web can write data, which contains data/sub that container worker-1 mounts; deploy the app again (the deploy replaces worker-1) or remove worker-1"
	if len(got) != 1 || got[0].refusal(guardRoot) != want {
		t.Fatalf("message:\n got %q\nwant %q", got[0].refusal(guardRoot), want)
	}
}

func TestBindLinkCheck(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "data", "sub"), 0o755))
	must(os.WriteFile(filepath.Join(root, "data", "file"), nil, 0o644))
	must(os.MkdirAll(filepath.Join(root, "real"), 0o755))
	must(os.Symlink("/", filepath.Join(root, "data", "link")))
	must(os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "jump")))
	must(os.WriteFile(filepath.Join(root, "plain"), nil, 0o644))
	if err := syscall.Mkfifo(filepath.Join(root, "data", "fifo"), 0o644); err != nil {
		t.Logf("no fifo case: %v", err)
	}
	for rel, want := range map[string]string{
		"data":             "",
		"data/sub":         "",
		"data/file":        "",
		"data/missing":     "",
		"data/missing/x/y": "",
		"data/link":        "not started: the bind source data/link of this app is a symbolic link",
		"data/link/etc":    "not started: the bind source data/link/etc of this app goes through the symbolic link data/link",
		"jump/x":           "not started: the bind source jump/x of this app goes through the symbolic link jump",
		"plain/x":          "not started: the bind source plain/x of this app goes through plain, which is not a directory",
	} {
		if got := bindLinkProblem(root, filepath.Join(root, rel)); got != want {
			t.Errorf("%s: %q, want %q", rel, got, want)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "data", "fifo")); err == nil {
		if got := bindLinkProblem(root, filepath.Join(root, "data", "fifo")); got != "not started: the bind source data/fifo of this app is not a directory or a regular file" {
			t.Errorf("fifo: %q", got)
		}
	}
	if got := bindLinkProblem(root, "/elsewhere/x"); got != "" {
		t.Errorf("a source outside the run dir is not judged: %q", got)
	}
	// The run dir itself must be a real directory.
	linked := filepath.Join(t.TempDir(), "shop")
	must(os.Symlink(root, linked))
	if got := bindLinkProblem(linked, filepath.Join(linked, "data")); got != "not started: the app directory of this app is a symbolic link" {
		t.Errorf("linked run dir: %q", got)
	}
}
