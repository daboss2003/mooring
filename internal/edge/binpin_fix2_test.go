package edge

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// replaceExec puts body at path as a new file (another inode), as a swap behind Mooring's back does.
func replaceExec(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	writeExec(t, path, body)
}

// ABUSE: between `mooring setup --yes` and the restart, the record verifies only under the key the next
// restart uses. A file at bin/caddy that this record does not list (put there after setup) is refused as
// not recorded, with the warning and the hook, as at any other time; only a build the record lists gets
// the next-key reason (one info line, no warning). Neither runs before the restart, and a caddy.bak the
// record lists is not used either.
func TestBinPinNextKeyUnlistedFileIsNotRecorded(t *testing.T) {
	r := newPinRig(t)
	cur, next := pinKey(1), pinKey(2)
	fresh, evil := build("fresh-from-setup"), build("swapped-in")
	writeExec(t, r.owned(), evil)
	writeExec(t, r.bak(), fresh)
	rec := r.writeSums(next, digestOf(fresh))

	var calls atomic.Int32
	pin := r.newNextPin(cur, nil, func() []byte { return next }, &calls)
	for i := 0; i < 3; i++ {
		st := pin.Status()
		if st.State != BinRefused || st.Reason != RefusedNotRecorded || st.Digest != digestOf(evil) || st.Using != r.system {
			t.Fatalf("a file the next-key record doesn't list: status = %+v; want refused (%q), the system caddy", st, RefusedNotRecorded)
		}
	}
	refused, _ := r.hooks()
	if len(refused) != 1 || refused[0].Reason != RefusedNotRecorded || refused[0].Digest != digestOf(evil) {
		t.Fatalf("refusals = %+v; want one, not recorded, for the swapped-in file", refused)
	}
	logs := r.log.String()
	if n := strings.Count(logs, "level=WARN"); n != 1 || !strings.Contains(logs, "refusing to run the file") {
		t.Errorf("want one warning for the file (got %d):\n%s", n, logs)
	}
	if strings.Contains(logs, "the next restart uses") {
		t.Errorf("a file the record doesn't list is not named as recorded for the next restart:\n%s", logs)
	}

	// setup's build back at bin/caddy: refused until the restart, named by the next key, quietly.
	r.log.Reset()
	replaceExec(t, r.owned(), fresh)
	st := pin.Status()
	if st.State != BinRefused || st.Reason != RefusedRecordNextKey || st.Digest != digestOf(fresh) || st.Using != r.system {
		t.Fatalf("the build the next-key record lists: status = %+v; want refused (%q), the system caddy", st, RefusedRecordNextKey)
	}
	refused, cleared := r.hooks()
	if len(refused) != 2 || refused[1].Reason != RefusedRecordNextKey || refused[1].Digest != digestOf(fresh) || cleared != 0 {
		t.Fatalf("refusals = %+v, cleared %d; want a second one with the next-key reason", refused, cleared)
	}
	if logs := r.log.String(); strings.Count(logs, "the next restart uses") != 1 || strings.Contains(logs, "level=WARN") {
		t.Errorf("want one info line and no warning for the listed build:\n%s", logs)
	}
	if now, _ := os.ReadFile(r.sums()); !bytes.Equal(now, rec) {
		t.Fatal("reading the record changed it")
	}

	// After the restart the next key is the key: setup's build runs, the swapped-in file never does.
	if st := r.newPin(next, nil).Status(); st.State != BinVerified || st.Digest != digestOf(fresh) {
		t.Errorf("after the restart, setup's build: %+v; want verified", st)
	}
	replaceExec(t, r.owned(), evil)
	if st := r.newPin(next, nil).Status(); st.State != BinRefused || st.Reason != RefusedNotRecorded {
		t.Errorf("after the restart, the swapped-in file: %+v; want %q", st, RefusedNotRecorded)
	}
}

// A record that only the next key verifies and that lists no build: every file is not recorded.
func TestBinPinNextKeyEmptyRecordListsNothing(t *testing.T) {
	r := newPinRig(t)
	cur, next := pinKey(1), pinKey(2)
	v1 := build("one")
	writeExec(t, r.owned(), v1)
	r.writeSums(next)
	var calls atomic.Int32
	pin := r.newNextPin(cur, nil, func() []byte { return next }, &calls)
	if st := pin.Status(); st.State != BinRefused || st.Reason != RefusedNotRecorded || st.Using != r.system {
		t.Fatalf("status = %+v; want refused (%q)", st, RefusedNotRecorded)
	}
	if got := pin.RecordRefusal(); got != RefusedRecordNextKey {
		t.Errorf("record refusal = %q; the record itself is still the next key's", got)
	}
}

// A refresh between `mooring setup --yes` and the restart fails with ErrRecordNextKey (its alert then says
// to restart Mooring): nothing is swapped or recorded, the files stay, and the build setup recorded under
// the next key does not count as recorded now, even when the download is that same build.
func TestRefreshInTheNextKeyWindow(t *testing.T) {
	fakeBuildInfo(t)
	fresh := withBuild(build("fresh-from-setup"), "go1.25.7 caddy@v2.11.2")
	for name, download := range map[string][]byte{
		"newer build": withBuild(build("current"), "go1.25.7 caddy@v2.11.3"),
		"same build":  fresh, // SkipIfSame would drop it if setup's build counted as recorded
	} {
		t.Run(name, func(t *testing.T) {
			r := newPinRig(t)
			cur, next := pinKey(1), pinKey(2)
			writeExec(t, r.owned(), fresh)
			rec := r.writeSums(next, digestOf(fresh))
			var calls atomic.Int32
			pin := r.newNextPin(cur, nil, func() []byte { return next }, &calls)
			srv, hits := buildServer(t, http.StatusOK, download)
			var swaps atomic.Int32
			inst := &DNSPluginInstaller{DataDir: r.dataDir, State: NewDNSPlugins(nil), Pin: pin, Log: quietLog(),
				BuildServer: srv.URL, Client: srv.Client(), OnSwap: func() { swaps.Add(1) }}
			swapped, err := inst.Refresh(context.Background())
			if swapped || !errors.Is(err, ErrRecordNextKey) {
				t.Fatalf("refresh = %v, %v; want ErrRecordNextKey", swapped, err)
			}
			if hits.Load() == 0 || swaps.Load() != 0 {
				t.Errorf("downloads=%d swaps=%d; want a download and no restart", hits.Load(), swaps.Load())
			}
			if b, _ := os.ReadFile(r.owned()); !bytes.Equal(b, fresh) {
				t.Error("bin/caddy changed")
			}
			if b, _ := os.ReadFile(r.sums()); !bytes.Equal(b, rec) {
				t.Error("caddy.sums changed")
			}
			if left := leftoverDownloads(t, r.dataDir); len(left) != 0 {
				t.Errorf("downloads left behind: %v", left)
			}
		})
	}
}
