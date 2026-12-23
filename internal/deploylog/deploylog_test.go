package deploylog

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func newTestStore(t *testing.T) *Store {
	t.Helper()
	return NewStore(filepath.Join(t.TempDir(), "deploy-logs"))
}

func testMeta(app string) Meta {
	return Meta{App: app, Source: "manual", Actor: "operator", Commit: testCommit}
}

func mustBegin(t *testing.T, s *Store, m Meta, mask func(string) string, now time.Time) *Log {
	t.Helper()
	l, err := s.Begin(m, mask, now)
	if err != nil {
		t.Fatalf("Begin(%q): %v", m.App, err)
	}
	return l
}

func mustFinish(t *testing.T, l *Log, outcome, errText string, now time.Time) {
	t.Helper()
	if err := l.Finish(outcome, errText, now); err != nil {
		t.Fatalf("Finish: %v", err)
	}
}

// content is the text of log id of app, read through Open.
func content(t *testing.T, s *Store, app string, id int64) string {
	t.Helper()
	_, rc, err := s.Open(app, id)
	if err != nil {
		t.Fatalf("Open(%q, %d): %v", app, id, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func fileLines(text string) []string {
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func ids(ms []Meta) []int64 {
	var out []int64
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func TestValidApp(t *testing.T) {
	for _, c := range []struct {
		app  string
		want bool
	}{
		{"", false},
		{"A", false},
		{"a", false},
		{"../x", false},
		{"x/y", false},
		{"2shop", false},
		{"shop_x", false},
		{"shop\n", false},
		{"Shop", false},
		{"ab", true},
		{"shop-2", true},
		{"a" + strings.Repeat("b", 30), true},  // 31 characters
		{"a" + strings.Repeat("b", 31), false}, // 32 characters
	} {
		if got := ValidApp(c.app); got != c.want {
			t.Errorf("ValidApp(%q) = %v, want %v", c.app, got, c.want)
		}
	}
}

func TestBeginNumbersAndKeepsTheNewest(t *testing.T) {
	s := newTestStore(t)
	for i := int64(1); i <= 7; i++ {
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		if l.ID() != i {
			t.Fatalf("Begin #%d: id %d", i, l.ID())
		}
		l.Line("step")
		mustFinish(t, l, OutcomeOK, "", t0.Add(time.Minute))
	}
	list, err := s.List("shop")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ids(list), []int64{7, 6, 5, 4, 3}; !reflect.DeepEqual(got, want) {
		t.Fatalf("List ids = %v, want %v", got, want)
	}
	dir := filepath.Join(s.Root(), "shop")
	for id := 1; id <= 7; id++ {
		for _, ext := range []string{".log", ".json"} {
			p := filepath.Join(dir, strconv.Itoa(id)+ext)
			if want := id >= 3; exists(t, p) != want {
				t.Errorf("%s exists = %v, want %v", p, !want, want)
			}
		}
	}
}

func TestBeginIDFromEveryName(t *testing.T) {
	s := newTestStore(t)
	dir := filepath.Join(s.Root(), "shop")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A sidecar with no log still takes its id; names that are not <decimal id>.log/.json are not ids.
	for name, data := range map[string]string{"9.json": "{}", "007.log": "x", "notes.txt": "x", "12.log.bak": "x"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	if l.ID() != 10 {
		t.Fatalf("id = %d, want 10", l.ID())
	}
	mustFinish(t, l, OutcomeOK, "", t0)
	for _, name := range []string{"007.log", "notes.txt", "12.log.bak"} {
		if !exists(t, filepath.Join(dir, name)) {
			t.Errorf("%s (not a log) was removed", name)
		}
	}
	if exists(t, filepath.Join(dir, "9.json")) {
		t.Error("a sidecar with no log, older than the logs kept, must be removed")
	}
}

func TestHeaderAndResultLines(t *testing.T) {
	const started = "2026-12-01T10:00:00Z"
	const finished = "2026-12-01T10:01:05Z"
	for _, c := range []struct {
		name        string
		edit        func(*Meta)
		outcome     string
		errText     string
		wantHeader  string
		wantResult  string
		wantOutcome string
		wantError   string
	}{
		{
			name: "ok", outcome: OutcomeOK,
			wantHeader:  "deploy shop @ 0123456789ab (manual, by operator), started " + started,
			wantResult:  "result: deployed, finished " + finished + " after 1m5s",
			wantOutcome: OutcomeOK,
		},
		{
			name: "ok ignores error text", outcome: OutcomeOK, errText: "not recorded",
			wantHeader:  "deploy shop @ 0123456789ab (manual, by operator), started " + started,
			wantResult:  "result: deployed, finished " + finished + " after 1m5s",
			wantOutcome: OutcomeOK,
		},
		{
			name: "problems rollback", outcome: OutcomeProblems,
			edit:        func(m *Meta) { m.Source, m.Rollback = "rollback", true },
			wantHeader:  "deploy shop @ 0123456789ab (rollback, by operator), started " + started,
			wantResult:  "result: deployed with problems, finished " + finished + " after 1m5s",
			wantOutcome: OutcomeProblems,
		},
		{
			name: "failed all at once", outcome: OutcomeFailed, errText: "compose up: exit status 1",
			edit:        func(m *Meta) { m.AtOnce = true },
			wantHeader:  "deploy shop @ 0123456789ab (manual, by operator, all at once), started " + started,
			wantResult:  "result: failed: compose up: exit status 1, finished " + finished + " after 1m5s",
			wantOutcome: OutcomeFailed, wantError: "compose up: exit status 1",
		},
		{
			name: "rollback and all at once", outcome: OutcomeOK,
			edit:        func(m *Meta) { m.Source, m.Actor, m.Rollback, m.AtOnce = "webhook", "webhook", true, true },
			wantHeader:  "deploy shop @ 0123456789ab (webhook, by webhook, rollback, all at once), started " + started,
			wantResult:  "result: deployed, finished " + finished + " after 1m5s",
			wantOutcome: OutcomeOK,
		},
		{
			name: "unknown outcome is a failure", outcome: "bogus", errText: "boom",
			wantHeader:  "deploy shop @ 0123456789ab (manual, by operator), started " + started,
			wantResult:  "result: failed: boom, finished " + finished + " after 1m5s",
			wantOutcome: OutcomeFailed, wantError: "boom",
		},
		{
			name: "failed with no error text", outcome: OutcomeFailed,
			wantHeader:  "deploy shop @ 0123456789ab (manual, by operator), started " + started,
			wantResult:  "result: failed, finished " + finished + " after 1m5s",
			wantOutcome: OutcomeFailed,
		},
		{
			name: "short commit", outcome: OutcomeOK,
			edit:        func(m *Meta) { m.Commit = "abc123" },
			wantHeader:  "deploy shop @ abc123 (manual, by operator), started " + started,
			wantResult:  "result: deployed, finished " + finished + " after 1m5s",
			wantOutcome: OutcomeOK,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newTestStore(t)
			m := testMeta("shop")
			if c.edit != nil {
				c.edit(&m)
			}
			// Times given in another zone are written in UTC.
			zone := time.FixedZone("UTC+1", 3600)
			l := mustBegin(t, s, m, nil, t0.In(zone))
			l.Line("step one")
			mustFinish(t, l, c.outcome, c.errText, t0.Add(65*time.Second+400*time.Millisecond).In(zone))
			got := fileLines(content(t, s, "shop", l.ID()))
			want := []string{c.wantHeader, "step one", c.wantResult}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("log lines:\n got %q\nwant %q", got, want)
			}
			list, err := s.List("shop")
			if err != nil || len(list) != 1 {
				t.Fatalf("List = %v, %v", list, err)
			}
			if list[0].Outcome != c.wantOutcome || list[0].Error != c.wantError {
				t.Errorf("sidecar outcome %q error %q, want %q %q", list[0].Outcome, list[0].Error, c.wantOutcome, c.wantError)
			}
		})
	}
}

func TestSidecarBeforeAndAfterFinish(t *testing.T) {
	s := newTestStore(t)
	m := testMeta("shop")
	m.Rollback = true
	m.ID, m.Lines, m.Outcome, m.Finished = 99, 42, OutcomeOK, t0 // Begin sets these itself
	l := mustBegin(t, s, m, nil, t0)

	list, err := s.List("shop")
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %v, %v", list, err)
	}
	got := list[0]
	header := fileLines(content(t, s, "shop", 1))[0]
	want := Meta{ID: 1, App: "shop", Source: "manual", Actor: "operator", Commit: testCommit, Rollback: true,
		Started: t0, Bytes: int64(len(header) + 1)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("running:\n got %+v\nwant %+v", got, want)
	}
	if !got.Unfinished() {
		t.Error("a running log must be Unfinished")
	}

	l.Line("one")
	l.Line("two")
	list, _ = s.List("shop")
	if size := int64(len(header) + 1 + 8); list[0].Bytes != size {
		t.Errorf("running Bytes = %d, want the live size %d", list[0].Bytes, size)
	}

	end := t0.Add(90 * time.Second)
	mustFinish(t, l, OutcomeOK, "", end)
	text := content(t, s, "shop", 1)
	list, _ = s.List("shop")
	got = list[0]
	want.Finished, want.Outcome, want.Lines, want.Bytes = end, OutcomeOK, 2, int64(len(text))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("finished:\n got %+v\nwant %+v", got, want)
	}
	if got.Unfinished() {
		t.Error("a finished log must not be Unfinished")
	}
}

func TestUnfinishedAfterARestart(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	l.Line("building")
	t.Cleanup(func() { l.f.Close() })

	// Mooring stopped during the deploy: a new Store on the same root sees an unfinished log.
	s2 := NewStore(s.Root())
	list, err := s2.List("shop")
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %v, %v", list, err)
	}
	if !list[0].Unfinished() || list[0].Outcome != "" || list[0].Bytes == 0 {
		t.Errorf("unfinished log listed as %+v", list[0])
	}
	l2 := mustBegin(t, s2, testMeta("shop"), nil, t0.Add(time.Hour))
	if l2.ID() != 2 {
		t.Errorf("next id = %d, want 2", l2.ID())
	}
	mustFinish(t, l2, OutcomeOK, "", t0.Add(time.Hour))
}

func TestListAndOpenWithNoLogs(t *testing.T) {
	s := newTestStore(t)
	if list, err := s.List("shop"); list != nil || err != nil {
		t.Errorf("List with no root = %v, %v; want nil, nil", list, err)
	}
	if _, _, err := s.Open("shop", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("Open with no root: %v, want ErrNotFound", err)
	}
	if err := s.RemoveApp("shop"); err != nil {
		t.Errorf("RemoveApp with no folder: %v", err)
	}
	mustFinish(t, mustBegin(t, s, testMeta("shop"), nil, t0), OutcomeOK, "", t0)
	if list, err := s.List("other"); list != nil || err != nil {
		t.Errorf("List of an app with no folder = %v, %v; want nil, nil", list, err)
	}
	for _, id := range []int64{0, -1, 2} {
		if _, _, err := s.Open("shop", id); !errors.Is(err, ErrNotFound) {
			t.Errorf("Open(shop, %d): %v, want ErrNotFound", id, err)
		}
	}
	if _, _, err := s.Open("other", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("Open(other, 1): %v, want ErrNotFound", err)
	}
}

func TestBadAppNamesRefused(t *testing.T) {
	s := newTestStore(t)
	parent := filepath.Dir(s.Root())
	for _, app := range []string{"", "A", "a", "../x", "x/y", "..", "."} {
		if _, err := s.Begin(testMeta(app), nil, t0); err == nil {
			t.Errorf("Begin(%q) must fail", app)
		}
		if _, err := s.List(app); err == nil {
			t.Errorf("List(%q) must fail", app)
		}
		if _, _, err := s.Open(app, 1); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Open(%q): %v, want an error other than ErrNotFound", app, err)
		}
		if err := s.RemoveApp(app); err == nil {
			t.Errorf("RemoveApp(%q) must fail", app)
		}
	}
	ents, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != filepath.Base(s.Root()) {
			t.Errorf("%s was created next to the root", e.Name())
		}
	}
}

func TestOpenMatchesList(t *testing.T) {
	s := newTestStore(t)
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	l.Line("hello")
	mustFinish(t, l, OutcomeProblems, "", t0.Add(time.Second))
	list, err := s.List("shop")
	if err != nil {
		t.Fatal(err)
	}
	m, rc, err := s.Open("shop", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if !reflect.DeepEqual(m, list[0]) {
		t.Errorf("Open meta %+v, List %+v", m, list[0])
	}
	b, _ := io.ReadAll(rc)
	if !strings.Contains(string(b), "\nhello\n") || int64(len(b)) != m.Bytes {
		t.Errorf("Open content %q (Bytes %d)", b, m.Bytes)
	}
}

func TestListWithoutSidecar(t *testing.T) {
	s := newTestStore(t)
	for i := 0; i < 4; i++ {
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		l.Line("x")
		mustFinish(t, l, OutcomeOK, "", t0)
	}
	dir := filepath.Join(s.Root(), "shop")
	if err := os.Remove(filepath.Join(dir, "4.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "3.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	big := `{"source":"` + strings.Repeat("x", 70<<10) + `"}`
	if err := os.WriteFile(filepath.Join(dir, "2.json"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	// A sidecar with no log is not listed.
	if err := os.WriteFile(filepath.Join(dir, "8.json"), []byte(`{"id":8,"app":"shop"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := s.List("shop")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ids(list), []int64{4, 3, 2, 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ids = %v, want %v", got, want)
	}
	for _, m := range list[:3] {
		fi, err := os.Stat(filepath.Join(dir, strconv.FormatInt(m.ID, 10)+".log"))
		if err != nil {
			t.Fatal(err)
		}
		if want := (Meta{ID: m.ID, App: "shop", Bytes: fi.Size()}); !reflect.DeepEqual(m, want) {
			t.Errorf("log %d with no usable sidecar: %+v, want %+v", m.ID, m, want)
		}
	}
	if list[3].Source != "manual" || list[3].Outcome != OutcomeOK {
		t.Errorf("log 1 sidecar lost: %+v", list[3])
	}
}

func TestLinksRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	s := newTestStore(t)
	outside := t.TempDir()
	if err := os.MkdirAll(s.Root(), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("app folder", func(t *testing.T) {
		if err := os.Symlink(outside, filepath.Join(s.Root(), "linked")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "made"), filepath.Join(s.Root(), "dangling")); err != nil {
			t.Fatal(err)
		}
		for _, app := range []string{"linked", "dangling"} {
			if _, err := s.Begin(testMeta(app), nil, t0); err == nil {
				t.Errorf("Begin through a linked app folder %q must fail", app)
			}
			if _, err := s.List(app); err == nil {
				t.Errorf("List through a linked app folder %q must fail", app)
			}
			if _, _, err := s.Open(app, 1); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("Open through a linked app folder %q: %v, want a link error", app, err)
			}
		}
		if ents, _ := os.ReadDir(outside); len(ents) != 0 {
			t.Errorf("something was written outside the root: %v", ents)
		}
	})

	t.Run("log and sidecar", func(t *testing.T) {
		l := mustBegin(t, s, testMeta("shop"), nil, t0)
		mustFinish(t, l, OutcomeOK, "", t0)
		l = mustBegin(t, s, testMeta("shop"), nil, t0)
		mustFinish(t, l, OutcomeOK, "", t0)
		dir := filepath.Join(s.Root(), "shop")
		target := filepath.Join(outside, "target.log")
		if err := os.WriteFile(target, []byte("outside content\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		forged := filepath.Join(outside, "forged.json")
		if err := os.WriteFile(forged, []byte(`{"source":"forged","outcome":"ok"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{filepath.Join(dir, "1.log"), filepath.Join(dir, "2.json")} {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(target, filepath.Join(dir, "1.log")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(forged, filepath.Join(dir, "2.json")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Open("shop", 1); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Open of a linked .log: %v, want a link error", err)
		}
		list, err := s.List("shop")
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(list); !reflect.DeepEqual(got, []int64{2}) {
			t.Fatalf("ids = %v: a linked .log must not be listed", got)
		}
		if list[0].Source != "" || list[0].Outcome != "" {
			t.Errorf("a linked sidecar was followed: %+v", list[0])
		}
		m, rc, err := s.Open("shop", 2)
		if err != nil {
			t.Fatal(err)
		}
		rc.Close()
		if m.Source != "" {
			t.Errorf("Open followed a linked sidecar: %+v", m)
		}
	})
}

func TestRemoveApp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	s := newTestStore(t)
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustFinish(t, mustBegin(t, s, testMeta("shop"), nil, t0), OutcomeOK, "", t0)
	mustFinish(t, mustBegin(t, s, testMeta("cafe"), nil, t0), OutcomeOK, "", t0)
	// A link inside the app folder is removed, not followed.
	if err := os.Symlink(outside, filepath.Join(s.Root(), "shop", "evil")); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveApp("shop"); err != nil {
		t.Fatal(err)
	}
	if exists(t, filepath.Join(s.Root(), "shop")) {
		t.Error("app folder still there")
	}
	if list, err := s.List("shop"); list != nil || err != nil {
		t.Errorf("List after RemoveApp = %v, %v", list, err)
	}
	if list, _ := s.List("cafe"); len(list) != 1 {
		t.Errorf("another app's logs were touched: %v", list)
	}
	if !exists(t, keep) {
		t.Fatal("RemoveApp followed a link out of the root")
	}

	// An app folder that is a link: only the link goes.
	link := filepath.Join(s.Root(), "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveApp("linked"); err != nil {
		t.Fatal(err)
	}
	if exists(t, link) {
		t.Error("the link is still there")
	}
	if !exists(t, keep) || !exists(t, outside) {
		t.Error("RemoveApp removed what a linked app folder points at")
	}
	if err := s.RemoveApp("shop"); err != nil {
		t.Errorf("second RemoveApp: %v", err)
	}
}

func TestPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix modes")
	}
	s := newTestStore(t)
	if err := os.MkdirAll(s.Root(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.Root(), 0o755); err != nil {
		t.Fatal(err)
	}
	l := mustBegin(t, s, testMeta("shop"), nil, t0)
	check := func(path string, want os.FileMode) {
		t.Helper()
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s mode %o, want %o", path, got, want)
		}
	}
	dir := filepath.Join(s.Root(), "shop")
	check(s.Root(), 0o700)
	check(dir, 0o700)
	check(filepath.Join(dir, "1.log"), 0o600)
	check(filepath.Join(dir, "1.json"), 0o600)
	mustFinish(t, l, OutcomeOK, "", t0)
	check(filepath.Join(dir, "1.log"), 0o600)
	check(filepath.Join(dir, "1.json"), 0o600)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 2 {
		t.Errorf("app folder holds %v, want only 1.log and 1.json", ents)
	}
}
