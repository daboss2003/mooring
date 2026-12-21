package backupsched

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/s3"
)

// byKey is what was sent under key, in order.
func (a *alertRec) byKey(key string) []Alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Alert
	for _, al := range a.all {
		if al.Key == key {
			out = append(out, al)
		}
	}
	return out
}

// firing is the keys of every alert raised (not the ends of alerts), in order.
func (a *alertRec) firing() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, al := range a.all {
		if !al.Resolved {
			out = append(out, al.Key)
		}
	}
	return out
}

// lockFiles is a Semaphore that makes every file in dir unreadable when the slot is released while
// on is set: the backup was made, and its file can't be opened for the upload.
type lockFiles struct {
	dir string
	on  bool
}

func (l *lockFiles) TryAcquire() bool { return true }

func (l *lockFiles) Release() {
	if !l.on {
		return
	}
	files, _ := filepath.Glob(filepath.Join(l.dir, "*.mbk"))
	for _, f := range files {
		_ = os.Chmod(f, 0)
	}
}

// The backup's own file can't be opened for the upload: its own key, never the bucket's, once per
// outage, ended when the file opens again.
func TestVolumeLocalFileFailureHasItsOwnKey(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a file of mode 0")
	}
	up, al := &refusingUploader{}, &alertRec{}
	h := &hookRec{}
	r := volumeRunner(t, up, al)
	sem := &lockFiles{dir: r.cat.Dir(), on: true}
	r.sem = sem
	r.SetS3Hooks(h.hooks())
	ctx := context.Background()
	r.BackupAll(ctx)
	r.BackupAll(ctx)
	if got := al.firing(); len(got) != 1 || got[0] != "local:shop/v1" {
		t.Fatalf("raised %v, want local:shop/v1 once", got)
	}
	a := al.byKey("local:shop/v1")[0]
	if a.Title != "Backup off-box upload failed" || !strings.HasPrefix(a.Detail, "shop volume v1 kept locally: ") || !strings.Contains(a.Detail, "permission denied") {
		t.Errorf("alert = %+v", a)
	}
	if len(h.results) != 0 || len(h.explained) != 0 {
		t.Errorf("a file error was reported (%v) or explained (%v) as S3", h.results, h.explained)
	}
	sem.on = false
	r.BackupAll(ctx)
	lf := al.byKey("local:shop/v1")
	if len(lf) != 2 || !lf[1].Resolved || lf[1].Title != "Backup can be read for the off-box upload again" || lf[1].Detail != "shop volume v1" {
		t.Fatalf("local alerts = %+v, want it ended", lf)
	}
	if got := al.firing(); len(got) != 1 {
		t.Fatalf("raised %v, want nothing more", got)
	}
}

const tooLargeSentence = "the backup is larger than 5 GiB, the most one S3 upload can hold"

func tooLarge() error { return fmt.Errorf("s3: put: 6442450944 bytes: %w", s3.ErrTooLarge) }

// failingTar is a StreamRunner whose backup run fails while fail is set.
type failingTar struct {
	fakeRunner
	fail bool
}

func (f *failingTar) RunStreamHeld(ctx context.Context, argv []string, stdout io.Writer, onErr func(string)) error {
	if f.fail && (len(argv) == 0 || argv[0] != "volume") {
		return errors.New("exit status 1")
	}
	return f.fakeRunner.RunStreamHeld(ctx, argv, stdout, onErr)
}

// The same for a backup that can't be made at all: one "Backup failed" per outage, ended by the
// first backup that works (also the first after a start, for an alert raised before a restart).
func TestBackupFailedAlertsOncePerOutageAndResolves(t *testing.T) {
	cat, dir := testCatalog(t)
	run := &failingTar{fakeRunner: fakeRunner{volumes: "v1\n", tar: []byte("x")}, fail: true}
	al := &alertRec{}
	cfg := Config{Interval: time.Hour, Retention: 3, HelperImage: "b", Key: make([]byte, 32), EnvFileDir: dir}
	r := New(run, fakeSem{}, cat, func() []string { return []string{"shop"} }, nil, cfg, al.fn, nil)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		r.BackupAll(ctx)
	}
	if len(al.all) != 1 || al.all[0].Key != "failed:shop/v1" || al.all[0].Level != "critical" || al.all[0].Title != "Backup failed" || al.all[0].Resolved {
		t.Fatalf("three failed backups: %+v, want one critical alert", al.all)
	}
	run.fail = false
	r.BackupAll(ctx)
	r.BackupAll(ctx)
	if len(al.all) != 2 || !al.all[1].Resolved || al.all[1].Key != "failed:shop/v1" {
		t.Fatalf("after working backups: %+v, want the alert ended once under failed:shop/v1", al.all)
	}
	run.fail = true
	r.BackupAll(ctx)
	if len(al.all) != 3 || al.all[2].Resolved || al.all[2].Key != "failed:shop/v1" {
		t.Fatalf("a second outage: %+v, want a new alert", al.all)
	}

	// After a start: the first working backup ends whatever was raised before the restart.
	al2 := &alertRec{}
	run2 := &fakeRunner{volumes: "v1\n", tar: []byte("x")}
	r2 := New(run2, fakeSem{}, cat, func() []string { return []string{"shop"} }, nil, cfg, al2.fn, nil)
	r2.BackupAll(ctx)
	r2.BackupAll(ctx)
	if len(al2.all) != 1 || !al2.all[0].Resolved || al2.all[0].Key != "failed:shop/v1" {
		t.Fatalf("first working backup after a start: %+v, want one Resolved for failed:shop/v1", al2.all)
	}
}

// Stand-ins for what a provider's error response and a request carry: none of them may reach an
// alert.
const (
	bodyMarker = "PROVIDER-BODY-MARKER"
	credMarker = "CREDENTIAL-MARKER"
	keyMarker  = "OBJECT-KEY-MARKER"
)

// rawS3Error is an error whose text looks like a provider's raw answer.
func rawS3Error() error {
	return errors.New("s3: put " + keyMarker + ".mbk: status 404: <Error><Code>NoSuchBucket</Code><Message>" +
		bodyMarker + "</Message><AWSAccessKeyId>" + credMarker + "</AWSAccessKeyId></Error>")
}

// refusingUploader fails every Put with err while err is set.
type refusingUploader struct {
	mu   sync.Mutex
	err  error
	puts int
}

func (u *refusingUploader) Put(ctx context.Context, key string, r io.Reader, size int64, ct string) error {
	_, _ = io.Copy(io.Discard, r)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.puts++
	return u.err
}

func (u *refusingUploader) Delete(ctx context.Context, key string) error { return nil }

func (u *refusingUploader) set(err error) { u.mu.Lock(); u.err = err; u.mu.Unlock() }

// hookRec is an S3Hooks whose Explain answers with a fixed sentence and records what it was asked.
type hookRec struct {
	mu        sync.Mutex
	explained []error
	results   []error
	failing   bool // what Failing answers: the destination's own alert is on
}

const explained = "The bucket does not exist. Create it."

func (h *hookRec) hooks() S3Hooks {
	return S3Hooks{
		Explain: func(err error) string {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.explained = append(h.explained, err)
			return explained
		},
		Result: func(err error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.results = append(h.results, err)
		},
		Failing: func() bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.failing
		},
	}
}

func volumeRunner(t *testing.T, up Uploader, al *alertRec) *Runner {
	t.Helper()
	cat, dir := testCatalog(t)
	run := &fakeRunner{volumes: "v1\n", tar: []byte("x")}
	cfg := Config{Interval: time.Hour, Retention: 3, HelperImage: "b", Key: make([]byte, 32), EnvFileDir: dir, S3Prefix: "mooring/"}
	return New(run, fakeSem{}, cat, func() []string { return []string{"shop"} }, up, cfg, al.fn, nil)
}

func noMarkers(t *testing.T, where, text string) {
	t.Helper()
	for _, m := range []string{bodyMarker, credMarker, keyMarker, "<Error>", "<Message>"} {
		if strings.Contains(text, m) {
			t.Errorf("%s carries %q: %q", where, m, text)
		}
	}
}

type cancelOnPut struct {
	*refusingUploader
	cancel context.CancelFunc
}

func (c *cancelOnPut) Put(ctx context.Context, key string, r io.Reader, size int64, ct string) error {
	c.cancel()
	return c.refusingUploader.Put(ctx, key, r, size, ct)
}

func TestEndSentence(t *testing.T) {
	for in, want := range map[string]string{"a": "a.", "a.": "a.", " a? ": "a?", "": ""} {
		if got := endSentence(in); got != want {
			t.Errorf("endSentence(%q) = %q, want %q", in, got, want)
		}
	}
}

func (h *hookRec) setFailing(v bool) { h.mu.Lock(); h.failing = v; h.mu.Unlock() }

// A failed S3 request of a volume's upload is the bucket's affair: its outcome is reported every
// time and no alert is raised here, however often it fails while the bucket counts as failing.
func TestVolumeS3FailureIsReportedNotAlerted(t *testing.T) {
	refused := &s3.Error{Op: "put", Status: 404, Code: "NoSuchBucket"}
	up, al, h := &refusingUploader{err: refused}, &alertRec{}, &hookRec{failing: true}
	r := volumeRunner(t, up, al)
	r.SetS3Hooks(h.hooks())
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		r.BackupAll(ctx)
	}
	if got := al.firing(); len(got) != 0 {
		t.Fatalf("raised %v for failed S3 requests, want nothing (the bucket's alert covers them)", got)
	}
	if len(h.results) != 5 || h.results[0] != error(refused) {
		t.Errorf("reported %v, want every upload's error", h.results)
	}
	recs, _ := r.cat.List(ctx)
	if len(recs) == 0 || recs[0].Location != "local" {
		t.Errorf("catalog %+v, want the backups kept locally", recs)
	}
	up.set(nil)
	r.BackupAll(ctx)
	if h.results[len(h.results)-1] != nil {
		t.Errorf("last reported outcome = %v, want nil", h.results[len(h.results)-1])
	}
	if got := al.firing(); len(got) != 0 {
		t.Errorf("raised %v", got)
	}
}

// One volume whose upload keeps failing while the bucket is not failing as a whole: one alert at
// the third failure in a row, ended by its next working upload. While the bucket's own alert is on
// it is not raised, and the count goes on, so it is raised at the first failure after that.
func TestVolumeUploadStuck(t *testing.T) {
	up, al, h := &refusingUploader{err: errors.New("503")}, &alertRec{}, &hookRec{}
	r := volumeRunner(t, up, al)
	r.SetS3Hooks(h.hooks())
	ctx := context.Background()
	r.BackupAll(ctx)
	r.BackupAll(ctx)
	if got := al.firing(); len(got) != 0 {
		t.Fatalf("raised %v after two failures, want nothing yet", got)
	}
	for i := 0; i < 4; i++ {
		r.BackupAll(ctx)
	}
	got := al.byKey("upload-stuck:shop/v1")
	if len(al.firing()) != 1 || len(got) != 1 || got[0].Resolved {
		t.Fatalf("raised %v, want upload-stuck:shop/v1 once for six failures", al.firing())
	}
	want := "shop volume v1: its last 3 uploads failed while other uploads to the bucket work. Last reason: " + explained
	if got[0].Title != "Backup off-box upload keeps failing" || got[0].Level != "warning" || got[0].Detail != want {
		t.Errorf("alert = %+v, want detail %q", got[0], want)
	}
	if len(h.results) != 6 {
		t.Errorf("reported %d outcomes, want every upload's (6)", len(h.results))
	}
	up.set(nil)
	r.BackupAll(ctx)
	r.BackupAll(ctx)
	got = al.byKey("upload-stuck:shop/v1")
	if len(got) != 2 || !got[1].Resolved || got[1].Title != "Backup off-box upload works again" || got[1].Detail != "shop volume v1" {
		t.Fatalf("after working uploads: %+v, want the alert ended once", got)
	}

	// The bucket's own alert is on: not raised, whatever the count.
	h.setFailing(true)
	up.set(errors.New("503"))
	for i := 0; i < 4; i++ {
		r.BackupAll(ctx)
	}
	if got := al.byKey("upload-stuck:shop/v1"); len(got) != 2 {
		t.Fatalf("raised next to the bucket's alert: %+v", got[2:])
	}
	// It ended and this volume still fails: raised at its next failure.
	h.setFailing(false)
	r.BackupAll(ctx)
	if got := al.byKey("upload-stuck:shop/v1"); len(got) != 3 || got[2].Resolved || !strings.Contains(got[2].Detail, "its last 5 uploads failed") {
		t.Fatalf("after the bucket's alert ended: %+v, want the volume's alert", got)
	}
	// A working upload in between starts the count again.
	up.set(nil)
	r.BackupAll(ctx)
	up.set(errors.New("503"))
	r.BackupAll(ctx)
	r.BackupAll(ctx)
	up.set(nil)
	r.BackupAll(ctx)
	up.set(errors.New("503"))
	r.BackupAll(ctx)
	r.BackupAll(ctx)
	if got := al.firing(); len(got) != 2 {
		t.Errorf("raised %v: two failures, a working upload, two failures is not three in a row", got)
	}
}

// The provider's text never reaches the stuck alert, with a hook or without one.
func TestStuckAlertNeverCarriesTheRawError(t *testing.T) {
	for _, withHook := range []bool{true, false} {
		up, al, h := &refusingUploader{err: rawS3Error()}, &alertRec{}, &hookRec{}
		r := volumeRunner(t, up, al)
		if withHook {
			r.SetS3Hooks(h.hooks())
		}
		for i := 0; i < StuckAfter; i++ {
			r.BackupAll(context.Background())
		}
		got := al.byKey("upload-stuck:shop/v1")
		if len(got) != 1 {
			t.Fatalf("hook=%v: alerts = %+v, want one", withHook, al.all)
		}
		noMarkers(t, "the alert", got[0].Title+" "+got[0].Detail+" "+got[0].Key)
	}
}

// A volume over the single-upload limit is not an outcome of the bucket: it has its own key, is
// raised once, nothing is reported, and it ends when the backup is sent to S3 again (whatever S3
// answers).
func TestVolumeTooLargeHasItsOwnKey(t *testing.T) {
	up, al, h := &refusingUploader{err: tooLarge()}, &alertRec{}, &hookRec{}
	r := volumeRunner(t, up, al)
	r.SetS3Hooks(S3Hooks{Result: h.hooks().Result})
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		r.BackupAll(ctx)
	}
	if got := al.firing(); len(got) != 1 || got[0] != "toolarge:shop/v1" {
		t.Fatalf("raised %v, want toolarge:shop/v1 once", got)
	}
	a := al.byKey("toolarge:shop/v1")[0]
	if a.Title != "Backup off-box upload failed" || a.Level != "warning" || a.Detail != "shop volume v1 kept locally: "+tooLargeSentence {
		t.Errorf("alert = %+v", a)
	}
	if len(h.results) != 0 {
		t.Fatalf("reported %v about the bucket for a request never sent", h.results)
	}
	recs, _ := r.cat.List(ctx)
	if len(recs) == 0 || recs[0].Location != "local" {
		t.Errorf("catalog %+v, want the backups kept locally", recs)
	}

	// Smaller now, and the bucket refuses it: the size alert ends, the outcome is reported, and no
	// alert is raised here for it.
	up.set(&s3.Error{Op: "put", Status: 403, Code: "AccessDenied"})
	r.BackupAll(ctx)
	tl := al.byKey("toolarge:shop/v1")
	if len(tl) != 2 || !tl[1].Resolved || tl[1].Title != "Backup fits in one S3 upload again" || tl[1].Detail != "shop volume v1" {
		t.Fatalf("toolarge alerts = %+v, want it ended once the backup was sent", tl)
	}
	if len(h.results) != 1 || h.results[0] == nil || len(al.firing()) != 1 {
		t.Fatalf("results %v, raised %v: want the refusal reported and nothing raised", h.results, al.firing())
	}
	// A second time over the limit is a new outage, and not a failed upload of the volume.
	up.set(tooLarge())
	for i := 0; i < 4; i++ {
		r.BackupAll(ctx)
	}
	if got := al.firing(); len(got) != 2 || got[1] != "toolarge:shop/v1" {
		t.Fatalf("raised %v, want toolarge:shop/v1 once more and nothing else", got)
	}
}

// A backup that can't even get its file (the backups directory is unusable) is a backup that was
// not made: the same critical alert, once, ended by the next backup.
func TestBackupFileFailureIsABackupFailed(t *testing.T) {
	al := &alertRec{}
	r := volumeRunner(t, nil, al)
	ctx := context.Background()
	dir := r.cat.Dir()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.BackupAll(ctx)
	r.BackupAll(ctx)
	got := al.byKey("failed:shop/v1")
	if len(al.all) != 1 || len(got) != 1 || got[0].Resolved || got[0].Level != "critical" || got[0].Title != "Backup failed" ||
		!strings.HasPrefix(got[0].Detail, "shop volume v1: creating the backup file: ") {
		t.Fatalf("alerts = %+v, want one critical failed:shop/v1 naming the file step", al.all)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	r.BackupAll(ctx)
	if got := al.byKey("failed:shop/v1"); len(got) != 2 || !got[1].Resolved {
		t.Fatalf("after a working backup: %+v, want it ended", got)
	}
}

// The Mooring-state backup: "could not be made" and "over the limit" have their own keys; a failed
// S3 request is reported and raises nothing until it is the third in a row while the bucket is not
// failing as a whole.
func TestStateBackupKeyClasses(t *testing.T) {
	clock := time.Date(2026, 11, 24, 9, 30, 0, 0, time.UTC)
	b, al := newBucket(), &alertRec{}
	h := &hookRec{}
	r := stateRunner(t, b, al, &clock)
	r.SetS3Hooks(h.hooks())
	ctx := context.Background()
	check := func() { _ = r.Check(ctx); clock = clock.Add(time.Hour) }
	dir := r.cat.Dir()
	const tail = " The backup is kept on the server and the upload is retried every hour."

	// The backup can't be made: a file is where its directory should be.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	check()
	check()
	if got := al.firing(); len(got) != 1 || got[0] != "local:mooring-state" {
		t.Fatalf("raised %v, want local:mooring-state once", got)
	}
	if a := al.byKey("local:mooring-state")[0]; a.Title != "Mooring state backup upload failed" || !strings.HasPrefix(a.Detail, "making the backup: ") ||
		!strings.HasSuffix(a.Detail, tail) {
		t.Errorf("alert = %+v", a)
	}
	if len(h.results) != 0 {
		t.Errorf("reported %v about the bucket", h.results)
	}

	// It can be made, and is over the limit.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	b.failPut = tooLarge()
	for i := 0; i < 4; i++ {
		check()
	}
	lf := al.byKey("local:mooring-state")
	if len(lf) != 2 || !lf[1].Resolved || lf[1].Title != "Mooring state backup can be made and read again" {
		t.Fatalf("local alerts = %+v, want it ended", lf)
	}
	if got := al.firing(); len(got) != 2 || got[1] != "toolarge:mooring-state" {
		t.Fatalf("raised %v, want toolarge:mooring-state once more", got)
	}
	if a := al.byKey("toolarge:mooring-state")[0]; a.Detail != explained+tail {
		t.Errorf("toolarge alert = %+v", a)
	}
	if len(h.results) != 0 {
		t.Errorf("results %v: nothing was sent to the bucket", h.results)
	}

	// It fits, and the bucket refuses it: the size alert ends, the refusal is reported, and with
	// the bucket's own alert on nothing is raised here.
	h.setFailing(true)
	b.failPut = &s3.Error{Op: "put", Status: 403, Code: "AccessDenied"}
	for i := 0; i < 4; i++ {
		check()
	}
	tl := al.byKey("toolarge:mooring-state")
	if len(tl) != 2 || !tl[1].Resolved || tl[1].Title != "Mooring state backup fits in one S3 upload again" {
		t.Fatalf("toolarge alerts = %+v, want it ended", tl)
	}
	if got := al.firing(); len(got) != 2 {
		t.Fatalf("raised %v, want nothing for failed S3 requests", got)
	}
	if len(h.results) != 4 || h.results[0] == nil {
		t.Errorf("results = %v, want every refusal", h.results)
	}

	// The bucket's alert is over (the volumes upload) and the state backup still fails: its own.
	h.setFailing(false)
	check()
	st := al.byKey("upload-stuck:mooring-state")
	want := "Its last 5 uploads failed while other uploads to the bucket work. Last reason: " + explained + tail
	if len(st) != 1 || st[0].Resolved || st[0].Title != "Mooring state backup upload keeps failing" || st[0].Detail != want || st[0].Level != "warning" {
		t.Fatalf("stuck alerts = %+v, want one with detail %q", st, want)
	}
	check()
	if got := al.firing(); len(got) != 3 {
		t.Fatalf("raised %v, want the stuck alert once", got)
	}

	// It works: the alert ends; nothing else is open.
	b.failPut = nil
	check()
	if got := al.byKey("upload-stuck:mooring-state"); len(got) != 2 || !got[1].Resolved || got[1].Title != "Mooring state backup uploads work again" {
		t.Fatalf("stuck alerts = %+v, want it ended", got)
	}
	if h.results[len(h.results)-1] != nil {
		t.Errorf("last reported outcome = %v, want nil", h.results[len(h.results)-1])
	}
	// Three failures in a row with the bucket not failing: the alert comes at the third.
	b.failPut = errors.New("503")
	clock = clock.Add(24 * time.Hour)
	check()
	check()
	if got := al.firing(); len(got) != 3 {
		t.Fatalf("raised %v after two failures", got)
	}
	check()
	if got := al.firing(); len(got) != 4 || got[3] != "upload-stuck:mooring-state" {
		t.Fatalf("raised %v, want the stuck alert at the third failure", got)
	}
}

// The first working upload after a start ends an alert of any kind that an earlier process left
// open.
func TestFirstWorkingUploadEndsEveryKind(t *testing.T) {
	al := &alertRec{}
	r := volumeRunner(t, &refusingUploader{}, al)
	r.BackupAll(context.Background())
	r.BackupAll(context.Background())
	for _, key := range []string{"failed:shop/v1", "local:shop/v1", "toolarge:shop/v1", "upload-stuck:shop/v1"} {
		if got := al.byKey(key); len(got) != 1 || !got[0].Resolved {
			t.Errorf("%s: %+v, want one Resolved", key, got)
		}
	}
	clock := time.Date(2026, 11, 24, 9, 30, 0, 0, time.UTC)
	sal := &alertRec{}
	sr := stateRunner(t, newBucket(), sal, &clock)
	if err := sr.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"local:mooring-state", "toolarge:mooring-state", "upload-stuck:mooring-state"} {
		if got := sal.byKey(key); len(got) != 1 || !got[0].Resolved {
			t.Errorf("%s: %+v, want one Resolved", key, got)
		}
	}
	if len(al.firing())+len(sal.firing()) != 0 {
		t.Errorf("raised %v %v", al.firing(), sal.firing())
	}
}

// Mooring stopping during an upload is not a failed upload.
func TestVolumeUploadShutdownIsNotAFailure(t *testing.T) {
	up, al, h := &refusingUploader{err: context.Canceled}, &alertRec{}, &hookRec{}
	r := volumeRunner(t, up, al)
	r.SetS3Hooks(h.hooks())
	ctx, cancel := context.WithCancel(context.Background())
	r.s3 = &cancelOnPut{refusingUploader: up, cancel: cancel} // the context ends while the upload runs
	r.BackupAll(ctx)
	if len(al.firing()) != 0 || len(h.results) != 0 {
		t.Errorf("alerts %+v, results %v; want none while stopping", al.firing(), h.results)
	}
}

// volumesRunner is a StreamRunner whose `volume ls` answers per app from vols, and fails for the
// apps in lsFails.
type volumesRunner struct {
	fakeRunner
	vols    map[string]string
	lsFails map[string]bool
}

func (v *volumesRunner) RunStreamHeld(ctx context.Context, argv []string, stdout io.Writer, onErr func(string)) error {
	if len(argv) > 3 && argv[0] == "volume" {
		app := strings.TrimPrefix(argv[3], "label=com.docker.compose.project=")
		if v.lsFails[app] {
			return errors.New("docker is not answering")
		}
		_, _ = io.WriteString(stdout, v.vols[app])
		return nil
	}
	return v.fakeRunner.RunStreamHeld(ctx, argv, stdout, onErr)
}

// The cycle hook gets every volume found, only after a cycle that listed all of them, and what the
// runner remembers about a volume that is gone is dropped with it.
func TestGoneVolumesAreForgotten(t *testing.T) {
	cat, dir := testCatalog(t)
	run := &volumesRunner{fakeRunner: fakeRunner{tar: []byte("x")}, vols: map[string]string{"shop": "v1\nv2\n", "blog": "data\n"}, lsFails: map[string]bool{}}
	apps := []string{"shop", "blog"}
	up, al := &refusingUploader{err: tooLarge()}, &alertRec{}
	cfg := Config{Interval: time.Hour, Retention: 3, HelperImage: "b", Key: make([]byte, 32), EnvFileDir: dir}
	r := New(run, fakeSem{}, cat, func() []string { return apps }, up, cfg, al.fn, nil)
	var cycles []map[string]bool
	r.SetCycleHook(func(live map[string]bool) { cycles = append(cycles, live) })
	ctx := context.Background()

	r.BackupAll(ctx)
	want := map[string]bool{"shop/v1": true, "shop/v2": true, "blog/data": true}
	if len(cycles) != 1 || !reflect.DeepEqual(cycles[0], want) {
		t.Fatalf("cycles = %v, want one with %v", cycles, want)
	}
	if got := al.firing(); len(got) != 3 {
		t.Fatalf("raised %v, want the three volumes' toolarge alerts", got)
	}

	// A listing that failed, a busy docker slot, an app list that could not be read: nothing is
	// known to be gone.
	run.lsFails["blog"] = true
	r.BackupAll(ctx)
	run.lsFails["blog"] = false
	r.sem = busySem{}
	r.BackupAll(ctx)
	r.sem = fakeSem{}
	apps = nil
	r.BackupAll(ctx)
	if len(cycles) != 1 || !r.sent["toolarge:blog/data"] {
		t.Fatalf("an incomplete cycle counted as a full one: cycles %v, remembered %v", cycles, r.sent)
	}

	// shop/v2 is removed, and blog with all its volumes.
	apps = []string{"shop"}
	run.vols["shop"] = "v1\n"
	r.BackupAll(ctx)
	if len(cycles) != 2 || !reflect.DeepEqual(cycles[1], map[string]bool{"shop/v1": true}) {
		t.Fatalf("cycles = %v, want the second with shop/v1 only", cycles)
	}
	for key := range r.sent {
		if !strings.HasSuffix(key, ":shop/v1") {
			t.Errorf("still remembered: %s", key)
		}
	}
	// It comes back and is still too large: a new alert, not swallowed by the old memory.
	run.vols["shop"] = "v1\nv2\n"
	r.BackupAll(ctx)
	if got := al.byKey("toolarge:shop/v2"); len(got) != 2 || got[1].Resolved {
		t.Errorf("toolarge:shop/v2 = %+v, want it raised again after the volume came back", got)
	}
	// No apps at all is a complete cycle too.
	apps = []string{}
	r.BackupAll(ctx)
	if len(cycles) != 4 || len(cycles[3]) != 0 || len(r.sent) != 0 || len(r.fails) != 0 {
		t.Errorf("no apps: cycles %v, remembered %v %v", cycles, r.sent, r.fails)
	}
}

// stalledServer accepts connections and never reads from them or answers.
func stalledServer(t *testing.T) (addr string, accepted func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	return ln.Addr().String(), func() int { mu.Lock(); defer mu.Unlock(); return len(conns) }
}

// A peer that accepts the upload and never answers fails the attempt at the deadline: the outcome
// is reported as a failed upload, and the loop goes on to the next volume.
func TestVolumeUploadHasADeadline(t *testing.T) {
	addr, accepted := stalledServer(t)
	cl, err := s3.New(s3.Config{Endpoint: addr, Region: "r1", Bucket: "bk", AccessKeyID: "id", SecretAccessKey: "word",
		UsePathStyle: true, Insecure: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cat, dir := testCatalog(t)
	run := &fakeRunner{volumes: "v1\nv2\n", tar: []byte("x")}
	al, h := &alertRec{}, &hookRec{}
	cfg := Config{Interval: time.Hour, Retention: 3, HelperImage: "b", Key: make([]byte, 32), EnvFileDir: dir}
	r := New(run, fakeSem{}, cat, func() []string { return []string{"shop"} }, cl, cfg, al.fn, nil)
	r.SetS3Hooks(h.hooks())
	r.uploadTimeout = func(int64) time.Duration { return 150 * time.Millisecond }
	done := make(chan struct{})
	go func() { r.BackupAll(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a stalled upload held the backup loop: no deadline")
	}
	if accepted() != 2 || run.runs != 2 {
		t.Fatalf("%d uploads reached the server, %d backups made; want both volumes tried", accepted(), run.runs)
	}
	if len(h.results) != 2 || !errors.Is(h.results[0], context.DeadlineExceeded) || !errors.Is(h.results[1], context.DeadlineExceeded) {
		t.Fatalf("reported %v, want the deadline as a failed upload for each volume", h.results)
	}
	recs, _ := cat.List(context.Background())
	if len(recs) != 2 || recs[0].Location != "local" || recs[1].Location != "local" {
		t.Errorf("catalog %+v, want both backups kept locally", recs)
	}
	if got := al.firing(); len(got) != 0 {
		t.Errorf("raised %v for a failed S3 request", got)
	}

	// The deadline every runner uses: an hour, plus a minute per 64 MiB.
	if fresh := New(run, fakeSem{}, cat, nil, cl, cfg, nil, nil); fresh.uploadTimeout(128<<20) != time.Hour+2*time.Minute {
		t.Errorf("a new runner's deadline for 128 MiB = %v, want 1h2m", fresh.uploadTimeout(128<<20))
	}
	for size, want := range map[int64]time.Duration{0: time.Hour, 64<<20 - 1: time.Hour, 64 << 20: time.Hour + time.Minute, 5 << 30: time.Hour + 80*time.Minute} {
		if got := uploadTimeout(size); got != want {
			t.Errorf("uploadTimeout(%d) = %v, want %v", size, got, want)
		}
	}
}
