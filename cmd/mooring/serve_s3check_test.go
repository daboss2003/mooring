package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/backupsched"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/s3"
	"github.com/daboss2003/mooring/internal/siem"
)

// Stand-ins for what a provider's error response and a request carry: none of them may reach an
// alert, a page or a command's output.
const (
	s3BodyMarker = "PROVIDER-BODY-MARKER"
	s3CredMarker = "CREDENTIAL-MARKER"
)

// rawS3Err is an error whose text looks like a provider's raw answer.
func rawS3Err() error {
	return errors.New("s3: status 403: <Error><Code>AccessDenied</Code><Message>" + s3BodyMarker +
		"</Message><AWSAccessKeyId>" + s3CredMarker + "</AWSAccessKeyId></Error>")
}

func noS3Markers(t *testing.T, where, text string) {
	t.Helper()
	for _, m := range []string{s3BodyMarker, s3CredMarker, "<Error>", "<Message>"} {
		if strings.Contains(text, m) {
			t.Errorf("%s carries %q: %q", where, m, text)
		}
	}
}

// fakeExplain swaps s3Explain for one that answers from the error's kind, so the tests hold
// whatever sentences internal/s3 uses.
func fakeExplain(t *testing.T) {
	t.Helper()
	old := s3Explain
	s3Explain = func(err error, tg s3.Target) (string, string) {
		if err == nil {
			return "", ""
		}
		var se *s3.Error
		if errors.As(err, &se) && se.Code != "" {
			return "explained " + se.Code + " for " + tg.Bucket, "hint for " + se.Code
		}
		return "explained failure for " + tg.Bucket, "generic hint"
	}
	t.Cleanup(func() { s3Explain = old })
}

// lockedBuf is a goroutine-safe log sink.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// scriptedCheck is an s3Health check that answers from a script (the last answer repeats) and
// records the write flag of every call.
type scriptedCheck struct {
	mu     sync.Mutex
	script []error
	writes []bool
}

func (c *scriptedCheck) fn(ctx context.Context, prefix string, write bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, write)
	i := min(len(c.writes)-1, len(c.script)-1)
	return c.script[i]
}

func (c *scriptedCheck) calls() []bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]bool(nil), c.writes...)
}

type healthRig struct {
	h      *s3Health
	alerts *alertstore.Store
	logs   *lockedBuf
	check  *scriptedCheck
}

func newHealthRig(t *testing.T, script ...error) *healthRig {
	t.Helper()
	fakeExplain(t)
	_, alerts := serveAlerts(t)
	r := &healthRig{alerts: alerts, logs: &lockedBuf{}, check: &scriptedCheck{script: script}}
	log := slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r.h = newS3Health("backups.s3", s3.Target{Bucket: "bk", Region: "r1", Endpoint: "s3.example.com"}, "pfx/", r.check.fn,
		alerts, alert.Outbox{Target: "backups", Kind: "backup", DedupeKey: backupS3CheckDedupe},
		"The bucket can't be used", "Uploads are failing", "The bucket works again.", log)
	return r
}

// rows are the outbox rows of the rig's alert, oldest first.
func (r *healthRig) rows(t *testing.T) []alertstore.OutboxRow {
	t.Helper()
	all, err := r.alerts.PendingOutbox(100)
	if err != nil {
		t.Fatal(err)
	}
	var out []alertstore.OutboxRow
	for _, row := range all {
		if row.DedupeKey == backupS3CheckDedupe {
			out = append(out, row)
		}
	}
	return out
}

// checkFound records err as the outcome of a full check (with the write test) that ran just now.
func checkFound(h *s3Health, err error) {
	h.mu.Lock()
	seq := h.okSeq
	h.mu.Unlock()
	h.checkResult(err, seq)
}

func refusedCheck(stage string, status int, code string) error {
	return &s3.CheckError{Stage: stage, Err: &s3.Error{Op: stage, Status: status, Code: code}}
}

// A check that works: one INFO line, no alert, the state says so.
func TestS3CheckOK(t *testing.T) {
	r := newHealthRig(t, nil)
	r.h.checkNow(context.Background())
	if got := r.check.calls(); len(got) != 1 || !got[0] {
		t.Fatalf("check calls (write flags) = %v, want one with the write test", got)
	}
	logs := r.logs.String()
	if strings.Count(logs, "level=INFO") != 1 || !strings.Contains(logs, "the bucket is usable") || strings.Contains(logs, "level=WARN") {
		t.Errorf("logs:\n%s", logs)
	}
	if rows := r.rows(t); len(rows) != 0 {
		t.Errorf("alert rows after a working check: %+v", rows)
	}
	st := r.h.state()
	if !st.Checked || !st.OK || st.Sentence != "" || st.At.IsZero() {
		t.Errorf("state = %+v", st)
	}
	bs := r.h.backupStatus()
	if !bs.Configured || bs.Bucket != "bk" || bs.Endpoint != "s3.example.com" || !bs.Checked || !bs.OK {
		t.Errorf("backup status = %+v", bs)
	}
}

// A test object that can't be deleted is a warning only: no alert, the bucket counts as usable,
// and the write test is not repeated.
func TestS3CheckDeleteFailureWarnsOnly(t *testing.T) {
	r := newHealthRig(t, refusedCheck("delete", 403, "AccessDenied"))
	r.h.checkNow(context.Background())
	logs := r.logs.String()
	if strings.Count(logs, "level=WARN") != 1 || !strings.Contains(logs, "could not be deleted") {
		t.Errorf("logs:\n%s", logs)
	}
	if rows := r.rows(t); len(rows) != 0 {
		t.Fatalf("a delete-only failure alerted: %+v", rows)
	}
	st := r.h.state()
	if !st.OK || st.Sentence != "explained AccessDenied for bk" || st.Hint != "hint for AccessDenied" {
		t.Errorf("state = %+v, want usable with the delete warning", st)
	}
	if r.h.failing() || r.h.problem() != "" {
		t.Errorf("a delete-only failure counts as failing (problem %q)", r.h.problem())
	}
	if r.h.due() {
		t.Error("a refused delete is checked again: another write test, another test object left behind")
	}
}

// A bucket that can't be used: a WARN line and one alert in plain words, however many re-checks
// fail the same way; a re-check that works ends it, once.
func TestS3CheckFailureAlertsOnceAndResolves(t *testing.T) {
	missing := refusedCheck("list", 404, "NoSuchBucket")
	r := newHealthRig(t, missing, missing, missing, nil)
	for i := 0; i < 3; i++ {
		r.h.checkNow(context.Background())
	}
	rows := r.rows(t)
	if len(rows) != 1 {
		t.Fatalf("%d alert rows after 3 failed checks, want 1: %+v", len(rows), rows)
	}
	want := "The bucket can't be used: explained NoSuchBucket for bk. What to do: hint for NoSuchBucket."
	if got := rows[0]; got.Summary != want || got.Transition != "firing" || got.Kind != "backup" || got.Level != alert.LevelWarning || got.Target != "backups" {
		t.Errorf("alert = %+v, want summary %q", got, want)
	}
	logs := r.logs.String()
	if strings.Count(logs, "level=WARN") != 1 || !strings.Contains(logs, `problem="explained NoSuchBucket for bk"`) || !strings.Contains(logs, "err=") {
		t.Errorf("want one WARN with the sentence and the technical error; logs:\n%s", logs)
	}
	if !r.h.failing() || r.h.problem() != "explained NoSuchBucket for bk. What to do: hint for NoSuchBucket." {
		t.Errorf("failing=%v problem=%q", r.h.failing(), r.h.problem())
	}
	if bs := r.h.backupStatus(); bs.OK || !bs.Checked || bs.Sentence != "explained NoSuchBucket for bk" || bs.Hint != "hint for NoSuchBucket" {
		t.Errorf("backup status = %+v", bs)
	}

	r.h.checkNow(context.Background()) // works
	rows = r.rows(t)
	if len(rows) != 2 || rows[1].Transition != "resolved" || rows[1].Summary != "The bucket works again." {
		t.Fatalf("after recovery: %+v, want one resolved row", rows)
	}
	if openInfra(t, r.alerts, "backup") != 0 || r.h.failing() {
		t.Error("the alert is still open after a working check")
	}
	r.h.checkNow(context.Background())
	r.h.uploadResult(nil)
	if rows := r.rows(t); len(rows) != 2 {
		t.Errorf("more rows after it was resolved: %+v", rows)
	}
}

// A new reason during an outage is not a second alert: the open alert keeps its first text, and the
// page and the log carry the new reason.
func TestS3CheckNewReasonIsNotASecondAlert(t *testing.T) {
	r := newHealthRig(t, refusedCheck("list", 404, "NoSuchBucket"), refusedCheck("write", 403, "AccessDenied"))
	r.h.checkNow(context.Background())
	r.h.checkNow(context.Background())
	rows := r.rows(t)
	if len(rows) != 1 || !strings.Contains(rows[0].Summary, "NoSuchBucket") {
		t.Fatalf("rows = %+v, want the one alert of the outage with its first reason", rows)
	}
	if got := r.h.problem(); !strings.Contains(got, "AccessDenied") {
		t.Errorf("the page still shows the old reason: %q", got)
	}
	if logs := r.logs.String(); strings.Count(logs, "level=WARN") != 2 || !strings.Contains(logs, "explained AccessDenied for bk") {
		t.Errorf("the new reason is not logged at WARN:\n%s", logs)
	}
}

// A working upload ends the bucket's alert; a refused upload raises it again, at once.
func TestS3UploadResultResolvesAndReports(t *testing.T) {
	r := newHealthRig(t, refusedCheck("write", 403, "AccessDenied"))
	r.h.checkNow(context.Background())
	if len(r.rows(t)) != 1 {
		t.Fatalf("rows = %+v", r.rows(t))
	}
	r.h.uploadResult(nil)
	rows := r.rows(t)
	if len(rows) != 2 || rows[1].Transition != "resolved" || r.h.failing() {
		t.Fatalf("after a working upload: rows %+v failing=%v", rows, r.h.failing())
	}
	r.h.uploadResult(&s3.Error{Op: "put", Status: 404, Code: "NoSuchBucket"})
	if !r.h.failing() || r.h.problem() != "explained NoSuchBucket for bk. What to do: hint for NoSuchBucket." {
		t.Errorf("after a failed upload: failing=%v problem=%q", r.h.failing(), r.h.problem())
	}
	rows = r.rows(t)
	if len(rows) != 3 || rows[2].Transition != "firing" ||
		rows[2].Summary != "The bucket can't be used: explained NoSuchBucket for bk. What to do: hint for NoSuchBucket." {
		t.Errorf("a refused upload did not raise the bucket's alert at once: %+v", rows)
	}
}

// The provider's text never reaches the alert or the state.
func TestS3CheckNeverShowsTheRawError(t *testing.T) {
	r := newHealthRig(t, &s3.CheckError{Stage: "list", Err: rawS3Err()})
	r.h.checkNow(context.Background())
	rows := r.rows(t)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	noS3Markers(t, "the alert", rows[0].Summary)
	bs := r.h.backupStatus()
	noS3Markers(t, "the page status", bs.Sentence+" "+bs.Hint+" "+r.h.problem())
	if !strings.Contains(r.logs.String(), s3BodyMarker) {
		t.Error("the log lost the technical error")
	}
}

// An alert left open by the process before a restart is ended by the first working check, and a
// first failed check after a restart does not record it a second time.
func TestS3CheckAdoptsAnAlertFromBeforeARestart(t *testing.T) {
	before := alert.Outbox{Target: "backups", Kind: "backup", Level: alert.LevelWarning,
		Transition: "firing", Summary: "raised before the restart", DedupeKey: backupS3CheckDedupe}
	r := newHealthRig(t, nil)
	if err := r.alerts.EnqueueInfra(context.Background(), before); err != nil {
		t.Fatal(err)
	}
	r.h.checkNow(context.Background())
	rows := r.rows(t)
	if len(rows) != 2 || rows[1].Transition != "resolved" {
		t.Fatalf("rows = %+v, want the earlier alert resolved", rows)
	}

	// Still failing after the restart: the alert that is open is the alert; nothing is added to it.
	missing := refusedCheck("list", 404, "NoSuchBucket")
	r3 := newHealthRig(t, missing, missing, nil)
	if err := r3.alerts.EnqueueInfra(context.Background(), before); err != nil {
		t.Fatal(err)
	}
	r3.h.checkNow(context.Background())
	r3.h.checkNow(context.Background())
	if rows := r3.rows(t); len(rows) != 1 || rows[0].Summary != "raised before the restart" {
		t.Fatalf("a failed check after a restart recorded the open alert again: %+v", rows)
	}
	if !r3.h.failing() {
		t.Error("the bucket is not shown as failing")
	}
	r3.h.checkNow(context.Background()) // works
	if rows := r3.rows(t); len(rows) != 2 || rows[1].Transition != "resolved" || openInfra(t, r3.alerts, "backup") != 0 {
		t.Fatalf("after recovery: %+v, want the adopted alert resolved once", rows)
	}

	// Nothing open: a working check records nothing.
	r2 := newHealthRig(t, nil)
	r2.h.checkNow(context.Background())
	if rows := r2.rows(t); len(rows) != 0 {
		t.Errorf("a resolve without an open alert: %+v", rows)
	}
}

// The loop: a check shortly after start with the write test; while failing, re-checks; once a
// write has worked, none at all.
func TestS3CheckLoopCadence(t *testing.T) {
	r := newHealthRig(t, refusedCheck("list", 404, "NoSuchBucket"), refusedCheck("list", 404, "NoSuchBucket"), nil)
	r.h.delay, r.h.every = time.Millisecond, 5*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	r.h.start(ctx, &wg)
	deadline := time.Now().Add(5 * time.Second)
	for len(r.check.calls()) < 3 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(60 * time.Millisecond) // many re-check intervals
	cancel()
	wg.Wait()
	calls := r.check.calls()
	if len(calls) != 3 {
		t.Fatalf("%d checks (write flags %v), want 3: two failing, one working, then none while it works", len(calls), calls)
	}
	for i, w := range calls {
		if !w {
			t.Errorf("check %d ran without the write test before any write had worked", i+1)
		}
	}
	rows := r.rows(t)
	if len(rows) != 2 || rows[0].Transition != "firing" || rows[1].Transition != "resolved" {
		t.Errorf("rows = %+v, want one alert and its end", rows)
	}
}

// Starting the check never waits for S3: with a check that blocks until its context ends, start
// has already returned, and stopping Mooring during a check is not a failure.
func TestS3CheckStartDoesNotBlock(t *testing.T) {
	fakeExplain(t)
	_, alerts := serveAlerts(t)
	entered := make(chan struct{})
	var once sync.Once
	block := func(ctx context.Context, prefix string, write bool) error {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		return &s3.CheckError{Stage: "list", Err: ctx.Err()}
	}
	logs := &lockedBuf{}
	h := newS3Health("backups.s3", s3.Target{Bucket: "bk"}, "", block, alerts,
		alert.Outbox{Target: "backups", Kind: "backup", DedupeKey: backupS3CheckDedupe}, "can't be used", "uploads failing", "works again", slog.New(slog.NewTextHandler(logs, nil)))
	h.delay = 0
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	returned := make(chan struct{})
	go func() { h.start(ctx, &wg); close(returned) }()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("start waits for the check")
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the check never ran")
	}
	if st := h.state(); st.Checked {
		t.Fatalf("state = %+v while the check is still running", st)
	}
	cancel()
	wg.Wait()
	if st := h.state(); st.Checked || openInfra(t, alerts, "backup") != 0 {
		t.Errorf("stopping during a check was recorded as an outcome: %+v", st)
	}
}

// A check that hangs is cut off by its own deadline and counts as failing.
func TestS3CheckHangIsBounded(t *testing.T) {
	fakeExplain(t)
	_, alerts := serveAlerts(t)
	hang := func(ctx context.Context, prefix string, write bool) error {
		<-ctx.Done()
		return &s3.CheckError{Stage: "list", Err: ctx.Err()}
	}
	h := newS3Health("backups.s3", s3.Target{Bucket: "bk"}, "", hang, alerts,
		alert.Outbox{Target: "backups", Kind: "backup", DedupeKey: backupS3CheckDedupe}, "can't be used", "uploads failing", "works again", serveQuietLog())
	h.timeout = 20 * time.Millisecond
	done := make(chan struct{})
	go func() { h.checkNow(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a hanging check is not bounded")
	}
	if !h.failing() || openInfra(t, alerts, "backup") != 1 {
		t.Errorf("a timed-out check: failing=%v open=%d, want failing with its alert", h.failing(), openInfra(t, alerts, "backup"))
	}
}

func TestS3CheckDefaults(t *testing.T) {
	if s3CheckTimeout != 30*time.Second || s3Recheck != 10*time.Minute || s3CheckDelay > time.Minute {
		t.Errorf("delay %s, timeout %s, re-check %s", s3CheckDelay, s3CheckTimeout, s3Recheck)
	}
	cl, err := s3ClientFor(&config.BackupS3{Bucket: "bk", Endpoint: "s3.example.com", Region: "r1", AccessKeyID: "id", SecretAccessKey: "word"})
	if err != nil {
		t.Fatal(err)
	}
	b := newBackupS3Health(cl, "p/", nil, serveQuietLog())
	a := newArchiveS3Health(cl, "p/", nil, serveQuietLog())
	if b.outbox.Kind != "backup" || b.outbox.DedupeKey != "backup:s3" || b.outbox.Target != "backups" || b.outbox.Level != alert.LevelWarning {
		t.Errorf("backups.s3 alert = %+v", b.outbox)
	}
	if a.outbox.Kind != kindSecLogsArchiveFailed || a.outbox.DedupeKey != "security-logs:archive-s3" || a.outbox.Target != "security-logs" {
		t.Errorf("archive alert = %+v", a.outbox)
	}
	if b.outbox.DedupeKey == a.outbox.DedupeKey || a.outbox.DedupeKey == "security-logs:archive" || b.outbox.DedupeKey == "backup:mooring-state" {
		t.Error("each S3 block's check needs a dedupe key of its own")
	}
	if b.writesLeft != s3WriteTests || b.delay != s3CheckDelay || b.every != s3Recheck || b.timeout != s3CheckTimeout || b.prefix != "p/" || b.target.Bucket != "bk" {
		t.Errorf("health = %+v", b)
	}
	// A nil follower (no S3 block) is safe to ask.
	var none *s3Health
	none.uploadResult(errors.New("x"))
	none.start(context.Background(), &sync.WaitGroup{})
	if none.problem() != "" || none.state().Checked {
		t.Error("a nil follower reports a state")
	}
}

// backupAlertFn: the dedupe key is the alert's key, never its text, so a repeat with another
// reason is the same alert and the runner's "resolved" ends it; a "resolved" with nothing open
// records nothing.
func TestBackupAlertDedupeKeyIsStable(t *testing.T) {
	_, alerts := serveAlerts(t)
	fn := backupAlertFn(newOutageSink(alerts, serveQuietLog()))
	rows := func() []alertstore.OutboxRow {
		t.Helper()
		out, err := alerts.PendingOutbox(100)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	fn(backupsched.Alert{Key: "local:shop/data", Level: "warning", Title: "Backup off-box upload works again", Detail: "shop volume data", Resolved: true})
	if got := rows(); len(got) != 0 {
		t.Fatalf("a resolved with no alert open recorded %+v", got)
	}
	fn(backupsched.Alert{Key: "local:shop/data", Level: "warning", Title: "Backup off-box upload failed", Detail: "shop volume data kept locally: reason one."})
	fn(backupsched.Alert{Key: "local:shop/data", Level: "warning", Title: "Backup off-box upload failed", Detail: "shop volume data kept locally: reason one."})
	fn(backupsched.Alert{Key: "local:shop/data", Level: "warning", Title: "Backup off-box upload failed", Detail: "shop volume data kept locally: reason two."})
	fn(backupsched.Alert{Key: "local:blog/data", Level: "warning", Title: "Backup off-box upload failed", Detail: "blog volume data kept locally: reason one."})
	got := rows()
	if len(got) != 2 {
		t.Fatalf("rows = %+v, want 2 (one alert per outage: neither the repeat nor the new reason is a second one)", got)
	}
	if got[0].DedupeKey != "backup:local:shop/data" || got[1].DedupeKey != "backup:local:blog/data" {
		t.Errorf("dedupe keys = %q %q", got[0].DedupeKey, got[1].DedupeKey)
	}
	if got[0].Summary != "Backup off-box upload failed: shop volume data kept locally: reason one." || got[0].Kind != "backup" || got[0].Target != "backups" || got[0].Transition != "firing" {
		t.Errorf("row = %+v", got[0])
	}
	for _, r := range got {
		if strings.Contains(r.DedupeKey, "reason") {
			t.Errorf("the dedupe key carries the error's text: %q", r.DedupeKey)
		}
	}
	fn(backupsched.Alert{Key: "local:shop/data", Level: "warning", Title: "Backup off-box upload works again", Detail: "shop volume data", Resolved: true})
	open, err := alerts.OpenInfraAlerts(context.Background(), "backup")
	if err != nil {
		t.Fatal(err)
	}
	if _, still := open["backup:local:shop/data"]; still || len(open) != 1 {
		t.Errorf("open after the resolve = %v, want only blog's", open)
	}
	if got := rows(); got[len(got)-1].Transition != "resolved" || got[len(got)-1].Summary != "Backup off-box upload works again: shop volume data" {
		t.Errorf("last row = %+v", got[len(got)-1])
	}
	backupAlertFn(nil)(backupsched.Alert{Key: "x"})                                 // no sink: nothing to do
	backupAlertFn(newOutageSink(nil, serveQuietLog()))(backupsched.Alert{Key: "x"}) // no store: nothing to do
}

func TestS3Text(t *testing.T) {
	for _, c := range []struct{ s, h, want string }{
		{"the bucket is missing", "create it", "the bucket is missing. What to do: create it."},
		{"The bucket is missing.", "Create it.", "The bucket is missing. What to do: Create it."},
		{"no hint", "", "no hint."},
		{"", "only a hint", "What to do: only a hint."},
		{"", "", ""},
	} {
		if got := s3Text(c.s, c.h); got != c.want {
			t.Errorf("s3Text(%q, %q) = %q, want %q", c.s, c.h, got, c.want)
		}
	}
	fakeExplain(t)
	if got := s3ExplainFor(s3.Target{Bucket: "bk"})(&s3.Error{Status: 404, Code: "NoSuchBucket"}); got != "explained NoSuchBucket for bk. What to do: hint for NoSuchBucket." {
		t.Errorf("s3ExplainFor = %q", got)
	}
}

// failingBucket fails List or Get with err (the bucket of both CLI readers).
type failingBucket struct {
	listErr, getErr error
	objs            []s3.Object
}

func (b *failingBucket) List(ctx context.Context, prefix string) ([]s3.Object, error) {
	return b.objs, b.listErr
}

func (b *failingBucket) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	return nil, 0, b.getErr
}

// `restore --from-s3`: a refused request is printed as the sentence and the hint, with what was
// being done; the provider's text is not printed.
func TestRestoreFromS3ExplainsARefusedRequest(t *testing.T) {
	fakeExplain(t)
	cfgPath, dataDir, good, names := restoreS3Host(t)
	use := func(b restoreBucket) {
		restoreBucketFor = func(*config.BackupS3) (restoreBucket, error) { return b, nil }
	}

	use(&failingBucket{listErr: &s3.Error{Op: "list", Status: 404, Code: "NoSuchBucket"}})
	var out bytes.Buffer
	err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from-s3", "latest", "--force"}, &out)
	want := "listing s3://state/pfx/mooring-state/: explained NoSuchBucket for state. What to do: hint for NoSuchBucket."
	if err == nil || err.Error() != want {
		t.Fatalf("list refused: err = %v, want %q", err, want)
	}
	var se *s3.Error
	if !errors.As(err, &se) {
		t.Error("the technical error is no longer reachable from the returned one")
	}

	use(&failingBucket{listErr: rawS3Err()})
	err = restoreRun(context.Background(), []string{"--config", cfgPath, "--from-s3", "list"}, &out)
	if err == nil || err.Error() != "listing s3://state/pfx/mooring-state/: explained failure for state. What to do: generic hint." {
		t.Fatalf("list failed: err = %v", err)
	}
	noS3Markers(t, "restore's output", err.Error()+out.String())

	// The listing works, the download is refused.
	objs, lerr := good.List(context.Background(), "pfx/mooring-state/")
	if lerr != nil {
		t.Fatal(lerr)
	}
	use(&failingBucket{objs: objs, getErr: rawS3Err()})
	err = restoreRun(context.Background(), []string{"--config", cfgPath, "--from-s3", names[2], "--force"}, &out)
	want = "downloading s3://state/pfx/mooring-state/" + names[2] + ": explained failure for state. What to do: generic hint."
	if err == nil || err.Error() != want {
		t.Fatalf("download refused: err = %v, want %q", err, want)
	}
	noS3Markers(t, "restore's output", err.Error()+out.String())
	if backupRows(t, dataDir) != 3 {
		t.Error("the live database changed")
	}
	noLeftovers(t, dataDir)
}

// `security-logs fetch`: the same for its listing and its downloads.
func TestSecurityLogsFetchExplainsARefusedRequest(t *testing.T) {
	fakeExplain(t)
	target := s3.Target{Bucket: "logs", Region: "r1", Endpoint: "s3.example.com"}
	from, to := secLogsT0.Add(-time.Hour), secLogsT0.Add(time.Hour)
	var out bytes.Buffer

	err := secLogsFetch(context.Background(), &failingBucket{listErr: &s3.Error{Op: "list", Status: 403, Code: "AccessDenied"}},
		target, "siem/", from, to, t.TempDir(), &out)
	want := "listing s3://logs/siem/v1/: explained AccessDenied for logs. What to do: hint for AccessDenied."
	if err == nil || err.Error() != want {
		t.Fatalf("list refused: err = %v, want %q", err, want)
	}

	err = secLogsFetch(context.Background(), &failingBucket{listErr: rawS3Err()}, target, "siem/", from, to, t.TempDir(), &out)
	if err == nil || err.Error() != "listing s3://logs/siem/v1/: explained failure for logs. What to do: generic hint." {
		t.Fatalf("list failed: err = %v", err)
	}
	noS3Markers(t, "fetch's output", err.Error()+out.String())

	key := "siem/v1/" + secLogsT0.Format("2006/01/02/15") + "/web-1-0001.seal.json"
	err = secLogsFetch(context.Background(), &failingBucket{objs: []s3.Object{{Key: key, Size: 10}}, getErr: rawS3Err()},
		target, "siem/", from, to, t.TempDir(), &out)
	want = "downloading s3://logs/" + key + ": explained failure for logs. What to do: generic hint."
	if err == nil || err.Error() != want {
		t.Fatalf("download refused: err = %v, want %q", err, want)
	}
	noS3Markers(t, "fetch's output", err.Error()+out.String())
}

// The archive's bucket is followed from the start of security logs: a failed check shows on the
// Security page before any upload was tried and raises the archive's alert under its own key; a
// working upload clears both; removing the block ends an alert left open.
func TestSecurityLogsArchiveS3CheckWiring(t *testing.T) {
	fakeExplain(t)
	cfg := serveSecLogsConfig(t)
	// No request is sent in this test: the check waits s3CheckDelay and no segment is due.
	cfg.SecurityLogs.Archive.S3 = &config.BackupS3{Bucket: "logs", Endpoint: "127.0.0.1:9", Region: "r1",
		AccessKeyID: "id", SecretAccessKey: "word", Prefix: "siem/", Insecure: true}
	db, alerts := serveAlerts(t)
	s := openSecurityLogs(context.Background(), cfg, alerts, db, serveQuietLog())
	if !s.running() || s.arch == nil || s.archS3 == nil {
		s.close()
		t.Fatalf("running=%v archive=%v check=%v (failed %q)", s.running(), s.arch != nil, s.archS3 != nil, s.failed)
	}
	if got := s.archS3; got.prefix != "siem/" || got.target.Bucket != "logs" || got.outbox.DedupeKey != archiveS3CheckDedupe {
		t.Errorf("check = prefix %q target %+v key %q", got.prefix, got.target, got.outbox.DedupeKey)
	}
	if st := s.webSource().Status(); !st.ArchiveOn || st.ArchiveErr != "" {
		t.Errorf("before the check: %+v", st)
	}

	checkFound(s.archS3, &s3.CheckError{Stage: "list", Err: &s3.Error{Op: "list", Status: 404, Code: "NoSuchBucket"}})
	if got, want := s.webSource().Status().ArchiveErr, "explained NoSuchBucket for logs. What to do: hint for NoSuchBucket."; got != want {
		t.Errorf("ArchiveErr = %q, want %q", got, want)
	}
	open, err := alerts.OpenInfraAlerts(context.Background(), kindSecLogsArchiveFailed)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := open[archiveS3CheckDedupe]; !ok || len(open) != 1 {
		t.Fatalf("open archive alerts = %v, want the check's", open)
	}
	rows, _ := alerts.PendingOutbox(10)
	if len(rows) != 1 || !strings.HasPrefix(rows[0].Summary, "The S3 bucket for the security-log archive (security_logs.archive.s3) can't be used, so security logs are kept on this host only: explained NoSuchBucket") {
		t.Errorf("rows = %+v", rows)
	}

	s.archS3.uploadResult(nil)
	if got := s.webSource().Status().ArchiveErr; got != "" {
		t.Errorf("ArchiveErr after a working upload = %q", got)
	}
	if openInfra(t, alerts, kindSecLogsArchiveFailed) != 0 {
		t.Error("the check's alert is still open after a working upload")
	}

	// Failing again, then the block is removed from the config: the next start ends the alert.
	checkFound(s.archS3, &s3.CheckError{Stage: "write", Err: &s3.Error{Op: "put", Status: 403, Code: "AccessDenied"}})
	s.close()
	if openInfra(t, alerts, kindSecLogsArchiveFailed) != 1 {
		t.Fatal("the check's alert didn't open again")
	}
	cfg.SecurityLogs.Archive.S3 = nil
	s2 := openSecurityLogs(context.Background(), cfg, alerts, db, serveQuietLog())
	defer s2.close()
	if s2.archS3 != nil || openInfra(t, alerts, kindSecLogsArchiveFailed) != 0 {
		t.Errorf("without the block: check=%v open=%d", s2.archS3 != nil, openInfra(t, alerts, kindSecLogsArchiveFailed))
	}
}

// End to end with the real client and the real s3.Explain against a local stand-in for the
// provider: a bucket that doesn't exist is alerted at the check in plain words, without anything of
// the provider's answer, and the alert ends once the bucket is there.
func TestS3CheckAgainstAMissingBucket(t *testing.T) {
	var exists atomic.Bool
	var puts, deletes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !exists.Load() {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<Error><Code>NoSuchBucket</Code><Message>"+s3BodyMarker+"</Message><BucketName>"+s3CredMarker+"</BucketName><RequestId>REQ-ID-MARKER</RequestId></Error>")
			return
		}
		switch r.Method {
		case http.MethodGet:
			io.WriteString(w, "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
		case http.MethodPut:
			puts.Add(1)
		case http.MethodDelete:
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	cl, err := s3ClientFor(&config.BackupS3{Bucket: "bk-missing", Endpoint: u.Host, Region: "r1", AccessKeyID: "id", SecretAccessKey: "word", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	_, alerts := serveAlerts(t)
	logs := &lockedBuf{}
	h := newBackupS3Health(cl, "pfx/", alerts, slog.New(slog.NewTextHandler(logs, nil)))

	h.checkNow(context.Background())
	rows, err := alerts.PendingOutbox(10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %+v, %v; want the check's alert", rows, err)
	}
	const lead = "The S3 bucket for backups (backups.s3) can't be used, so backups are kept on this server only: "
	sum := rows[0].Summary
	if !strings.HasPrefix(sum, lead) || !strings.Contains(sum, "bk-missing") || !strings.Contains(sum, " What to do: ") || rows[0].DedupeKey != "backup:s3" {
		t.Errorf("alert = %+v", rows[0])
	}
	bs := h.backupStatus()
	for _, text := range []string{sum, bs.Sentence, bs.Hint, h.problem()} {
		noS3Markers(t, "what the operator reads", text)
		if strings.Contains(text, "REQ-ID-MARKER") || strings.Contains(text, "pfx/") {
			t.Errorf("a request id or a key reached the operator: %q", text)
		}
	}
	if bs.OK || !bs.Checked || bs.Sentence == "" || bs.Hint == "" {
		t.Errorf("status = %+v", bs)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "NoSuchBucket") {
		t.Errorf("the log lacks the technical error:\n%s", logs.String())
	}
	if puts.Load() != 0 {
		t.Error("a write was tried on a bucket that can't be listed")
	}

	exists.Store(true) // the operator created the bucket
	h.checkNow(context.Background())
	if openInfra(t, alerts, "backup") != 0 || h.failing() {
		t.Errorf("after the bucket was created: open=%d failing=%v", openInfra(t, alerts, "backup"), h.failing())
	}
	if puts.Load() != 1 || deletes.Load() != 1 {
		t.Errorf("write test: %d put(s), %d delete(s); want one each", puts.Load(), deletes.Load())
	}
}

// countingAlerts counts what reaches the alert store. The store itself drops a repeat of an
// unsent row; once that row was delivered a repeat would be sent again, so the follower must not
// hand it over at all.
type countingAlerts struct {
	infraAlerts
	mu      sync.Mutex
	firing  int
	resolve int
}

func (c *countingAlerts) EnqueueInfra(ctx context.Context, o alert.Outbox) error {
	c.mu.Lock()
	if o.Transition == "firing" {
		c.firing++
	} else {
		c.resolve++
	}
	c.mu.Unlock()
	return c.infraAlerts.EnqueueInfra(ctx, o)
}

func TestS3CheckDoesNotRepeatItsAlertPerRecheck(t *testing.T) {
	missing := refusedCheck("list", 404, "NoSuchBucket")
	r := newHealthRig(t, missing, missing, missing, missing, nil)
	c := &countingAlerts{infraAlerts: r.alerts}
	r.h.alerts = c
	for i := 0; i < 4; i++ {
		r.h.checkNow(context.Background())
	}
	if c.firing != 1 || c.resolve != 0 {
		t.Fatalf("4 failed checks handed over %d firing and %d resolved, want 1 and 0", c.firing, c.resolve)
	}
	r.h.checkNow(context.Background())
	r.h.checkNow(context.Background())
	r.h.uploadResult(nil)
	if c.firing != 1 || c.resolve != 1 {
		t.Errorf("after recovery: %d firing, %d resolved; want 1 and 1", c.firing, c.resolve)
	}
}

// fakeInfra is an alert store that keeps every row it is handed, as the real one does once the row
// before it was delivered: a "firing" handed over twice is two messages. It can fail on demand.
type fakeInfra struct {
	mu          sync.Mutex
	rows        []alert.Outbox
	failOpen    int // the next n OpenInfraAlerts calls fail
	failEnqueue int // the next n EnqueueInfra calls fail
}

func (f *fakeInfra) EnqueueInfra(ctx context.Context, o alert.Outbox) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failEnqueue > 0 {
		f.failEnqueue--
		return errors.New("database is locked")
	}
	f.rows = append(f.rows, o)
	return nil
}

func (f *fakeInfra) OpenInfraAlerts(ctx context.Context, kind string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOpen > 0 {
		f.failOpen--
		return nil, errors.New("database is locked")
	}
	out := map[string]string{}
	for _, o := range f.rows {
		if o.Kind != kind {
			continue
		}
		if o.Transition == "firing" {
			out[o.DedupeKey] = o.Target
		} else {
			delete(out, o.DedupeKey)
		}
	}
	return out, nil
}

// n counts the rows of one transition under key.
func (f *fakeInfra) n(key, transition string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, o := range f.rows {
		if o.DedupeKey == key && o.Transition == transition {
			n++
		}
	}
	return n
}

func (f *fakeInfra) fails(open, enqueue int) {
	f.mu.Lock()
	f.failOpen, f.failEnqueue = open, enqueue
	f.mu.Unlock()
}

// CloseInfraAlert ends an open alert the way the store does: a "resolved" row nobody is sent.
func (f *fakeInfra) CloseInfraAlert(ctx context.Context, o alert.Outbox) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	o.Transition, o.Summary = "resolved", "closed: "+o.Summary
	f.rows = append(f.rows, o)
	return nil
}

// prune removes every row under key, as the alert store's retention does to a "firing" row a week
// after it was sent.
func (f *fakeInfra) prune(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kept := f.rows[:0]
	for _, o := range f.rows {
		if o.DedupeKey != key {
			kept = append(kept, o)
		}
	}
	f.rows = kept
}

func (f *fakeInfra) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rows)
}

var errS3Timeout = errors.New("context deadline exceeded")

func TestSetupBackupS3(t *testing.T) {
	fakeExplain(t)
	log := serveQuietLog()
	good := &config.BackupS3{Bucket: "bk", Endpoint: "s3.example.com", Region: "r1", AccessKeyID: "id", SecretAccessKey: "word"}
	stale := alert.Outbox{Target: "backups", Kind: "backup", Level: alert.LevelWarning, Transition: "firing",
		Summary: "raised by the process before", DedupeKey: backupS3CheckDedupe}

	// Not set: an alert left open is ended.
	store := &fakeInfra{rows: []alert.Outbox{stale}}
	if got := setupBackupS3(nil, true, store, log); got.client != nil || got.health != nil || got.status != nil || got.err != nil {
		t.Errorf("no block: %+v", got)
	}
	if store.n(backupS3CheckDedupe, "resolved") != 1 || store.rows[1].Summary != "backups.s3 is no longer set." {
		t.Errorf("rows = %+v, want the stale alert ended", store.rows)
	}

	// Set but not a usable block, and set with no way to make a backup: one alert with the reason,
	// the same reason on the page, and no second alert at the next start.
	for _, tc := range []struct {
		what     string
		sc       *config.BackupS3
		storeOK  bool
		sentence string
	}{
		{"invalid block", &config.BackupS3{Bucket: "bk"}, true, "backups.s3 in config.yaml is incomplete or not valid, so nothing is uploaded"},
		{"no backup store", good, false, "backups can't be encrypted on this server (encryption_key is not a usable key), so nothing is uploaded to backups.s3"},
	} {
		store := &fakeInfra{}
		var got backupS3Setup
		for start := 0; start < 3; start++ {
			got = setupBackupS3(tc.sc, tc.storeOK, store, log)
		}
		if got.client != nil || got.health != nil || got.err == nil || got.status == nil {
			t.Fatalf("%s: %+v", tc.what, got)
		}
		st := got.status()
		if !st.Configured || !st.Checked || st.OK || st.Bucket != "bk" || st.At.IsZero() || st.Sentence != tc.sentence ||
			st.Hint != "run mooring config check, fix what it reports, then restart Mooring" {
			t.Errorf("%s: page status = %+v", tc.what, st)
		}
		want := "The S3 bucket for backups (backups.s3) can't be used, so backups are kept on this server only: " + tc.sentence +
			". What to do: run mooring config check, fix what it reports, then restart Mooring."
		if len(store.rows) != 1 || store.rows[0].Summary != want || store.rows[0].Transition != "firing" ||
			store.rows[0].Kind != "backup" || store.rows[0].DedupeKey != "backup:s3" || store.rows[0].Level != alert.LevelWarning || store.rows[0].Target != "backups" {
			t.Errorf("%s: rows after 3 starts = %+v, want one alert %q", tc.what, store.rows, want)
		}

		// An alert the process before left open stays the alert (not ended, not doubled).
		store = &fakeInfra{rows: []alert.Outbox{stale}}
		setupBackupS3(tc.sc, tc.storeOK, store, log)
		if len(store.rows) != 1 {
			t.Errorf("%s with an alert open: rows = %+v, want it kept as it is", tc.what, store.rows)
		}
	}

	// Usable: the follower owns the alert. Nothing is recorded at start; the stale alert ends when
	// the bucket is seen to work.
	store = &fakeInfra{rows: []alert.Outbox{stale}}
	got := setupBackupS3(good, true, store, log)
	if got.client == nil || got.health == nil || got.err != nil || got.status == nil || len(store.rows) != 1 {
		t.Fatalf("usable block: %+v, rows %+v", got, store.rows)
	}
	if st := got.status(); !st.Configured || st.Checked || st.Bucket != "bk" {
		t.Errorf("before the check: %+v", st)
	}
	if !got.health.readWarns {
		t.Error("the backups follower would call a test object that can't be read back a failure")
	}
	checkFound(got.health, nil)
	if store.n(backupS3CheckDedupe, "resolved") != 1 || !got.status().OK {
		t.Errorf("after a working check: rows %+v", store.rows)
	}
}

func TestS3Refusal(t *testing.T) {
	e := func(status int, code string) error { return &s3.Error{Op: "put", Status: status, Code: code} }
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{e(403, "AccessDenied"), true},
		{e(403, ""), true},
		{e(403, "SignatureDoesNotMatch"), true},
		{e(404, "NoSuchBucket"), true},
		{e(404, "NoSuchKey"), false},
		{e(404, ""), true}, // a put: not an S3 answer, the endpoint is something else
		{&s3.Error{Op: "list", Status: 404}, true},
		{&s3.Error{Op: "get", Status: 404}, false}, // about that object's URL, not the bucket
		{&s3.Error{Op: "delete", Status: 404}, false},
		{&s3.Error{Op: "get", Status: 404, Code: "NoSuchBucket"}, true},
		{e(301, "PermanentRedirect"), true},
		{e(307, "TemporaryRedirect"), true},
		{e(308, ""), true},
		{e(400, "AuthorizationHeaderMalformed"), true},
		{e(400, "IllegalLocationConstraintException"), true},
		{e(400, "EntityTooLarge"), false},
		{e(400, ""), false},
		{e(429, "SlowDown"), false},
		{e(500, "InternalError"), false},
		{e(503, "SlowDown"), false},
		{e(408, "RequestTimeout"), false},
		{errS3Timeout, false},
		{errors.New("dial tcp: connection refused"), false},
		{fmt.Errorf("uploading: %w", e(403, "AccessDenied")), true},
		{s3.ErrTooLarge, false},
		{fmt.Errorf("%w (%w)", s3.ErrTooLarge, e(403, "AccessDenied")), false},
	} {
		if got := s3Refusal(tc.err); got != tc.want {
			t.Errorf("s3Refusal(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// gatedCheck blocks each check until released, then answers with what release gave it.
type gatedCheck struct {
	entered chan bool // the write flag of the check that started
	answer  chan error
}

func (g *gatedCheck) fn(ctx context.Context, prefix string, write bool) error {
	g.entered <- write
	return <-g.answer
}

// The Security page shows "Failing" for any ArchiveErr, so the text is empty unless an upload's S3
// request or the bucket's check failed: the archiver's own Err() can hold the reason of a waiting
// segment while uploads work.
func TestArchiveErrText(t *testing.T) {
	for _, tc := range []struct {
		uploadFailed         bool
		archErr, check, want string
	}{
		{false, "", "", ""},
		{false, "segment web-1-0002 waits for web-1-0001", "", ""},
		{true, "the provider is failing", "", "the provider is failing"},
		{true, "the provider is failing", "the bucket is gone", "the provider is failing"},
		{false, "", "the bucket is gone", "the bucket is gone"},
		{false, "segment web-1-0002 waits for web-1-0001", "the bucket is gone", "the bucket is gone"},
		{true, "", "", "the last upload to S3 failed"},
	} {
		if got := archiveErrText(tc.uploadFailed, tc.archErr, tc.check); got != tc.want {
			t.Errorf("archiveErrText(%v, %q, %q) = %q, want %q", tc.uploadFailed, tc.archErr, tc.check, got, tc.want)
		}
	}
}

// The archiver's Result hook hands the outcome to the bucket's follower, whose state the page
// shows. (Whether uploads are happening is the archiver's own Failing: TestArchiveStatus.)
func TestSecurityLogsArchiveResultDrivesTheStatus(t *testing.T) {
	fakeExplain(t)
	cfg := serveSecLogsConfig(t)
	// No request is sent in this test: the check waits s3CheckDelay and no segment is due.
	cfg.SecurityLogs.Archive.S3 = &config.BackupS3{Bucket: "logs", Endpoint: "127.0.0.1:9", Region: "r1",
		AccessKeyID: "id", SecretAccessKey: "word", Prefix: "siem/", Insecure: true}
	db, alerts := serveAlerts(t)
	s := openSecurityLogs(context.Background(), cfg, alerts, db, serveQuietLog())
	defer s.close()
	if s.archS3 == nil || s.archSink == nil {
		t.Fatalf("check=%v sink=%v", s.archS3 != nil, s.archSink != nil)
	}
	if !s.archS3.target.Insecure {
		t.Error("the follower's target lost the block's insecure setting")
	}
	status := func() string { return s.webSource().Status().ArchiveErr }
	if got := status(); got != "" {
		t.Fatalf("ArchiveErr at start = %q", got)
	}
	s.archiveResult(errS3Timeout) // one failed request that was not a refusal: the bucket is not failing yet
	if s.archS3.failing() || s.archS3.state().UploadProblem == "" {
		t.Errorf("after one timeout: bucket failing=%v, state %+v", s.archS3.failing(), s.archS3.state())
	}
	s.archiveResult(nil)
	if got := status(); got != "" {
		t.Errorf("ArchiveErr after a working upload = %q", got)
	}
	s.archiveResult(&s3.Error{Op: "get", Status: 403, Code: "AccessDenied"})
	if got := status(); got != "explained AccessDenied for logs. What to do: hint for AccessDenied." || !s.archS3.failing() {
		t.Errorf("ArchiveErr after a refused request = %q, failing=%v", got, s.archS3.failing())
	}
}

// `restore --from-s3` names the bucket to s3.Explain with the block's insecure setting, so the
// plain-HTTP/HTTPS mismatch sentences can appear.
func TestRestoreFromS3TargetCarriesInsecure(t *testing.T) {
	cfgPath, _, _, _ := restoreS3Host(t)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(strings.Replace(string(raw), "    bucket: \"state\"\n", "    bucket: \"state\"\n    insecure: true\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []s3.Target
	old := s3Explain
	s3Explain = func(err error, tg s3.Target) (string, string) { got = append(got, tg); return "x", "y" }
	t.Cleanup(func() { s3Explain = old })
	restoreBucketFor = func(*config.BackupS3) (restoreBucket, error) {
		return &failingBucket{listErr: &s3.Error{Op: "list", Status: 403}}, nil
	}
	var out bytes.Buffer
	if err := restoreRun(context.Background(), []string{"--config", cfgPath, "--from-s3", "list"}, &out); err == nil {
		t.Fatal("the refused listing was not reported")
	}
	if len(got) != 1 || !got[0].Insecure || got[0].Bucket != "state" {
		t.Errorf("Explain was given %+v, want the target with Insecure set", got)
	}
}

// security_logs.archive.s3 set but not a usable block: no check will ever run, so the archive's
// check alert says why, once, however often Mooring starts.
func TestSecurityLogsArchiveBlockNotUsableAlertsOnce(t *testing.T) {
	cfg := serveSecLogsConfig(t)
	cfg.SecurityLogs.Archive.S3 = &config.BackupS3{Bucket: "logs"}
	db, alerts := serveAlerts(t)
	for start := 0; start < 2; start++ {
		s := openSecurityLogs(context.Background(), cfg, alerts, db, serveQuietLog())
		if !s.running() || s.arch != nil || s.archS3 != nil {
			t.Fatalf("running=%v archive=%v check=%v", s.running(), s.arch != nil, s.archS3 != nil)
		}
		// The Security page: the archive is set and failing, with the reason. Not "Off".
		const wantErr = "security_logs.archive.s3 in config.yaml is incomplete or not valid, so nothing is archived. What to do: run mooring config check, fix what it reports, then restart Mooring."
		if st := s.webSource().Status(); !st.ArchiveOn || st.ArchiveErr != wantErr || st.ArchiveNote != "" {
			t.Errorf("status = on %v, err %q, note %q; want on and failing with %q", st.ArchiveOn, st.ArchiveErr, st.ArchiveNote, wantErr)
		}
		s.close()
	}
	rows, err := alerts.PendingOutbox(10)
	if err != nil {
		t.Fatal(err)
	}
	want := "The S3 bucket for the security-log archive (security_logs.archive.s3) can't be used, so security logs are kept on this host only: " +
		"security_logs.archive.s3 in config.yaml is incomplete or not valid, so nothing is archived. What to do: run mooring config check, fix what it reports, then restart Mooring."
	if len(rows) != 1 || rows[0].Summary != want || rows[0].DedupeKey != archiveS3CheckDedupe || rows[0].Kind != kindSecLogsArchiveFailed || rows[0].Transition != "firing" {
		t.Fatalf("rows after two starts = %+v, want one alert %q", rows, want)
	}
	// The block is removed: the alert ends.
	cfg.SecurityLogs.Archive.S3 = nil
	s := openSecurityLogs(context.Background(), cfg, alerts, db, serveQuietLog())
	defer s.close()
	if openInfra(t, alerts, kindSecLogsArchiveFailed) != 0 {
		t.Error("the alert is still open after the block was removed")
	}
	if st := s.webSource().Status(); st.ArchiveOn || st.ArchiveErr != "" {
		t.Errorf("no archive block: status = on %v, err %q; want off", st.ArchiveOn, st.ArchiveErr)
	}
}

// listExplain is fakeExplain that tells the "writes work, listing is denied" answer apart.
func listExplain(t *testing.T) {
	t.Helper()
	old := s3Explain
	s3Explain = func(err error, tg s3.Target) (string, string) {
		var ce *s3.CheckError
		if errors.As(err, &ce) && ce.Stage == "list" && ce.Wrote {
			return "can write to " + tg.Bucket + " but can't list it", "allow listing"
		}
		return old(err, tg)
	}
	t.Cleanup(func() { s3Explain = old })
}

type fakeArchive struct {
	last    time.Time
	behind  int
	failing string
	waiting string
}

func (f fakeArchive) LastArchived() time.Time { return f.last }

func (f fakeArchive) Behind() int { return f.behind }

func (f fakeArchive) Failing() (string, bool) { return f.failing, f.failing != "" }

func (f fakeArchive) Waiting() string { return f.waiting }

func TestArchiveStatus(t *testing.T) {
	at := time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		a         fakeArchive
		check     string
		err, note string
	}{
		{"works", fakeArchive{last: at}, "", "", ""},
		{"a segment waits while uploads work", fakeArchive{waiting: "segment web-1 was not uploaded"}, "", "", "segment web-1 was not uploaded"},
		// The regression: a failure on this host stops every upload. Failing, not "a segment is waiting".
		{"a failure on this host", fakeArchive{failing: "segment web-1: record the upload: disk full", behind: 3}, "", "segment web-1: record the upload: disk full", ""},
		{"a failure on this host, and a segment waits", fakeArchive{failing: "disk full", waiting: "segment web-1 was not uploaded"}, "", "disk full", ""},
		{"a refused request", fakeArchive{failing: "the bucket is gone"}, "the bucket is gone. What to do: create it.", "the bucket is gone", ""},
		{"the bucket's check fails before any upload", fakeArchive{}, "the bucket is gone. What to do: create it.", "the bucket is gone. What to do: create it.", ""},
		{"the check fails and a segment waits", fakeArchive{waiting: "segment web-1 was not uploaded"}, "the bucket is gone.", "the bucket is gone.", ""},
	} {
		var st siem.Status
		archiveStatus(&st, tc.a, tc.check)
		if !st.ArchiveOn || st.ArchiveErr != tc.err || st.ArchiveNote != tc.note || st.ArchiveBehind != tc.a.behind || !st.LastArchived.Equal(tc.a.last) {
			t.Errorf("%s: status = %+v, want err %q note %q", tc.name, st, tc.err, tc.note)
		}
	}
}
