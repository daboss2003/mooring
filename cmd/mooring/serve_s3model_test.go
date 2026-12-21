package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/backupsched"
	"github.com/daboss2003/mooring/internal/backupstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/s3"
	"github.com/daboss2003/mooring/internal/store"
)

// The alert model of the S3 blocks, as timelines over the real s3Health and the real alert store:
// what an operator is sent over days of backups, restarts and outages.

// ledger is the real alert store, with every row it took recorded in order, and store errors on
// demand. The store itself drops a repeat of an unsent row, so the rows alone would hide a "firing"
// handed over twice; the ledger counts what was handed over.
type ledger struct {
	*alertstore.Store
	db *store.DB

	mu          sync.Mutex
	took        []alert.Outbox
	closed      []string
	failOpen    int // the next n OpenInfraAlerts calls fail
	failEnqueue int // the next n EnqueueInfra calls fail
}

func newLedger(t *testing.T) *ledger {
	t.Helper()
	db, alerts := serveAlerts(t)
	return &ledger{Store: alerts, db: db}
}

func (l *ledger) EnqueueInfra(ctx context.Context, o alert.Outbox) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failEnqueue > 0 {
		l.failEnqueue--
		return errors.New("database is locked")
	}
	if err := l.Store.EnqueueInfra(ctx, o); err != nil {
		return err
	}
	l.took = append(l.took, o)
	return nil
}

func (l *ledger) OpenInfraAlerts(ctx context.Context, kind string) (map[string]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failOpen > 0 {
		l.failOpen--
		return nil, errors.New("database is locked")
	}
	return l.Store.OpenInfraAlerts(ctx, kind)
}

func (l *ledger) CloseInfraAlert(ctx context.Context, o alert.Outbox) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.Store.CloseInfraAlert(ctx, o); err != nil {
		return err
	}
	l.closed = append(l.closed, o.DedupeKey)
	return nil
}

func (l *ledger) fails(open, enqueue int) {
	l.mu.Lock()
	l.failOpen, l.failEnqueue = open, enqueue
	l.mu.Unlock()
}

// n is how many rows of transition the store took under key, and holds: both must agree.
func (l *ledger) n(t *testing.T, key, transition string) int {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	handed := 0
	for _, o := range l.took {
		if o.DedupeKey == key && o.Transition == transition {
			handed++
		}
	}
	var rows int
	// Not the rows CloseInfraAlert records: nobody is told about those.
	if err := l.db.QueryRow(`SELECT COUNT(*) FROM alert_outbox WHERE rule_id=0 AND dedupe_key=? AND transition=?
		AND summary NOT IN ('The volume no longer exists.', 'This alert is no longer raised.')`,
		key, transition).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != handed {
		t.Fatalf("%s %s: %d rows in the store, %d handed over", key, transition, rows, handed)
	}
	return handed
}

// want checks the count of "firing" and "resolved" rows under key.
func (l *ledger) want(t *testing.T, when, key string, firing, resolved int) {
	t.Helper()
	if f, r := l.n(t, key, "firing"), l.n(t, key, "resolved"); f != firing || r != resolved {
		t.Fatalf("%s: %s has %d firing and %d resolved, want %d and %d\n%s", when, key, f, r, firing, resolved, l.dump())
	}
}

// keys is every dedupe key the store took a row under.
func (l *ledger) keys() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]int{}
	for _, o := range l.took {
		out[o.DedupeKey]++
	}
	return out
}

func (l *ledger) dump() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var b strings.Builder
	for _, o := range l.took {
		fmt.Fprintf(&b, "  %-9s %s: %s\n", o.Transition, o.DedupeKey, o.Summary)
	}
	return b.String()
}

// summary is the text of the i-th row under key.
func (l *ledger) summary(key string, i int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, o := range l.took {
		if o.DedupeKey == key {
			if i == 0 {
				return o.Summary
			}
			i--
		}
	}
	return ""
}

// prune deletes every row under key, as the store's retention does a week after a row was sent.
func (l *ledger) prune(t *testing.T, key string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.db.Exec(`DELETE FROM alert_outbox WHERE dedupe_key=?`, key); err != nil {
		t.Fatal(err)
	}
	kept := l.took[:0]
	for _, o := range l.took {
		if o.DedupeKey != key {
			kept = append(kept, o)
		}
	}
	l.took = kept
}

// Answers of a bucket.
var (
	errNoBucketList = &s3.CheckError{Stage: "list", Err: &s3.Error{Op: "list", Status: 404, Code: "NoSuchBucket"}}
	errNoBucketPut  = &s3.Error{Op: "put", Status: 404, Code: "NoSuchBucket"}
	err503Put       = &s3.Error{Op: "put", Status: 503, Code: "SlowDown"}
)

const (
	simBucketGone    = "bucket bk doesn't exist in r1. What to do: create the bucket, or fix the name in config.yaml."
	simRefusedPrefix = backupS3FailingText + ": "
	simUploadsPrefix = backupS3UploadsText + ": "
	simResolved      = "The S3 bucket for backups (backups.s3) works again."
)

// sim is one server over simulated time: a bucket that answers checks and uploads as the test says,
// 20 volumes and the state backup uploaded on the hour, and the process following backups.s3, which
// a restart replaces.
type sim struct {
	t       *testing.T
	led     *ledger
	now     time.Time
	check   func() error            // the bucket's answer to a check (with the write test)
	put     func(what string) error // its answer to an upload
	targets []string
	h       *s3Health
	result  func(error)
}

func newSim(t *testing.T) *sim {
	t.Helper()
	s := &sim{t: t, led: newLedger(t), now: time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC),
		check: func() error { return nil }, put: func(string) error { return nil }}
	for i := 1; i <= 20; i++ {
		s.targets = append(s.targets, fmt.Sprintf("shop/v%02d", i))
	}
	s.targets = append(s.targets, "mooring-state")
	return s
}

func simHealth(alerts infraAlerts, check func() error, now func() time.Time) *s3Health {
	h := newS3Health("backups.s3", s3.Target{Bucket: "bk", Region: "r1", Endpoint: "s3.example.com"}, "pfx/",
		func(context.Context, string, bool) error { return check() }, alerts,
		alert.Outbox{Target: "backups", Kind: "backup", DedupeKey: backupS3CheckDedupe},
		backupS3FailingText, backupS3UploadsText, simResolved, serveQuietLog())
	h.readWarns, h.now = true, now
	return h
}

// start is a (re)start of Mooring: a new follower and sink, and the check after start.
func (s *sim) start() {
	s.h = simHealth(s.led, func() error { return s.check() }, func() time.Time { return s.now })
	s.result = backupS3Hooks(s.h, newOutageSink(s.led, serveQuietLog())).Result
	s.h.checkNow(context.Background())
}

// run lets d pass in steps of ten minutes: a re-check when one is due (or a restart, with
// restarts), and every upload on the hour.
func (s *sim) run(d time.Duration, restarts bool) {
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(10 * time.Minute)
		if restarts {
			s.start()
		} else if s.h.due() {
			s.h.checkNow(context.Background())
		}
		if s.now.Minute() == 0 {
			for _, what := range s.targets {
				s.result(s.put(what))
			}
		}
	}
}

// A bucket that is missing when Mooring starts, 20 volumes and the state backup, hourly backups
// for a week: one alert. Created: one "works again". With a restart every ten minutes too.
func TestTimelineMissingBucketAtStart(t *testing.T) {
	for _, restarts := range []bool{false, true} {
		t.Run(fmt.Sprintf("restarts=%v", restarts), func(t *testing.T) {
			s := newSim(t)
			s.check = func() error { return errNoBucketList }
			s.put = func(string) error { return errNoBucketPut }
			s.start()
			s.led.want(t, "after the first check", backupS3CheckDedupe, 1, 0)
			s.run(7*24*time.Hour, restarts)
			s.led.want(t, "after a week", backupS3CheckDedupe, 1, 0)
			if got, want := s.led.summary(backupS3CheckDedupe, 0), simRefusedPrefix+simBucketGone; got != want {
				t.Errorf("alert = %q, want %q", got, want)
			}
			if st := s.h.backupStatus(); st.OK || !st.Checked || st.Sentence != "bucket bk doesn't exist in r1" {
				t.Errorf("page = %+v", st)
			}
			s.check, s.put = func() error { return nil }, func(string) error { return nil }
			s.run(24*time.Hour, restarts)
			s.led.want(t, "a day after the bucket was created", backupS3CheckDedupe, 1, 1)
			if got := s.led.summary(backupS3CheckDedupe, 1); got != simResolved {
				t.Errorf("resolved = %q", got)
			}
			if got := s.led.keys(); len(got) != 1 {
				t.Errorf("rows under other keys: %v", got)
			}
			if st := s.h.backupStatus(); !st.OK || st.Sentence != "" || !st.UploadFailedAt.IsZero() {
				t.Errorf("page after recovery = %+v", st)
			}
		})
	}
}

// A healthy start, the bucket is deleted later: one alert, at the first refused upload, not one per
// volume. Fixed: one "works again".
func TestTimelineBucketDeletedAfterAHealthyStart(t *testing.T) {
	for _, restarts := range []bool{false, true} {
		t.Run(fmt.Sprintf("restarts=%v", restarts), func(t *testing.T) {
			s := newSim(t)
			s.start()
			s.run(2*24*time.Hour, restarts)
			if got := s.led.keys(); len(got) != 0 {
				t.Fatalf("two healthy days recorded %v", got)
			}
			s.check = func() error { return errNoBucketList }
			s.put = func(string) error { return errNoBucketPut }
			if !restarts {
				// The first refused upload raises it, before the other 20 are tried.
				s.result(s.put(s.targets[0]))
				s.led.want(t, "after the first refused upload", backupS3CheckDedupe, 1, 0)
			}
			s.run(5*24*time.Hour, restarts)
			s.led.want(t, "after five days without the bucket", backupS3CheckDedupe, 1, 0)
			if got, want := s.led.summary(backupS3CheckDedupe, 0), simRefusedPrefix+simBucketGone; got != want {
				t.Errorf("alert = %q, want %q", got, want)
			}
			s.check, s.put = func() error { return nil }, func(string) error { return nil }
			s.run(24*time.Hour, restarts)
			s.led.want(t, "after it was fixed", backupS3CheckDedupe, 1, 1)
			if got := s.led.keys(); len(got) != 1 {
				t.Errorf("rows under other keys: %v", got)
			}
		})
	}
}

// A provider that answers 503 to every second upload for a week: no alert. The page shows the last
// failure while the newest attempt is a failed one, and never "Not working".
func TestTimelineAlternatingFailures(t *testing.T) {
	s := newSim(t)
	n := 0
	s.put = func(string) error {
		if n++; n%2 == 1 {
			return err503Put
		}
		return nil
	}
	s.start()
	for day := 0; day < 7; day++ {
		s.run(24*time.Hour, false)
		if s.h.failing() {
			t.Fatalf("day %d: the bucket counts as failing", day)
		}
	}
	if got := s.led.keys(); len(got) != 0 {
		t.Fatalf("alternating failures alerted: %v\n%s", got, s.led.dump())
	}
	s.result(nil)
	s.result(err503Put)
	st := s.h.backupStatus()
	if !st.OK || st.UploadFailedAt != s.now || st.UploadProblem != "the storage provider is failing or throttling requests" {
		t.Errorf("page after a failed upload = %+v, want OK with the last failure", st)
	}
	s.result(nil)
	if st := s.h.backupStatus(); !st.OK || !st.UploadFailedAt.IsZero() || st.UploadProblem != "" {
		t.Errorf("page after a working upload = %+v, want the failure gone", st)
	}
	// Two in a row, then one that works, then two again: still not three in a row.
	for _, err := range []error{err503Put, err503Put, nil, err503Put, err503Put} {
		s.result(err)
	}
	if s.h.failing() || len(s.led.keys()) != 0 {
		t.Errorf("failing=%v rows=%v after 2 failures, a working upload, 2 failures", s.h.failing(), s.led.keys())
	}
}

// Uploads that fail without a refusal: the alert comes at the third in a row, says uploads are
// failing with the last reason, and ends at the first working upload. A refusal raises it at once,
// in the words of a bucket that can't be used.
func TestUploadFailuresRaiseTheBlockAlert(t *testing.T) {
	s := newSim(t)
	s.start()
	timeout := fmt.Errorf("put: %w", context.DeadlineExceeded)
	s.result(err503Put)
	s.result(timeout)
	s.led.want(t, "after two failed uploads", backupS3CheckDedupe, 0, 0)
	if st := s.h.backupStatus(); !st.OK || st.UploadProblem == "" {
		t.Fatalf("page after two failed uploads = %+v, want OK with the last failure", st)
	}
	s.result(timeout)
	s.led.want(t, "after the third", backupS3CheckDedupe, 1, 0)
	want := simUploadsPrefix + "s3.example.com didn't answer in time. What to do: check endpoint in config.yaml and the network between this server and it."
	if got := s.led.summary(backupS3CheckDedupe, 0); got != want {
		t.Errorf("alert = %q, want %q", got, want)
	}
	if st := s.h.backupStatus(); st.OK || !st.Checked || st.Sentence != "s3.example.com didn't answer in time" {
		t.Errorf("page = %+v, want failing with the last reason", st)
	}
	s.put = func(string) error { return err503Put }
	s.run(24*time.Hour, false) // 21 more an hour; no re-check has anything to add
	s.led.want(t, "after many more", backupS3CheckDedupe, 1, 0)
	if st := s.h.backupStatus(); st.Sentence != "the storage provider is failing or throttling requests" {
		t.Errorf("the page keeps an old reason: %+v", st)
	}
	s.put = func(string) error { return nil }
	s.result(nil)
	s.led.want(t, "after a working upload", backupS3CheckDedupe, 1, 1)

	// A refusal: at once.
	for _, refused := range []error{
		&s3.Error{Op: "put", Status: 403, Code: "AccessDenied"},
		&s3.Error{Op: "put", Status: 404},
		&s3.Error{Op: "get", Status: 301, Code: "PermanentRedirect"},
	} {
		s := newSim(t)
		s.start()
		s.result(refused)
		s.led.want(t, fmt.Sprint(refused), backupS3CheckDedupe, 1, 0)
		if got := s.led.summary(backupS3CheckDedupe, 0); !strings.HasPrefix(got, simRefusedPrefix) || !strings.Contains(got, " What to do: ") {
			t.Errorf("%v: alert = %q", refused, got)
		}
	}
	// A 404 with no code for one object's get or delete is not about the bucket: it counts as one
	// failed upload.
	s = newSim(t)
	s.start()
	s.result(&s3.Error{Op: "get", Status: 404})
	s.result(&s3.Error{Op: "delete", Status: 404})
	s.led.want(t, "after two 404s that are not S3's", backupS3CheckDedupe, 0, 0)
	s.result(&s3.Error{Op: "get", Status: 404})
	s.led.want(t, "after the third", backupS3CheckDedupe, 1, 0)
	if got := s.led.summary(backupS3CheckDedupe, 0); !strings.HasPrefix(got, simUploadsPrefix) {
		t.Errorf("alert = %q, want the failing-uploads text", got)
	}
}

// What ends the alert, and what does not: a failed upload ends nothing, nor does a failed check;
// an alert an earlier process left open is kept until a write has worked.
func TestBlockAlertEndsOnlyWhenAWriteWorked(t *testing.T) {
	s := newSim(t)
	s.start()
	s.result(errNoBucketPut)
	s.led.want(t, "raised", backupS3CheckDedupe, 1, 0)

	// A new process, the bucket still missing, then only failed attempts of every kind.
	s.check = func() error { return errNoBucketList }
	s.start()
	s.result(err503Put)
	s.check = func() error {
		return &s3.CheckError{Stage: "write", Err: &s3.Error{Op: "put", Status: 403, Code: "AccessDenied"}}
	}
	s.h.checkNow(context.Background())
	s.led.want(t, "after failed checks and uploads in a new process", backupS3CheckDedupe, 1, 0)

	// A new process whose first upload fails before its check ran: nothing has worked, so the alert
	// stays; nothing is failing as far as this process knows, so it is not raised again either.
	s.h = simHealth(s.led, func() error { return nil }, func() time.Time { return s.now })
	s.h.uploadResult(err503Put)
	s.led.want(t, "one failed upload before the first check", backupS3CheckDedupe, 1, 0)
	// The check's write test works: that ends it.
	s.h.checkNow(context.Background())
	s.led.want(t, "after a check whose write test worked", backupS3CheckDedupe, 1, 1)

	// Raised by refused uploads in this process, then a check that works: its write test worked, so
	// the alert ends. The next refused upload is a new outage.
	s.result = s.h.uploadResult
	s.result(errNoBucketPut)
	s.led.want(t, "raised again", backupS3CheckDedupe, 2, 1)
	if s.h.due() {
		t.Fatal("a re-check is due for an alert the uploads raised: only an upload ends it")
	}
	s.h.checkNow(context.Background())
	s.led.want(t, "after a working write test", backupS3CheckDedupe, 2, 2)
}

// The store deletes a row a week after it was sent. The process that raised the alert does not
// raise it again, and still sends its "works again". A process started after that week sends one
// more "firing" for an outage that is still on (documented).
func TestBlockAlertAfterTheStoresRetention(t *testing.T) {
	s := newSim(t)
	s.check = func() error { return errNoBucketList }
	s.put = func(string) error { return errNoBucketPut }
	s.start()
	s.run(8*24*time.Hour, false)
	s.led.want(t, "after eight days", backupS3CheckDedupe, 1, 0)
	s.led.prune(t, backupS3CheckDedupe)
	s.run(3*24*time.Hour, false)
	s.led.want(t, "after the row was pruned, same process", backupS3CheckDedupe, 0, 0)
	s.check, s.put = func() error { return nil }, func(string) error { return nil }
	s.run(time.Hour, false)
	s.led.want(t, "after recovery", backupS3CheckDedupe, 0, 1)

	// The same with a restart after the prune: one more firing, then nothing.
	s = newSim(t)
	s.check = func() error { return errNoBucketList }
	s.put = func(string) error { return errNoBucketPut }
	s.start()
	s.led.prune(t, backupS3CheckDedupe)
	s.run(24*time.Hour, true)
	s.led.want(t, "restarts after the prune", backupS3CheckDedupe, 1, 0)
}

// The alert store fails when the alert is raised, and when it is ended: the next outcome hands it
// over again; it is neither lost nor recorded twice.
func TestBlockAlertSurvivesStoreErrors(t *testing.T) {
	for _, tc := range []struct {
		name          string
		open, enqueue int
	}{{"reading the open alerts fails", 1, 0}, {"recording the row fails", 0, 1}, {"both, twice", 2, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSim(t)
			s.start()
			s.led.fails(tc.open, tc.enqueue)
			s.result(errNoBucketPut)
			s.led.want(t, "while the store fails", backupS3CheckDedupe, 0, 0)
			if !s.h.failing() {
				t.Fatal("the page does not show the bucket as failing")
			}
			for i := 0; i < 6; i++ {
				s.result(errNoBucketPut)
			}
			s.led.want(t, "after later outcomes", backupS3CheckDedupe, 1, 0)

			s.led.fails(tc.open, tc.enqueue)
			s.result(nil)
			s.led.want(t, "resolve while the store fails", backupS3CheckDedupe, 1, 0)
			for i := 0; i < 6; i++ {
				s.result(nil)
			}
			s.led.want(t, "after later outcomes", backupS3CheckDedupe, 1, 1)
		})
	}

	// The runners' sink: the same, for an alert and for its end.
	led := newLedger(t)
	sink := newOutageSink(led, serveQuietLog())
	fn := backupAlertFn(sink)
	const key = "backup:local:shop/data"
	led.fails(0, 1)
	fn(backupsched.Alert{Key: "local:shop/data", Level: "warning", Title: "Backup off-box upload failed"})
	led.want(t, "sink: while the store fails", key, 0, 0)
	sink.retry()
	sink.retry()
	led.want(t, "sink: after a retry", key, 1, 0)
	fn(backupsched.Alert{Key: "local:shop/data", Level: "warning", Title: "Backup off-box upload failed"})
	led.want(t, "sink: the same alert again", key, 1, 0)
	led.fails(1, 0)
	fn(backupsched.Alert{Key: "local:shop/data", Level: "warning", Title: "works again", Resolved: true})
	led.want(t, "sink: resolve while the store fails", key, 1, 0)
	sink.retry()
	sink.retry()
	led.want(t, "sink: after a retry", key, 1, 1)
	// A firing the store never took, overtaken by its resolve: nothing is sent.
	led.fails(0, 1)
	fn(backupsched.Alert{Key: "local:shop/other", Level: "warning", Title: "failed"})
	fn(backupsched.Alert{Key: "local:shop/other", Level: "warning", Title: "works again", Resolved: true})
	sink.retry()
	led.want(t, "sink: a firing overtaken by its resolve", "backup:local:shop/other", 0, 0)
	// After the retention: the process that raised it does not raise it again, and ends it.
	fn(backupsched.Alert{Key: "toolarge:shop/data", Level: "warning", Title: "too large"})
	led.prune(t, "backup:toolarge:shop/data")
	fn(backupsched.Alert{Key: "toolarge:shop/data", Level: "warning", Title: "too large"})
	led.want(t, "sink: after the row was pruned", "backup:toolarge:shop/data", 0, 0)
	fn(backupsched.Alert{Key: "toolarge:shop/data", Level: "warning", Title: "fits again", Resolved: true})
	led.want(t, "sink: resolved after the row was pruned", "backup:toolarge:shop/data", 0, 1)
}

// keyS3 is an S3 endpoint whose answer per request kind the test sets: "list", "put", "get",
// "delete" -> the HTTP statuses to answer with, one per request, the last repeating (none: it
// works). 403 carries the code AccessDenied.
type keyS3 struct {
	mu      sync.Mutex
	answers map[string][]int
	seen    map[string]int
}

func (f *keyS3) set(op string, statuses ...int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[op] = statuses
}

func (f *keyS3) count(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[op]
}

func (f *keyS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op := map[string]string{http.MethodPut: "put", http.MethodDelete: "delete", http.MethodGet: "get"}[r.Method]
	if op == "get" && r.URL.Query().Get("list-type") != "" {
		op = "list"
	}
	_, _ = io.Copy(io.Discard, r.Body)
	f.mu.Lock()
	f.seen[op]++
	status := 0
	if a := f.answers[op]; len(a) > 0 {
		status = a[0]
		if len(a) > 1 {
			f.answers[op] = a[1:]
		}
	}
	f.mu.Unlock()
	switch {
	case status == 403:
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		io.WriteString(w, "<Error><Code>AccessDenied</Code><Message>"+s3BodyMarker+"</Message></Error>")
	case status != 0 && status != 200:
		w.WriteHeader(status)
		io.WriteString(w, "<html>gateway</html>")
	case op == "list":
		io.WriteString(w, "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
	case op == "delete":
		w.WriteHeader(http.StatusNoContent)
	}
}

// keyRig is the real backups.s3 follower over the real client and a keyS3.
func keyRig(t *testing.T) (*keyS3, *s3.Client, *ledger) {
	t.Helper()
	f := &keyS3{answers: map[string][]int{}, seen: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	cl, err := s3ClientFor(&config.BackupS3{Bucket: "bk", Endpoint: u.Host, Region: "r1", AccessKeyID: "id", SecretAccessKey: "word", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	return f, cl, newLedger(t)
}

// A key that can write and can't list, read or delete: no alert over seven daily restarts, a
// warning on the page. The same for a key that can't list whose first read failed for another
// reason.
func TestTimelineKeyWithFewerRights(t *testing.T) {
	const cantList = "the key can write to bucket bk but can't list it"
	const cantDelete = "the key can't delete in bucket bk: old copies won't be removed"
	for _, tc := range []struct {
		name     string
		set      func(f *keyS3)
		sentence string
		hint     string
		rechecks int // write tests after the first, per process
	}{
		{"can't list", func(f *keyS3) { f.set("list", 403) }, cantList,
			"allow the key to list the bucket (s3:ListBucket) under the configured prefix", 0},
		{"can't read", func(f *keyS3) { f.set("get", 403) }, "the key can write to bucket bk but can't read from it",
			"allow the key to read (s3:GetObject) under the configured prefix", 0},
		{"can't delete", func(f *keyS3) { f.set("delete", 403) }, cantDelete,
			"allow the key to delete (s3:DeleteObject) under the configured prefix", 0},
		{"can't list or delete", func(f *keyS3) { f.set("list", 403); f.set("delete", 403) }, cantList + ". Also: " + cantDelete,
			"allow the key to list the bucket (s3:ListBucket) under the configured prefix; allow the key to delete (s3:DeleteObject) under the configured prefix", 0},
		// The read fails once (a gateway error), and the list is denied: the first check ends at the
		// read; the re-check finds the key that can't list. Never "can't be used".
		{"can't list, and one read fails", func(f *keyS3) { f.set("list", 403); f.set("get", 502, 200) }, cantList,
			"allow the key to list the bucket (s3:ListBucket) under the configured prefix", 1},
		// The delete fails once: the re-check deletes the test object, and the warning is the list's.
		{"can't list, and one delete fails", func(f *keyS3) { f.set("list", 403); f.set("delete", 502, 204) }, cantList,
			"allow the key to list the bucket (s3:ListBucket) under the configured prefix", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cl, led := keyRig(t)
			for day := 0; day < 7; day++ {
				tc.set(f)
				puts := f.count("put")
				h := newBackupS3Health(cl, "pfx/", led, serveQuietLog())
				h.checkNow(context.Background())
				for i := 0; i < 5 && h.due(); i++ { // the re-checks of that day
					h.checkNow(context.Background())
				}
				if h.due() {
					t.Fatalf("day %d: still re-checking after 5 re-checks", day)
				}
				if got := f.count("put") - puts - 1; got != tc.rechecks {
					t.Errorf("day %d: %d write tests after the first, want %d", day, got, tc.rechecks)
				}
				for i := 0; i < 21; i++ {
					h.uploadResult(nil)
				}
				st := h.backupStatus()
				if !st.OK || st.Sentence != tc.sentence || st.Hint != tc.hint {
					t.Fatalf("day %d: page = %+v, want OK with the warning %q / %q", day, st, tc.sentence, tc.hint)
				}
				noS3Markers(t, "the page", st.Sentence+st.Hint)
			}
			if got := led.keys(); len(got) != 0 {
				t.Errorf("alerted: %v\n%s", got, led.dump())
			}
		})
	}
}

// A key with no rights at all: one alert, hedged, because a missing bucket answers the same.
func TestTimelineKeyWithNoRights(t *testing.T) {
	f, cl, led := keyRig(t)
	for _, op := range []string{"list", "put", "get", "delete"} {
		f.set(op, 403)
	}
	var h *s3Health
	for day := 0; day < 7; day++ {
		h = newBackupS3Health(cl, "pfx/", led, serveQuietLog())
		h.checkNow(context.Background())
		for i := 0; i < 3; i++ {
			h.checkNow(context.Background())
			h.uploadResult(&s3.Error{Op: "put", Status: 403, Code: "AccessDenied"})
		}
	}
	led.want(t, "after a week", backupS3CheckDedupe, 1, 0)
	want := simRefusedPrefix + "the access key can't use bucket bk, or the bucket doesn't exist. What to do: check the key's policy and the bucket name in config.yaml."
	if got := led.summary(backupS3CheckDedupe, 0); got != want {
		t.Errorf("alert = %q, want %q", got, want)
	}
	noS3Markers(t, "the alert", led.summary(backupS3CheckDedupe, 0))
	// The key gets its rights, except to list: an upload works, the alert ends, and the page says
	// what is left. The next check confirms it.
	for _, op := range []string{"put", "get", "delete"} {
		f.set(op)
	}
	h.uploadResult(nil)
	led.want(t, "after a working upload", backupS3CheckDedupe, 1, 1)
	if st := h.backupStatus(); !st.OK || st.Sentence != "the key can write to bucket bk but can't list it" {
		t.Errorf("page = %+v, want OK with the can't-list warning", st)
	}
	if !h.due() {
		t.Fatal("the bucket is not checked once more after the upload worked over a denied list")
	}
	h.checkNow(context.Background())
	if st := h.backupStatus(); !st.OK || st.Sentence != "the key can write to bucket bk but can't list it" || h.due() {
		t.Errorf("after the re-check: page = %+v, due=%v", st, h.due())
	}
	// A key that may write the backups and neither list nor write the test object: every check
	// fails at the list, so each start raises the alert once and the first upload ends it. The
	// check that follows the upload finds the same answers and must not raise it again.
	f3, cl3, led3 := keyRig(t)
	f3.set("list", 403)
	f3.set("put", 403)
	h3 := newBackupS3Health(cl3, "pfx/", led3, serveQuietLog())
	h3.checkNow(context.Background())
	led3.want(t, "the check of a key that can't write the test object", backupS3CheckDedupe, 1, 0)
	for hour := 0; hour < 48; hour++ {
		h3.uploadResult(nil)
		for i := 0; i < 6 && h3.due(); i++ {
			h3.checkNow(context.Background())
		}
		if h3.due() {
			t.Fatalf("hour %d: still re-checking a refusal", hour)
		}
	}
	led3.want(t, "after two days of working uploads", backupS3CheckDedupe, 1, 1)
	if st := h3.backupStatus(); !st.OK || st.Sentence != "the key can write to bucket bk but can't list it" {
		t.Errorf("page = %+v, want OK with the can't-list warning", st)
	}
	if got := f3.count("put"); got > 2 {
		t.Errorf("%d write tests for a key that is refused each time", got)
	}
	// When its uploads are refused too, that is a failing bucket again.
	h3.uploadResult(&s3.Error{Op: "put", Status: 403, Code: "AccessDenied"})
	led3.want(t, "a refused upload", backupS3CheckDedupe, 2, 1)

	// A bucket that was only missing lists once it exists: no warning is left.
	f.set("list")
	h2 := newBackupS3Health(cl, "pfx/", led, serveQuietLog())
	f.set("list", 403, 200)
	f.set("put", 403, 200)
	h2.checkNow(context.Background())
	h2.uploadResult(nil)
	h2.checkNow(context.Background())
	if st := h2.backupStatus(); !st.OK || st.Sentence != "" {
		t.Errorf("a bucket created after start: page = %+v, want plain OK", st)
	}
}

// The steps after the write are tested again a bounded number of times: a read that keeps failing
// for the archive stays failing without a write test every ten minutes, and ends with an upload.
func TestWriteTestsAreBounded(t *testing.T) {
	f, cl, led := keyRig(t)
	f.set("get", 502)
	h := newArchiveS3Health(cl, "pfx/", led, serveQuietLog())
	h.checkNow(context.Background())
	for i := 0; i < 50 && h.due(); i++ {
		h.checkNow(context.Background())
	}
	if got := f.count("put"); got != s3WriteTests {
		t.Errorf("%d write tests, want %d", got, s3WriteTests)
	}
	led.want(t, "a read that keeps failing, for the archive", archiveS3CheckDedupe, 1, 0)
	if got := led.summary(archiveS3CheckDedupe, 0); !strings.HasPrefix(got, archiveS3FailingText+": ") {
		t.Errorf("alert = %q", got)
	}
	h.uploadResult(nil)
	led.want(t, "after a working upload", archiveS3CheckDedupe, 1, 1)

	// The same for the backups bucket is a warning, and a write that fails is always tested again.
	f2, cl2, led2 := keyRig(t)
	f2.set("get", 502)
	b := newBackupS3Health(cl2, "pfx/", led2, serveQuietLog())
	b.checkNow(context.Background())
	for i := 0; i < 50 && b.due(); i++ {
		b.checkNow(context.Background())
	}
	if st := b.backupStatus(); !st.OK || st.Sentence == "" || f2.count("put") != s3WriteTests || len(led2.keys()) != 0 {
		t.Errorf("backups: page %+v, %d write tests, rows %v", st, f2.count("put"), led2.keys())
	}
	f3, cl3, led3 := keyRig(t)
	f3.set("put", 500)
	w := newBackupS3Health(cl3, "pfx/", led3, serveQuietLog())
	w.checkNow(context.Background())
	for i := 0; i < 10; i++ {
		if !w.due() {
			t.Fatalf("a failed write is not checked again (re-check %d)", i)
		}
		w.checkNow(context.Background())
	}
	led3.want(t, "a write that keeps failing", backupS3CheckDedupe, 1, 0)
	f3.set("put")
	w.checkNow(context.Background())
	led3.want(t, "after the write works", backupS3CheckDedupe, 1, 1)
	if w.due() {
		t.Error("a bucket that works is checked again")
	}
}

// volRunner is the docker side of a backup runner: `volume ls` answers with vols, a backup run
// writes a few bytes (or fails for the volumes in broken) and remembers which volume it was for.
type volRunner struct {
	mu     sync.Mutex
	vols   []string
	broken map[string]bool
	last   string
}

func (v *volRunner) RunStreamHeld(ctx context.Context, argv []string, stdout io.Writer, onErr func(string)) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(argv) > 0 && argv[0] == "volume" {
		_, err := io.WriteString(stdout, strings.Join(v.vols, "\n")+"\n")
		return err
	}
	for i, a := range argv {
		if a == "-v" && i+1 < len(argv) {
			v.last, _, _ = strings.Cut(argv[i+1], ":")
		}
	}
	if v.broken[v.last] {
		return errors.New("exit status 1")
	}
	_, err := stdout.Write([]byte("data"))
	return err
}

func (v *volRunner) volume() string { v.mu.Lock(); defer v.mu.Unlock(); return v.last }

type freeSem struct{}

func (freeSem) TryAcquire() bool { return true }
func (freeSem) Release()         {}

// volUploader answers each upload from put, given the volume the backup is of.
type volUploader struct {
	run *volRunner
	put func(volume string) error
}

func (u volUploader) Put(ctx context.Context, key string, r io.Reader, size int64, ct string) error {
	_, _ = io.Copy(io.Discard, r)
	return u.put(u.run.volume())
}
func (u volUploader) Delete(ctx context.Context, key string) error { return nil }

// runnerRig is the real backup runner wired the way serve wires it: its alerts through the sink,
// its upload outcomes to the follower of backups.s3, the cycle hook ending alerts of gone volumes.
type runnerRig struct {
	led    *ledger
	h      *s3Health
	sink   *outageSink
	docker *volRunner
	put    func(volume string) error
	r      *backupsched.Runner
	cat    *backupstore.Store
}

func newRunnerRig(t *testing.T, volumes int) *runnerRig {
	t.Helper()
	rig := &runnerRig{led: newLedger(t), docker: &volRunner{broken: map[string]bool{}}, put: func(string) error { return nil }}
	for i := 1; i <= volumes; i++ {
		rig.docker.vols = append(rig.docker.vols, fmt.Sprintf("v%02d", i))
	}
	rig.cat = backupstore.New(rig.led.db, t.TempDir(), make([]byte, 32))
	rig.start(t)
	return rig
}

// start is a (re)start of Mooring: a new follower, sink and runner over the same store.
func (rig *runnerRig) start(t *testing.T) {
	t.Helper()
	rig.h = simHealth(rig.led, func() error { return nil }, time.Now)
	rig.sink = newOutageSink(rig.led, serveQuietLog())
	endStaleBackupAlerts(rig.sink, true, true)
	cfg := backupsched.Config{Interval: time.Hour, Retention: 1, HelperImage: "helper", Key: make([]byte, 32), EnvFileDir: t.TempDir()}
	rig.r = backupsched.New(rig.docker, freeSem{}, rig.cat, func() []string { return []string{"shop"} },
		volUploader{run: rig.docker, put: func(v string) error { return rig.put(v) }}, cfg, backupAlertFn(rig.sink), nil)
	rig.r.SetS3Hooks(backupS3Hooks(rig.h, rig.sink))
	rig.r.SetCycleHook(func(live map[string]bool) { endGoneVolumeAlerts(rig.sink, live) })
}

func (rig *runnerRig) cycles(n int) {
	for i := 0; i < n; i++ {
		rig.r.BackupAll(context.Background())
	}
}

// One volume of 20 whose upload always fails while the others work: the bucket is not failing and
// its alert is never raised; that volume gets one alert of its own at its third failed backup,
// ended when it uploads. While the bucket's alert is on, the volume's is not raised.
func TestTimelineOneVolumeStuck(t *testing.T) {
	rig := newRunnerRig(t, 20)
	const stuck = "backup:upload-stuck:shop/v07"
	rig.put = func(v string) error {
		if v == "v07" {
			return err503Put
		}
		return nil
	}
	rig.cycles(2)
	if got := rig.led.keys(); len(got) != 0 {
		t.Fatalf("after two cycles: %v", got)
	}
	rig.cycles(1)
	rig.led.want(t, "after the third cycle", stuck, 1, 0)
	want := "Backup off-box upload keeps failing: shop volume v07: its last 3 uploads failed while other uploads to the bucket work. " +
		"Last reason: the storage provider is failing or throttling requests. What to do: usually temporary; the request is retried."
	if got := rig.led.summary(stuck, 0); got != want {
		t.Errorf("alert = %q, want %q", got, want)
	}
	rig.cycles(30)
	rig.start(t) // a restart in between
	rig.cycles(30)
	rig.led.want(t, "after 63 cycles and a restart", stuck, 1, 0)
	rig.led.want(t, "the bucket's alert", backupS3CheckDedupe, 0, 0)
	if rig.h.failing() {
		t.Error("the bucket counts as failing")
	}
	rig.put = func(string) error { return nil }
	rig.cycles(2)
	rig.led.want(t, "after it uploads", stuck, 1, 1)
	if got := rig.led.keys(); len(got) != 1 {
		t.Errorf("rows under other keys: %v\n%s", got, rig.led.dump())
	}

	// The whole bucket fails for many cycles: the bucket's alert, once, and no volume's.
	rig = newRunnerRig(t, 20)
	rig.put = func(string) error { return err503Put }
	rig.cycles(5)
	rig.led.want(t, "every volume failing", backupS3CheckDedupe, 1, 0)
	if got := rig.led.keys(); len(got) != 1 {
		t.Fatalf("rows under other keys: %v\n%s", got, rig.led.dump())
	}
	// It works again for all but one: the bucket's alert ends, and that volume's is raised at its
	// next failure (its count went on).
	rig.put = func(v string) error {
		if v == "v20" {
			return err503Put
		}
		return nil
	}
	rig.cycles(1)
	rig.led.want(t, "the bucket works again", backupS3CheckDedupe, 1, 1)
	rig.led.want(t, "the volume that still fails", "backup:upload-stuck:shop/v20", 1, 0)
	if got := rig.led.keys(); len(got) != 2 {
		t.Errorf("rows under other keys: %v\n%s", got, rig.led.dump())
	}
}

// Every volume over the single-upload limit: one alert per volume, once, and the bucket's state is
// untouched.
func TestTimelineEveryVolumeTooLarge(t *testing.T) {
	rig := newRunnerRig(t, 20)
	rig.put = func(string) error { return fmt.Errorf("s3: put: 6442450944 bytes: %w", s3.ErrTooLarge) }
	rig.cycles(4)
	rig.start(t)
	rig.cycles(4)
	keys := rig.led.keys()
	if len(keys) != 20 {
		t.Fatalf("%d keys, want the 20 volumes': %v", len(keys), keys)
	}
	for i := 1; i <= 20; i++ {
		rig.led.want(t, "eight cycles and a restart", fmt.Sprintf("backup:toolarge:shop/v%02d", i), 1, 0)
	}
	want := "Backup off-box upload failed: shop volume v01 kept locally: the backup is larger than 5 GiB, the most one S3 upload can hold. " +
		"What to do: keep less data in the volume, or split it across volumes; the copy on this server is kept."
	if got := rig.led.summary("backup:toolarge:shop/v01", 0); got != want {
		t.Errorf("alert = %q, want %q", got, want)
	}
	if st := rig.h.state(); st.Checked || !st.UploadFailedAt.IsZero() || rig.h.failing() {
		t.Errorf("the bucket's state changed for backups that were never sent: %+v", st)
	}
	rig.put = func(string) error { return nil }
	rig.cycles(1)
	for i := 1; i <= 20; i++ {
		rig.led.want(t, "after they fit", fmt.Sprintf("backup:toolarge:shop/v%02d", i), 1, 1)
	}
}

// Failures on this server (the backup can't be made; its file can't be read for the upload) are
// alerted once per outage and ended on recovery, whatever the state of the bucket's alert, and
// they do not touch it.
func TestTimelineLocalFailures(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a file of mode 0")
	}
	for _, bucketDown := range []bool{false, true} {
		t.Run(fmt.Sprintf("bucket alert open=%v", bucketDown), func(t *testing.T) {
			rig := newRunnerRig(t, 3)
			wantBlock := 0
			if bucketDown {
				rig.h.uploadResult(errNoBucketPut)
				rig.put = func(string) error { return errNoBucketPut }
				wantBlock = 1
			}
			const failed, local = "backup:failed:shop/v02", "backup:local:shop/v03"
			rig.docker.broken["v02"] = true
			// v03's backup is made and then can't be opened: its file loses its permissions before
			// the upload.
			put := rig.put
			lock := true
			rig.r = nil
			rig.start(t)
			if bucketDown {
				rig.h.uploadResult(errNoBucketPut)
			}
			rig.r = backupsched.New(rig.docker, lockOnRelease{dir: rig.cat.Dir(), run: rig.docker, on: &lock}, rig.cat,
				func() []string { return []string{"shop"} }, volUploader{run: rig.docker, put: func(v string) error { return put(v) }},
				backupsched.Config{Interval: time.Hour, Retention: 1, HelperImage: "helper", Key: make([]byte, 32), EnvFileDir: t.TempDir()},
				backupAlertFn(rig.sink), nil)
			rig.r.SetS3Hooks(backupS3Hooks(rig.h, rig.sink))
			rig.cycles(5)
			rig.led.want(t, "five failing cycles", failed, 1, 0)
			rig.led.want(t, "five failing cycles", local, 1, 0)
			rig.led.want(t, "the bucket's alert", backupS3CheckDedupe, wantBlock, 0)
			if got := rig.led.summary(failed, 0); !strings.HasPrefix(got, "Backup failed: shop volume v02: ") {
				t.Errorf("failed alert = %q", got)
			}
			if got := rig.led.summary(local, 0); !strings.HasPrefix(got, "Backup off-box upload failed: shop volume v03 kept locally: ") {
				t.Errorf("local alert = %q", got)
			}
			if rig.h.failing() != bucketDown {
				t.Errorf("bucket failing = %v, want %v: a failure on this server changed it", rig.h.failing(), bucketDown)
			}
			rig.docker.broken["v02"] = false
			lock = false
			rig.cycles(2)
			rig.led.want(t, "after recovery", failed, 1, 1)
			rig.led.want(t, "after recovery", local, 1, 1)
			rig.led.want(t, "the bucket's alert", backupS3CheckDedupe, wantBlock, 0)
			if got := len(rig.led.keys()); got != 2+wantBlock {
				t.Errorf("rows under %d keys: %v", got, rig.led.keys())
			}
		})
	}
}

// lockOnRelease is the docker slot; releasing it after v03's backup was made takes the file's
// permissions away while on is set.
type lockOnRelease struct {
	dir string
	run *volRunner
	on  *bool
}

func (lockOnRelease) TryAcquire() bool { return true }
func (l lockOnRelease) Release() {
	if !*l.on || l.run.volume() != "v03" {
		return
	}
	entries, _ := os.ReadDir(l.dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".mbk") {
			_ = os.Chmod(l.dir+"/"+e.Name(), 0)
		}
	}
}

// Alerts nothing can end any more are ended at start, without a notification: the keys earlier
// versions raised per upload, the upload alerts when nothing is uploaded, the volumes' alerts when
// scheduled backups are off; and in the runner's cycle, the alerts of volumes that are gone.
func TestStaleBackupAlertsAreEnded(t *testing.T) {
	fire := func(led *ledger, keys ...string) {
		t.Helper()
		for _, key := range keys {
			if err := led.EnqueueInfra(context.Background(), alert.Outbox{Target: "backups", Kind: "backup", Level: alert.LevelWarning,
				Transition: "firing", Summary: "raised earlier", DedupeKey: key}); err != nil {
				t.Fatal(err)
			}
		}
	}
	open := func(led *ledger) string {
		t.Helper()
		m, err := led.Store.OpenInfraAlerts(context.Background(), "backup")
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for k := range m {
			keys = append(keys, strings.TrimPrefix(k, "backup:"))
		}
		sortStrings(keys)
		return strings.Join(keys, " ")
	}
	all := []string{"backup:s3", "backup:upload:shop/v1", "backup:mooring-state", "backup:failed:shop/v1", "backup:local:shop/v1",
		"backup:toolarge:shop/v1", "backup:upload-stuck:shop/v1", "backup:local:mooring-state", "backup:toolarge:mooring-state",
		"backup:upload-stuck:mooring-state"}
	for _, tc := range []struct {
		uploads, scheduled bool
		left               string
	}{
		{true, true, "failed:shop/v1 local:mooring-state local:shop/v1 s3 toolarge:mooring-state toolarge:shop/v1 upload-stuck:mooring-state upload-stuck:shop/v1"},
		{true, false, "local:mooring-state s3 toolarge:mooring-state upload-stuck:mooring-state"},
		{false, true, "failed:shop/v1 s3"},
		{false, false, "s3"},
	} {
		led := newLedger(t)
		fire(led, all...)
		sink := newOutageSink(led, serveQuietLog())
		endStaleBackupAlerts(sink, tc.uploads, tc.scheduled)
		endStaleBackupAlerts(sink, tc.uploads, tc.scheduled)
		if got := open(led); got != tc.left {
			t.Errorf("uploads=%v scheduled=%v: open = %q, want %q", tc.uploads, tc.scheduled, got, tc.left)
		}
		// Nobody is told: no "resolved" row waits to be sent.
		var unsent int
		if err := led.db.QueryRow(`SELECT COUNT(*) FROM alert_outbox WHERE transition='resolved' AND sent_at=0`).Scan(&unsent); err != nil || unsent != 0 {
			t.Errorf("uploads=%v scheduled=%v: %d resolved rows to send (%v), want none", tc.uploads, tc.scheduled, unsent, err)
		}
	}

	// Volumes that are gone: in the runner's cycle.
	rig := newRunnerRig(t, 3)
	fire(rig.led, "backup:toolarge:shop/v09", "backup:failed:old/data", "backup:local:mooring-state", "backup:s3")
	rig.put = func(v string) error {
		if v == "v02" {
			return fmt.Errorf("%w", s3.ErrTooLarge)
		}
		return nil
	}
	rig.cycles(1)
	// (The bucket's alert an earlier process left open ends with the first upload that works.)
	if got, want := open(rig.led), "local:mooring-state toolarge:shop/v02"; got != want {
		t.Errorf("after a cycle: open = %q, want %q", got, want)
	}
	// v02 is removed while its alert is open: ended at the next cycle; nothing is sent for it.
	rig.docker.vols = []string{"v01", "v03"}
	rig.cycles(1)
	if got, want := open(rig.led), "local:mooring-state"; got != want {
		t.Errorf("after the volume was removed: open = %q, want %q", got, want)
	}
	rig.led.want(t, "the removed volume", "backup:toolarge:shop/v02", 1, 0)
	// It comes back, still too large: a new alert.
	rig.docker.vols = []string{"v01", "v02", "v03"}
	rig.cycles(2)
	rig.led.want(t, "the volume came back", "backup:toolarge:shop/v02", 2, 0)
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// An upload works while a check is on its way to failing: the upload is the newer fact, and the
// bucket is not marked failing.
func TestCheckFailingWhileAnUploadWorks(t *testing.T) {
	led := newLedger(t)
	g := &gatedCheck{entered: make(chan bool), answer: make(chan error)}
	h := newS3Health("backups.s3", s3.Target{Bucket: "bk"}, "", g.fn, led,
		alert.Outbox{Target: "backups", Kind: "backup", DedupeKey: backupS3CheckDedupe}, backupS3FailingText, backupS3UploadsText, simResolved, serveQuietLog())
	run := func(answer error, during func()) {
		done := make(chan struct{})
		go func() { h.checkNow(context.Background()); close(done) }()
		<-g.entered
		during()
		g.answer <- answer
		<-done
	}
	run(&s3.CheckError{Stage: "list", Err: &s3.Error{Op: "list", Status: 503}}, func() { h.uploadResult(nil) })
	if h.failing() || len(led.keys()) != 0 {
		t.Fatalf("a check that started before a working upload overwrote it: failing=%v rows=%v", h.failing(), led.keys())
	}
	// With no upload in between, the same check is a failed check.
	run(&s3.CheckError{Stage: "list", Err: &s3.Error{Op: "list", Status: 503}}, func() {})
	led.want(t, "a plain failed check", backupS3CheckDedupe, 1, 0)
	// A refused upload lands while a check is working: its write test worked, so the bucket is
	// usable as far as anything shows; the next refusal raises the alert again.
	run(nil, func() {})
	led.want(t, "the check works", backupS3CheckDedupe, 1, 1)
}

// Stopping Mooring during a check or between outcomes leaves no goroutine and records nothing; and
// checks, upload outcomes, runner alerts and the ends of gone volumes from many goroutines at once
// (run with -race) keep every key's rows a strict firing/resolved alternation that ends in the
// follower's own state.
func TestRandomScheduleAndShutdown(t *testing.T) {
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	led := newLedger(t)
	var mu sync.Mutex
	rng := rand.New(rand.NewSource(seed))
	pick := func(n int) int { mu.Lock(); defer mu.Unlock(); return rng.Intn(n) }
	checkAnswers := []error{nil, nil, errNoBucketList, &s3.CheckError{Stage: "delete", Err: &s3.Error{Op: "delete", Status: 403}},
		&s3.CheckError{Stage: "list", Err: &s3.Error{Op: "list", Status: 403}, Wrote: true}, &s3.CheckError{Stage: "read", Err: errS3Timeout}}
	uploadAnswers := []error{nil, nil, nil, err503Put, errS3Timeout, errNoBucketPut, fmt.Errorf("%w", s3.ErrTooLarge)}
	h := newS3Health("backups.s3", s3.Target{Bucket: "bk"}, "", func(ctx context.Context, _ string, _ bool) error {
		return checkAnswers[pick(len(checkAnswers))]
	}, led, alert.Outbox{Target: "backups", Kind: "backup", DedupeKey: backupS3CheckDedupe}, "can't be used", "uploads failing", "works again", serveQuietLog())
	h.delay, h.every = 0, time.Millisecond
	sink := newOutageSink(led, serveQuietLog())
	hooks, fn := backupS3Hooks(h, sink), backupAlertFn(sink)

	ctx, cancel := context.WithCancel(context.Background())
	var loop, wg sync.WaitGroup
	h.start(ctx, &loop)
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 150; i++ {
				key := fmt.Sprintf("local:shop/v%d", pick(3))
				switch pick(7) {
				case 0, 1, 2:
					hooks.Result(uploadAnswers[pick(len(uploadAnswers))])
				case 3:
					fn(backupsched.Alert{Key: key, Level: "warning", Title: "failed"})
				case 4:
					fn(backupsched.Alert{Key: key, Level: "warning", Title: "works", Resolved: true})
				case 5:
					endGoneVolumeAlerts(sink, map[string]bool{"shop/v0": true, "shop/v1": pick(2) == 0})
					_, _, _ = h.state(), hooks.Failing(), h.problem()
				default:
					if pick(4) == 0 {
						led.fails(pick(2), pick(2))
					}
					h.checkNow(context.Background())
				}
			}
		}()
	}
	wg.Wait()
	cancel()
	stopped := make(chan struct{})
	go func() { loop.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the follower's goroutine did not stop")
	}

	// Let the store work and one last outcome settle what an injected store error left over.
	led.fails(0, 0)
	hooks.Result(nil)
	led.mu.Lock()
	last := map[string]string{}
	for _, o := range led.took {
		// A silent close (a volume that is gone) may sit between two rows of a key.
		if last[o.DedupeKey] == "" && o.Transition == "resolved" {
			t.Errorf("a resolved with nothing before it under %s", o.DedupeKey)
		}
		if o.DedupeKey == backupS3CheckDedupe && last[o.DedupeKey] == o.Transition {
			t.Errorf("two %q rows in a row under %s", o.Transition, o.DedupeKey)
		}
		last[o.DedupeKey] = o.Transition
	}
	led.mu.Unlock()
	if h.failing() || last[backupS3CheckDedupe] == "firing" || openInfra(t, led.Store, "backup") > 3 {
		t.Errorf("after a last working upload: failing=%v, last row %q, %d open", h.failing(), last[backupS3CheckDedupe], openInfra(t, led.Store, "backup"))
	}

	// Stopping during a check: not an outcome.
	led2 := newLedger(t)
	entered := make(chan struct{})
	var once sync.Once
	h2 := newS3Health("backups.s3", s3.Target{Bucket: "bk"}, "", func(ctx context.Context, _ string, _ bool) error {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		return &s3.CheckError{Stage: "list", Err: ctx.Err()}
	}, led2, alert.Outbox{Target: "backups", Kind: "backup", DedupeKey: backupS3CheckDedupe}, "can't be used", "uploads failing", "works again", serveQuietLog())
	h2.delay = 0
	ctx2, cancel2 := context.WithCancel(context.Background())
	var loop2 sync.WaitGroup
	h2.start(ctx2, &loop2)
	<-entered
	cancel2()
	loop2.Wait()
	if st := h2.state(); st.Checked || len(led2.keys()) != 0 {
		t.Errorf("stopping during a check was recorded: %+v, rows %v", st, led2.keys())
	}
}

// The archive's block: the same follower under its own key and words, and the archiver's own alert
// next to it for a cause on this server only.
func TestArchiveBlockAlert(t *testing.T) {
	_, cl, led := keyRig(t)
	h := newArchiveS3Health(cl, "pfx/", led, serveQuietLog())
	sink := newOutageSink(led, serveQuietLog())
	al := securityLogAlerts{store: led.Store, sink: sink}
	timeout := fmt.Errorf("get: %w", context.DeadlineExceeded)
	h.uploadResult(timeout)
	h.uploadResult(timeout)
	led.want(t, "two failed attempts", archiveS3CheckDedupe, 0, 0)
	h.uploadResult(timeout)
	led.want(t, "the third", archiveS3CheckDedupe, 1, 0)
	if got := led.summary(archiveS3CheckDedupe, 0); !strings.HasPrefix(got, archiveS3UploadsText+": ") || !strings.Contains(got, "didn't answer in time") {
		t.Errorf("alert = %q", got)
	}
	// The archiver's own alert is not held by it, and does not end it.
	al.ArchiveFailing(context.Background(), true, "2 sealed segment(s) not uploaded; uploads failing since T: disk full")
	led.want(t, "the archiver's own alert", archiveUploadsDedupe, 1, 0)
	if got, want := led.summary(archiveUploadsDedupe, 0), "Security logs can't be uploaded to S3 for a reason on this server, so the off-host copy is behind: 2 sealed segment(s) not uploaded; uploads failing since T: disk full"; got != want {
		t.Errorf("archiver alert = %q, want %q", got, want)
	}
	al.ArchiveFailing(context.Background(), false, "")
	led.want(t, "it ends", archiveUploadsDedupe, 1, 1)
	led.want(t, "the bucket's alert", archiveS3CheckDedupe, 1, 0)
	h.uploadResult(nil)
	led.want(t, "an upload works", archiveS3CheckDedupe, 1, 1)
	h.uploadResult(&s3.Error{Op: "get", Status: 403, Code: "AccessDenied"})
	led.want(t, "a refused request", archiveS3CheckDedupe, 2, 1)
	if got := led.summary(archiveS3CheckDedupe, 2); !strings.HasPrefix(got, archiveS3FailingText+": ") {
		t.Errorf("alert = %q", got)
	}
	// No archiver runs any more: both are ended.
	al.ArchiveFailing(context.Background(), true, "x")
	endArchiveAlerts(led, "security_logs.archive.s3 is no longer set.", serveQuietLog())
	if n := openInfra(t, led.Store, kindSecLogsArchiveFailed); n != 0 {
		t.Errorf("%d archive alerts open after the block was removed", n)
	}
}

// A backup over the single-upload limit was never sent: handed to the follower anyway, it is not an
// upload outcome.
func TestS3TooLargeIsNotAnOutcome(t *testing.T) {
	s := newSim(t)
	s.start()
	for i := 0; i < 5; i++ {
		s.result(fmt.Errorf("s3: put: %w", s3.ErrTooLarge))
	}
	if st := s.h.backupStatus(); !st.OK || !st.UploadFailedAt.IsZero() || len(s.led.keys()) != 0 {
		t.Errorf("page = %+v, rows %v: want the bucket untouched", st, s.led.keys())
	}
}
