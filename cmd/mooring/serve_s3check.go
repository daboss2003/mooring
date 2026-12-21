package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/backupsched"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/s3"
	"github.com/daboss2003/mooring/internal/web"
)

// The start-up check of a configured S3 bucket (backups.s3, security_logs.archive.s3): a bucket
// that is missing, or a key that can't write, is reported when Mooring starts instead of when the
// first upload fails.
const (
	// s3CheckDelay is how long after start the first check runs: off the start path, once the
	// listeners are up.
	s3CheckDelay = 15 * time.Second
	// s3CheckTimeout bounds one check.
	s3CheckTimeout = 30 * time.Second
	// s3Recheck is how often a bucket whose check failed is checked again, so its alert ends without
	// a restart. A bucket that works is never checked again: its uploads report on it.
	s3Recheck = 10 * time.Minute
	// s3UploadFailures is how many upload attempts in a row, with no working upload in between, mark
	// the bucket as failing when the provider did not refuse them (5xx, 429, a timeout, a transport
	// error). A refusal (s3Refusal) does at the first.
	s3UploadFailures = 3
	// s3WriteTests is how many write tests one process makes at most once a write has worked (the
	// first check and two re-checks of a problem with the test object). On a versioned or locked
	// bucket every write test leaves a noncurrent version behind.
	s3WriteTests = 3
)

// The alerts of the two S3 blocks: one per block, for every cause that is the bucket's, the key's,
// the endpoint's or the provider's.
const (
	backupS3CheckDedupe  = "backup:s3"
	archiveS3CheckDedupe = "security-logs:archive-s3"
	// archiveUploadsDedupe is the archiver's own alert, of the same kind: uploads are not happening
	// for a cause on this server.
	archiveUploadsDedupe = "security-logs:archive"
)

// s3Explain is s3.Explain (swapped in tests).
var s3Explain = s3.Explain

// s3Text is an explained S3 failure on one line, to follow a colon: the sentence, then what to
// do. (s3.Explain's sentence and hint start in lower case and have no full stop; the sentence can
// start with a host name, so nothing is capitalised.)
func s3Text(sentence, hint string) string {
	sentence, hint = endSentence(sentence), endSentence(hint)
	if hint == "" {
		return sentence
	}
	if sentence == "" {
		return "What to do: " + hint
	}
	return sentence + " What to do: " + hint
}

// endSentence is s ending in a full stop (or its own closing punctuation).
func endSentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasSuffix(s, ".") || strings.HasSuffix(s, "!") || strings.HasSuffix(s, "?") {
		return s
	}
	return s + "."
}

// s3ExplainFor is what the uploaders log and show for a failed request to t: the sentence and the
// hint, never the provider's text.
func s3ExplainFor(t s3.Target) func(error) string {
	return func(err error) string { return s3Text(s3Explain(err, t)) }
}

// s3Problem is a failed S3 request as a CLI command reports it: the explained sentence and hint
// after what was being done. The technical error stays reachable through Unwrap.
type s3Problem struct {
	doing string // "listing s3://bucket/prefix/"
	text  string
	err   error
}

func (p *s3Problem) Error() string { return p.doing + ": " + p.text }
func (p *s3Problem) Unwrap() error { return p.err }

// explainS3 wraps the error of an S3 request to t for a CLI command's output.
func explainS3(doing string, err error, t s3.Target) error {
	return &s3Problem{doing: doing, text: s3Text(s3Explain(err, t)), err: err}
}

// infraAlerts is the part of the alert store the S3 check and the backup alerts use.
type infraAlerts interface {
	EnqueueInfra(ctx context.Context, o alert.Outbox) error
	OpenInfraAlerts(ctx context.Context, kind string) (map[string]string, error)
	CloseInfraAlert(ctx context.Context, o alert.Outbox) error
}

// infraAlertsOf is store as infraAlerts (nil stays an untyped nil).
func infraAlertsOf(store *alertstore.Store) infraAlerts {
	if store == nil {
		return nil
	}
	return store
}

// One alert per outage, by cause.
//
// A failed S3 request says something about the block's bucket, so it is the block's alert, raised
// and ended by the block's s3Health and by nothing else. The uploaders only report each upload's
// outcome to it; their own alerts are for causes on this server. No alert waits for another one.
//
//	backup:s3, security-logs:archive-s3   the block (s3Health): a failed check, a refused upload,
//	                                      or s3UploadFailures failed uploads in a row
//	backup:failed:<app>/<volume>          the backup runners (outageSink): the backup could not
//	backup:local:<what>                   be made, its file could not be read, it is over the
//	backup:toolarge:<what>                single-upload limit, or this one volume's (or the state
//	backup:upload-stuck:<what>            backup's) upload keeps failing while the bucket works
//	security-logs:archive                 the archiver (outageSink): a cause on this server
//	caddybin:<file>                       the Caddy build guard (serveCaddyPin)
//
// An alert is "open" while the newest row under its dedupe key is a "firing" one, whichever
// process recorded it. fireInfraOnce and resolveInfraKnown are the only ways the alerts above are
// recorded, so a restart or a retry never sends a second "firing" for an open alert, and a
// "resolved" is sent once.
//
// Intentional: the store deletes a row a week after it was sent. The process that raised an alert
// remembers it is open, so it neither raises it again nor loses its "resolved"; a process started
// after that week finds no row and sends one more "firing" for an outage that is still on.
//
// Intentional: when the reason changes during an outage the open alert keeps its first text. The
// store has no way to change a recorded row, and a second "firing" would be a second message for
// the same outage; the dashboard and the log carry the current reason.

// infraOutageMu makes "is it open?" and "record it" one step for the goroutines of this process.
var infraOutageMu sync.Mutex

// fireInfraOnce records the "firing" o unless an alert is already open under o.DedupeKey. fired
// reports whether a row was recorded; without an error the alert is open either way. An error is
// the store's: nothing is known to be recorded, and the caller tries again later.
func fireInfraOnce(alerts infraAlerts, o alert.Outbox) (fired bool, err error) {
	if alerts == nil {
		return false, nil
	}
	infraOutageMu.Lock()
	defer infraOutageMu.Unlock()
	open, err := alerts.OpenInfraAlerts(context.Background(), o.Kind)
	if err != nil {
		return false, err
	}
	if _, ok := open[o.DedupeKey]; ok {
		return false, nil
	}
	o.Transition = "firing"
	if err := alerts.EnqueueInfra(context.Background(), o); err != nil {
		return false, err
	}
	return true, nil
}

// resolveInfraKey ends the infra alert open under dedupe, if one is: a "resolved" is recorded only
// when the key's newest row of kind is a "firing" one (sent reports that). An error is the store's:
// the alert may still be open, and the caller tries again later.
func resolveInfraKey(alerts infraAlerts, target, kind, dedupe, summary string) (sent bool, err error) {
	return resolveInfraKnown(alerts, target, kind, dedupe, summary, false)
}

// resolveInfraKnown is resolveInfraKey for a caller that remembers the alert's state: with
// knownOpen (this process recorded the "firing", or found it open, and has not ended it since) the
// "resolved" is recorded even when the store no longer holds the "firing" row (pruned after a week).
func resolveInfraKnown(alerts infraAlerts, target, kind, dedupe, summary string, knownOpen bool) (sent bool, err error) {
	if alerts == nil {
		return false, nil
	}
	infraOutageMu.Lock()
	defer infraOutageMu.Unlock()
	open, err := alerts.OpenInfraAlerts(context.Background(), kind)
	if err != nil {
		return false, err
	}
	if _, ok := open[dedupe]; !ok && !knownOpen {
		return false, nil
	}
	if err := alerts.EnqueueInfra(context.Background(), alert.Outbox{
		Target: target, Kind: kind, Level: alert.LevelWarning, Transition: "resolved",
		Summary: summary, DedupeKey: dedupe,
	}); err != nil {
		return false, err
	}
	return true, nil
}

// endInfraAlert is resolveInfraKey for a start-up path that has no later attempt: a store error is
// logged.
func endInfraAlert(alerts infraAlerts, target, kind, dedupe, summary string, log *slog.Logger) {
	if _, err := resolveInfraKey(alerts, target, kind, dedupe, summary); err != nil {
		log.Warn("alerts: an open alert could not be ended", "alert", dedupe, "err", err)
	}
}

// outageSink records the alerts of a producer that reports each outage once (the backup runners,
// the archiver). The producer does not repeat a transition, so one the store did not take is kept
// (the newest per key) and handed over again at the producer's next alert or outcome (retry).
type outageSink struct {
	alerts infraAlerts
	log    *slog.Logger

	mu      sync.Mutex
	pending map[string]alert.Outbox // dedupe key -> the newest transition not yet in the store
	open    map[string]bool         // dedupe key -> this process recorded the "firing" or found it open, and has not ended it
	warned  bool                    // the store's error was logged; cleared when the store works
}

func newOutageSink(alerts infraAlerts, log *slog.Logger) *outageSink {
	return &outageSink{alerts: alerts, log: log, pending: map[string]alert.Outbox{}, open: map[string]bool{}}
}

// record hands over one transition (o.Transition "firing" or "resolved") and retries the kept ones.
func (s *outageSink) record(o alert.Outbox) {
	if s == nil || s.alerts == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[o.DedupeKey] = o
	s.flushLocked()
}

// retry hands the transitions the store did not take over again.
func (s *outageSink) retry() {
	if s == nil || s.alerts == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushLocked()
}

func (s *outageSink) flushLocked() {
	for key, o := range s.pending {
		var err error
		switch {
		case o.Transition == "resolved":
			if _, err = resolveInfraKnown(s.alerts, o.Target, o.Kind, key, o.Summary, s.open[key]); err == nil {
				delete(s.open, key)
			}
		case !s.open[key]: // one this process knows to be open is not raised again
			if _, err = fireInfraOnce(s.alerts, o); err == nil {
				s.open[key] = true
			}
		}
		if err != nil {
			if !s.warned {
				s.warned = true
				s.log.Warn("alerts: an alert could not be recorded; it is tried again at the next backup or upload result",
					"alert", key, "transition", o.Transition, "err", err)
			}
			return
		}
		delete(s.pending, key)
	}
	s.warned = false
}

// closeWhere ends, without a notification, every open alert of kind whose dedupe key gone accepts:
// what it is about no longer exists (a removed volume, a block that is no longer set, an alert key
// this version no longer raises), so nothing would ever end it.
func (s *outageSink) closeWhere(kind, why string, gone func(dedupe string) bool) {
	if s == nil || s.alerts == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key := range s.pending {
		if gone(key) {
			delete(s.pending, key)
		}
	}
	infraOutageMu.Lock()
	defer infraOutageMu.Unlock()
	open, err := s.alerts.OpenInfraAlerts(context.Background(), kind)
	if err != nil {
		s.log.Warn("alerts: the open alerts could not be listed; alerts of removed volumes are ended at the next backup", "err", err)
		return
	}
	for key, target := range open {
		if !gone(key) {
			continue
		}
		if err := s.alerts.CloseInfraAlert(context.Background(), alert.Outbox{Target: target, Kind: kind,
			Level: alert.LevelWarning, Summary: why, DedupeKey: key}); err != nil {
			s.log.Warn("alerts: an open alert could not be ended", "alert", key, "err", err)
			continue
		}
		delete(s.open, key)
	}
}

// backupAlertFn records the backup runners' alerts as infra alerts of kind "backup". The dedupe
// key is the alert's own key (what failed, never the error's text), so the "resolved" a runner
// sends when it works again ends the alert that failure opened, and an alert open from before a
// restart is not sent again.
func backupAlertFn(sink *outageSink) func(backupsched.Alert) {
	return func(a backupsched.Alert) {
		summary := a.Title
		if a.Detail != "" {
			summary += ": " + a.Detail
		}
		o := alert.Outbox{Target: "backups", Kind: "backup", Level: a.Level, Transition: "firing",
			Summary: summary, DedupeKey: "backup:" + a.Key}
		if a.Resolved {
			o.Transition = "resolved"
		}
		sink.record(o)
	}
}

// backupS3Hooks connects the backup runners to the follower of the backups.s3 bucket: every
// upload's outcome goes to it, and a runner asks it whether the bucket's own alert is on. Each
// outcome is also when the sink hands over an alert the store did not take.
func backupS3Hooks(h *s3Health, sink *outageSink) backupsched.S3Hooks {
	return backupsched.S3Hooks{Explain: s3ExplainFor(h.target), Failing: h.failing, Result: func(err error) {
		h.uploadResult(err)
		sink.retry()
	}}
}

// The backup runners' alert keys, as dedupe keys.
const (
	backupFailedPrefix   = "backup:" + backupsched.KeyFailed
	backupLocalPrefix    = "backup:" + backupsched.KeyLocal
	backupTooLargePrefix = "backup:" + backupsched.KeyTooLarge
	backupStuckPrefix    = "backup:" + backupsched.KeyStuck
	backupStateName      = backupsched.StateAlertName
)

// backupAlertName is what a backup runner's alert is about: "<app>/<volume>" or "mooring-state".
// ok is false for a key that is not a runner's (backup:s3).
func backupAlertName(dedupe string) (name string, upload, ok bool) {
	for _, p := range []string{backupLocalPrefix, backupTooLargePrefix, backupStuckPrefix} {
		if rest, found := strings.CutPrefix(dedupe, p); found {
			return rest, true, true
		}
	}
	if rest, found := strings.CutPrefix(dedupe, backupFailedPrefix); found {
		return rest, false, true
	}
	return "", false, false
}

// retiredBackupAlert reports whether dedupe is an alert key earlier versions raised for a failed
// S3 request of one upload. The block's alert (backup:s3) replaced them.
func retiredBackupAlert(dedupe string) bool {
	return dedupe == "backup:mooring-state" || strings.HasPrefix(dedupe, "backup:upload:")
}

// endStaleBackupAlerts ends, at start, the runners' alerts nothing in this process can end: the
// retired keys, the upload alerts when nothing is uploaded (uploads false), and the volumes' alerts
// when scheduled backups are off (scheduled false).
func endStaleBackupAlerts(sink *outageSink, uploads, scheduled bool) {
	sink.closeWhere("backup", "This alert is no longer raised.", func(dedupe string) bool {
		if retiredBackupAlert(dedupe) {
			return true
		}
		name, upload, ok := backupAlertName(dedupe)
		switch {
		case !ok:
			return false
		case upload && !uploads:
			return true
		}
		return name != backupStateName && !scheduled
	})
}

// endGoneVolumeAlerts ends the alerts of volumes that no longer exist. live is every
// "<app>/<volume>" the backup runner found in a cycle that listed all of them.
func endGoneVolumeAlerts(sink *outageSink, live map[string]bool) {
	sink.retry()
	sink.closeWhere("backup", "The volume no longer exists.", func(dedupe string) bool {
		name, _, ok := backupAlertName(dedupe)
		return ok && name != backupStateName && !live[name]
	})
}

// s3Refusal reports whether err is the provider refusing a request because of the bucket or the
// key or the endpoint, which no retry of the same request can fix: an *s3.Error with status 403;
// 404 with the code NoSuchBucket; 404 with no code on a put or a list (not an S3 answer: the
// endpoint is something else); 301, 307 or 308 (the bucket is in another region); or 400 with the
// code AuthorizationHeaderMalformed or IllegalLocationConstraintException (the request was signed
// for another region). Everything else is not a statement about the bucket: any other 4xx, 5xx,
// 429, a timeout, a transport error, and s3.ErrTooLarge (a local refusal: no request was sent).
// Intentional: a 404 with no code on a get or a delete is about that one object's URL (a proxy's
// page for a missing object), so it does not put the bucket in doubt.
func s3Refusal(err error) bool {
	if err == nil || errors.Is(err, s3.ErrTooLarge) {
		return false
	}
	var e *s3.Error
	if !errors.As(err, &e) || e == nil {
		return false
	}
	switch e.Status {
	case 403, 301, 307, 308:
		return true
	case 404:
		return e.Code == "NoSuchBucket" || (e.Code == "" && (e.Op == "put" || e.Op == "list"))
	case 400:
		return e.Code == "AuthorizationHeaderMalformed" || e.Code == "IllegalLocationConstraintException"
	}
	return false
}

// explainCheck is s3Explain for a check's error. A denied list whose write test worked and whose
// test object could not be deleted either (CheckError.DeleteErr) gives both problems.
func explainCheck(err error, t s3.Target) (sentence, hint string) {
	sentence, hint = s3Explain(err, t)
	var ce *s3.CheckError
	if errors.As(err, &ce) && ce.Stage == "list" && ce.Wrote && ce.DeleteErr != nil {
		ds, dh := s3Explain(&s3.CheckError{Stage: "delete", Err: ce.DeleteErr}, t)
		sentence = endSentence(sentence) + " Also: " + ds
		if dh != "" {
			hint = strings.TrimSuffix(hint, ".") + "; " + dh
		}
	}
	return sentence, hint
}

// s3HealthState is what is known about a bucket, for the dashboard.
type s3HealthState struct {
	Checked  bool      // a check has finished since start, or the uploads have shown the bucket's state
	OK       bool      // the bucket can be used
	At       time.Time // when that was last learned
	Sentence string    // failing: what is wrong. OK: a warning (the test object could not be deleted or read back, or the key can't list), or ""
	Hint     string
	// The last upload failed and none has worked since (zero and "" otherwise), whether or not the
	// bucket counts as failing.
	UploadFailedAt time.Time
	UploadProblem  string
}

// s3Trouble is one explained problem.
type s3Trouble struct{ sentence, hint string }

// What is known about the block's alert.
const (
	s3AlertUnknown = iota // not looked at since start, or the last store call failed
	s3AlertOpen           // this process raised it or found it open, and has not ended it
	s3AlertClosed
)

// s3Health follows one configured S3 block: the check after start, its re-checks, and the outcome
// of every upload. It owns the block's alert. The state is kept in memory only.
//
// States, as the dashboard shows them:
//
//	not checked  no check has finished since start and the uploads have not decided anything
//	ok           the bucket takes uploads
//	ok + warning it takes uploads, but the test object could not be deleted (both blocks) or read
//	             back (backups.s3 only), or the key can't list the bucket: WARN log, no alert
//	failing      the last check failed (list, write; read for the archive), the provider refused an
//	             upload, or s3UploadFailures uploads in a row failed. The alert is open.
//
// Next to any state but failing, "the last upload failed" is shown from the first failed upload
// until the next working one.
//
// Events:
//
//	check ok                   ok. A write test that worked also ends "uploads failing".
//	check: list/write failed   failing (also read, for the archive). Checked again every s3Recheck.
//	check: delete failed,      a warning. Checked again (at most s3WriteTests write tests per
//	read failed (backups),     process) unless the provider refused the step.
//	list denied + write worked
//	upload worked              ok: the failed-upload count is 0 and a failed check is over. A failed
//	                           check whose list was denied becomes the "can't list" warning.
//	upload refused (s3Refusal) failing at once
//	upload failed otherwise    counted; failing at s3UploadFailures in a row
//
// The alert is raised when the state becomes failing and ended when it stops being failing, which
// only a working upload or a check whose write test worked can cause: a check that could only list
// never ends an alert the uploads raised. An alert left open by an earlier process is kept until
// then, and is not raised a second time.
type s3Health struct {
	block     string // the config key: "backups.s3"
	target    s3.Target
	prefix    string
	check     func(ctx context.Context, prefix string, write bool) error
	readWarns bool        // a test object that can't be read back is a warning, not a failure (backups.s3)
	alerts    infraAlerts // nil: log only
	// The block's alert: Target, Kind and DedupeKey are set; the summaries are below.
	outbox       alert.Outbox
	failingText  string // the firing summary up to the reason: the bucket can't be used
	uploadsText  string // the same when uploads keep failing and the provider did not refuse them
	resolvedText string
	log          *slog.Logger
	now          func() time.Time
	delay, every time.Duration
	timeout      time.Duration

	opMu sync.Mutex // one outcome is handled at a time (state change + alert)

	mu         sync.Mutex // the fields below
	checked    bool
	at         time.Time
	checkErr   *s3Trouble // the last check failed
	checkStage string
	listDenied error      // the failed check's list was denied: that answer (nil otherwise)
	upErr      *s3Trouble // uploads are failing: the newest reason
	upRefused  bool       // ... because the provider refused one
	fails      int        // failed upload attempts in a row
	lastFail   *s3Trouble // the last upload failed and none has worked since
	lastFailAt time.Time
	warn       *s3Trouble // the bucket works, with one problem
	warnRetry  bool       // the problem is checked again (it was not a refusal)
	writesLeft int        // write tests that may still be made
	proven     bool       // a write has worked since start (an upload, or a write test)
	okSeq      uint64     // counts working uploads (a check compares it before and after)
	alertState int
	storeWarn  bool   // the alert store's error was logged; cleared when the store works
	warned     string // the last problem logged at WARN (a re-check repeating it logs at DEBUG)
}

// newS3Health builds the follower of one S3 block. o carries the alert's Target, Kind and
// DedupeKey.
func newS3Health(block string, t s3.Target, prefix string, check func(ctx context.Context, prefix string, write bool) error,
	alerts infraAlerts, o alert.Outbox, failingText, uploadsText, resolvedText string, log *slog.Logger) *s3Health {
	o.Level = alert.LevelWarning
	return &s3Health{
		block: block, target: t, prefix: prefix, check: check, alerts: alerts, outbox: o,
		failingText: failingText, uploadsText: uploadsText, resolvedText: resolvedText, log: log, now: time.Now,
		delay: s3CheckDelay, every: s3Recheck, timeout: s3CheckTimeout, writesLeft: s3WriteTests,
	}
}

const (
	backupS3FailingText  = "The S3 bucket for backups (backups.s3) can't be used, so backups are kept on this server only"
	backupS3UploadsText  = "Uploads to the S3 bucket for backups (backups.s3) are failing, so backups are kept on this server only"
	archiveS3FailingText = "The S3 bucket for the security-log archive (security_logs.archive.s3) can't be used, so security logs are kept on this host only"
	archiveS3UploadsText = "Uploads to the S3 bucket for the security-log archive (security_logs.archive.s3) are failing, so security logs are kept on this host only"
)

func newBackupS3Health(cl *s3.Client, prefix string, alerts infraAlerts, log *slog.Logger) *s3Health {
	h := newS3Health("backups.s3", cl.Target(), prefix, cl.Check, alerts,
		alert.Outbox{Target: "backups", Kind: "backup", DedupeKey: backupS3CheckDedupe},
		backupS3FailingText, backupS3UploadsText, "The S3 bucket for backups (backups.s3) works again.", log)
	// Intentional: a test object that can't be read back is not a failure here. Uploads work; only a
	// restore from S3 would not, and the Backups page says so.
	h.readWarns = true
	return h
}

func newArchiveS3Health(cl *s3.Client, prefix string, alerts infraAlerts, log *slog.Logger) *s3Health {
	return newS3Health("security_logs.archive.s3", cl.Target(), prefix, cl.Check, alerts,
		alert.Outbox{Target: "security-logs", Kind: kindSecLogsArchiveFailed, DedupeKey: archiveS3CheckDedupe},
		archiveS3FailingText, archiveS3UploadsText, "The S3 bucket for the security-log archive (security_logs.archive.s3) works again.", log)
}

// backupS3Setup is what serve uses of backups.s3.
type backupS3Setup struct {
	client *s3.Client                // nil: nothing is uploaded
	err    error                     // why the block gave no client
	health *s3Health                 // nil: not followed (not set, or can't be used)
	status func() web.BackupS3Status // nil: backups.s3 is not set
}

// The sentence and hint for a backups.s3 block that is set but can't be used at all.
const (
	backupS3InvalidSentence = "backups.s3 in config.yaml is incomplete or not valid, so nothing is uploaded"
	backupS3NoStoreSentence = "backups can't be encrypted on this server (encryption_key is not a usable key), so nothing is uploaded to backups.s3"
	backupS3ConfigHint      = "run mooring config check, fix what it reports, then restart Mooring"
	// archiveS3InvalidSentence is the same for security_logs.archive.s3.
	archiveS3InvalidSentence = "security_logs.archive.s3 in config.yaml is incomplete or not valid, so nothing is archived"
)

// setupBackupS3 builds the backups.s3 client and the follower of its bucket, and leaves the block's
// alert (backup:s3) in the state that is true: ended when the block is no longer set; raised, or
// kept from an earlier start, when the block is set but can't be used (a config problem: no check
// will ever run to end it); left to the follower otherwise. storeOK: backups can be taken at all
// (backupstore.Available). The follower is not started here.
func setupBackupS3(sc *config.BackupS3, storeOK bool, alerts infraAlerts, log *slog.Logger) backupS3Setup {
	if sc == nil {
		// The block was removed: a check that was failing no longer runs.
		endInfraAlert(alerts, "backups", "backup", backupS3CheckDedupe, "backups.s3 is no longer set.", log)
		return backupS3Setup{}
	}
	unusable := func(sentence string, err error) backupS3Setup {
		at := time.Now()
		if _, aerr := fireInfraOnce(alerts, alert.Outbox{Target: "backups", Kind: "backup", Level: alert.LevelWarning,
			DedupeKey: backupS3CheckDedupe, Summary: backupS3FailingText + ": " + s3Text(sentence, backupS3ConfigHint)}); aerr != nil {
			log.Warn("backups: the alert for an unusable backups.s3 could not be recorded", "err", aerr)
		}
		return backupS3Setup{err: err, status: func() web.BackupS3Status {
			return web.BackupS3Status{Configured: true, Bucket: sc.Bucket, Endpoint: sc.Endpoint, Checked: true, At: at,
				Sentence: sentence, Hint: backupS3ConfigHint}
		}}
	}
	cl, err := s3ClientFor(sc)
	if err != nil {
		return unusable(backupS3InvalidSentence, err)
	}
	if !storeOK {
		return unusable(backupS3NoStoreSentence, errors.New("the backup store is not available"))
	}
	h := newBackupS3Health(cl, sc.Prefix, alerts, log)
	return backupS3Setup{client: cl, health: h, status: h.backupStatus}
}

// start runs the check in the background and returns at once: S3 being slow or down never delays
// Mooring's start. wg is released when ctx ends.
func (h *s3Health) start(ctx context.Context, wg *sync.WaitGroup) {
	if h == nil {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.run(ctx)
	}()
}

// run checks once shortly after start, then again every s3Recheck while a re-check is due, until
// ctx ends.
func (h *s3Health) run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(h.delay):
	}
	h.checkNow(ctx)
	t := time.NewTicker(h.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if h.due() {
				h.checkNow(ctx)
			}
		}
	}
}

// due reports whether a re-check has something to learn: the last check failed, or left a problem
// that was not a refusal. Once a write test has worked, the steps after it (read, delete) are
// tested again only while write tests are left.
func (h *s3Health) due() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.checkErr != nil:
		return h.checkStage != "read" || h.writesLeft > 0
	case h.warn != nil && h.warnRetry:
		return h.writesLeft > 0
	}
	return false
}

// checkNow runs one bounded check (always the whole one, with the write test) and records its
// outcome.
func (h *s3Health) checkNow(ctx context.Context) {
	h.mu.Lock()
	okSeq := h.okSeq
	h.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, h.timeout)
	err := h.check(cctx, h.prefix, true)
	cancel()
	if ctx.Err() != nil {
		return // Mooring is stopping: not an outcome
	}
	h.checkResult(err, okSeq)
}

// uploadResult records the outcome of one upload attempt's S3 requests (nil: it worked). A working
// upload makes the bucket OK. A refused one (s3Refusal) makes it failing at once; any other failure
// does when it is the s3UploadFailures-th in a row.
func (h *s3Health) uploadResult(err error) {
	if h == nil || errors.Is(err, s3.ErrTooLarge) {
		return
	}
	h.opMu.Lock()
	defer h.opMu.Unlock()
	defer h.settle()
	now := h.now()
	attrs := []any{"block", h.block, "bucket", h.target.Bucket}
	if err != nil {
		sentence, hint := s3Explain(err, h.target)
		refused := s3Refusal(err)
		h.mu.Lock()
		h.fails++
		fails := h.fails
		h.lastFail, h.lastFailAt = &s3Trouble{sentence, hint}, now
		starts := h.upErr == nil && (refused || fails >= s3UploadFailures)
		if starts {
			h.upRefused = refused
		}
		if starts || h.upErr != nil {
			h.upErr = &s3Trouble{sentence, hint}
			h.checked, h.at = true, now
		}
		h.mu.Unlock()
		if starts {
			h.log.Warn("s3: uploads to the bucket are failing", append(attrs, "refused", refused, "failed_in_a_row", fails,
				"problem", sentence, "hint", hint)...)
		}
		return
	}
	h.mu.Lock()
	// Intentional: an upload that works over a check whose list was denied does not make the bucket
	// plain OK. The key can upload and can't list (pruning old copies and listing for a restore
	// fail), which is the warning. It is checked once more: a bucket that was missing answers 403
	// at many providers too, and lists once it exists.
	var cantList *s3Trouble
	if h.checkErr != nil && h.listDenied != nil {
		sentence, hint := s3Explain(&s3.CheckError{Stage: "list", Err: h.listDenied, Wrote: true}, h.target)
		cantList = &s3Trouble{sentence, hint}
		h.warn, h.warnRetry, h.warned = cantList, true, "warn:"+sentence
	}
	wasFailing := h.checkErr != nil || h.upErr != nil
	h.checked, h.at, h.proven = true, now, true
	h.checkErr, h.checkStage, h.listDenied = nil, "", nil
	h.upErr, h.upRefused, h.fails, h.lastFail = nil, false, 0, nil
	if cantList == nil && wasFailing {
		h.warned = ""
	}
	h.okSeq++
	h.mu.Unlock()
	switch {
	case cantList != nil:
		h.log.Warn("s3: an upload worked, but the key can't list the bucket", append(attrs, "problem", cantList.sentence, "hint", cantList.hint)...)
	case wasFailing:
		h.log.Info("s3: an upload worked; the bucket is usable again", attrs...)
	}
}

// checkResult records what a check found. okSeq is h.okSeq from before it ran.
func (h *s3Health) checkResult(err error, okSeq uint64) {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	defer h.settle()
	now := h.now()
	var ce *s3.CheckError
	stage := ""
	if errors.As(err, &ce) {
		stage = ce.Stage
	}
	attrs := []any{"block", h.block, "bucket", h.target.Bucket, "endpoint", h.target.Endpoint}
	// The write test worked: the check passed, or it failed at a step after the write.
	wrote := err == nil || stage == "read" || stage == "delete" || (stage == "list" && ce.Wrote)

	h.mu.Lock()
	// A key that can upload and can't list: the list was denied, and the write test worked or, when
	// the key may not write the test object either, the uploads of this process do.
	cantList := stage == "list" && (ce.Wrote || (s3.Denied(ce.Err) && h.okSeq > 0 && h.upErr == nil))
	if cantList && !ce.Wrote {
		err = &s3.CheckError{Stage: "list", Err: ce.Err, Wrote: true}
	}
	usable := err == nil || stage == "delete" || (stage == "read" && h.readWarns) || cantList
	if wrote {
		h.proven = true
		if h.writesLeft > 0 {
			h.writesLeft--
		}
		// A write that works ends "uploads failing": what they said is no longer true.
		h.upErr, h.upRefused, h.fails = nil, false, 0
	}
	if !usable && h.okSeq != okSeq {
		// An upload worked while this check was failing: the upload is the newer fact.
		h.mu.Unlock()
		h.log.Debug("s3 check: an upload worked while the check ran; the failed check is not recorded", attrs...)
		return
	}
	h.checked, h.at = true, now
	if err == nil {
		h.checkErr, h.checkStage, h.listDenied = nil, "", nil
		h.warn, h.warnRetry, h.warned = nil, false, ""
		h.mu.Unlock()
		h.log.Info("s3 check: the bucket is usable", attrs...)
		return
	}
	sentence, hint := explainCheck(err, h.target)
	attrs = append(attrs, "stage", stage, "problem", sentence, "hint", hint, "err", err.Error())
	if usable {
		// Intentional: a test object that can't be deleted (or, for backups, read back), and a key
		// that can't list, are a warning, not an alert: uploads work.
		h.checkErr, h.checkStage, h.listDenied = nil, "", nil
		h.warn = &s3Trouble{sentence, hint}
		// A refusal stays as it is until a restart; anything else (a timeout) is checked again. With a
		// denied list that is the delete: the list will not change.
		h.warnRetry = !s3Refusal(err)
		if cantList {
			h.warnRetry = ce.Wrote && ce.DeleteErr != nil && !s3Refusal(ce.DeleteErr)
		}
		repeat := h.warned == "warn:"+sentence
		h.warned = "warn:" + sentence
		h.mu.Unlock()
		msg := "s3 check: the bucket is usable, but the test object could not be deleted"
		switch stage {
		case "read":
			msg = "s3 check: the bucket takes uploads, but the test object could not be read back"
		case "list":
			msg = "s3 check: the bucket takes uploads, but the key can't list it"
		}
		lvl := slog.LevelWarn
		if repeat {
			lvl = slog.LevelDebug
		}
		h.log.Log(context.Background(), lvl, msg, attrs...)
		return
	}
	h.checkErr, h.checkStage, h.listDenied = &s3Trouble{sentence, hint}, stage, nil
	if stage == "list" && s3.Denied(ce.Err) {
		h.listDenied = ce.Err
	}
	h.warn, h.warnRetry = nil, false
	repeat := h.warned == sentence
	h.warned = sentence
	h.mu.Unlock()
	lvl := slog.LevelWarn
	if repeat {
		lvl = slog.LevelDebug
	}
	h.log.Log(context.Background(), lvl, "s3 check: the bucket can't be used", attrs...)
}

// settle makes the block's alert match the state: open while it is failing, ended once a write has
// worked and nothing is failing. The store decides what is open for a process that has not looked
// yet, so an alert raised before a restart is neither sent again nor left open; a store call that
// failed is made again at the next outcome. Call with h.opMu held.
func (h *s3Health) settle() {
	if h.alerts == nil {
		return
	}
	h.mu.Lock()
	known, proven := h.alertState, h.proven
	summary := ""
	switch {
	case h.checkErr != nil:
		summary = h.failingText + ": " + s3Text(h.checkErr.sentence, h.checkErr.hint)
	case h.upErr != nil && h.upRefused:
		summary = h.failingText + ": " + s3Text(h.upErr.sentence, h.upErr.hint)
	case h.upErr != nil:
		summary = h.uploadsText + ": " + s3Text(h.upErr.sentence, h.upErr.hint)
	}
	h.mu.Unlock()
	failing := summary != ""
	var err error
	next := known
	switch {
	case failing && known == s3AlertOpen, !failing && known == s3AlertClosed:
		return
	case failing:
		o := h.outbox
		o.Summary = summary
		if _, err = fireInfraOnce(h.alerts, o); err == nil {
			next = s3AlertOpen
		}
	case !proven:
		return // nothing has worked yet: an alert left open by an earlier start stays
	default:
		if _, err = resolveInfraKnown(h.alerts, h.outbox.Target, h.outbox.Kind, h.outbox.DedupeKey, h.resolvedText, known == s3AlertOpen); err == nil {
			next = s3AlertClosed
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		if !h.storeWarn {
			h.storeWarn = true
			h.log.Warn("s3 check: the alert could not be recorded; it is tried again at the next check or upload result",
				"block", h.block, "alert", h.outbox.DedupeKey, "err", err)
		}
		return
	}
	h.storeWarn, h.alertState = false, next
}

// failing reports whether the bucket counts as failing: the block's alert is open, or being
// raised.
func (h *s3Health) failing() bool {
	st := h.state()
	return st.Checked && !st.OK
}

// state is what is known about the bucket now (the zero state for a nil h).
func (h *s3Health) state() s3HealthState {
	if h == nil {
		return s3HealthState{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	st := s3HealthState{Checked: h.checked, At: h.at}
	if h.lastFail != nil {
		st.UploadFailedAt, st.UploadProblem = h.lastFailAt, h.lastFail.sentence
	}
	switch {
	case h.checkErr != nil:
		st.Sentence, st.Hint = h.checkErr.sentence, h.checkErr.hint
	case h.upErr != nil:
		st.Sentence, st.Hint = h.upErr.sentence, h.upErr.hint
	default:
		st.OK = h.checked
		if h.warn != nil {
			st.Sentence, st.Hint = h.warn.sentence, h.warn.hint
		}
	}
	return st
}

// problem is the failing bucket's sentence and hint on one line, "" when it isn't failing.
func (h *s3Health) problem() string {
	st := h.state()
	if !st.Checked || st.OK {
		return ""
	}
	return s3Text(st.Sentence, st.Hint)
}

// backupStatus is the Backups page's status line for the block.
func (h *s3Health) backupStatus() web.BackupS3Status {
	st := h.state()
	return web.BackupS3Status{
		Configured: true, Bucket: h.target.Bucket, Endpoint: h.target.Endpoint,
		Checked: st.Checked, OK: st.OK, At: st.At, Sentence: st.Sentence, Hint: st.Hint,
		UploadFailedAt: st.UploadFailedAt, UploadProblem: st.UploadProblem,
	}
}
