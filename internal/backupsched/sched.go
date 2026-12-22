// Package backupsched is the scheduled app-data backup loop. On a fixed interval it discovers
// every app's docker DATA VOLUMES and snapshots each one — a read-only tar of the volume,
// streamed through gzip + AES-256-GCM (internal/appbackup) into a local .mbk and, when an S3
// destination is configured, uploaded off-box. Old snapshots beyond the retention count are
// pruned (local file + catalog row + remote object).
//
// It rides the existing write-plane one-docker-child semaphore via TryAcquire (skip-don't-
// queue — never queue a docker child; a backup that can't get the slot this cycle retries the
// next), so a backup never competes with or delays a deploy/self-heal. Volume snapshots are
// engine-agnostic and safe for every stateful service (Postgres, MySQL, Redis, Mongo, …);
// logical DB dumps (appbackup's pg_dump/mysqldump path) are a future per-service refinement.
package backupsched

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/appbackup"
	"github.com/daboss2003/mooring/internal/backupstore"
	"github.com/daboss2003/mooring/internal/s3"
)

// StreamRunner runs a static-argv docker command (satisfied by dockerexec.Runner). The caller
// of RunStreamHeld must hold the one-docker-child semaphore. Its method set matches
// appbackup.StreamRunner, so a StreamRunner value passes straight to appbackup.Produce.
type StreamRunner interface {
	RunStreamHeld(ctx context.Context, argv []string, stdout io.Writer, onErrLine func(string)) error
}

// Semaphore is the one-docker-child gate (satisfied by dockerexec.Semaphore).
type Semaphore interface {
	TryAcquire() bool
	Release()
}

// Uploader is the optional off-box destination (satisfied by s3.Client).
type Uploader interface {
	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error
	Delete(ctx context.Context, key string) error
}

// Config is the resolved backup policy.
type Config struct {
	Interval  time.Duration
	Retention int
	// KeepAll: backups are made, and none is pruned (Retention is not applied). serve sets it while
	// the stored dashboard settings fail their integrity check.
	KeepAll     bool
	HelperImage string
	Key         []byte // 32-byte master key
	EnvFileDir  string // 0700 dir for transient credential env-files (unused for volume tars)
	S3Prefix    string // optional key prefix for uploads
}

// Alert is one alert a runner raises, or the end of one.
//
// A runner raises one alert per outage: while what Key names keeps failing it sends nothing more,
// and the first time it works again one Resolved is sent. That memory is the running process's
// only. Across a restart the receiver de-duplicates: it drops an alert whose Key is already open in
// its own store, and drops a Resolved for a Key with nothing open.
//
// Every alert is about a cause on this server, or about one upload among others that work. A
// failed S3 request is not alerted here: it is reported to S3Hooks.Result, and whoever follows the
// destination raises one alert for it.
type Alert struct {
	// Key names what the alert is about, whatever the error says. <what> is "<app>/<volume>" for a
	// volume's backup and StateAlertName for the daily state backup:
	//
	//	failed:<app>/<volume>   the volume's backup could not be made
	//	local:<what>            the backup could not be made (state) or its file not read for the
	//	                        upload: nothing was sent
	//	toolarge:<what>         the backup is over the single-upload limit (s3.ErrTooLarge): no
	//	                        request was sent
	//	upload-stuck:<what>     its upload failed StuckAfter times in a row while the destination
	//	                        was not failing as a whole
	Key    string
	Level  string // "warning" | "critical"
	Title  string
	Detail string
	// Resolved: what failed under Key works again. It is also sent the first time Key works after
	// Mooring starts, so an alert raised before a restart is still ended.
	Resolved bool
}

// Alert key prefixes (see Alert.Key), and the state backup's name after them.
const (
	KeyFailed      = "failed:"
	KeyLocal       = "local:"
	KeyTooLarge    = "toolarge:"
	KeyStuck       = "upload-stuck:"
	StateAlertName = "mooring-state"
)

// StuckAfter is how many uploads of one volume (or of the state backup) in a row must fail before
// its upload-stuck alert.
const StuckAfter = 3

// outages is, per Alert.Key used since start, whether an alert was last sent under it. Owned by one
// runner's goroutine.
type outages map[string]bool

// raise reports whether a failure under key is to be sent: not when key is already failing.
func (o outages) raise(key string) bool {
	if o[key] {
		return false
	}
	o[key] = true
	return true
}

// settle records that what key names works, and reports whether a Resolved is to be sent: when it
// was failing, or is working for the first time since start (an alert raised before a restart is
// still ended).
func (o outages) settle(key string) bool {
	failing, seen := o[key]
	o[key] = false
	return failing || !seen
}

// S3Hooks connect a runner to whoever follows the S3 destination.
type S3Hooks struct {
	// Explain turns a failed S3 request into plain words (s3.Explain for the destination). nil:
	// s3.Explain's sentence without a bucket name.
	Explain func(err error) string
	// Result receives the outcome of every upload's S3 request (nil: it worked). A backup that was
	// never sent (a local failure, s3.ErrTooLarge) is not reported. nil: not reported.
	Result func(err error)
	// Failing reports whether the destination as a whole counts as failing (its own alert is on).
	// nil: never.
	Failing func() bool
}

func (h S3Hooks) explain(err error) string {
	if h.Explain != nil {
		return h.Explain(err)
	}
	sentence, _ := s3.Explain(err, s3.Target{})
	return sentence
}

func (h S3Hooks) result(err error) {
	if h.Result != nil {
		h.Result(err)
	}
}

// stuck counts one more failed upload of what and reports whether its upload-stuck alert is due:
// StuckAfter in a row, and the destination is not failing as a whole (then that is the alert).
func (h S3Hooks) stuck(fails map[string]int, what string) bool {
	fails[what]++
	return fails[what] >= StuckAfter && (h.Failing == nil || !h.Failing())
}

// uploadTimeout bounds one upload so a connection that stops moving can't hold a runner's loop: an
// hour, plus a minute per 64 MiB (about 1 MiB/s at the slowest it lets finish).
func uploadTimeout(size int64) time.Duration {
	return time.Hour + time.Duration(size/(64<<20))*time.Minute
}

// Runner is the scheduled backup loop.
type Runner struct {
	run   StreamRunner
	sem   Semaphore
	cat   *backupstore.Store
	apps  func() []string // live app slugs; nil (not empty) when they could not be listed
	s3    Uploader        // nil = local only
	cfg   Config
	alert func(Alert) // optional; nil = no alert
	log   *slog.Logger
	hooks S3Hooks
	cycle func(live map[string]bool)

	uploadTimeout func(size int64) time.Duration

	// Owned by the backup loop's goroutine.
	sent  outages
	fails map[string]int // "<app>/<volume>" -> its failed uploads in a row
}

// New builds a Runner. s3 may be nil (local-only). alert may be nil.
func New(run StreamRunner, sem Semaphore, cat *backupstore.Store, apps func() []string, s3 Uploader, cfg Config, alert func(Alert), log *slog.Logger) *Runner {
	return &Runner{run: run, sem: sem, cat: cat, apps: apps, s3: s3, cfg: cfg, alert: alert, log: log,
		uploadTimeout: uploadTimeout, sent: outages{}, fails: map[string]int{}}
}

// SetS3Hooks sets how S3 failures are worded and where upload outcomes are reported. Call it before
// Run.
func (r *Runner) SetS3Hooks(h S3Hooks) { r.hooks = h }

// SetCycleHook sets fn to be called at the end of every cycle that listed the volumes of every
// app, with each "<app>/<volume>" found: whatever is kept per volume elsewhere (an open alert) can
// be dropped for the others. Call it before Run.
func (r *Runner) SetCycleHook(fn func(live map[string]bool)) { r.cycle = fn }

const minInterval = time.Hour

// Run backs up a few minutes after boot (let the box settle), then every interval, until ctx
// is done.
func (r *Runner) Run(ctx context.Context) {
	iv := r.cfg.Interval
	if iv < minInterval {
		iv = minInterval
	}
	select {
	case <-time.After(3 * time.Minute):
	case <-ctx.Done():
		return
	}
	r.BackupAll(ctx)
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.BackupAll(ctx)
		}
	}
}

// BackupAll snapshots every data volume of every app, one at a time.
func (r *Runner) BackupAll(ctx context.Context) {
	if !r.cat.Available() {
		return
	}
	apps := r.apps()
	live, complete := map[string]bool{}, apps != nil
	for _, project := range apps {
		if ctx.Err() != nil {
			return
		}
		vols, ok := r.discoverVolumes(ctx, project)
		complete = complete && ok
		for _, vol := range vols {
			if ctx.Err() != nil {
				return
			}
			live[project+"/"+vol] = true
			r.backupVolume(ctx, project, vol)
		}
	}
	// Intentional: only after a cycle that listed every app's volumes. A busy docker slot or a
	// failed listing says nothing about which volumes exist.
	if complete && ctx.Err() == nil {
		r.forgetGone(live)
	}
}

// forgetGone drops what is remembered about volumes that no longer exist, and tells the cycle hook
// which ones do.
func (r *Runner) forgetGone(live map[string]bool) {
	for key := range r.sent {
		if _, what, ok := strings.Cut(key, ":"); ok && !live[what] {
			delete(r.sent, key)
		}
	}
	for what := range r.fails {
		if !live[what] {
			delete(r.fails, what)
		}
	}
	if r.cycle != nil {
		r.cycle(live)
	}
}

// discoverVolumes lists an app's docker named volumes (those compose labelled with the
// project). Runs under a briefly-held semaphore; ok is false when the slot is busy this cycle or
// the listing failed.
func (r *Runner) discoverVolumes(ctx context.Context, project string) (vols []string, ok bool) {
	if !r.sem.TryAcquire() {
		return nil, false
	}
	defer r.sem.Release()
	var buf bytes.Buffer
	argv := []string{"volume", "ls", "--filter", "label=com.docker.compose.project=" + project, "-q"}
	if err := r.run.RunStreamHeld(ctx, argv, &buf, nil); err != nil {
		r.logWarn("backup: could not list volumes", project, err)
		return nil, false
	}
	for _, line := range strings.Split(buf.String(), "\n") {
		if v := strings.TrimSpace(line); v != "" {
			vols = append(vols, v)
		}
	}
	return vols, true
}

// backupVolume snapshots one volume: tar → gzip → encrypt → local .mbk (+ optional S3), then
// catalogues it and prunes old snapshots beyond the retention count. The whole produce runs
// under the held semaphore (TryAcquire; skip if a deploy holds it). A backup that could not be
// made is alerted once per outage (failed:), until one is made.
func (r *Runner) backupVolume(ctx context.Context, project, volume string) {
	if !r.sem.TryAcquire() {
		return // busy (a deploy is running) — retry next cycle
	}
	// Hold the one-docker-child slot ONLY for the produce (the tar sidecar). Release it BEFORE
	// the S3 upload + catalog + retention prune — those are network/DB ops, not docker
	// children, and a slow multi-GB off-box upload holding the slot would stall a deploy and
	// make self-heal/auto-scale skip remediation for the whole upload window.
	id, path, res, err := r.produce(ctx, volume)
	r.sem.Release() // docker phase done — everything below runs UNLOCKED

	what := project + "/" + volume
	if err != nil {
		// A cancelled context (SIGTERM/reload landing mid-produce) is a benign skip, not a
		// failure — don't page the operator with a false CRITICAL. It retries next cycle.
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			r.logWarn("backup: skipped (shutting down) "+what, project, err)
			return
		}
		r.logWarn("backup: produce "+what, project, err)
		r.raise(Alert{Key: KeyFailed + what, Level: "critical", Title: "Backup failed",
			Detail: fmt.Sprintf("%s volume %s: %v", project, volume, err)})
		return
	}
	r.settle(Alert{Key: KeyFailed + what, Level: "critical", Title: "Backup works again",
		Detail: fmt.Sprintf("%s volume %s", project, volume)})

	rec := backupstore.Record{
		ID: id, CreatedAt: time.Now().Unix(), SizeBytes: res.Ciphertext, File: id + ".mbk",
		SHA256: res.SHA256, Kind: "volume", Project: project, Target: volume, Location: "local",
		Note: "scheduled volume snapshot",
	}
	if r.s3 != nil && r.uploadVolume(ctx, project, volume, path, id, res.Ciphertext) {
		rec.Location = "local+s3"
	}
	if err := r.cat.Catalog(ctx, rec); err != nil {
		r.logWarn("backup: catalog", project, err)
		return
	}
	r.pruneRetention(ctx, project, volume)
}

// produce makes the volume's encrypted backup file. The caller holds the docker slot. On an error
// no file is left.
func (r *Runner) produce(ctx context.Context, volume string) (id, path string, res appbackup.Result, err error) {
	if id, err = r.cat.NewID(); err != nil {
		return "", "", res, fmt.Errorf("naming the backup: %w", err)
	}
	f, path, err := appbackup.LocalFile(r.cat.Dir(), id)
	if err != nil {
		return "", "", res, fmt.Errorf("creating the backup file: %w", err)
	}
	spec := appbackup.Spec{Kind: appbackup.KindVolume, Volume: volume, Image: r.cfg.HelperImage}
	res, err = appbackup.Produce(ctx, r.run, spec, r.cfg.Key, f, appbackup.Options{EnvFileDir: r.cfg.EnvFileDir, OnErr: nil})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return "", "", res, err
	}
	return id, path, res, nil
}

// uploadVolume streams the local .mbk to the object store under <prefix><id>.mbk, within
// uploadTimeout, and reports whether it is there. A failed S3 request is reported to S3Hooks.Result
// and logged; the alerts here are for the rest (Alert.Key): the file could not be opened (local:),
// the backup is over the single-upload limit (toolarge:), or this volume's upload keeps failing
// while the destination is not failing as a whole (upload-stuck:). Each ends when what it names
// works again.
func (r *Runner) uploadVolume(ctx context.Context, project, volume, path, id string, size int64) bool {
	what := project + "/" + volume
	alert := func(prefix, title, detail string) Alert {
		return Alert{Key: prefix + what, Level: "warning", Title: title, Detail: fmt.Sprintf("%s volume %s", project, volume) + detail}
	}
	f, err := os.Open(path) // #nosec G304 -- path is the .mbk produce wrote: the backups dir + a generated backup id (appbackup.LocalFile)
	if err != nil {
		// The local file, not S3: its own words, and nothing is reported about the bucket.
		r.logWarn("backup: s3 upload "+what, project, err)
		r.raise(alert(KeyLocal, "Backup off-box upload failed", fmt.Sprintf(" kept locally: %v", err)))
		return false
	}
	r.settle(alert(KeyLocal, "Backup can be read for the off-box upload again", ""))
	uctx, cancel := context.WithTimeout(ctx, r.uploadTimeout(size))
	err = r.s3.Put(uctx, r.cfg.S3Prefix+id+".mbk", f, size, "application/octet-stream")
	cancel()
	_ = f.Close() // read only: nothing to lose; the upload's own error is what counts
	if err == nil {
		r.hooks.result(nil)
		delete(r.fails, what)
		r.settle(alert(KeyTooLarge, "Backup fits in one S3 upload again", ""))
		r.settle(alert(KeyStuck, "Backup off-box upload works again", ""))
		return true
	}
	if ctx.Err() != nil {
		r.logWarn("backup: s3 upload stopped (shutting down) "+what, project, err)
		return false
	}
	problem := r.hooks.explain(err)
	if r.log != nil {
		r.log.Warn("backup: s3 upload "+what, "project", project, "problem", problem, "err", err)
	}
	// Intentional: a backup over the single-upload limit was never sent, so it is not an outcome of
	// the bucket (which may be working for every other volume): it has its own alert.
	if errors.Is(err, s3.ErrTooLarge) {
		r.raise(alert(KeyTooLarge, "Backup off-box upload failed", " kept locally: "+problem))
		return false
	}
	r.settle(alert(KeyTooLarge, "Backup fits in one S3 upload again", ""))
	r.hooks.result(err)
	if r.hooks.stuck(r.fails, what) {
		r.raise(alert(KeyStuck, "Backup off-box upload keeps failing",
			fmt.Sprintf(": its last %d uploads failed while other uploads to the bucket work. Last reason: %s", r.fails[what], problem)))
	}
	return false
}

// raise sends a, unless a.Key is already failing (one alert per outage; see Alert).
func (r *Runner) raise(a Alert) {
	if r.sent.raise(a.Key) {
		r.notify(a)
	}
}

// settle records that what a.Key names works, and sends a as Resolved when it was failing or is
// working for the first time since start (an alert raised before a restart is still ended).
func (r *Runner) settle(a Alert) {
	if r.sent.settle(a.Key) {
		a.Resolved = true
		r.notify(a)
	}
}

// pruneRetention keeps the newest Retention snapshots for (project, target) and deletes the
// rest — remote object first, then local file + catalog row (backupstore.Delete).
//
// A snapshot whose remote object can't be deleted (anything but "already gone") keeps its row and
// its local file, so the delete is retried at the next backup instead of leaving the object in the
// bucket with nothing pointing at it. At most Retention snapshots wait like that; beyond those the
// oldest are removed here anyway, so a key that may never delete can't fill this server's disk.
func (r *Runner) pruneRetention(ctx context.Context, project, target string) {
	if r.cfg.KeepAll {
		return
	}
	all, err := r.cat.List(ctx)
	if err != nil {
		return
	}
	keep := r.cfg.Retention
	if keep < 1 {
		keep = 1
	}
	var seen, waiting int
	for _, rec := range all { // newest first
		if rec.Project != project || rec.Target != target {
			continue
		}
		seen++
		if seen <= keep {
			continue
		}
		if r.s3 != nil && strings.Contains(rec.Location, "s3") {
			if err := r.s3.Delete(ctx, r.cfg.S3Prefix+rec.File); err != nil {
				if ctx.Err() != nil {
					return // Mooring is stopping; the next backup prunes
				}
				if waiting++; waiting <= keep {
					r.logWarn("backup: deleting an old S3 copy failed; kept and retried at the next backup", project, err)
					continue
				}
				r.logWarn("backup: deleting an old S3 copy failed; removing the snapshot here, its S3 copy stays in the bucket", project, err)
			}
		}
		_ = r.cat.Delete(ctx, rec.ID) // removes local file + catalog row
	}
}

func (r *Runner) notify(a Alert) {
	if r.alert != nil {
		r.alert(a)
	}
}

func (r *Runner) logWarn(msg, project string, err error) {
	if r.log != nil {
		r.log.Warn(msg, "project", project, "err", err)
	}
}
