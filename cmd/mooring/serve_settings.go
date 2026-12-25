package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/retention"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// serve and the dashboard settings (v0.37.0): the service runs on config.Effective(config.yaml, the
// newest stored settings version). This file is serve's side of it: the start, the integrity alert, the
// Restart Mooring button, and the one path the live keys take to the parts of serve outside the
// dashboard (SIGHUP and SettingsDeps.ApplyLive).

const (
	settingsListCommand    = "sudo mooring settings list"
	settingsVerifyCommand  = "sudo mooring settings verify"
	settingsRestoreCommand = "sudo mooring settings restore <id>"

	settingsUnreadableMsg      = "the dashboard settings can't be read; not starting"
	settingsDocumentRefusedMsg = "the stored dashboard settings are refused; not starting"
	settingsEffectiveRefused   = "config.yaml with the dashboard settings is not valid; not starting"
	settingsTamperedStartMsg   = "the newest stored dashboard settings fail their integrity check; running on config.yaml and the defaults alone"
	settingsTamperedRefusedMsg = "the stored dashboard settings fail their integrity check, and config.yaml alone is not valid; not starting"
	settingsLeakedStartMsg     = "key change after a leak: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked; running on config.yaml and the defaults alone until they are reviewed and accepted"
	settingsLeakedRefusedMsg   = "key change after a leak: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked, and config.yaml alone is not valid; not starting"
	settingsReloadTamperedMsg  = "config reload rejected; keeping previous: the newest stored dashboard settings fail their integrity check"
	settingsReloadLeakedMsg    = "key change after a leak: config reload rejected; keeping previous: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked"
	settingsReloadUnreadable   = "config reload rejected; keeping previous: the dashboard settings can't be read"
	settingsResolvedMsg        = "settings: the newest stored dashboard settings verify again; the integrity alert is resolved"

	// A start whose only problems are dashboard values config.yaml overrides (config.EffectiveAtStart)
	// logs one ERROR line each; a refused start whose problems include one gets settingsUnsetHint.
	settingsOverriddenStartMsg = "settings: a dashboard value config.yaml overrides breaks a rule; it is not in force, so Mooring starts, but reloads and dashboard saves other than removals are refused until it is removed"
	settingsOverriddenNote     = "; config.yaml overrides it)"
	settingsUnsetHint          = `; remove a dashboard value marked "config.yaml overrides it" with sudo mooring settings unset <key>`

	// The lines of a start on settings that fail their integrity check (owner decision): the service
	// runs on config.yaml and the defaults alone, which must not silence the alert or delete data.
	settingsTamperedAlertingMsg    = "settings: the alert engine runs although alerting.enabled is false, so the integrity alert reaches the alert channels"
	settingsTamperedAlertingOffMsg = "settings: config.yaml sets alerting.enabled: false, so the alert engine stays off; the failed integrity check shows on the Settings page and in sudo mooring doctor"
	settingsTamperedRetentionMsg   = "settings: audit retention is paused until Mooring starts with dashboard settings that verify; no audit event is deleted meanwhile"
	settingsTamperedBackupsMsg     = "settings: old scheduled app backups are kept until Mooring starts with dashboard settings that verify; backups.retention is not applied meanwhile"
	settingsTamperedSecLogsMsg     = "settings: security logs are not removed for their age until Mooring starts with dashboard settings that verify; the disk cap still applies"

	// settingsPaused is what a start on settings that fail their check pauses until the next start.
	settingsPaused = "audit retention, app backup pruning and security-log retention"

	// settingsTamperedKey is the dedupe key of the settings_tampered alert: one alert while it lasts,
	// whatever the number of starts and reloads that find it. settingsLeakedKey is the one of the same
	// alert when the newest version is signed with a key declared leaked: its own key, so its text is
	// sent although an alert about a version that failed its check is open. settingsLeakedUnfinishedKey
	// is the one of that alert while the key change is unfinished (its own words): when the change
	// completes, or turns unfinished again, the alert in the words that apply is sent.
	settingsTamperedKey         = "settings:tampered"
	settingsLeakedKey           = "settings:leaked"
	settingsLeakedUnfinishedKey = "settings:leaked-unfinished"
)

// settingsTamperedHint is what the ERROR line and the alert say to do about a tampered newest version.
const settingsTamperedHint = "someone with write access to mooring.db may have changed the stored settings. " +
	settingsVerifyCommand + " lists the versions that fail; restore one that verifies (" + settingsRestoreCommand +
	"), or set the keys in config.yaml, then: " + restartCommand

// settingsLeakedHint is what the ERROR line of a start that does not use version id, signed with the
// leaked key, says to do. unfinished: the key change is not complete (its pass failed), and until it is
// every settings restore is refused (checkKeyForSecretWrite), so config.yaml is the way out.
func settingsLeakedHint(id int64, unfinished bool) string {
	if unfinished {
		return "set the keys in config.yaml, then: " + restartCommand + "; " + settingsLeakedAcceptWhen(id, true)
	}
	return settingsLeakedAccept(id) + "; or restore a version that verifies (" + settingsRestoreCommand + "), or set the keys in config.yaml; then: " + restartCommand
}

// settingsRestoreRefusedUnfinished says that every settings restore is refused while the key change is
// not complete (checkKeyForSecretWrite).
const settingsRestoreRefusedUnfinished = "sudo mooring settings restore is refused until the key change is complete"

// settingsLeakedAcceptWhen is how version id, signed with the leaked key, is reviewed and accepted
// (settingsLeakedAccept); while the key change is unfinished it first says that the restore that accepts
// it is refused until the change is complete.
func settingsLeakedAcceptWhen(id int64, unfinished bool) string {
	if unfinished {
		return settingsRestoreRefusedUnfinished + ", after that " + settingsLeakedAccept(id)
	}
	return settingsLeakedAccept(id)
}

// settingsLeakedFix is what to do about a newest version id signed with the leaked key, for a report's
// fix: accept it (settingsLeakedAccept) or, while the key change is unfinished, settingsLeakedHint's
// way out through config.yaml first.
func settingsLeakedFix(id int64, unfinished bool) string {
	if unfinished {
		return settingsLeakedHint(id, true)
	}
	return settingsLeakedAccept(id)
}

// serveSettings is what serve runs on after its settings step.
type serveSettings struct {
	cfg     *config.Config // the effective config
	sources config.Sources // where each Movable value comes from
	store   *settingsstore.Store
	// tampered: the newest stored version failed its check, or verifies only under a key declared
	// leaked: cfg is config.yaml and the defaults alone.
	tampered bool
	// prev is encryption_key_previous as configured at the start (nil: not set), sigPrev the key store
	// was given besides encryption_key (signaturePrevious): nil while prev is declared leaked.
	prev, sigPrev []byte
	db            *store.DB // the database store is on
}

// signedByLeaked reports whether stored version id verifies under encryption_key_previous, which this
// service does not accept because it is declared leaked (settingsSignedByLeaked), and, when it does,
// whether the key change is unfinished now (the database's record), so that every settings restore is
// refused until it is complete. For the Settings page (web.SettingsDeps.SignedByLeaked).
func (s *serveSettings) signedByLeaked(ctx context.Context, id int64) (leaked, unfinished bool, err error) {
	if leaked, err = settingsSignedByLeaked(ctx, s.store, id, s.prev, s.sigPrev); err != nil || !leaked {
		return false, false, err
	}
	rec, err := readKeyChange(s.db)
	if err != nil {
		return false, false, err
	}
	return true, rec.moving(), nil
}

// While the newest stored version fails its check (tampered), serve runs on config.yaml and the
// defaults alone, so on values that may not be the operator's (owner decisions, v0.37.0): the alert
// engine runs unless config.yaml itself turns it off, and audit retention, app backup pruning and
// security-log retention delete nothing until a start finds settings that verify. Each says so in one
// INFO line.

// alertEngineOn reports whether serve starts the alert engine: alerting.enabled, or tampered while
// config.yaml does not write alerting.enabled (the critical settings_tampered alert must reach the alert
// channels; an alerting.enabled the dashboard set may be the one that was changed). config.yaml's own
// alerting.enabled: false wins, as for every key.
func (s *serveSettings) alertEngineOn(log *slog.Logger) bool {
	src := s.sources["alerting.enabled"]
	switch {
	case s.cfg.Alerting.Enabled:
		return true
	case !s.tampered:
		return false
	// Intentional: a config.yaml over 1 MiB counts every key as set (Line 0) without saying whether it
	// writes alerting.enabled, so only a key found at a line keeps the engine off (owner decision).
	case src.Kind == config.SourceFile && src.Line > 0:
		log.Info(settingsTamperedAlertingOffMsg)
		return false
	}
	log.Info(settingsTamperedAlertingMsg)
	return true
}

// pauseRetention pauses r for the life of the process when tampered.
func (s *serveSettings) pauseRetention(r *retention.Runner, log *slog.Logger) {
	if s.tampered {
		r.Pause()
		log.Info(settingsTamperedRetentionMsg)
	}
}

// keepAllBackups is backupsched.Config.KeepAll: true when tampered. Called only when scheduled backups
// run. Mooring's own state backups keep their fixed count: no setting changes it.
func (s *serveSettings) keepAllBackups(log *slog.Logger) bool {
	if s.tampered {
		log.Info(settingsTamperedBackupsMsg)
	}
	return s.tampered
}

// keepSecurityLogs is openSecurityLogsKeeping's keepAged: true when tampered (said when security logs
// are on). security_logs.hot_retention and archive.retention may be values that were changed.
func (s *serveSettings) keepSecurityLogs(log *slog.Logger) bool {
	if s.tampered && s.cfg.SecurityLogs.On() {
		log.Info(settingsTamperedSecLogsMsg)
	}
	return s.tampered
}

// startServeSettings is serve's settings step, after the key start (so the key-change pass has signed
// the stored versions again; Latest verifies under encryption_key_previous too while it is set and not
// declared leaked: serveSignaturePrevious). It reads the newest stored version and returns the effective
// config of fileRaw (config.yaml as read by the file phase, at path) and that version.
//
//   - The newest version fails its integrity check (owner decision: ignore + alert): one ERROR line, the
//     critical settings_tampered alert (once while it lasts), and the config of config.yaml and the
//     defaults alone. If that config is refused, the start is refused (exit 78).
//   - It verifies only under encryption_key_previous, declared leaked (owner decision 2026-12-25): the
//     same, with the leak's ERROR line and alert text, which say how to review and accept it.
//   - The effective config is refused: one ERROR line and exit 78, like a refused config.yaml.
//   - Its only problems are dashboard values config.yaml overrides (config.EffectiveAtStart): the start
//     runs on it, with one ERROR line each; a reload and a dashboard save still refuse them.
//   - The settings can't be read (a database failure): exit 1, retried.
//
// A start that finds a newest version that verifies resolves an open settings_tampered alert.
func startServeSettings(ctx context.Context, path string, fileRaw []byte, file *config.Config, db *store.DB, alerts infraAlerts, log *slog.Logger) (*serveSettings, error) {
	cur, prev, err := configKeys(file)
	if err != nil {
		return nil, err
	}
	ks, err := readKeyState(db)
	if err != nil {
		return nil, failStart(log, settingsUnreadableMsg, err, unitRetryNote)
	}
	sigPrev := signaturePrevious(file, ks, prev)
	st, err := settingsstore.New(db, cur, sigPrev)
	if err != nil {
		return nil, err
	}
	var state settingsState
	state.record(st.Latest(ctx))
	if state.ReadErr != nil {
		return nil, failStart(log, settingsUnreadableMsg, state.ReadErr, unitRetryNote)
	}
	if state.Tampered && state.Version != nil {
		if state.Leaked, err = settingsSignedByLeaked(ctx, st, state.Version.ID, prev, sigPrev); err != nil {
			return nil, failStart(log, settingsUnreadableMsg, err, unitRetryNote)
		}
	}
	cfg, src, overridden, err := config.EffectiveAtStart(fileRaw, state.doc(), path)
	unfinished := ks.rec.moving() // the key-change pass did not complete (serveKeyStart ran it)
	if err != nil {
		switch {
		case state.Leaked:
			return nil, refuseStart(log, settingsLeakedRefusedMsg, err, settingsLeakedHint(state.Version.ID, unfinished))
		case state.Tampered:
			return nil, refuseStart(log, settingsTamperedRefusedMsg, err, settingsTamperedHint)
		}
		return nil, refuseEffective(log, path, err, len(state.doc()) > 0)
	}
	for _, o := range overridden {
		log.Error(settingsOverriddenStartMsg, "key", o.Key, "problem", o.Msg, "fix", serveUnsetFix(o.Key))
	}
	switch {
	case state.Leaked:
		log.Error(settingsLeakedStartMsg, "version", state.Version.ID, "hint", settingsLeakedHint(state.Version.ID, unfinished))
		raiseSettingsLeakedFor(alerts, state.Version, unfinished, log)
	case state.Tampered:
		log.Error(settingsTamperedStartMsg, "version", state.Version.ID, "hint", settingsTamperedHint)
		raiseSettingsTampered(alerts, state.Version, log)
	case state.Version != nil:
		resolveSettingsTampered(alerts, log)
	}
	return &serveSettings{cfg: cfg, sources: src, store: st, tampered: state.Tampered, prev: prev, sigPrev: sigPrev, db: db}, nil
}

// serveUnsetFix is the fix of a dashboard value config.yaml overrides that breaks a rule.
func serveUnsetFix(key string) string {
	return "remove the dashboard value: sudo mooring settings unset " + key
}

// withUnsetHint is hint, with settingsUnsetHint when one of err's problems is about a dashboard value
// config.yaml overrides. Every problem is looked at: the error's own text names only the first.
func withUnsetHint(hint string, err error) string {
	overridden := strings.Contains(err.Error(), settingsOverriddenNote)
	var d *yamldiag.Diagnostics
	if errors.As(err, &d) {
		for _, p := range d.Problems {
			overridden = overridden || strings.Contains(p.Msg, settingsOverriddenNote)
		}
	}
	if overridden {
		return hint + settingsUnsetHint
	}
	return hint
}

// refuseEffective is serve's exit for an effective config that is refused: one ERROR line and exit 78
// (a restart can't fix it). withDoc: a stored settings document was merged in. The detail is the
// effective phase's own message, which names a key set in the dashboard settings when its value caused
// the problem.
func refuseEffective(log *slog.Logger, path string, err error, withDoc bool) error {
	switch {
	case errors.Is(err, config.ErrDocument):
		log.Error(settingsDocumentRefusedMsg, "detail", err.Error(),
			"hint", "see them: "+settingsListCommand+"; go back to an earlier version: sudo mooring settings history, then "+settingsRestoreCommand+"; then: "+restartCommand)
	case !withDoc:
		// config.yaml alone (no stored settings): the line a refused config.yaml gets.
		logConfigRefused(log, path, err)
	default:
		attrs := []any{"file", path}
		problems := 1
		var d *yamldiag.Diagnostics
		if errors.As(err, &d) {
			if n := len(d.Problems) + d.More; n > 0 {
				problems = n
			}
			if len(d.Problems) > 0 && d.Problems[0].Line > 0 {
				attrs = append(attrs, "line", d.Problems[0].Line)
			}
		}
		attrs = append(attrs, "problems", problems, "detail", err.Error(),
			"hint", withUnsetHint("run: "+checkCommand+" (it checks config.yaml with the dashboard settings); the dashboard settings: "+settingsListCommand, err))
		log.Error(settingsEffectiveRefused, attrs...)
	}
	return &exitError{code: config.ExitInvalid, err: err, printed: true}
}

// settingsTamperedAlert is the settings_tampered alert for the newest version v. Its text names the
// version and what to do, never a value.
func settingsTamperedAlert(v *settingsstore.Version) alert.Outbox {
	which := "The newest dashboard settings"
	if v != nil {
		which = "The newest dashboard settings (version " + strconv.FormatInt(v.ID, 10) + ")"
	}
	return alert.Outbox{Target: "settings", Kind: settingsstore.AlertTampered, Level: alert.LevelCritical, Transition: "firing",
		DedupeKey: settingsTamperedKey,
		Summary: which + " stored in mooring.db fail their integrity check, so Mooring ignores them and runs on config.yaml and the defaults alone. " +
			"Someone with write access to the database may have changed them. Check with: " + settingsVerifyCommand +
			"; restore a version that verifies (" + settingsRestoreCommand + ") or set the keys in config.yaml, then restart Mooring."}
}

// settingsLeakedAlert is the settings_tampered alert for the newest version v when it verifies only
// under the leaked encryption_key_previous: the same kind (it resolves the same way) under its own dedupe
// key, with what to do. unfinished: the key change is not complete, so every settings restore is refused
// until it is, and config.yaml comes first (settingsLeakedHint); its dedupe key is
// settingsLeakedUnfinishedKey.
func settingsLeakedAlert(v *settingsstore.Version, unfinished bool) alert.Outbox {
	o := settingsTamperedAlert(v)
	o.DedupeKey = settingsLeakedKey
	const lead = "The newest dashboard settings (version %d) stored in mooring.db are signed with encryption_key_previous, which is declared leaked, " +
		"so Mooring does not use them and runs on config.yaml and the defaults alone. "
	if unfinished {
		o.DedupeKey = settingsLeakedUnfinishedKey
		o.Summary = fmt.Sprintf(lead+"The key change is not complete, so sudo mooring settings restore is refused until it is: set the keys in config.yaml, then restart Mooring. "+
			"After that, review them with: sudo mooring settings show %d; accept them with: sudo mooring settings restore %d --unverified --yes.", v.ID, v.ID, v.ID)
		return o
	}
	o.Summary = fmt.Sprintf(lead+"Review them with: sudo mooring settings show %d; "+
		"accept them with: sudo mooring settings restore %d --unverified --yes (or restore a version that verifies, or set the keys in config.yaml), then restart Mooring.", v.ID, v.ID, v.ID)
	return o
}

// settingsReplacedSummary closes an open settings_tampered alert about a version that failed its check
// when the newest version turns out to be signed with a key declared leaked: that alert says so.
const settingsReplacedSummary = "The newest dashboard settings are signed with a key declared leaked; the alert about that replaces this one."

// settingsLeakReplacedSummary closes an open leak alert in the words of the other state of the key
// change: unfinished is the state now.
func settingsLeakReplacedSummary(unfinished bool) string {
	if unfinished {
		return "The key change is not complete; the alert with the steps for that replaces this one."
	}
	return "The key change is complete; the alert with the steps that apply now replaces this one."
}

// raiseSettingsTampered records the settings_tampered alert unless it is already open.
//
// Intentional: an open alert about a version signed with a key declared leaked is left open. The SIGHUP
// reload raises this one instead of the leak's only when its leak check can't tell the two apart
// (checkLeakedWith: the database can't be read, or encryption_key_previous is no longer set).
func raiseSettingsTampered(alerts infraAlerts, v *settingsstore.Version, log *slog.Logger) {
	raiseSettingsAlert(alerts, settingsTamperedAlert(v), log)
}

// raiseSettingsLeakedFor records the settings_tampered alert for a newest version v signed with a key
// declared leaked (settingsLeakedAlert, with unfinished) unless it is already open, and closes, without a
// notification, an open alert about a version that failed its check and the open leak alert in the words
// of the other state of the key change: one alert says what is wrong with the stored settings now, and
// what to do.
func raiseSettingsLeakedFor(alerts infraAlerts, v *settingsstore.Version, unfinished bool, log *slog.Logger) {
	if alerts == nil {
		return
	}
	raiseSettingsAlert(alerts, settingsLeakedAlert(v, unfinished), log)
	infraOutageMu.Lock()
	defer infraOutageMu.Unlock()
	open, err := alerts.OpenInfraAlerts(context.Background(), settingsstore.AlertTampered)
	if err != nil {
		log.Warn("settings: could not read the open integrity alerts", "err", err)
		return
	}
	for _, c := range []struct{ key, summary string }{
		{settingsTamperedKey, settingsReplacedSummary},
		{settingsLeakedAlert(v, !unfinished).DedupeKey, settingsLeakReplacedSummary(unfinished)},
	} {
		target, ok := open[c.key]
		if !ok {
			continue
		}
		if err := alerts.CloseInfraAlert(context.Background(), alert.Outbox{Target: target, Kind: settingsstore.AlertTampered,
			Level: alert.LevelCritical, Transition: "resolved", DedupeKey: c.key, Summary: c.summary}); err != nil {
			log.Warn("settings: could not close the earlier integrity alert", "err", err)
		}
	}
}

// raiseSettingsAlert records o, a settings_tampered alert, unless one is already open under its dedupe key.
func raiseSettingsAlert(alerts infraAlerts, o alert.Outbox, log *slog.Logger) {
	if alerts == nil {
		return
	}
	if _, err := fireInfraOnce(alerts, o); err != nil {
		// Intentional: when the store can't say what is open, the alert is recorded anyway. It is
		// critical: sent twice is better than not sent.
		if err := alerts.EnqueueInfra(context.Background(), o); err != nil {
			log.Warn("settings: could not enqueue the integrity alert", "err", err)
		}
	}
}

// settingsVerifiedSummary is the resolve of the settings_tampered alert at a start.
const settingsVerifiedSummary = "The newest dashboard settings verify again; Mooring runs on them."

// resolveSettingsTampered ends an open settings_tampered alert, this process's or an earlier one's.
func resolveSettingsTampered(alerts infraAlerts, log *slog.Logger) {
	resolveSettingsTamperedWith(alerts, settingsVerifiedSummary, log)
}

// settingsReloadVerified is configReload.verified and serveLive.verified: a reload or a dashboard save
// applied settings that verify, which ends an open settings_tampered alert. startedTampered: this
// process started on settings that failed, so its pauses (pauseRetention, keepAllBackups,
// keepSecurityLogs) last until the next restart, and the resolve says so.
func settingsReloadVerified(alerts infraAlerts, startedTampered bool, log *slog.Logger) func() {
	summary := "The newest dashboard settings verify again; a config reload applied them. Settings that apply at a restart take effect at the next restart."
	if startedTampered {
		summary += " Until then " + settingsPaused + " stay paused."
	}
	return func() { resolveSettingsTamperedWith(alerts, summary, log) }
}

// resolveSettingsTamperedWith ends an open settings_tampered alert with summary: the one about a version
// that failed its check and the one about a version signed with a key declared leaked, in either words.
func resolveSettingsTamperedWith(alerts infraAlerts, summary string, log *slog.Logger) {
	if alerts == nil {
		return
	}
	infraOutageMu.Lock()
	defer infraOutageMu.Unlock()
	open, err := alerts.OpenInfraAlerts(context.Background(), settingsstore.AlertTampered)
	if err != nil {
		log.Warn("settings: could not read the open integrity alerts", "err", err)
		return
	}
	resolved := false
	for _, key := range []string{settingsTamperedKey, settingsLeakedKey, settingsLeakedUnfinishedKey} {
		target, ok := open[key]
		if !ok {
			continue
		}
		if err := alerts.EnqueueInfra(context.Background(), alert.Outbox{Target: target, Kind: settingsstore.AlertTampered,
			Level: alert.LevelCritical, Transition: "resolved", DedupeKey: key,
			Summary: summary}); err != nil {
			log.Warn("settings: could not enqueue the integrity alert's resolve", "err", err)
			continue
		}
		resolved = true
	}
	if resolved {
		log.Info(settingsResolvedMsg)
	}
}

// --- the Restart Mooring button ---

// restartDelay is how long Restart waits before it stops the service, so the dashboard's answer to the
// request is written first (a var: tests shorten it).
var restartDelay = 500 * time.Millisecond

// errRestartRequested is serve's error after a restart from the dashboard: exit status
// settingsstore.ExitRestart.
var errRestartRequested = errors.New("stopped for a restart from the dashboard")

// serveRestart is SettingsDeps.Restart.
type serveRestart struct {
	path string    // config.yaml
	db   *store.DB // the database serve has open
	// cancel ends serve the way SIGTERM does: it cancels serve's context, and serve shuts down
	// gracefully and returns.
	cancel    func()
	log       *slog.Logger
	requested atomic.Bool
}

// Restart checks that the service would start with config.yaml and the newest stored settings as they
// are now (check) and, if it would, stops it after restartDelay with exit status
// settingsstore.ExitRestart, on which the unit starts it again (RestartForceExitStatus=75). Otherwise it
// returns why and does nothing.
//
// Intentional: a unit without RestartForceExitStatus=75 (an older mooring.service, or a drop-in
// overriding it) still restarts on 75 through Restart=on-failure: 75 is not a clean exit unless
// SuccessExitStatus lists it, and the shipped unit lists it in both.
//
// notes are what check found that the start goes ahead with (stored settings it won't use, a Caddy build
// it will refuse): the INFO line has them, and the dashboard shows them.
func (r *serveRestart) Restart(ctx context.Context, actor string) (notes []string, err error) {
	notes, err = r.check(ctx)
	if err != nil {
		return nil, err
	}
	if !r.requested.CompareAndSwap(false, true) {
		return notes, nil // a restart is already on its way
	}
	attrs := []any{"actor", actor}
	if note := joinNotes(notes...); note != "" {
		attrs = append(attrs, "note", note)
	}
	r.log.Info("restarting Mooring (Restart Mooring on the Settings page)", attrs...)
	go func() {
		time.Sleep(restartDelay)
		r.cancel()
	}()
	return notes, nil
}

// check is serve's start, as far as it can refuse before anything runs, on config.yaml as it is now and
// this database: the file phase, the key check, an encryption_key declared leaked and an unfinished key
// change (serveKeyStart), the newest stored settings read under config.yaml's keys
// (encryption_key_previous only while it is not declared leaked: signaturePrevious) and merged
// (startServeSettings), and the setup sandbox. A refusal is in the words the dashboard shows after
// "Mooring was not restarted: ". notes (none: nil) say why the start would run on config.yaml and the
// defaults alone, and what caddyRestartNote says about the Mooring-owned Caddy build.
//
// It only reads, through the database serve has open: what the start would store (a missing key
// check, the key-change record of a change with both keys) is not stored here, and no file is created.
func (r *serveRestart) check(ctx context.Context) (notes []string, err error) {
	file, raw, err := loadFileAndRaw(r.path)
	if err != nil {
		return nil, fmt.Errorf("the service would not start with config.yaml and the dashboard settings: %s", errorLine(err))
	}
	cur, prev, err := configKeys(file)
	if err != nil {
		return nil, fmt.Errorf("the service would not start: %s", errorLine(err))
	}
	ks, err := restartKeyCheck(ctx, file, r.db, cur, prev)
	if err != nil {
		return nil, err
	}
	sigPrev := signaturePrevious(file, ks, prev)
	st, err := settingsstore.New(r.db, cur, sigPrev)
	if err != nil {
		return nil, fmt.Errorf("the service would not start: %s", errorLine(err))
	}
	cfg, _, state, again, err := loadEffectiveWith(ctx, r.path, st)
	if err != nil && again != nil && state.ReadErr == nil {
		// loadEffectiveWith is the reload's, which refuses a dashboard value config.yaml overrides that
		// breaks a rule; the start runs with it (config.EffectiveAtStart), so this check does too.
		cfg, _, _, err = config.EffectiveAtStart(again, state.doc(), r.path)
	}
	if state.Tampered && state.Version != nil && state.ReadErr == nil {
		var lerr error
		if state.Leaked, lerr = settingsSignedByLeaked(ctx, st, state.Version.ID, prev, sigPrev); lerr != nil {
			state.ReadErr = lerr
		}
	}
	switch {
	case again != nil && !bytes.Equal(raw, again):
		// The keys above are from the first read.
		return nil, errors.New("config.yaml changed while it was checked; try again")
	case state.ReadErr != nil:
		return nil, fmt.Errorf("the dashboard settings can't be read, so the service might not start: %w", state.ReadErr)
	case state.Leaked && err != nil:
		return nil, fmt.Errorf("the service would not start: %s, so they are not used, and config.yaml alone is not valid: %s", settingsLeakedText(state.Version.ID), errorLine(err))
	case state.Tampered && err != nil:
		return nil, fmt.Errorf("the service would not start: the stored dashboard settings fail their integrity check, and config.yaml alone is not valid: %s", errorLine(err))
	case err != nil:
		return nil, fmt.Errorf("the service would not start with config.yaml and the dashboard settings: %s", errorLine(err))
	}
	if cfg.Setup.Enabled {
		if ok, why := sandboxAvailable(); !ok {
			return nil, fmt.Errorf("setup.enabled is set but this host has no working sandbox (%s), so the service would not start. Install what the sandbox needs, or set setup.enabled: false in config.yaml", why)
		}
	}
	switch {
	case state.Leaked:
		// ks is the record before the restart: the start runs an unfinished change's pass again first.
		notes = append(notes, settingsLeakedText(state.Version.ID)+"; the service starts on config.yaml and the defaults alone until they are reviewed and accepted ("+
			settingsLeakedAcceptWhen(state.Version.ID, ks.rec.moving())+")")
	case state.Tampered:
		notes = append(notes, "the newest stored dashboard settings fail their integrity check; the service starts on config.yaml and the defaults alone")
	}
	if note := caddyRestartNote(ctx, file, r.db.Path); note != "" {
		notes = append(notes, note)
	}
	return notes, nil
}

// joinNotes is the notes that are not empty, joined into one.
func joinNotes(notes ...string) string {
	var out []string
	for _, n := range notes {
		if n != "" {
			out = append(out, n)
		}
	}
	return strings.Join(out, "; ")
}

// startKeyRefusal is serveKeyStart's refusal, after its key check (res, checkSentinel's result;
// sentinelAbsent when there is no database), of file's keys cur and prev on a database that records ks,
// in serve's order and with serve's reason and hint: an unfinished key change the keys are not the two
// of (keyChangeRefusal, keyChangeHintFor), then an encryption_key declared leaked (leakedKeyRefusalFor),
// then encryption_key_previous_leaked while the keys go back from an unfinished change or from the last,
// completed one, or keys swapped
// under it (keysSwappedRefusal, with prevHolds, what previousHolds read of the database). nil when the
// start goes on. The Restart check, config edit and config check use it, so they give the start's answer.
func startKeyRefusal(file *config.Config, ks keyState, cur, prev []byte, res sentinelResult, prevHolds bool) error {
	if why := keyChangeRefusal(ks.rec, cur, prev); why != nil {
		return keyStartRefusal(why, keyChangeHintFor(ks))
	}
	if hint, why := leakedKeyRefusalFor(file, ks, cur, prev); why != nil {
		return keyStartRefusal(why, hint)
	}
	if why := keysSwappedRefusal(file, ks, cur, prev, res, prevHolds); why != nil {
		return keyStartRefusal(why, keysSwappedHintFor(ks, cur, prev))
	}
	return nil
}

// keyStartRefusal is a check's words for serve's refusal of the keys: its reason (the ERROR line's
// detail) and its hint.
func keyStartRefusal(why error, hint string) error {
	return fmt.Errorf("%w, so the service would not start. To fix: %s", why, hint)
}

// restartKeyCheck is serveKeyStart's refusals for the keys of file (cur and prev) on db, read-only and in
// serve's order: neither key opens the key check, then startKeyRefusal (an unfinished key change the keys
// are not the two of, an encryption_key declared leaked, keys swapped). A database without a key check
// passes (the start stores one). A database that can't be read refuses: the start would fail too. ks is
// what db records about the keys.
func restartKeyCheck(ctx context.Context, file *config.Config, db *store.DB, cur, prev []byte) (keyState, error) {
	c, err := secret.NewCipher(cur, prev)
	if err != nil {
		return keyState{}, fmt.Errorf("the service would not start: %w", err)
	}
	ks, err := readKeyState(db)
	switch {
	case errors.Is(err, errLeakedKeysCorrupt):
		return keyState{}, keyStartRefusal(err, leakedListCorruptHint) // serveKeyStart refuses it (exit 78)
	case errors.Is(err, errKeyChangeCorrupt):
		// serveKeyStart fails on it at every start (a plain error, retried).
		return keyState{}, fmt.Errorf("the service would not start: %w", err)
	case err != nil:
		return keyState{}, fmt.Errorf("the service might not start: %w", err)
	}
	res, err := checkSentinel(c, db)
	if err != nil {
		switch {
		case !errors.Is(err, errKeyMismatch):
			return keyState{}, fmt.Errorf("the service might not start: %w", err)
		case prev != nil:
			return keyState{}, errors.New("neither encryption_key nor encryption_key_previous in config.yaml opens this database, so the service would not start. " +
				"Put the key this database was created with back as encryption_key or encryption_key_previous")
		default:
			return keyState{}, errors.New("encryption_key in config.yaml does not open this database, so the service would not start. " +
				"Put back the encryption_key this database was created with; to change the key, also set encryption_key_previous to the old key")
		}
	}
	prevHolds, err := previousHolds(ctx, file, db, ks, cur, prev, res)
	if err != nil {
		return keyState{}, fmt.Errorf("the service might not start: %w", err)
	}
	if err := startKeyRefusal(file, ks, cur, prev, res, prevHolds); err != nil {
		return keyState{}, err
	}
	return ks, nil
}

// errorLine is err on one line (a refused config's diagnostics are one line already).
func errorLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

// serveExit is serve's result once it has stopped: the server's error, exit status
// settingsstore.ExitRestart after a restart from the dashboard, or nil (exit 0).
func serveExit(log *slog.Logger, runErr error, restart bool) error {
	if runErr != nil {
		return fmt.Errorf("server: %w", runErr)
	}
	if restart {
		log.Info("mooring stopped for a restart; systemd starts it again", "exit_status", settingsstore.ExitRestart)
		return &exitError{code: settingsstore.ExitRestart, err: errRestartRequested, printed: true}
	}
	log.Info("mooring stopped")
	return nil
}

// --- live keys: SIGHUP and the dashboard's saves ---

// liveWeb is the dashboard's live config (web.Server).
type liveWeb interface {
	SetLive(cfg *config.Config)
}

// serveLive is the one way the live keys (config.SettingLive, config.SettingRevokeLive) reach serve: a
// SIGHUP reload and a dashboard save or restore (SettingsDeps.ApplyLive) go through it one at a time, so
// neither undoes the other with an older config.
type serveLive struct {
	mu        sync.Mutex
	web       liveWeb // set once the dashboard exists, before it serves a request
	retention func(retention.Config)
	hooks     []func(*config.Config) // onLive: the start gate, the disk-pressure reclaim
	last      *config.Config         // the newest change, nil before the first
	// verified runs after ApplyLive, outside mu: it ends an open settings_tampered alert
	// (settingsReloadVerified). nil: nothing.
	verified func()
	log      *slog.Logger
}

// newServeLive is serve's serveLive: retention is the retention runner's SetConfig; alerts and
// startedTampered are settingsReloadVerified's, for the alert a dashboard save closes.
func newServeLive(retention func(retention.Config), alerts infraAlerts, startedTampered bool, log *slog.Logger) *serveLive {
	return &serveLive{retention: retention, verified: settingsReloadVerified(alerts, startedTampered, log), log: log}
}

// setLocked gives cfg to every part that reads live keys outside the dashboard's own handlers: the
// dashboard's live config (which the edge's catch-all consent also reads), the retention runner and
// the parts added with onLive. The caller holds l.mu.
func (l *serveLive) setLocked(cfg *config.Config) {
	l.last = cfg
	if l.web != nil {
		l.web.SetLive(cfg)
	}
	if l.retention != nil {
		l.retention(toRetentionConfig(cfg))
	}
	for _, h := range l.hooks {
		h(cfg)
	}
}

// onLive adds a part that reads live keys and was built from the config serve started with: it gets
// every later change, and at once the newest change made before it was added (a dashboard save or a
// SIGHUP can land while serve is still starting).
func (l *serveLive) onLive(fn func(*config.Config)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hooks = append(l.hooks, fn)
	if l.last != nil {
		fn(l.last)
	}
}

// ApplyLive is SettingsDeps.ApplyLive: the effective config after a dashboard save or restore.
//
// Intentional: it sets the dashboard's live config again although the dashboard has set it already.
// Under l.mu, the newest of a save and a concurrent SIGHUP reload is the one in force everywhere: a
// reload that read the settings before the save committed is applied first, and this call after it.
//
// The dashboard refuses every save and restore while the newest stored version fails its check, and
// stores only versions that verify: what it applies verifies, as after a reload, so an open
// settings_tampered alert (left open by a CLI restore or reset) is closed here too.
func (l *serveLive) ApplyLive(cfg *config.Config) {
	if cfg == nil {
		return
	}
	l.mu.Lock()
	l.setLocked(cfg)
	l.log.Info("settings: live settings applied (retention policy, catch-all consent, start gate, build cache)")
	l.mu.Unlock()
	if l.verified != nil {
		l.verified()
	}
}

// configReload is one SIGHUP reload: load reads config.yaml once and the newest stored settings
// (loadEffectiveWith), reload swaps the dashboard's allowlist and auth to that config
// (web.Server.ReloadWith), live sets the live keys from it, and apply sets the rest (the edge's
// allowlist). rejected records a reload that did not load; tampered raises the integrity alert, and
// leaked (nil: tampered) the one for a newest version signed with a key declared leaked; verified (nil:
// none) runs after a reload that applied a stored version that verifies.
type configReload struct {
	path     string
	load     func(ctx context.Context, path string) (*config.Config, settingsState, error)
	reload   func(ctx context.Context, cfg *config.Config) error
	rejected func(ctx context.Context)
	tampered func(v *settingsstore.Version)
	leaked   func(v *settingsstore.Version, unfinished bool) // unfinished: settingsState.Unfinished
	verified func()
	live     *serveLive
	apply    func(cfg *config.Config)
	log      *slog.Logger
}

// reloadConfig runs a reload from one read of config.yaml and of the stored settings, so the dashboard
// and the edge cannot end up on different allowlists. A config that does not load, settings that fail
// their check or can't be read, or a config the dashboard refuses change nothing anywhere.
func reloadConfig(ctx context.Context, r configReload) {
	cfg, verified := r.swap(ctx)
	if cfg == nil {
		return
	}
	r.apply(cfg)
	if verified && r.verified != nil {
		r.verified()
	}
}

// swap is reloadConfig's part under the live lock: from the read of the settings to the live config.
// verified: the config has a stored version that verifies.
func (r configReload) swap(ctx context.Context) (applied *config.Config, verified bool) {
	r.live.mu.Lock()
	defer r.live.mu.Unlock()
	cfg, st, err := r.load(ctx, r.path)
	switch {
	case st.Tampered:
		// Intentional: refused like a config that does not load, even when config.yaml alone is valid:
		// the service keeps what it runs on, including config.yaml's own changes, until the stored
		// settings verify again (or a restart starts it on config.yaml and the defaults alone).
		r.rejected(ctx)
		var id int64
		if st.Version != nil {
			id = st.Version.ID
		}
		if st.Leaked {
			r.log.Error(settingsReloadLeakedMsg, "version", id, "hint", settingsLeakedHint(id, st.Unfinished))
			if r.leaked != nil {
				r.leaked(st.Version, st.Unfinished)
				return nil, false
			}
		} else {
			r.log.Error(settingsReloadTamperedMsg, "version", id, "hint", settingsTamperedHint)
		}
		r.tampered(st.Version)
		return nil, false
	case err != nil:
		r.rejected(ctx)
		attrs := []any{"err", err}
		if h := withUnsetHint("", err); h != "" {
			attrs = append(attrs, "hint", strings.TrimPrefix(h, "; "))
		}
		r.log.Error("config reload rejected; keeping previous", attrs...)
		return nil, false
	case st.ReadErr != nil:
		r.rejected(ctx)
		r.log.Error(settingsReloadUnreadable, "err", st.ReadErr)
		return nil, false
	}
	if err := r.reload(ctx, cfg); err != nil {
		r.log.Error("config reload: the dashboard refused the config; nothing was applied (the dashboard, the edge's ip_allowlist and the retention policy keep the previous settings)", "err", err)
		return nil, false
	}
	r.log.Info("config reloaded (allowlist + auth)")
	r.live.setLocked(cfg)
	return cfg, st.Version != nil
}

// --- the edge ---

// catchAllConsent is the edge's catch-all consent check (Reconciler.SetCatchAllConsent):
// config.CatchAllConsent of the config serve started with and the live config. Consent turned off (a
// dashboard save, a SIGHUP) drops the catch-all at the next reconcile; consent turned on, and a change
// of the namespace's domain, need a restart, which sets up the namespace's wildcard certificate.
func catchAllConsent(boot *config.Config, live func() *config.Config) func(apex string) bool {
	return func(apex string) bool { return config.CatchAllConsent(boot, live(), apex) }
}

// edgeRedactTokens is every DNS-01 API token kept out of Caddy's log: the wildcards' and every named
// credential's in edge.dns01_credentials, used or not.
func edgeRedactTokens(cfg *config.Config, wildcards []edge.WildcardCert) []string {
	var out []string
	for _, w := range wildcards {
		out = append(out, w.DNS01Token)
	}
	for _, c := range cfg.Edge.DNS01Credentials {
		out = append(out, c.APIToken)
	}
	return out
}

// caddyStderr is the writer serve gives the Caddy child as its Stderr, in front of w (the journal): the dns01 tokens
// and every webhook path's URL token are rewritten (edge.NewRedactWriter), then Caddy's three start notices are
// dropped (edge.NewNoticeFilter). Its Flush writes out a final partial line.
func caddyStderr(w io.Writer, tokens []string) io.Writer {
	return edge.NewNoticeFilter(edge.NewRedactWriter(w, tokens))
}
