package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/rekey"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
)

// keyMismatchHint is the hint of serve's refusal when neither configured key opens the key check.
func keyMismatchHint(hasPrevious bool) string {
	if hasPrevious {
		return "neither encryption_key nor encryption_key_previous is the key this database was created with: put that key back as encryption_key or encryption_key_previous (or restore the database that belongs to these keys), then: " + restartCommand
	}
	return "put back the encryption_key this database was created with (or restore the database that belongs to this key), then: " + restartCommand +
		". If you changed encryption_key, set encryption_key_previous to the old key and restart: Mooring then moves the data to the new key"
}

// serveKeyStart is serve's key check, before anything else uses the database. It returns the master
// cipher, or refuses the start (exit 78):
//   - the list of keys declared leaked is corrupt;
//   - neither configured key opens the key check;
//   - the key-change record is "moving" and the configured keys are not that change's two keys
//     (keyChangeRefusal), also when the database has no key check;
//   - encryption_key is a key declared leaked (leakedKeyRefusal);
//   - encryption_key_previous_leaked is set while the keys go back from an unfinished change or from the
//     last, completed one, or the keys are swapped under it (keysSwappedRefusal; previousHolds reads the
//     stored values when they look swapped, and a failed read fails the start, retried).
//
// Then a database without a key check gets one. With encryption_key_previous set, it records the change
// "moving" (from encryption_key_previous to encryption_key) before any value is touched, and runs the
// key-change pass (runRekey), which marks it "done" when it completes. A change from a key declared
// leaked (previousLeaked) is recorded "moving-leaked", with the key added to the keys declared leaked,
// and marked "done-leaked"; the first start without encryption_key_previous after it records plain
// "done", leaked kept.
func serveKeyStart(ctx context.Context, cfg *config.Config, db *store.DB, log *slog.Logger) (*secret.Cipher, error) {
	cur, prev, err := configKeys(cfg)
	if err != nil {
		return nil, err
	}
	cipher, err := secret.NewCipher(cur, prev)
	if err != nil {
		return nil, err
	}
	ks, err := readKeyState(db)
	if errors.Is(err, errLeakedKeysCorrupt) {
		// Intentional: refused (exit 78), never read as empty: an empty list would trust again a key
		// declared leaked. A restart can't fix it. A corrupt key-change record stays a plain error
		// (retried), as it was before the list existed.
		return nil, refuseStart(log, leakedListCorruptStartMsg, err, leakedListCorruptHint)
	}
	if err != nil {
		return nil, err // a database failure, retried
	}
	rec := ks.rec
	state, err := checkSentinel(cipher, db)
	if err != nil {
		if errors.Is(err, errKeyMismatch) {
			return nil, refuseStart(log, "encryption_key does not match the database; not starting", err, keyMismatchHint(prev != nil))
		}
		return nil, err // the sentinel could not be read: a database failure, retried
	}
	// Checked before a missing key check is stored: a refused start writes nothing.
	if why := keyChangeRefusal(rec, cur, prev); why != nil {
		msg := "a change of encryption_key has not finished; not starting"
		if errors.Is(why, errKeyChangePair) {
			msg = "encryption_key and encryption_key_previous are not the two keys of the unfinished key change; not starting"
		}
		return nil, refuseStart(log, msg, why, keyChangeHintFor(ks))
	}
	// After keyChangeRefusal, whose hint is the one to follow while a change is unfinished. This covers
	// going back to a leaked key, and encryption_key_previous_leaked with the same key twice.
	if hint, why := leakedKeyRefusalFor(cfg, ks, cur, prev); why != nil {
		return nil, refuseStart(log, leakedKeyStartMsg, why, hint)
	}
	// After the leaked-key refusal (serve's order, startKeyRefusal). Before any write: a start with the
	// keys swapped would list the unused key and keep every secret under the leaked one.
	prevHolds, err := previousHolds(ctx, cfg, db, ks, cur, prev, state)
	if err != nil {
		return nil, err // a database failure, retried
	}
	if why := keysSwappedRefusal(cfg, ks, cur, prev, state, prevHolds); why != nil {
		return nil, refuseStart(log, keysSwappedStartMsgFor(why), why, keysSwappedHintFor(ks, cur, prev))
	}
	leaked := previousLeaked(cfg, ks, prev)
	if prev != nil {
		if leaked && rec != nil && !rec.Leaked && rec.From == keyFingerprint(prev) && rec.To == keyFingerprint(cur) && (rec.moving() || rec.done()) {
			log.Warn(leakLateMsg)
		}
		// Recorded before anything is written under encryption_key: from now until the pass completes, a
		// start with any other keys is refused. On a back-out (encryption_key the old key of an
		// unfinished change) this turns the record round. A change from a leaked key is recorded in
		// states older versions refuse, and the leaked key is listed for good in the same transaction.
		if err := writeKeyChangeLeaked(db, newKeyChange(prev, cur, leaked, false), ks); err != nil {
			return nil, fmt.Errorf("key change: record the change of encryption_key: %w", err)
		}
	}
	if state == sentinelAbsent {
		if err := initSentinel(cipher, db); err != nil {
			return nil, err
		}
	}
	if prev == nil {
		if rec != nil && rec.State == keyChangeDoneLeaked && rec.To == keyFingerprint(cur) {
			// The leaked key is no longer configured: older versions may start again. The list keeps it
			// (added here when the database doesn't list it yet).
			done := *rec
			done.State = keyChangeDone
			if err := writeKeyChangeLeaked(db, done, ks); err != nil {
				// Intentional: the start goes on. The record only keeps older versions from starting on
				// this database; the next start without encryption_key_previous tries again.
				log.Warn(leakRecordDoneMsg, "err", err)
			}
		}
		return cipher, nil
	}
	steps, err := serveRekeySteps(cfg, db, cipher, log)
	if err != nil {
		msg := rekeyNotStartedMsg
		if leaked {
			msg = leakNotStartedMsg
		}
		log.Error(msg, "err", err)
		return cipher, nil
	}
	// Intentional: serve goes on after a pass that did not finish. encryption_key_previous is still
	// set, so every value stays readable; the record stays "moving", so a start without both keys of
	// the change is refused until a pass completes. The ERROR line is in the log and on the Activity
	// page.
	runRekey(ctx, steps, log)
	return cipher, nil
}

// rekeySteps are the parts of the key-change pass, in the order runRekey runs them. Each can be
// stopped and run again at any point. After a leak (leaked) the pass runs values, count and finish:
// nothing the leaked key signed is signed again.
type rekeySteps struct {
	leaked      bool                                                          // a change from a key declared leaked
	values      func(ctx context.Context) (rekey.Result, error)               // encrypted values
	definitions func(ctx context.Context) (definition.ResignCounts, error)    // stored mooring.yaml versions
	settings    func(ctx context.Context) (settingsstore.ResignCounts, error) // stored dashboard settings versions
	caddyRecord func(ctx context.Context) error                               // the Caddy build record
	count       func(ctx context.Context) (leakCount, error)                  // after a leak: what to change and check, read-only
	finish      func() error                                                  // the key check and the record "done", in one transaction
}

// leakCount is what the count step of a change after a leak found.
type leakCount struct {
	versions definition.FromCounts    // stored mooring.yaml versions, per app those only the leaked key signed
	settings settingsstore.FromCounts // stored dashboard settings versions
	holders  []rekey.Holder           // whose encrypted values the database holds
}

// processIsRoot reports whether the service runs as root (a var: tests stand in for root).
var processIsRoot = func() bool { return os.Geteuid() == 0 }

// errCaddyRecordAsRoot fails the Caddy step of a key change run as root while a record exists.
var errCaddyRecordAsRoot = errors.New("the Caddy build record can't be signed again while the service runs as root; start it as its service user")

// serveRekeySteps is the pass serve runs (a var: tests stand in for the steps).
var serveRekeySteps = func(cfg *config.Config, db *store.DB, cipher *secret.Cipher, log *slog.Logger) (rekeySteps, error) {
	key, prev, err := configKeys(cfg)
	if err != nil {
		return rekeySteps{}, err
	}
	if prev == nil {
		return rekeySteps{}, errors.New("encryption_key_previous is not set")
	}
	// serveKeyStart has recorded the change, with Leaked set when the previous key is declared leaked.
	ks, err := readKeyState(db)
	if err != nil {
		return rekeySteps{}, err
	}
	leaked := previousLeaked(cfg, ks, prev)
	move := newKeyChange(prev, key, leaked, false)
	return rekeySteps{
		leaked: leaked,
		values: func(ctx context.Context) (rekey.Result, error) { return rekey.Columns(ctx, db, cipher) },
		definitions: func(ctx context.Context) (definition.ResignCounts, error) {
			return definition.NewStore(db, key).ResignFrom(ctx, prev)
		},
		settings: func(ctx context.Context) (settingsstore.ResignCounts, error) {
			s, err := settingsstore.New(db, key, prev)
			if err != nil {
				return settingsstore.ResignCounts{}, err
			}
			return s.ResignFrom(ctx, prev)
		},
		caddyRecord: func(ctx context.Context) error {
			// Intentional: as root the record is not written (a record root writes is root's 0600 file,
			// which the service user then can't read), and a record that is there fails the step, so
			// the change stays unfinished instead of leaving a record only the old key verifies.
			if processIsRoot() {
				_, err := os.Lstat(edge.CaddySumsPath(cfg.DataDir))
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				if err != nil {
					return err
				}
				return errCaddyRecordAsRoot
			}
			pin, err := edge.NewBinPin(edge.BinPinOptions{DataDir: cfg.DataDir, Key: key, PreviousKey: prev, Log: log})
			if err != nil {
				return err
			}
			return pin.Init(ctx, nil) // nil marker: re-signs a record made with the previous key, adopts nothing
		},
		count: func(ctx context.Context) (leakCount, error) {
			var n leakCount
			var failed []string
			var err error
			if n.versions, err = definition.NewStore(db, key).CountFrom(ctx, prev); err != nil {
				failed = append(failed, err.Error())
			}
			if st, serr := settingsstore.New(db, key, nil); serr != nil {
				failed = append(failed, serr.Error())
			} else if n.settings, err = st.CountFrom(ctx, prev); err != nil {
				failed = append(failed, err.Error())
			}
			if n.holders, err = rekey.Holders(ctx, db); err != nil {
				failed = append(failed, err.Error())
			}
			if len(failed) > 0 {
				return n, errors.New(strings.Join(failed, "; "))
			}
			return n, nil
		},
		finish: func() error { return finishKeyChange(cipher, db, move) },
	}, nil
}

// runRekey moves what the database and the Caddy build record hold under encryption_key_previous to
// encryption_key: encrypted values are sealed again, stored mooring.yaml versions, stored dashboard
// settings versions and the record signed again when they verify under the previous key. Every step
// runs even when an earlier one failed (they are independent); the key check and the record "done" are
// stored last, and only when every step succeeded. It logs one line with the counts and reports whether
// the pass completed. Values and versions under neither key are counted and left as they are; no value
// is logged. A change after a leak runs runLeakRekey instead.
func runRekey(ctx context.Context, s rekeySteps, log *slog.Logger) bool {
	if s.leaked {
		return runLeakRekey(ctx, s, log)
	}
	var failed []string
	values, err := s.values(ctx)
	if err != nil {
		failed = append(failed, "encrypted values: "+err.Error())
	}
	versions, err := s.definitions(ctx)
	if err != nil {
		failed = append(failed, "stored mooring.yaml versions: "+err.Error())
	}
	settings, err := s.settings(ctx)
	if err != nil {
		failed = append(failed, "stored dashboard settings: "+err.Error())
	}
	if err := s.caddyRecord(ctx); err != nil {
		failed = append(failed, "Caddy build record: "+err.Error())
	}
	if len(failed) == 0 {
		if err := s.finish(); err != nil {
			failed = append(failed, "key check: "+err.Error())
		}
	}
	counts := []any{"values_rekeyed", values.Rekeyed(), "values_unreadable", values.Unreadable(),
		"versions_resigned", versions.Resigned, "versions_invalid", versions.Invalid,
		"settings_resigned", settings.Resigned, "settings_invalid", settings.Invalid}
	if values.Unreadable() > 0 {
		log.Warn("key change: stored values that open with neither encryption_key nor encryption_key_previous are left as they are",
			unreadableByTable(values)...)
	}
	if versions.Invalid > 0 {
		log.Warn("key change: stored mooring.yaml versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused",
			"count", versions.Invalid)
	}
	if settings.Invalid > 0 {
		log.Warn("key change: stored dashboard settings versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused",
			"count", settings.Invalid)
	}
	if len(failed) > 0 {
		log.Error("key change: moving the data to encryption_key did not finish; encryption_key_previous is still needed, and the next start tries again",
			append(counts, "err", strings.Join(failed, "; "))...)
		return false
	}
	log.Info("key change: the move to encryption_key is complete", counts...)
	log.Info("key change: encryption_key_previous is no longer needed by the database; remove it from config.yaml, and keep a copy offline while backups or security-log archives made with it are kept")
	return true
}

// The ERROR lines of a start that refuses a key declared leaked, keys swapped under
// encryption_key_previous_leaked (or going back with it from an unfinished change, or from the last,
// completed one) or a corrupt list of keys declared leaked, and of a pass that could not start.
const (
	leakedKeyStartMsg         = "encryption_key is a key declared leaked; not starting"
	keysSwappedStartMsg       = "encryption_key_previous_leaked is set, but encryption_key is the key this database uses now; not starting"
	keysBackOutStartMsg       = "encryption_key_previous_leaked is set while the keys go back from an unfinished key change; not starting"
	keysDoneBackStartMsg      = "encryption_key_previous_leaked is set while encryption_key is the old key of the last key change; not starting"
	leakedListCorruptStartMsg = "the list of keys declared leaked in the database is corrupt; not starting"
	rekeyNotStartedMsg        = "key change: moving the data to encryption_key did not start; encryption_key_previous is still needed, and the next start tries again"
	leakNotStartedMsg         = leakPrefix + "moving the data to encryption_key did not start; encryption_key_previous is still needed, and the next start tries again"
)

// keysSwappedStartMsgFor is the ERROR line of a start keysSwappedRefusal refuses for why.
func keysSwappedStartMsgFor(why error) string {
	switch {
	case errors.Is(why, errKeysBackOutLeaked):
		return keysBackOutStartMsg
	case errors.Is(why, errKeysDoneBackLeaked):
		return keysDoneBackStartMsg
	}
	return keysSwappedStartMsg
}

// The lines of a change after a leak.
const (
	leakPrefix         = "key change after a leak: "
	leakUnreadableMsg  = leakPrefix + "stored values that open with neither encryption_key nor encryption_key_previous are left as they are"
	leakHoldersMsg     = leakPrefix + "these values could be read with the leaked key: change each at its source and enter it again"
	leakVersionsMsg    = leakPrefix + "the stored mooring.yaml versions of these apps were signed with the leaked key and stay refused: deploy each app from git; rollbacks to those versions stay refused"
	leakSettingsNewMsg = leakPrefix + "the newest dashboard settings version was signed with the leaked key and is not used: Mooring runs on config.yaml and the defaults until you review a version and accept it with sudo mooring settings show ID, then sudo mooring settings restore ID --unverified --yes"
	leakSettingsOldMsg = leakPrefix + "older dashboard settings versions were signed with the leaked key and are not accepted: review one before you restore it, with sudo mooring settings show ID, then sudo mooring settings restore ID --unverified --yes"
	leakFailedMsg      = leakPrefix + "moving the data to encryption_key did not finish; encryption_key_previous is still needed, and the next start tries again"
	leakDoneMsg        = leakPrefix + "the move to encryption_key is complete"
	leakLateMsg        = leakPrefix + "encryption_key_previous was declared leaked after a routine change from it to encryption_key had started or finished; " +
		"what that change already signed again with encryption_key is valid now and can't be told apart from your own: follow the after-a-leak steps in the docs to check it"
	leakRecordDoneMsg = leakPrefix + "could not record that the change is complete; older versions of Mooring keep refusing this database until a start without encryption_key_previous records it"
	leakNextMsg       = leakPrefix + "next: change the values listed above at their source and enter them again, review the dashboard settings, and deploy the apps listed above; " +
		"if Mooring runs its own Caddy build and you did not run sudo mooring setup --yes before this start, run it now; " +
		"then run sudo mooring verify-key, remove encryption_key_previous and encryption_key_previous_leaked from config.yaml, and restart: " + restartCommand +
		". Keep a copy of the old key offline while backups or security-log archives made with it are kept"
)

// runLeakRekey is runRekey for a change from a key declared leaked: every encrypted value is moved to
// encryption_key (values), then the count step says what the operator must change and check, and the
// change is finished only when both succeeded. Nothing the leaked key signed (stored mooring.yaml
// versions, dashboard settings versions, the Caddy build record) is signed again: those stay refused.
// Names of apps, alert channels and tables only; never a value.
func runLeakRekey(ctx context.Context, s rekeySteps, log *slog.Logger) bool {
	var failed []string
	values, err := s.values(ctx)
	if err != nil {
		failed = append(failed, "encrypted values: "+err.Error())
	}
	n, err := s.count(ctx)
	if err != nil {
		failed = append(failed, "what the leaked key signed: "+err.Error())
	}
	if len(failed) == 0 {
		if err := s.finish(); err != nil {
			failed = append(failed, "key check: "+err.Error())
		}
	}
	apps := slices.Sorted(maps.Keys(n.versions.Previous))
	versions := 0
	for _, k := range n.versions.Previous {
		versions += k
	}
	counts := []any{"values_rekeyed", values.Rekeyed(), "values_unreadable", values.Unreadable(),
		"versions_leaked_key", versions, "versions_invalid", n.versions.Invalid,
		"settings_leaked_key", n.settings.Previous, "settings_invalid", n.settings.Invalid}
	if values.Unreadable() > 0 {
		log.Warn(leakUnreadableMsg, unreadableByTable(values)...)
	}
	for _, h := range n.holders {
		attrs := []any{"table", h.Table, "what", h.What}
		switch h.Table {
		case "github_connection":
		case "alert_channels":
			attrs = append(attrs, "channels", strings.Join(h.Owners, ", "))
		default:
			attrs = append(attrs, "apps", strings.Join(h.Owners, ", "))
		}
		log.Warn(leakHoldersMsg, attrs...)
	}
	if len(apps) > 0 {
		log.Warn(leakVersionsMsg, "apps", strings.Join(apps, ", "), "versions", versions)
	}
	switch {
	case n.settings.NewestID != 0:
		log.Warn(leakSettingsNewMsg, "versions", n.settings.Previous, "newest", n.settings.NewestID)
	case n.settings.Previous > 0:
		log.Warn(leakSettingsOldMsg, "versions", n.settings.Previous)
	}
	if len(failed) > 0 {
		log.Error(leakFailedMsg, append(counts, "err", strings.Join(failed, "; "))...)
		return false
	}
	log.Info(leakDoneMsg, counts...)
	log.Info(leakNextMsg)
	return true
}

// unreadableByTable is the log attributes table=count of r's values under neither key, tables in r's
// order. Table names only.
func unreadableByTable(r rekey.Result) []any {
	var order []string
	n := map[string]int{}
	for _, c := range r {
		if c.Unreadable == 0 {
			continue
		}
		if _, seen := n[c.Table]; !seen {
			order = append(order, c.Table)
		}
		n[c.Table] += c.Unreadable
	}
	attrs := make([]any, 0, 2*len(order))
	for _, t := range order {
		attrs = append(attrs, t, n[t])
	}
	return attrs
}
