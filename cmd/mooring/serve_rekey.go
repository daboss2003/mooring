package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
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
//   - neither configured key opens the key check;
//   - the key-change record is "moving" and the configured keys are not that change's two keys
//     (keyChangeRefusal), also when the database has no key check.
//
// Then a database without a key check gets one. With encryption_key_previous set, it records the change
// "moving" (from encryption_key_previous to encryption_key) before any value is touched, and runs the
// key-change pass (runRekey), which marks it "done" when it completes.
func serveKeyStart(ctx context.Context, cfg *config.Config, db *store.DB, log *slog.Logger) (*secret.Cipher, error) {
	cur, prev, err := configKeys(cfg)
	if err != nil {
		return nil, err
	}
	cipher, err := secret.NewCipher(cur, prev)
	if err != nil {
		return nil, err
	}
	rec, err := readKeyChange(db)
	if err != nil {
		return nil, err // a database failure, retried
	}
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
		return nil, refuseStart(log, msg, why, keyChangeHint)
	}
	if prev != nil {
		// Recorded before anything is written under encryption_key: from now until the pass completes, a
		// start with any other keys is refused. On a back-out (encryption_key the old key of an
		// unfinished change) this turns the record round.
		if err := writeKeyChange(db, keyChange{From: keyFingerprint(prev), To: keyFingerprint(cur), State: keyChangeMoving}); err != nil {
			return nil, fmt.Errorf("key change: record the change of encryption_key: %w", err)
		}
	}
	if state == sentinelAbsent {
		if err := initSentinel(cipher, db); err != nil {
			return nil, err
		}
	}
	if prev == nil {
		return cipher, nil
	}
	steps, err := serveRekeySteps(cfg, db, cipher, log)
	if err != nil {
		log.Error("key change: moving the data to encryption_key did not start; encryption_key_previous is still needed, and the next start tries again", "err", err)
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
// stopped and run again at any point.
type rekeySteps struct {
	values      func(ctx context.Context) (rekey.Result, error)               // encrypted values
	definitions func(ctx context.Context) (definition.ResignCounts, error)    // stored mooring.yaml versions
	settings    func(ctx context.Context) (settingsstore.ResignCounts, error) // stored dashboard settings versions
	caddyRecord func(ctx context.Context) error                               // the Caddy build record
	finish      func() error                                                  // the key check and the record "done", in one transaction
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
	move := keyChange{From: keyFingerprint(prev), To: keyFingerprint(key), State: keyChangeMoving}
	return rekeySteps{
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
		finish: func() error { return finishKeyChange(cipher, db, move) },
	}, nil
}

// runRekey moves what the database and the Caddy build record hold under encryption_key_previous to
// encryption_key: encrypted values are sealed again, stored mooring.yaml versions, stored dashboard
// settings versions and the record signed again when they verify under the previous key. Every step
// runs even when an earlier one failed (they are independent); the key check and the record "done" are
// stored last, and only when every step succeeded. It logs one line with the counts and reports whether
// the pass completed. Values and versions under neither key are counted and left as they are; no value
// is logged.
func runRekey(ctx context.Context, s rekeySteps, log *slog.Logger) bool {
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
