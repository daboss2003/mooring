package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/definition"
)

// certBindingRecordsSetting is the settings row set once the one-time registration of the cert-binding
// records older releases left out (registerCertBindingRecords) has run on this database.
const certBindingRecordsSetting = "cert_binding_records_initialised"

// certBindingRecordsPendingSetting is the settings row that lists the apps whose stored mooring.yaml the
// registration could not read (a JSON array of slugs, sorted); no row when there are none.
const certBindingRecordsPendingSetting = "cert_binding_records_pending"

// certBindingRecordsDeployedSetting is the settings row that lists the apps a deploy registered the cert-binding
// records of while the registration had not finished once (no marker): it skips them. A JSON array of slugs,
// sorted; no row when there are none, and none once the marker is set.
const certBindingRecordsDeployedSetting = "cert_binding_records_deployed"

// appListText names each of the registration's lists in errors.
var appListText = map[string]string{
	certBindingRecordsPendingSetting:  "apps still to register",
	certBindingRecordsDeployedSetting: "apps a deploy registered",
}

// saveMissingCertBindingRecord writes one record for registerAppCertBindingRecords (saveDefinitionCertBinding).
// Intentional: a package variable, like openDaemonAlerts, so tests can make the write fail with any error the
// database driver may return as it is.
var saveMissingCertBindingRecord = func(ctx context.Context, s *Server, app, service string, cb definition.CertBinding) error {
	return s.saveDefinitionCertBinding(ctx, app, service, cb)
}

// RegisterCertBindingRecords runs at service start, before the first certificate renewal and before any
// deploy, webhook or dashboard request: once per database (certBindingRecordsSetting), it writes the record
// of every cert binding in an app's stored mooring.yaml that has none, and at each later start it does so for
// the apps whose stored mooring.yaml could not be read then and reads now (registerCertBindingRecords). An
// error is logged and leaves the marker and the list as they were, so the next start runs it again.
func (s *Server) RegisterCertBindingRecords(ctx context.Context) {
	if _, err := s.registerCertBindingRecords(ctx); err != nil {
		s.log.Error("cert bindings: the one-time registration of the records older releases left out did not finish; it runs again at the next start", "err", err)
	}
}

// registerCertBindingRecords writes, under the git-deploy gate, the record a deploy writes
// (saveDefinitionCertBinding) for each cert binding of each app's stored mooring.yaml that has none
// (rowOfBinding, under either name), unless the settings row says it already ran. It returns how many it
// wrote. Releases before v0.38.0 lost some: two bindings could share a record name, so the second overwrote the
// first, and a binding added on the dashboard got one only at its app's next deploy. Renewal copies a binding
// only while it has its record, so without this the first renewal would remove those bindings' keys.
//
// Nothing else is done: no key is copied and nothing is recreated. A binding a deploy would refuse (an unknown
// CA, the dashboard hostname, another app's hostname on the stored routes and records: certBindingConflict), or
// whose record the store refuses (cfgstore.ErrInvalidCertBinding; any other error is a database error), is left
// without a record and logged. An app whose stored mooring.yaml fails its check is listed
// (certBindingRecordsPendingSetting) and logged.
//
// The marker and the list are written together once every app was looked at; a database error before that
// returns and leaves both as they were. Once the marker is set, the pass looks only at the listed apps, at each
// start: one that reads now gets its missing records and leaves the list, one that still can't be read stays,
// and one with no stored mooring.yaml any more (deleted) leaves it. No other app is looked at again: a record a
// failed deploy removed since (its binding dropped from the mooring.yaml it never stored) stays removed. Nor is
// an app a deploy registered (endCertBindingRecordsPass): it leaves the list, and a pass that runs again because
// it stopped on an error before skips it (certBindingRecordsDeployedSetting, which goes when the marker is set).
// The edge is reconciled when a record was written.
func (s *Server) registerCertBindingRecords(ctx context.Context) (int, error) {
	if s.db == nil || s.cfgStore == nil || s.defStore == nil {
		return 0, nil
	}
	n, err := s.registerCertBindingRecordsGated(ctx)
	if n > 0 && s.edgeRecon != nil {
		if rerr := s.edgeRecon.Reconcile(ctx); rerr != nil {
			s.log.Warn("cert bindings: edge not reconciled after the registration (it picks the records up later)", "err", rerr)
		}
	}
	return n, err
}

func (s *Server) registerCertBindingRecordsGated(ctx context.Context) (int, error) {
	if err := s.gitDeploy.Acquire(ctx); err != nil {
		return 0, err
	}
	defer s.gitDeploy.Release()
	first, err := certBindingRecordsFirst(ctx, s.db)
	if err != nil {
		return 0, err
	}
	var pending, deployed []string
	if first {
		if deployed, err = readAppList(ctx, s.db, certBindingRecordsDeployedSetting, s.dbPath()); err != nil {
			return 0, err
		}
	} else if pending, err = readAppList(ctx, s.db, certBindingRecordsPendingSetting, s.dbPath()); err != nil || len(pending) == 0 {
		return 0, err
	}
	defs, bad, err := s.defStore.CurrentEach(ctx)
	if err != nil {
		return 0, fmt.Errorf("read the stored mooring.yaml files: %w", err)
	}
	apps, unread := slices.Sorted(maps.Keys(defs)), slices.Sorted(maps.Keys(bad))
	if first {
		// A deploy since a pass that stopped on an error wrote these apps' records: theirs are done.
		apps = slices.DeleteFunc(apps, func(app string) bool { return slices.Contains(deployed, app) })
		unread = slices.DeleteFunc(unread, func(app string) bool { return slices.Contains(deployed, app) })
	} else {
		// Only the listed apps: every other app's records were registered by the first pass. A listed app in
		// neither defs nor bad has no stored mooring.yaml any more (deleted): it leaves the list.
		apps = slices.DeleteFunc(slices.Clone(pending), func(app string) bool { return defs[app] == nil })
		unread = slices.DeleteFunc(slices.Clone(pending), func(app string) bool { _, ok := bad[app]; return !ok })
	}
	for _, app := range unread {
		// Intentional: listed and skipped, and the pass goes on: a stored mooring.yaml that fails its check may
		// fail it at every start (a key change whose re-signing failed), so waiting for it would keep every other
		// app's records from ever being registered. Its records are registered at the first start it reads.
		s.log.Warn("cert bindings: the stored mooring.yaml could not be read, so its cert bindings were not registered (tried again at every start until it reads)", "app", app, "err", bad[app])
	}
	wrote := 0
	for _, app := range apps {
		n, err := s.registerAppCertBindingRecords(ctx, app, defs[app])
		wrote += n
		if err != nil {
			return wrote, err
		}
	}
	if !first && slices.Equal(unread, pending) {
		return wrote, nil
	}
	return wrote, s.saveCertBindingRecordsState(ctx, first, unread)
}

// settingsReader is the database or an open transaction on it.
type settingsReader interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// certBindingRecordsFirst reports whether the registration has not finished once on this database (no marker).
func certBindingRecordsFirst(ctx context.Context, q settingsReader) (bool, error) {
	var v string
	switch err := q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, certBindingRecordsSetting).Scan(&v); {
	case errors.Is(err, sql.ErrNoRows):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("read the marker: %w", err)
	}
	return false, nil
}

// readAppList reads one of the registration's lists of apps (certBindingRecordsPendingSetting,
// certBindingRecordsDeployedSetting): nil when it has no row.
func readAppList(ctx context.Context, q settingsReader, key, db string) ([]string, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read the list of %s: %w", appListText[key], err)
	}
	var apps []string
	if err := json.Unmarshal([]byte(v), &apps); err != nil {
		return nil, &appListMalformed{key: key, err: err, db: db}
	}
	return apps, nil
}

// appListMalformed is readAppList's error when a list's settings row isn't a JSON list of app names (a hand
// edit, or a damaged database): Mooring doesn't write it so, and no deploy or start repairs it, so the text
// says how to remove it.
type appListMalformed struct {
	key string
	err error
	db  string // the path of mooring.db (Server.dbPath)
}

func (e *appListMalformed) Error() string {
	// As the mooring user: a root sqlite3 can leave root-owned -wal/-shm files next to the database, which Mooring
	// (User=mooring) then can't open.
	return fmt.Sprintf("the settings row %s in mooring.db is not a list of app names (%v): stop Mooring, remove the row with "+
		"sudo -u mooring sqlite3 %s \"DELETE FROM settings WHERE key = '%s'\", then start Mooring again", e.key, e.err, shellWord(e.db), e.key)
}

// shellWord is p as one shell word: as it is when it has only letters, digits and / . _ - + , : @ %, else in
// single quotes.
func shellWord(p string) string {
	if p != "" && strings.Trim(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+,:@%") == "" {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

// dbPath is the path of the server's database, mooring.db in its data dir.
func (s *Server) dbPath() string { return filepath.Join(s.cfg.DataDir, "mooring.db") }

func (e *appListMalformed) Unwrap() error { return e.err }

// writeAppList writes one of the registration's lists of apps in tx: apps (sorted) as a JSON array, or no row
// when it is empty.
func writeAppList(ctx context.Context, tx *sql.Tx, key string, apps []string) error {
	var err error
	if len(apps) == 0 {
		_, err = tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	} else {
		list, _ := json.Marshal(apps) // a []string always marshals
		_, err = tx.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			key, string(list))
	}
	if err != nil {
		return fmt.Errorf("record the %s: %w", appListText[key], err)
	}
	return nil
}

// saveCertBindingRecordsState writes, in one transaction, the list of apps still to register (pending; the row
// goes when it is empty) and, when setMarker, the marker, dropping the list of apps a deploy registered.
func (s *Server) saveCertBindingRecordsState(ctx context.Context, setMarker bool, pending []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("record the apps still to register: %w", err)
	}
	defer tx.Rollback() // a no-op after Commit
	if err := writeAppList(ctx, tx, certBindingRecordsPendingSetting, pending); err != nil {
		return err
	}
	if setMarker {
		if err := writeAppList(ctx, tx, certBindingRecordsDeployedSetting, nil); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES(?, '1') ON CONFLICT(key) DO NOTHING`, certBindingRecordsSetting); err != nil {
			return fmt.Errorf("set the marker: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("record the apps still to register: %w", err)
	}
	return nil
}

// endCertBindingRecordsPass records that a deploy wrote every cert-binding record of app's mooring.yaml
// (registerCertBindings, before its prune), whether it names a binding or not: the registration of the records
// older releases left out (registerCertBindingRecords) never looks at app again. Once that registration has
// finished on this database (marker set), app leaves the list of apps still to register; before (it stopped on
// an error and runs again at the next start), app joins the list of apps it skips. Otherwise the registration
// would read the stored mooring.yaml, which a deploy that failed after its prune never replaced, and register a
// binding the deploy removed: the next renewal would copy its key back. The lists are read and written in one
// transaction, and a list is written only when it changes. The caller holds the git-deploy gate, as the
// registration does.
func (s *Server) endCertBindingRecordsPass(ctx context.Context, app string) error {
	if s.db == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // a no-op after Commit, and all there is to do when nothing changes
	first, err := certBindingRecordsFirst(ctx, tx)
	if err != nil {
		return err
	}
	key := certBindingRecordsPendingSetting
	if first {
		key = certBindingRecordsDeployedSetting
	}
	apps, err := readAppList(ctx, tx, key, s.dbPath())
	if err != nil {
		return err
	}
	switch listed := slices.Contains(apps, app); {
	case first && !listed:
		apps = append(apps, app)
		slices.Sort(apps)
	case !first && listed:
		apps = slices.DeleteFunc(apps, func(a string) bool { return a == app })
	default:
		return nil
	}
	if err := writeAppList(ctx, tx, key, apps); err != nil {
		return err
	}
	return tx.Commit()
}

// dropCertBindingRecordsApp takes app, which is being deleted, off the registration's lists of apps, in one
// transaction; a list without it is left as it is.
func (s *Server) dropCertBindingRecordsApp(ctx context.Context, app string) error {
	if s.db == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // a no-op after Commit
	for _, key := range []string{certBindingRecordsPendingSetting, certBindingRecordsDeployedSetting} {
		apps, err := readAppList(ctx, tx, key, s.dbPath())
		if err != nil {
			return err
		}
		if !slices.Contains(apps, app) {
			continue
		}
		if err := writeAppList(ctx, tx, key, slices.DeleteFunc(apps, func(a string) bool { return a == app })); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// registerAppCertBindingRecords writes the missing records of app's stored mooring.yaml def, as
// registerCertBindingRecords describes, and returns how many it wrote. A database error, or a lookup the
// conflict check could not make, is returned.
func (s *Server) registerAppCertBindingRecords(ctx context.Context, app string, def *definition.Definition) (int, error) {
	if !defHasCertBindings(def) {
		return 0, nil
	}
	rows, err := s.cfgStore.CertBindings(app)
	if err != nil {
		return 0, fmt.Errorf("app %s: read its cert binding records: %w", app, err)
	}
	wrote := 0
	for _, name := range sortedServiceNames(def) {
		for _, cb := range def.Spec.Compose.Services[name].CertBindings {
			if slices.ContainsFunc(rows, func(r cfgstore.CertBinding) bool { return rowOfBinding(r, name, cb.Hostname) }) {
				continue
			}
			var refused error
			if cb.CA != "" && !s.cfg.HasEdgeCA(cb.CA) {
				refused = fmt.Errorf("cert_binding %q references unknown CA %q — define it in config.yaml edge.cas", cb.Hostname, cb.CA)
			} else if err := s.certBindingConflict(ctx, app, cb.Hostname); err != nil {
				if !isCertBindingRefusal(err) {
					return wrote, fmt.Errorf("app %s: %w", app, err)
				}
				refused = err
			}
			if refused == nil {
				if err := saveMissingCertBindingRecord(ctx, s, app, name, cb); err != nil {
					// Only the store's refusal of the record is skipped: any other error is the database's (whatever
					// its kind), and the pass runs again at the next start.
					if !errors.Is(err, cfgstore.ErrInvalidCertBinding) {
						return wrote, fmt.Errorf("app %s: cert_binding %q (service %q): %w", app, cb.Hostname, name, err)
					}
					// Intentional: skipped like a refused binding, and the pass goes on: the store checks a record
					// before it writes it, so it refuses this one at every start, and stopping here would keep the
					// apps after it from ever being registered.
					refused = err
				}
			}
			if refused != nil {
				s.log.Warn("cert bindings: a cert binding of the stored mooring.yaml was not registered", "app", app, "service", name, "hostname", cb.Hostname, "reason", refused)
				continue
			}
			wrote++
			rows = append(rows, definitionCertBindingRecord(name, cb))
			s.log.Info("cert bindings: registered a cert binding an older release left without a record", "app", app, "service", name, "hostname", cb.Hostname)
		}
	}
	return wrote, nil
}
