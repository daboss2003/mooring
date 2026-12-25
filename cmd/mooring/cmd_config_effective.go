package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// The dashboard settings in the commands that judge config.yaml without the service (v0.37.0):
// doctor, `config check` (which the unit's ExecReload runs), `config edit` and setup. Each judges
// the EFFECTIVE config, config.yaml with the newest stored settings, as the service would start
// with it, and none of them writes the database.

// Fixed texts about the stored settings, shared by doctor, `config check`, `config edit` and setup.
const (
	settingsTamperedText = "the stored settings fail their integrity check"
	// settingsLeakedNote is settingsSummary.Note of a tampered version that verifies only under
	// encryption_key_previous, declared leaked.
	settingsLeakedNote = "signed with encryption_key_previous, which is declared leaked"
	// settingsRecoverFix is what to do about stored settings that fail their check or are refused.
	settingsRecoverFix = "sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies) or sudo mooring settings reset"
	// settingsSetHow is how a key of the dashboard settings is changed.
	settingsSetHow = "Settings page / sudo mooring settings set"
	// settingsNotMigratedText is settingsSummary.Note of a database that was never migrated (state no_table).
	settingsNotMigratedText = "the database has not been set up yet; the service sets it up at its next start"
	// settingsKeyMismatchText and settingsKeyMismatchFix are about an encryption_key that doesn't open
	// the database's key check: the stored settings can't be checked with it, and serve refuses it.
	settingsKeyMismatchText = "the configured encryption_key does not open this database's key check"
	settingsKeyMismatchFix  = "put back the encryption_key this database was created with (if you changed it, set encryption_key_previous to the old key); check with: sudo mooring verify-key"
)

// tamperedRecoverFix is what to do about stored settings that fail their check when config.yaml
// alone is refused too: restore a version that verifies, or set in config.yaml the keys it leaves to
// them (missing: their paths, when known).
// Intentional: no `settings reset` here. An empty version leaves config.yaml alone, which is refused,
// so reset would be refused too.
func tamperedRecoverFix(missing []string) string {
	return "sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies), or set the missing keys in config.yaml" + cliSettingsKeysNote(missing)
}

// settingsMissingKeys is the Movable keys a refusal err of the effective phase finds missing: a
// problem at a key that neither config.yaml nor the stored settings set (src), such as
// edge.acme_email. In the order of the problems; nil when there is none or src is not known.
func settingsMissingKeys(err error, src config.Sources) []string {
	var d *yamldiag.Diagnostics
	if src == nil || !errors.As(err, &d) {
		return nil
	}
	var out []string
	for _, p := range d.Problems {
		if _, ok := config.MovableByPath(p.Path); ok && src[p.Path].Kind == config.SourceDefault && !slices.Contains(out, p.Path) {
			out = append(out, p.Path)
		}
	}
	return out
}

// andList is "a", "a and b", "a, b and c".
func andList(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

// missingKeysFix is how to set the keys missing (settingsMissingKeys), for a fix. Before the first
// start (no database) only config.yaml can: nothing stores settings without a database, and the
// service doesn't start to show the Settings page. While the stored settings fail their check only
// config.yaml or a restore can. Else config.yaml, or one `settings set` with every key: one at a
// time, each is refused for want of the others.
func missingKeysFix(st settingsState, missing []string) string {
	set := "set " + andList(missing) + " in " + config.DefaultPath
	them := "them"
	if len(missing) == 1 {
		them = "it"
	}
	switch {
	case st.NoDB:
		return set + " (there is no database yet, so the first start needs " + them + " there)"
	case st.KeyMismatch:
		return set
	case st.Tampered:
		return set + ", or restore a version of the stored settings that verifies (sudo mooring settings verify, then sudo mooring settings restore ID)"
	}
	pairs := make([]string, len(missing))
	for i, k := range missing {
		pairs[i] = k + " VALUE"
	}
	all := "all of them in one call"
	if len(missing) == 1 {
		all = "in the dashboard settings"
	}
	return set + ", or " + all + ": sudo mooring settings set " + strings.Join(pairs, " ") + " (or sudo mooring settings import FILE)"
}

// startKeysRead is what serve's key start reads before it writes anything (serveKeyStart), read
// read-only by readStartKeys: what the database records about the keys, then the key check under the
// configured keys, then, when the keys look swapped, the stored values (previousHolds).
type startKeysRead struct {
	ks    keyState // empty (no record, no key listed) when ksErr is set
	ksErr error    // the key-change record or the list of keys declared leaked can't be read or is corrupt
	// res is checkSentinel's result under the configured keys; sentinelAbsent when resErr is set, so only
	// a key check encryption_key opens can make keys swapped (keysSwappedRefusal).
	res    sentinelResult
	resErr error // errKeyMismatch: neither key opens the key check; else it can't be read
	// prevHolds is previousHolds' answer, read only when ksErr and resErr are nil; holdsErr: that read
	// failed.
	prevHolds bool
	holdsErr  error
}

// readStartKeys reads what serve's key start reads of the database at dbPath with file's keys cur and prev
// (nil when not set), read-only: it never creates, migrates or writes the database. The record and the
// key check are both read even when one fails. err: the database can't be opened (wrapping
// fs.ErrNotExist when it doesn't exist, fs.ErrPermission when this user may not read it).
//
// A database that was never set up (store.Migrated: no schema version and none of Mooring's tables; 0
// bytes, say) records nothing and has no key check: serve's store.Open migrates it from the start, before
// its key start. One with Mooring's tables but without the settings table fails the reads, as serve fails
// on it (at store.Open when its schema version is gone too).
func readStartKeys(ctx context.Context, file *config.Config, dbPath string, cur, prev []byte) (startKeysRead, error) {
	c, err := secret.NewCipher(cur, prev)
	if err != nil {
		return startKeysRead{}, err
	}
	var r startKeysRead
	err = cliSettingsReadOnly(ctx, dbPath, func(db *store.DB) error {
		r = startKeysRead{ks: keyState{leaked: leakedKeys{}}, res: sentinelAbsent}
		var one int
		switch err := db.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'settings'`).Scan(&one); {
		case errors.Is(err, sql.ErrNoRows):
			migrated, merr := store.Migrated(ctx, db.DB)
			if merr != nil {
				r.ksErr, r.resErr = merr, merr
				return nil
			}
			if !migrated {
				return nil
			}
			// Intentional: a migrated database without the table (dropped by a database writer) goes on to
			// the reads below, which fail on it as serve's do.
		case err != nil:
			r.ksErr, r.resErr = err, err
			return nil
		}
		if ks, err := readKeyState(db); err != nil {
			r.ksErr = err
		} else {
			r.ks = ks
		}
		if res, err := checkSentinel(c, db); err != nil {
			r.resErr = err
		} else {
			r.res = res
		}
		if r.ksErr == nil && r.resErr == nil {
			r.prevHolds, r.holdsErr = previousHolds(ctx, file, db, r.ks, cur, prev, r.res)
		}
		return nil
	})
	return r, err
}

// keysUnreadError is startKeysCheck's unread when the database opened but what serve's key start reads of
// it can't be: the key-change record or the list of keys declared leaked, the key check, or (values) the
// stored values when the keys look swapped. serve fails on it before it reads the dashboard settings.
type keysUnreadError struct {
	err    error
	values bool // the stored values could not be read (previousHolds)
}

func (e keysUnreadError) Error() string { return e.err.Error() }
func (e keysUnreadError) Unwrap() error { return e.err }

// keysValuesUnreadText starts `config check`'s error when the stored values of keys that look swapped
// can't be read.
const keysValuesUnreadText = "the stored encrypted values can't be read to check which key they are under"

// keysUnjudged is `config check`'s error when what the database records about the keys, or the stored
// values that say whether the keys are swapped, can't be read (unread, startKeysCheck's): path was not
// checked with it (exit 2).
func keysUnjudged(unread error, path string) error {
	var ku keysUnreadError
	if errors.As(unread, &ku) && ku.values {
		return fmt.Errorf("%s (%s): %s was not checked with these keys, and mooring will not start with them until the values can be read", keysValuesUnreadText, errorLine(unread), path)
	}
	return fmt.Errorf("what the database records about the keys can't be read (%s): %s was not checked with them, and mooring will not start until it can be", errorLine(unread), path)
}

// keysUnreadNote is config edit's note when what the database records about the keys can't be read
// (err) though the dashboard settings were judged: serve fails on it.
func keysUnreadNote(err error) string {
	return "what the database records about the keys can't be read (" + errorLine(err) + "), so the service will not start until it can be"
}

// keysNotCheckedText starts `config check`'s note when this user can't read the database: the keys were
// not checked the way the start checks them.
const keysNotCheckedText = "encryption_key and encryption_key_previous were not checked against the database"

// startKeysCheck is `config check`'s check of file's keys as serve's key start checks them, in serve's
// order and read-only (readStartKeys). refused (exit 78), with serve's reason and hint: a corrupt list of
// keys declared leaked, neither key opens the key check, then startKeyRefusal with the key check's result.
// Without a database there is no key check: only startKeyRefusal of a database that records nothing.
// unread: the keys were not checked, as the database or what it records about the keys can't be read
// (wrapping fs.ErrPermission when this user may not read it; anything else fails the start too). It is a
// keysUnreadError when the database opened.
func startKeysCheck(ctx context.Context, file *config.Config) (refused, unread error) {
	cur, prev, err := configKeys(file)
	if err != nil {
		return nil, err
	}
	r, err := readStartKeys(ctx, file, settingsDBPath(file), cur, prev)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return startKeyRefusal(file, keyState{leaked: leakedKeys{}}, cur, prev, sentinelAbsent, false), nil
	case err != nil:
		return nil, err
	case errors.Is(r.ksErr, errLeakedKeysCorrupt):
		return keyStartRefusal(r.ksErr, leakedListCorruptHint), nil
	case r.ksErr != nil:
		return nil, keysUnreadError{err: r.ksErr}
	case errors.Is(r.resErr, errKeyMismatch):
		return keyStartRefusal(r.resErr, keyMismatchHint(prev != nil)), nil
	case r.resErr != nil:
		return nil, keysUnreadError{err: r.resErr}
	case r.holdsErr != nil:
		return nil, keysUnreadError{err: r.holdsErr, values: true}
	}
	return startKeyRefusal(file, r.ks, cur, prev, r.res, r.prevHolds), nil
}

// keysDenied reports that startKeysCheck could not read the database for want of permission (a user other
// than root and the service's).
func keysDenied(unread error) bool { return errors.Is(unread, fs.ErrPermission) }

// splitKeyRefusal is a refusal in keyStartRefusal's form as a problem's message and hint.
func splitKeyRefusal(err error) (msg, hint string) {
	msg, hint, _ = strings.Cut(err.Error(), ". To fix: ")
	return msg, hint
}

// readSettingsReadOnly reads the newest stored dashboard settings of the installation file describes
// (its data_dir and keys) read-only, exactly as loadEffectiveReadOnly does for the file at a path: it
// never creates, migrates or writes the database. config edit judges an edited copy before it is at
// the config path. It also sets KeyRefused when serve would refuse file's keys after its key check
// (startKeyRefusal with the key check's result, read like the rest by readStartKeys: an unfinished key
// change they are not the two of, an encryption_key declared leaked, keys swapped), with or without a
// database.
func readSettingsReadOnly(ctx context.Context, file *config.Config) settingsState {
	var st settingsState
	dbPath := settingsDBPath(file)
	cur, prev, kerr := configKeys(file)
	switch _, serr := os.Stat(dbPath); {
	case errors.Is(serr, fs.ErrNotExist):
		st.NoDB = true
		if kerr == nil {
			st.KeyRefused = startKeyRefusal(file, keyState{leaked: leakedKeys{}}, cur, prev, sentinelAbsent, false)
		}
	case serr != nil:
		st.ReadErr = serr
	default:
		if kerr != nil {
			st.ReadErr = kerr
			break
		}
		r, rerr := readStartKeys(ctx, file, dbPath, cur, prev)
		if rerr != nil {
			st.ReadErr = rerr
			break
		}
		ks := r.ks
		switch {
		case r.ksErr != nil && prev != nil:
			// A record or list that can't be read is a read failure: which key to trust is not known.
			st.ReadErr = r.ksErr
		case r.ksErr != nil:
			// Without encryption_key_previous it leaves nothing to trust but encryption_key: the settings are
			// judged with it, and config edit's note says the start fails on it.
			st.KeysErr = r.ksErr
		case r.resErr != nil && !errors.Is(r.resErr, errKeyMismatch) && prev != nil:
			// A key check that can't be read is a read failure too: whether the keys are swapped is not known.
			st.ReadErr = r.resErr
		case r.holdsErr != nil:
			// The stored values of keys that look swapped can't be read: whether they are is not known.
			st.ReadErr = r.holdsErr
		default:
			// Intentional: also when neither key opens the key check. serve's first refusal is then the
			// key mismatch, which config edit only notes (tamperedEditNote); the file is still refused,
			// for the next reason serve has.
			st.KeyRefused = startKeyRefusal(file, ks, cur, prev, r.res, r.prevHolds)
		}
		if st.ReadErr != nil {
			break
		}
		sigPrev := signaturePrevious(file, ks, prev)
		v, rerr := settingsstore.ReadLatest(ctx, dbPath, cur, sigPrev)
		st.record(v, rerr)
		st.checkKey(ctx, file)
		st.checkLeaked(ctx, file, dbPath, sigPrev)
	}
	return st
}

// settingsDBPath is the database the stored settings of cfg's installation are in.
func settingsDBPath(cfg *config.Config) string { return filepath.Join(cfg.DataDir, "mooring.db") }

// settingsVersionText names the newest stored version for a report ("" when there is none).
func settingsVersionText(st settingsState) string {
	if st.Version == nil {
		return ""
	}
	return "version " + strconv.FormatInt(st.Version.ID, 10)
}

// settingsReadErrText is why the stored settings could not be read, on one line.
func settingsReadErrText(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

// settingsSummary is what the settings a judgment used add to config.yaml, for a report: the keys
// the newest version sets, the ones config.yaml overrides (src), and what to say when none were used.
type settingsSummary struct {
	State      string   `json:"state"` // applied, none, no_database, no_table, tampered, key_mismatch, unread, refused
	Version    int64    `json:"version,omitempty"`
	Keys       []string `json:"keys"`                 // the paths the version sets, in Movable order
	Overridden []string `json:"overridden,omitempty"` // of Keys, the ones config.yaml also sets (it wins)
	Note       string   `json:"note,omitempty"`
}

// Values of settingsSummary.State.
const (
	settingsApplied  = "applied"     // a valid version is in the effective config
	settingsNone     = "none"        // the database has no version
	settingsNoDB     = "no_database" // there is no database yet
	settingsNoTable  = "no_table"    // the database is from before v0.37.0, or was never migrated (Note)
	settingsTampered = "tampered"    // the newest version fails its check: not applied
	settingsUnread   = "unread"      // the settings could not be read: not judged
	settingsRefused  = "refused"     // the newest version is not a settings document Mooring takes
	// settingsKeyMismatch: the newest version can't be checked, as encryption_key doesn't open the
	// database's key check (serve refuses to start with that key): not applied.
	settingsKeyMismatch = "key_mismatch"
)

// summarizeSettings is st as a settingsSummary. src (nil: not known) names the keys config.yaml
// overrides; docErr is the effective phase's error when it refused the document itself
// (config.ErrDocument).
func summarizeSettings(st settingsState, src config.Sources, docErr error) settingsSummary {
	s := settingsSummary{Keys: []string{}}
	if st.Version != nil {
		s.Version = st.Version.ID
	}
	switch {
	case st.ReadErr != nil:
		s.State, s.Note = settingsUnread, settingsReadErrText(st.ReadErr)
		return s
	case st.KeyMismatch:
		s.State = settingsKeyMismatch
		return s
	case st.Tampered:
		s.State = settingsTampered
		if st.Leaked {
			s.Note = settingsLeakedNote
		}
		return s
	case st.NoTable:
		s.State = settingsNoTable
		if st.NotMigrated {
			s.Note = settingsNotMigratedText
		}
		return s
	case st.NoDB:
		s.State = settingsNoDB
		return s
	case st.Version == nil:
		s.State = settingsNone
		return s
	case docErr != nil:
		s.State, s.Note = settingsRefused, strings.Join(strings.Fields(docErr.Error()), " ")
		return s
	}
	s.State = settingsApplied
	keys, err := config.ParseDocument(st.Version.Doc)
	if err != nil {
		s.State, s.Note = settingsRefused, strings.Join(strings.Fields(err.Error()), " ")
		return s
	}
	s.Keys = append(s.Keys, keys...)
	for _, k := range keys {
		if src[k].Overridden {
			s.Overridden = append(s.Overridden, k)
		}
	}
	return s
}

// keysText is "1 key" or "N keys".
func keysText(n int) string {
	if n == 1 {
		return "1 key"
	}
	return strconv.Itoa(n) + " keys"
}

// text is the summary as one sentence for a report.
func (s settingsSummary) text() string {
	switch s.State {
	case settingsUnread:
		return "the dashboard settings could not be read (" + s.Note + ")"
	case settingsTampered:
		if s.Note == settingsLeakedNote {
			return settingsLeakedText(s.Version)
		}
		return settingsTamperedText + " (version " + strconv.FormatInt(s.Version, 10) + ")"
	case settingsKeyMismatch:
		return settingsKeyMismatchText + ", so the stored settings (version " + strconv.FormatInt(s.Version, 10) + ") can't be checked with it"
	case settingsNoTable:
		if s.Note != "" {
			return "the database has no settings yet (" + s.Note + ")"
		}
		return "the database has no settings yet (from before v0.37.0)"
	case settingsNoDB:
		return "no dashboard settings (there is no database yet)"
	case settingsNone:
		return "no dashboard settings"
	case settingsRefused:
		return "the newest stored settings (version " + strconv.FormatInt(s.Version, 10) + ") are refused: " + s.Note
	}
	v := " (version " + strconv.FormatInt(s.Version, 10) + ")"
	if len(s.Keys) == 0 {
		return "no key is set in the dashboard settings" + v
	}
	out := keysText(len(s.Keys)) + " set in the dashboard settings" + v
	if len(s.Overridden) > 0 {
		out += "; config.yaml overrides " + keysText(len(s.Overridden)) + " of them: " + strings.Join(s.Overridden, ", ")
	}
	return out
}

// checkLine is the summary's line in `config check`'s report ("": none; the stored settings that
// fail their check or can't be read get a warning or a note instead).
func (s settingsSummary) checkLine() string {
	const lead = "Dashboard settings: "
	switch s.State {
	case settingsApplied:
		if len(s.Keys) == 0 {
			return lead + "no key is set (version " + strconv.FormatInt(s.Version, 10) + ")"
		}
		line := lead + keysText(len(s.Keys)) + " set (version " + strconv.FormatInt(s.Version, 10) + "): " + strings.Join(s.Keys, ", ")
		if len(s.Overridden) > 0 {
			line += "; config.yaml overrides " + strings.Join(s.Overridden, ", ")
		}
		return line
	case settingsNone:
		return lead + "none"
	case settingsNoDB:
		return lead + "none (there is no database yet)"
	case settingsNoTable:
		if s.Note != "" {
			return lead + "none (" + s.Note + ")"
		}
		return lead + "none (the database is from before v0.37.0)"
	}
	return ""
}

// tamperedCheckNote is what `config check` says about stored settings that fail their check.
// fileRefused: config.yaml alone is refused too, for want of the keys missing (settingsMissingKeys). A key
// that doesn't open the key check is refused before the settings are read (startKeysCheck), so it has no
// words here.
func tamperedCheckNote(st settingsState, fileRefused bool, missing []string) string {
	if st.Leaked {
		fix := settingsLeakedAcceptWhen(st.Version.ID, st.Unfinished)
		if fileRefused {
			fix = "set the missing keys in config.yaml" + cliSettingsKeysNote(missing) + "; then " + fix
		}
		return settingsLeakedText(st.Version.ID) + ", so the service would run on config.yaml and the defaults (to fix: " + fix + ")"
	}
	fix := settingsRecoverFix
	if fileRefused {
		fix = tamperedRecoverFix(missing)
	}
	return settingsTamperedText + " (" + settingsVersionText(st) + "); the service would run on config.yaml and the defaults (to fix: " + fix + ")"
}

// settingsDenied reports that the stored settings could not be read for want of permission (a user
// other than root and the service's).
func settingsDenied(st settingsState) bool { return errors.Is(st.ReadErr, fs.ErrPermission) }

// sourceKind is where src says the Movable key path's value comes from; ok=false when src is nil
// (not known).
func sourceKind(src config.Sources, path string) (config.SourceKind, bool) {
	if src == nil {
		return config.SourceDefault, false
	}
	return src[path].Kind, true
}

// keyWhere names where to change the Movable key path, for a fix: config.yaml when the file sets it
// (a value there wins over the dashboard's), the dashboard settings when the value comes from them,
// and either when neither sets it or it isn't known (src nil).
func keyWhere(src config.Sources, path string) string {
	kind, known := sourceKind(src, path)
	switch {
	case known && kind == config.SourceFile:
		return config.DefaultPath
	case known && kind == config.SourceDashboard:
		return "the dashboard settings, where it is set now (" + settingsSetHow + ")"
	}
	return config.DefaultPath + " or the dashboard settings (" + settingsSetHow + ")"
}

// keyApply is how a change of the Movable key path made where keyWhere says is applied, joined to
// the sentence before it: a live key needs a reload after a config.yaml edit or `settings set` (the
// Settings page applies it at once), any other a restart.
func keyApply(src config.Sources, path string) string {
	k, ok := config.MovableByPath(path)
	live := ok && k.Apply == config.SettingLive
	if kind, known := sourceKind(src, path); known && kind == config.SourceDashboard && live {
		return "; set with the CLI it applies after a reload (" + reloadCommand + "), on the Settings page at once"
	}
	if live {
		return ", then " + reloadCommand
	}
	return ", then " + restartCommand
}

// keyFix is a fix that changes the Movable key path: change (what to set, "set x: y"), where, and
// how it is applied.
func keyFix(src config.Sources, path, change string) string {
	return change + " in " + keyWhere(src, path) + keyApply(src, path)
}

// setInDashboardNote is " (set in the dashboard settings)" when src says the Movable key path's value
// comes from them, else "".
func setInDashboardNote(src config.Sources, path string) string {
	if kind, known := sourceKind(src, path); known && kind == config.SourceDashboard {
		return " (set in the dashboard settings)"
	}
	return ""
}

// problemLines is a refusal one problem per line ("edge.acme_email: required … (hint: …)"), for a
// note or a report line that doesn't hold the terminal form with its excerpts; the error's own
// text on one line when it is not a *yamldiag.Diagnostics.
func problemLines(err error) []string {
	var d *yamldiag.Diagnostics
	if !errors.As(err, &d) || len(d.Problems) == 0 {
		return []string{strings.Join(strings.Fields(err.Error()), " ")}
	}
	out := make([]string, 0, len(d.Problems)+1)
	for _, p := range d.Problems {
		line := strings.Join(strings.Fields(p.Msg), " ")
		if p.Path != "" && !strings.HasPrefix(line, p.Path) {
			line = p.Path + ": " + line
		}
		if hint := strings.Join(strings.Fields(p.Hint), " "); hint != "" {
			line += " (hint: " + hint + ")"
		}
		out = append(out, line)
	}
	if d.More > 0 {
		out = append(out, fmt.Sprintf("… and %d more", d.More))
	}
	return out
}
