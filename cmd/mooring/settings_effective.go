package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// The effective config for commands (v0.37.0): config.yaml plus the dashboard settings.
//
// CONTRACT (frozen by the main thread): doctor, `config check` (and so ExecReload), `settings` and
// serve's SIGHUP reload read the effective config through these, never by merging themselves.

// settingsState is what the stored dashboard settings added to config.yaml for one read.
type settingsState struct {
	Version  *settingsstore.Version // the newest stored version; nil when none (or not read)
	Tampered bool                   // the newest version fails its integrity check: not applied
	NoDB     bool                   // <data_dir>/mooring.db does not exist yet
	NoTable  bool                   // the database is from before v0.37.0 (no settings yet)
	ReadErr  error                  // the settings could not be read (not tampering): not applied
	// NotMigrated (with NoTable): the database was never migrated (settingsstore.ErrNoSettings); the
	// service sets it up at its next start.
	NotMigrated bool
	// KeyMismatch (with Tampered): neither configured key opens the database's key check, so the
	// version fails its check for want of the right key, not because it changed. Set by the
	// read-only readers (checkKey); serve's own key check refuses such a start before this.
	KeyMismatch bool
	// Leaked (with Tampered): the version verifies only under encryption_key_previous, which is
	// declared leaked (signaturePrevious), so it is not applied until it is accepted. Set by serve's
	// start, the SIGHUP reload (loadEffectiveWith) and the read-only readers (checkLeaked).
	Leaked bool
	// Unfinished (with Leaked; set with it): the key change is not complete, so every settings restore
	// is refused until it is.
	Unfinished bool
	// KeyRefused: serve refuses to start with these keys after its key check, with serve's reason and
	// hint (startKeyRefusal). Set by readSettingsReadOnly (config edit).
	KeyRefused error
	// KeysErr: what the database records about the keys can't be read, though the settings were read
	// with encryption_key alone (no encryption_key_previous); the start fails on it. Set by
	// readSettingsReadOnly (config edit).
	KeysErr error
}

// doc is the document the effective config was built from: nil unless a valid version was read.
func (st settingsState) doc() []byte {
	if st.Version == nil || st.Tampered || st.ReadErr != nil {
		return nil
	}
	return st.Version.Doc
}

// loadEffectiveReadOnly reads config.yaml at path (file phase; its error is config.Load's) and the
// newest dashboard settings from <data_dir>/mooring.db READ-ONLY (settingsstore.ReadLatest: it never
// creates, migrates or writes the database), then returns config.Effective of the two. Settings that
// can't be read or fail their check are not applied and are reported in st; err is then only an
// error of config.yaml alone. raw is config.yaml as read.
func loadEffectiveReadOnly(ctx context.Context, path string) (cfg *config.Config, src config.Sources, st settingsState, raw []byte, err error) {
	file, raw, err := loadFileAndRaw(path)
	if err != nil {
		return nil, nil, st, nil, err
	}
	dbPath := filepath.Join(file.DataDir, "mooring.db")
	switch _, serr := os.Stat(dbPath); {
	case errors.Is(serr, fs.ErrNotExist):
		st.NoDB = true
	case serr != nil:
		st.ReadErr = serr
	default:
		cur, _, kerr := configKeys(file)
		if kerr != nil {
			st.ReadErr = kerr
			break
		}
		// A record that can't be read is a read failure: which key to trust is not known.
		sigPrev, perr := signaturePreviousFile(ctx, file, dbPath)
		if perr != nil {
			st.ReadErr = perr
			break
		}
		v, rerr := settingsstore.ReadLatest(ctx, dbPath, cur, sigPrev)
		st.record(v, rerr)
		st.checkKey(ctx, file)
		st.checkLeaked(ctx, file, dbPath, sigPrev)
	}
	cfg, src, err = config.Effective(raw, st.doc(), path)
	return cfg, src, st, raw, err
}

// checkKey sets st.KeyMismatch when the newest version failed its check and file's keys don't open
// the database's key check (read-only, like the read of the version).
func (st *settingsState) checkKey(ctx context.Context, file *config.Config) {
	if st.Tampered {
		st.KeyMismatch = cliSettingsKeyMismatch(ctx, file)
	}
}

// checkLeaked sets st.Leaked when the newest version failed its check and verifies under file's
// encryption_key_previous, which signaturePrevious dropped (sigPrev nil) as declared leaked, and then
// st.Unfinished (leakUnfinished). Read-only, like the read of the version; a read that fails leaves it
// unset (the version is not applied either way).
func (st *settingsState) checkLeaked(ctx context.Context, file *config.Config, dbPath string, sigPrev []byte) {
	cur, prev, err := configKeys(file)
	if err != nil || !st.Tampered || st.KeyMismatch || st.Version == nil || prev == nil || sigPrev != nil {
		return
	}
	_, who, err := settingsstore.ReadUnverified(ctx, dbPath, st.Version.ID, cur, prev)
	st.Leaked = err == nil && who == settingsstore.SignedByOther
	if st.Leaked {
		st.Unfinished = leakUnfinished(ctx, dbPath)
	}
}

// leakUnfinished reports whether the key change the database at dbPath records is not complete (read
// read-only), so that every settings restore is refused until it is. false when the record can't be
// read: the words are then a finished change's, and the restore says why it is refused.
func leakUnfinished(ctx context.Context, dbPath string) bool {
	rec, err := readKeyChangeFile(ctx, dbPath)
	return err == nil && rec.moving()
}

// loadEffectiveWith is loadEffectiveReadOnly for a caller that already has the store open (serve's
// SIGHUP reload, the Restart check): it reads the newest version through st.Latest. A newest version
// that fails its check is told apart from one signed with a key declared leaked (checkLeakedWith).
func loadEffectiveWith(ctx context.Context, path string, store *settingsstore.Store) (cfg *config.Config, src config.Sources, st settingsState, raw []byte, err error) {
	var file *config.Config
	if file, raw, err = loadFileAndRaw(path); err != nil {
		return nil, nil, st, nil, err
	}
	v, rerr := store.Latest(ctx)
	st.record(v, rerr)
	st.checkLeakedWith(ctx, file, store)
	cfg, src, err = config.Effective(raw, st.doc(), path)
	return cfg, src, st, raw, err
}

// checkLeakedWith sets st.Leaked when the newest version failed its check on store and verifies under
// file's encryption_key_previous, declared leaked: as the database at file's data_dir records it, read
// read-only (signaturePreviousFile), or by file. A read that fails leaves it unset: the version is not
// applied either way, and the reload's line and alert are then the integrity failure's.
func (st *settingsState) checkLeakedWith(ctx context.Context, file *config.Config, store *settingsstore.Store) {
	_, prev, err := configKeys(file)
	if err != nil || !st.Tampered || st.Version == nil || prev == nil {
		return
	}
	dbPath := settingsDBPath(file)
	sigPrev, err := signaturePreviousFile(ctx, file, dbPath)
	if err != nil || sigPrev != nil {
		return
	}
	leaked, err := settingsSignedByLeaked(ctx, store, st.Version.ID, prev, sigPrev)
	if err != nil || !leaked {
		return
	}
	st.Leaked = true
	st.Unfinished = leakUnfinished(ctx, dbPath)
}

// record files the result of reading the newest version into st.
func (st *settingsState) record(v *settingsstore.Version, err error) {
	switch {
	case err == nil:
		st.Version = v
	case errors.Is(err, settingsstore.ErrTampered):
		st.Version, st.Tampered = v, true
	case errors.Is(err, settingsstore.ErrNoTable):
		st.NoTable = true
		st.NotMigrated = errors.Is(err, settingsstore.ErrNoSettings)
	default:
		st.ReadErr = err
	}
}

// loadFileAndRaw is config.Load (the file phase, with its permission checks) and the file's bytes.
// The bytes are read a second time after Load and judged again by ParseNamed, so the merge only ever
// uses bytes that passed the file phase, even if the file changed between the two reads.
func loadFileAndRaw(path string) (*config.Config, []byte, error) {
	if _, err := config.Load(path); err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator's own config path, already opened by config.Load
	if err != nil {
		return nil, nil, err
	}
	file, err := config.ParseNamed(raw, path)
	if err != nil {
		return nil, nil, err
	}
	return file, raw, nil
}
