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
	// KeyMismatch (with Tampered): neither configured key opens the database's key check, so the
	// version fails its check for want of the right key, not because it changed. Set by the
	// read-only readers (checkKey); serve's own key check refuses such a start before this.
	KeyMismatch bool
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
		cur, prev, kerr := configKeys(file)
		if kerr != nil {
			st.ReadErr = kerr
			break
		}
		v, rerr := settingsstore.ReadLatest(ctx, dbPath, cur, prev)
		st.record(v, rerr)
		st.checkKey(ctx, file)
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

// loadEffectiveWith is loadEffectiveReadOnly for a caller that already has the store open (serve's
// SIGHUP reload, the settings CLI): it reads the newest version through st.Latest.
func loadEffectiveWith(ctx context.Context, path string, store *settingsstore.Store) (cfg *config.Config, src config.Sources, st settingsState, raw []byte, err error) {
	if _, raw, err = loadFileAndRaw(path); err != nil {
		return nil, nil, st, nil, err
	}
	v, rerr := store.Latest(ctx)
	st.record(v, rerr)
	cfg, src, err = config.Effective(raw, st.doc(), path)
	return cfg, src, st, raw, err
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
