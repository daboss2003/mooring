package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/store"
)

// caddyBuildCompromised is the sentence every report of a refused Mooring-owned Caddy build carries
// (the alert, doctor, the stale-child advice), except the alert's and doctor's for a record made with a
// key declared leaked.
const caddyBuildCompromised = "If you did not replace this file, treat the server as compromised."

// caddyBuildLeakedFix is what the alert for a record made with a key declared leaked
// (edge.RefusedRecordLeakedKey) says to do. That refusal follows from the key change, so it does not
// carry caddyBuildCompromised.
const caddyBuildLeakedFix = "To install a fresh build recorded under encryption_key: sudo mooring setup --yes"

// caddyPinOptions are the options of the guard for the Mooring-owned Caddy build in dataDir (the record
// of installed builds, edge.BinPin), keyed from cfg's encryption_key. sigPrev is the other key a record
// may verify under (signaturePrevious): nil when encryption_key_previous is not set or is declared
// leaked. With encryption_key_previous set and sigPrev nil, that key is declared leaked: it becomes
// LeakedKey, which only names the refusal of a record it made (edge.RefusedRecordLeakedKey). ok=false
// when there is no config or its key can't be decoded: no record can be checked or written then.
func caddyPinOptions(cfg *config.Config, dataDir string, sigPrev []byte) (edge.BinPinOptions, bool) {
	if cfg == nil || dataDir == "" {
		return edge.BinPinOptions{}, false
	}
	key, err := config.DecodeKey(cfg.EncryptionKey)
	if err != nil || len(key) != 32 {
		return edge.BinPinOptions{}, false
	}
	opt := edge.BinPinOptions{DataDir: dataDir, Key: key}
	switch {
	case sigPrev != nil:
		if len(sigPrev) == 32 {
			opt.PreviousKey = sigPrev
		}
	case cfg.EncryptionKeyPrevious != "":
		if prev, err := config.DecodeKey(cfg.EncryptionKeyPrevious); err == nil && len(prev) == 32 {
			opt.LeakedKey = prev
		}
	}
	return opt, true
}

// caddyNextKey is the service's edge.BinPinOptions.NextKey: the encryption_key that config.yaml at
// configPath holds now, read as a reload reads the file (loadFileAndRaw, with its permission checks),
// unless it is a key declared leaked (leakedKeyRefusal: the next start would refuse it). Between `sudo
// mooring setup --yes` and the restart that follows a change of encryption_key, the build setup recorded
// under the new key is then refused without an alert. nil from the function when the file can't be read
// or its key decoded: the record is refused as forged. db's key state is read once, here, at the
// service's start, the only time the service changes it.
//
// Intentional: nil (no next key at all) when db's key state can't be read: every record the service's
// own keys don't verify is then refused with its alert.
func caddyNextKey(configPath string, db *store.DB) func() []byte {
	ks, err := readKeyState(db)
	if err != nil {
		return nil
	}
	return func() []byte {
		file, _, err := loadFileAndRaw(configPath)
		if err != nil {
			return nil
		}
		cur, prev, err := configKeys(file)
		if err != nil || leakedKeyRefusal(file, ks, cur, prev) != nil {
			return nil
		}
		return cur
	}
}

// doctorCaddyPin is the guard doctor and setup read the Mooring-owned build through. It never calls
// Init (doctor is read-only; only the service records the builds of an installation that had no
// record). nil when config.yaml isn't loaded or has no usable encryption_key.
func doctorCaddyPin(cfg *config.Config) *edge.BinPin {
	var sigPrev []byte
	var recErr error
	if cfg != nil {
		// Intentional: a key-change record that can't be read trusts the current key alone (fail closed).
		sigPrev, recErr = signaturePreviousFile(context.Background(), cfg, filepath.Join(doctorDataDir(cfg), "mooring.db"))
	}
	opt, ok := caddyPinOptions(cfg, doctorDataDir(cfg), sigPrev)
	if !ok {
		return nil
	}
	if recErr != nil {
		// Whether encryption_key_previous is declared leaked is not known: a record it made is refused as
		// one made with another key, not as one made with a leaked key.
		opt.LeakedKey = nil
	}
	pin, err := edge.NewBinPin(opt)
	if err != nil {
		return nil
	}
	return pin
}

// doctorCaddyBin is the Caddy the service's edge runs, as doctor and setup see it: the pin's answer.
//
// Intentional: without a loaded config there is no key to check the record with, and the owned build is
// taken on its presence alone (edge.ResolveCaddyUnverified). That is what the service does on the first
// start of an installation that has no record yet (setup run before config.yaml exists), and doctor
// reports the missing config itself.
func doctorCaddyBin(cfg *config.Config) string {
	if pin := doctorCaddyPin(cfg); pin != nil {
		return pin.Resolve()
	}
	return edge.ResolveCaddyUnverified(doctorDataDir(cfg))
}

// caddyBuildStatus is the state of the Mooring-owned Caddy build under cfg's key. known=false when it
// can't be told: no config or key, or this user can't read data_dir (doctor without sudo).
func caddyBuildStatus(cfg *config.Config) (st edge.BinStatus, known bool) {
	pin := doctorCaddyPin(cfg)
	if pin == nil {
		return edge.BinStatus{}, false
	}
	st = pin.Status()
	if st.State == edge.BinRefused && st.Reason == edge.RefusedUnreadable {
		// data_dir is 0700: another user can't look inside it. A file the service user itself can't read
		// is a refusal, not this.
		if _, err := os.Lstat(filepath.Dir(st.Path)); errors.Is(err, fs.ErrPermission) {
			return st, false
		}
	}
	return st, true
}

// checkCaddyBuild is doctor's `caddy build` line: whether the file at <data_dir>/bin/caddy is a build
// in the record of builds Mooring installed. ok=false (no line) when no owned build is installed or
// config.yaml isn't loaded.
func checkCaddyBuild(cfg *config.Config) (result, bool) {
	st, known := caddyBuildStatus(cfg)
	switch {
	case !known && st.State == edge.BinRefused:
		return result{"caddy build", "skip", "can't read " + st.Path + " as this user", "sudo mooring doctor"}, true
	case !known || st.State == edge.BinNotInstalled:
		return result{}, false
	case st.State == edge.BinVerified:
		return result{"caddy build", "ok", "the Caddy build Mooring installed is a recorded build", ""}, true
	}
	detail := "refused: " + st.Path + ": " + st.Reason
	if st.Digest != "" {
		detail += " (sha256 " + st.Digest + ")"
	}
	if st.Using != "" {
		detail += " — the edge runs " + st.Using + " instead"
	} else {
		detail += " — there is no other Caddy for the edge to run"
	}
	fix := "sudo mooring setup --yes (installs a fresh build). " + caddyBuildCompromised
	switch st.Reason {
	case edge.RefusedNoRecord:
		// The service records the builds of an installation that never had a record when it starts.
		fix = "if Mooring was upgraded and has not been restarted since: sudo systemctl restart mooring (the first start records the installed build). Otherwise: " + fix
	case edge.RefusedRecordLeakedKey:
		fix = "sudo mooring setup --yes (installs a fresh build recorded under encryption_key)"
	}
	return result{"caddy build", "fail", detail, fix}, true
}

// caddyRestartNote is the check of the Mooring-owned Caddy build before a restart (verify-key, config
// edit, the dashboard's Restart): non-empty when, with the keys of file (config.yaml as the restart will
// read it) and the database at dbPath, the record of installed builds would be refused after the restart
// (for example made with a key declared leaked). It then says why and to run sudo mooring setup --yes
// before the restart. "" when there is no owned build or record, or the record would verify. Read-only.
//
// "" too when the edge is not managed, the record or the database's key state can't be read (doctor and
// the start report those), or the record is refused for another reason than its key (doctor reports it).
// It reads the record only: the build is not hashed.
func caddyRestartNote(ctx context.Context, file *config.Config, dbPath string) string {
	if file == nil || file.Edge.Mode != config.EdgeManaged {
		return ""
	}
	dataDir := doctorDataDir(file)
	owned := edge.OwnedCaddyPath(dataDir)
	if _, err := os.Lstat(owned); err != nil {
		return ""
	}
	_, prev, err := configKeys(file)
	if err != nil {
		return ""
	}
	ks, err := readKeyStateFile(ctx, dbPath)
	if err != nil {
		return ""
	}
	// The keys the restart's guard trusts: serveCaddyPinWith with serveSignaturePrevious, which the start
	// reads after it has recorded a key declared leaked by config.yaml.
	opt, ok := caddyPinOptions(file, dataDir, signaturePrevious(file, ks, prev))
	if !ok {
		return ""
	}
	pin, err := edge.NewBinPin(opt)
	if err != nil {
		return ""
	}
	var why string
	switch pin.RecordRefusal() {
	case edge.RefusedRecordLeakedKey:
		why = "the record of builds Mooring installed (" + edge.CaddySumsPath(dataDir) + ") was made with a key declared leaked"
	case edge.RefusedRecordForged:
		why = "the record of builds Mooring installed (" + edge.CaddySumsPath(dataDir) + ") was made with neither encryption_key nor encryption_key_previous " +
			"(for example with a key declared leaked, once encryption_key_previous is removed)"
	default:
		return ""
	}
	return "after the restart Mooring refuses to run its Caddy build (" + owned + "): " + why +
		". Install a fresh build recorded under encryption_key before the restart: sudo mooring setup --yes"
}

// caddyInstallKeepsNone reports whether an install of a Mooring-owned build by `mooring setup` now
// would keep no earlier build as caddy.bak while there is one in data_dir/bin: the record of builds
// Mooring installed verifies under none of the keys setup reads it with (made with a key declared
// leaked, with another key, missing or not valid), and edge.BinPin carries over only the builds a valid
// record lists.
func caddyInstallKeepsNone(cfg *config.Config) bool {
	pin := doctorCaddyPin(cfg)
	if pin == nil {
		return false
	}
	owned := edge.OwnedCaddyPath(doctorDataDir(cfg))
	_, cerr := os.Lstat(owned)
	_, berr := os.Lstat(owned + ".bak")
	return (cerr == nil || berr == nil) && pin.RecordRefusal() != ""
}
