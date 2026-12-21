package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
)

// caddyBuildCompromised is the sentence every report of a refused Mooring-owned Caddy build carries
// (the alert, doctor, the stale-child advice).
const caddyBuildCompromised = "If you did not replace this file, treat the server as compromised."

// caddyPinOptions are the options of the guard for the Mooring-owned Caddy build in dataDir (the record
// of installed builds, edge.BinPin), keyed from cfg's encryption_key. ok=false when there is no config
// or its key can't be decoded: no record can be checked or written then.
func caddyPinOptions(cfg *config.Config, dataDir string) (edge.BinPinOptions, bool) {
	if cfg == nil || dataDir == "" {
		return edge.BinPinOptions{}, false
	}
	key, err := config.DecodeKey(cfg.EncryptionKey)
	if err != nil || len(key) != 32 {
		return edge.BinPinOptions{}, false
	}
	opt := edge.BinPinOptions{DataDir: dataDir, Key: key}
	if cfg.EncryptionKeyPrevious != "" {
		// A previous key that can't be decoded is a config error reported elsewhere; the record is then
		// checked under the current key only.
		if prev, perr := config.DecodeKey(cfg.EncryptionKeyPrevious); perr == nil && len(prev) == 32 {
			opt.PreviousKey = prev
		}
	}
	return opt, true
}

// doctorCaddyPin is the guard doctor and setup read the Mooring-owned build through. It never calls
// Init (doctor is read-only; only the service records the builds of an installation that had no
// record). nil when config.yaml isn't loaded or has no usable encryption_key.
func doctorCaddyPin(cfg *config.Config) *edge.BinPin {
	opt, ok := caddyPinOptions(cfg, doctorDataDir(cfg))
	if !ok {
		return nil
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
	if st.Reason == edge.RefusedNoRecord {
		// The service records the builds of an installation that never had a record when it starts.
		fix = "if Mooring was upgraded and has not been restarted since: sudo systemctl restart mooring (the first start records the installed build). Otherwise: " + fix
	}
	return result{"caddy build", "fail", detail, fix}, true
}
