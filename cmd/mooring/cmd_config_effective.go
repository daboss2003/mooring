package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// The dashboard settings in the commands that judge config.yaml without the service (v0.37.0):
// doctor, `config check` (which the unit's ExecReload runs), `config edit` and setup. Each judges
// the EFFECTIVE config, config.yaml with the newest stored settings, as the service would start
// with it, and none of them writes the database.

// Fixed texts about the stored settings, shared by doctor, `config check`, `config edit` and setup.
const (
	settingsTamperedText = "the stored settings fail their integrity check"
	// settingsRecoverFix is what to do about stored settings that fail their check or are refused.
	settingsRecoverFix = "sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies) or sudo mooring settings reset"
	// settingsSetHow is how a key of the dashboard settings is changed.
	settingsSetHow = "Settings page / sudo mooring settings set"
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

// readSettingsReadOnly reads the newest stored dashboard settings of the installation file describes
// (its data_dir and keys) read-only, exactly as loadEffectiveReadOnly does for the file at a path: it
// never creates, migrates or writes the database. config edit judges an edited copy before it is at
// the config path.
func readSettingsReadOnly(ctx context.Context, file *config.Config) settingsState {
	var st settingsState
	dbPath := settingsDBPath(file)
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
	settingsNoTable  = "no_table"    // the database is from before v0.37.0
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
		return s
	case st.NoTable:
		s.State = settingsNoTable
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
		return settingsTamperedText + " (version " + strconv.FormatInt(s.Version, 10) + ")"
	case settingsKeyMismatch:
		return settingsKeyMismatchText + ", so the stored settings (version " + strconv.FormatInt(s.Version, 10) + ") can't be checked with it"
	case settingsNoTable:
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
		return lead + "none (the database is from before v0.37.0)"
	}
	return ""
}

// tamperedCheckNote is what `config check` says about stored settings that fail their check (or
// can't be checked with the configured key). fileRefused: config.yaml alone is refused too, for want
// of the keys missing (settingsMissingKeys).
func tamperedCheckNote(st settingsState, fileRefused bool, missing []string) string {
	if st.KeyMismatch {
		return settingsKeyMismatchText + ", so the stored settings (" + settingsVersionText(st) + ") can't be checked with it; the service will not start with this key (to fix: " + settingsKeyMismatchFix + ")"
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
