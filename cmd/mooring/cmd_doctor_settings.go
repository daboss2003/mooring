package main

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// cmd_doctor_settings.go is how doctor and setup read the config since v0.37.0: config.yaml with the
// newest stored dashboard settings (the effective config, as the service runs on it), read-only, and
// doctor's settings line.

// doctorLoad loads config.yaml at path and the stored dashboard settings for doctor, read-only. It
// returns the config the runtime checks use (the effective config; the one the service starts with
// when only dashboard values config.yaml overrides are refused; config.yaml alone when the two
// together are refused otherwise; nil when config.yaml didn't load), where each Movable key's value
// comes from (nil: not known), and doctor's config and settings lines.
func doctorLoad(ctx context.Context, path string) (cfg *config.Config, src config.Sources, lines []result) {
	file, ferr := config.Load(path)
	if x, ok := doctorConfigResult(path, ferr); ok {
		return nil, nil, []result{x}
	}
	if x, ok := doctorServiceViewResult(path, serviceView(path)); ok {
		lines = append(lines, x)
	}
	eff, src, st, raw, err := loadEffectiveReadOnly(ctx, path)
	if err != nil && !errors.Is(err, config.ErrDocument) && (configUnreadable(err) || errors.Is(err, config.ErrOtherGroup)) {
		// The file changed between the two reads: report it as it is now.
		if x, ok := doctorConfigResult(path, err); ok {
			lines = append(lines, x)
		}
		return nil, nil, lines
	}
	var docErr error
	if errors.Is(err, config.ErrDocument) {
		docErr = err
	}
	missing := settingsMissingKeys(err, src)
	over := overriddenRefusal(raw, st.doc(), path, err, src)
	if x, ok := doctorEffectiveResult(path, st, err, missing, over); ok {
		lines = append(lines, x)
	}
	set := settingsResult(st, src, docErr)
	switch {
	case st.Tampered && !st.KeyMismatch && err != nil && docErr == nil && st.Leaked:
		// config.yaml alone is refused, so the service would not start to run on it.
		set.fix = "set the missing keys in config.yaml" + cliSettingsKeysNote(missing) + "; then " + settingsLeakedAcceptWhen(st.Version.ID, st.Unfinished)
	case st.Tampered && !st.KeyMismatch && err != nil && docErr == nil:
		// config.yaml alone is refused: a reset would be too.
		set.fix = tamperedRecoverFix(missing)
	}
	lines = append(lines, set)
	if over.start != nil {
		// The service starts with this config (it leaves out the values config.yaml overrides).
		return over.start, src, lines
	}
	if err != nil || st.ReadErr != nil {
		// Intentional: the runtime checks use config.yaml alone (it passed the file phase) rather than
		// the defaults. data_dir, the key and the edge mode, which most of them read, are config.yaml's
		// only. The Sources of a refusal still say where each key is changed; a refused document has none.
		return file, src, lines
	}
	return eff, src, lines
}

// noDBFileFix is the fix for a config.yaml refused alone before the first start (no database) by a
// rule that pairs two keys (edge.catch_all needs edge.dns01, say): no key is missing to name, nothing
// stores dashboard settings before the first start, and that start would be refused too.
const noDBFileFix = "config.yaml alone is refused, and there is no database yet, so the first start uses it alone: edit it with sudo mooring config edit"

// noDBOtherProblems follows the no-database advice that names the missing keys when config.yaml alone
// is refused for other problems too (refusedForMore).
const noDBOtherProblems = "; config.yaml alone is refused for other reasons too (" + checkCommand + " says why)"

// refusedForMore reports whether the refusal err has a problem besides the keys missing
// (settingsMissingKeys); false when it can't be told.
func refusedForMore(err error, missing []string) bool {
	var d *yamldiag.Diagnostics
	if !errors.As(err, &d) {
		return false
	}
	if d.More > 0 {
		return true
	}
	for _, p := range d.Problems {
		if !slices.Contains(missing, p.Path) {
			return true
		}
	}
	return false
}

// noDBMissingFix is missingKeysFix before the first start, with noDBOtherProblems when config.yaml
// alone has other problems too.
func noDBMissingFix(st settingsState, err error, missing []string) string {
	fix := missingKeysFix(st, missing)
	if st.NoDB && refusedForMore(err, missing) {
		fix += noDBOtherProblems
	}
	return fix
}

// overriddenNote ends the message of a problem of a document value config.yaml overrides ("(KEY" +
// overriddenNote): config.Effective words it so.
const overriddenNote = " is set in the dashboard settings; config.yaml overrides it)"

// overriddenAdvice is what an effective-phase refusal owes to dashboard values config.yaml overrides.
// Such a value is not in force: a start runs with it and logs an error, a reload or a save refuses
// it (owner decision), and the fix is to remove it.
type overriddenAdvice struct {
	// start is the config the service starts with when every problem is such a value
	// (config.EffectiveAtStart); nil otherwise.
	start *config.Config
	// keys are the document keys of those values the refusal names, in order, each once.
	keys []string
}

// overriddenRefusal is the overriddenAdvice of err, the refusal of config.Effective for config.yaml
// (raw, at path) with the stored document doc and its Sources src.
func overriddenRefusal(raw, doc []byte, path string, err error, src config.Sources) overriddenAdvice {
	if len(doc) == 0 || err == nil || errors.Is(err, config.ErrDocument) {
		return overriddenAdvice{}
	}
	if c, _, over, aerr := config.EffectiveAtStart(raw, doc, path); aerr == nil && len(over) > 0 {
		return overriddenAdvice{start: c, keys: overriddenKeys(over)}
	}
	var d *yamldiag.Diagnostics
	docKeys, perr := config.ParseDocument(doc)
	if !errors.As(err, &d) || perr != nil {
		return overriddenAdvice{}
	}
	var keys []string
	for _, p := range d.Problems {
		for _, k := range docKeys {
			if src[k].Overridden && strings.HasSuffix(p.Msg, "("+k+overriddenNote) && !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	return overriddenAdvice{keys: keys}
}

// overriddenKeys is the keys of over, in order, each once.
func overriddenKeys(over []config.Overridden) []string {
	var keys []string
	for _, o := range over {
		if !slices.Contains(keys, o.Key) {
			keys = append(keys, o.Key)
		}
	}
	return keys
}

// settingsUnsetFix is the fix that removes the dashboard values of keys (config.yaml overrides them).
func settingsUnsetFix(keys []string) string {
	fixes := make([]string, len(keys))
	for i, k := range keys {
		fixes[i] = "remove the dashboard value: sudo mooring settings unset " + k
	}
	return strings.Join(fixes, "; ")
}

// doctorEffectiveResult is doctor's config line for a config.yaml that passed the file phase (err is
// the effective phase's error, missing the keys it finds missing, over what it owes to dashboard
// values config.yaml overrides; ok=false: no line). Refused together with the stored settings it is a
// fail: the service will not start, or (only such values) starts and logs an error. Refused without
// settings that could not be read it is a warn: they may hold what the file leaves to them. A refused
// settings document is the settings line's.
func doctorEffectiveResult(path string, st settingsState, err error, missing []string, over overriddenAdvice) (result, bool) {
	const again = ", then check again: " + checkCommand + " (doctor's other checks used config.yaml alone)"
	switch {
	case err == nil || errors.Is(err, config.ErrDocument):
		return result{}, false
	case st.ReadErr != nil:
		return result{"config", "warn", path + " passes on its own; without the dashboard settings, which could not be read (see the settings line), the service would refuse it:\n" + strings.TrimRight(refusalText(err), "\n"),
			"run doctor as root: sudo mooring doctor (it reads the dashboard settings)"}, true
	case over.start != nil:
		return result{"config", "fail", path + " is refused together with the dashboard settings (" + settingsVersionText(st) + "): a dashboard value config.yaml overrides breaks a rule. The service starts (it logs an error), but reloads and dashboard saves other than removals are refused:\n" + strings.TrimRight(refusalText(err), "\n"),
			settingsUnsetFix(over.keys)}, true
	}
	var fix string
	switch {
	case len(missing) > 0:
		fix = noDBMissingFix(st, err, missing)
	case st.NoDB:
		fix = noDBFileFix
	case st.doc() != nil:
		fix = "change the key in " + config.DefaultPath + " or in the dashboard settings (" + settingsSetHow + ")"
	case st.Tampered:
		fix = "fix the file (the stored settings are not used while they fail their check: " + settingsRecoverFix + ")"
	default:
		fix = "fix the file, or set the missing keys in the dashboard settings (" + settingsSetHow + ")"
	}
	if len(over.keys) > 0 {
		fix += "; " + settingsUnsetFix(over.keys)
	}
	if st.doc() != nil {
		return result{"config", "fail", path + " is refused together with the dashboard settings (" + settingsVersionText(st) + "); the service will not start with them:\n" + strings.TrimRight(refusalText(err), "\n"),
			fix + again}, true
	}
	return result{"config", "fail", path + " is refused; the service will not start with it:\n" + strings.TrimRight(refusalText(err), "\n"), fix + again}, true
}

// settingsResult is doctor's settings line: what the stored dashboard settings add to config.yaml.
// Settings that fail their integrity check are a fail (owner decision: the service ignores them,
// alerts and shows a banner, and doctor fails); settings that can't be read are a warn; a refused
// settings document (docErr) is a fail.
func settingsResult(st settingsState, src config.Sources, docErr error) result {
	const name = "settings"
	s := summarizeSettings(st, src, docErr)
	switch s.State {
	case settingsTampered:
		if st.Leaked {
			return result{name, "fail", s.text() + "; Mooring runs on config.yaml and the defaults", settingsLeakedFix(s.Version, st.Unfinished)}
		}
		return result{name, "fail", s.text() + "; Mooring runs on config.yaml and the defaults", settingsRecoverFix}
	case settingsKeyMismatch:
		return result{name, "fail", s.text() + "; the service will not start with this key", settingsKeyMismatchFix}
	case settingsUnread:
		fix := "run doctor as root: sudo mooring doctor"
		if !settingsDenied(st) {
			fix = "run doctor again; if it stays so: sudo mooring settings verify"
		}
		return result{name, "warn", s.text() + ": doctor judged config.yaml without them", fix}
	case settingsNoTable:
		return result{name, "skip", s.text(), ""}
	case settingsRefused:
		return result{name, "fail", s.text() + "; the service will not start with them", settingsRecoverFix}
	}
	return result{name, "ok", s.text(), ""}
}

// loadSetupConfig is the config setup plans with, and its report lines. On a host without a database
// (setup before the service's first start) it is config.yaml alone, as before v0.37.0: no dashboard
// settings exist yet, and a key the file leaves to them (edge.acme_email, say) is no error here. With
// a database it is the effective config, read-only. cfg nil: nothing could be planned from it.
func loadSetupConfig(ctx context.Context, path string) (cfg *config.Config, src config.Sources, lines []result) {
	const fix = "pass --config so the plan covers the Caddy build that edge.dns01 / edge.trusted_proxies / catch_all need"
	file, err := config.Load(path)
	if err != nil {
		return nil, nil, []result{{"config", "warn", "could not load " + path + " (" + err.Error() + ")", fix}}
	}
	eff, src, st, _, err := loadEffectiveReadOnly(ctx, path)
	switch {
	case st.NoDB:
		return file, src, nil
	case st.ReadErr != nil:
		return file, nil, []result{{"settings", "warn", "the dashboard settings could not be read (" + settingsReadErrText(st.ReadErr) + "): the plan uses config.yaml alone", "sudo mooring setup"}}
	case err != nil:
		return nil, nil, []result{{"config", "warn", "could not load " + path + " with the dashboard settings:\n" + strings.Join(problemLines(err), "\n"),
			"fix it (" + checkCommand + " shows why), then run sudo mooring setup again"}}
	case st.KeyMismatch:
		return eff, src, []result{{"settings", "warn", settingsKeyMismatchText + ", so the stored settings (" + settingsVersionText(st) + ") can't be checked with it: the plan uses config.yaml and the defaults", settingsKeyMismatchFix}}
	case st.Tampered && st.Leaked && st.Version != nil:
		return eff, src, []result{{"settings", "warn", settingsLeakedText(st.Version.ID) + ": the plan uses config.yaml and the defaults, as the service does", settingsLeakedFix(st.Version.ID, st.Unfinished)}}
	case st.Tampered:
		return eff, src, []result{{"settings", "warn", settingsTamperedText + " (" + settingsVersionText(st) + "): the plan uses config.yaml and the defaults, as the service does", settingsRecoverFix}}
	}
	return eff, src, nil
}
