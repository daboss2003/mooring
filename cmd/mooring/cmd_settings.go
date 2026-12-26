package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/store"
	"github.com/daboss2003/mooring/internal/yamldiag"
	"gopkg.in/yaml.v3"
)

// `mooring settings` (v0.37.0): the root CLI for the dashboard settings, the owner's recovery and
// scripting tool. Readers (list, get, export, history, verify, adopt without --yes) never write the
// database; writers (set, unset, import, restore, reset, adopt --yes) store a new signed version the
// way the dashboard does. settings_lock does not apply here (owner default): the root CLI is how a
// locked or tampered store is resolved. No output shows a value the command was refused for, and a
// dns01 value is shown as the name of its credential, never a token.

const cliSettingsUsage = `usage: mooring settings <command> [--config PATH]

  list    [--section S]  every dashboard setting: the value in force, where it comes from, when it applies
  get     KEY            one setting's value in force and where it comes from
  set     KEY VALUE [KEY VALUE…]
                         store VALUE for KEY (YAML: 30m, true, [cloudflare]; @FILE reads it from FILE);
                         several pairs are stored as one version and checked together
  unset   KEY            remove KEY from the dashboard settings
  export                 print the stored settings as YAML
  import  FILE           replace the stored settings with the settings in FILE
  history [--limit N]    the stored versions, newest first
  show    ID             one stored version as stored, and which key it verifies under
  restore ID [--unverified --yes]
                         store version ID again as the newest; with --unverified --yes also a
                         version that fails its integrity check (review it with show first)
  verify                 check every stored version and the config they make with config.yaml
  reset                  store an empty version: config.yaml and the defaults only
  adopt   [--yes]        copy the settings config.yaml sets into the dashboard settings

config.yaml wins: a key it sets can't be changed here. A VALUE that starts with - goes after --.
Sections: general, edge, alerts, upkeep, start_gate, backups, audit_retention, security_logs.`

// cliSettingsTamperedAdvice is the refusal of a writer while the newest version fails its check.
const cliSettingsTamperedAdvice = "the stored settings fail their integrity check: run `sudo mooring settings verify`, then `sudo mooring settings restore ID` (a valid version) or `sudo mooring settings reset`"

// cliSettingsUnreadableFix is what to do about a newest version this release can't read (another
// release stored it; it verifies): restore and reset are the ways out.
const cliSettingsUnreadableFix = "go back to a version this version of Mooring can read (sudo mooring settings history, then sudo mooring settings restore ID), store an empty one (sudo mooring settings reset), or run the version of Mooring that stored it"

// cliSettingsUnreadableRefusal is the refusal of set, unset, import and adopt over such a version:
// its id, then cliSettingsUnreadableFix.
const cliSettingsUnreadableRefusal = "version %d can't be read by this version of Mooring (another version stored it); nothing was saved. To fix it: %s"

// cliSettingsUnreadableRead is the same refusal of a reader that needs the version's keys (export,
// adopt without --yes).
const cliSettingsUnreadableRead = "version %d can't be read by this version of Mooring (another version stored it). To fix it: %s"

// cliSettingsOverriddenFix leads the unset advice of a refusal that has problems in force too: the
// values config.yaml overrides are only part of the fix.
const cliSettingsOverriddenFix = "For the values config.yaml overrides: "

// cliSettingsStillRefused follows a stored change (a removal) that leaves a dashboard value
// config.yaml overrides that breaks a rule; "To fix it:" and its unset follow.
const cliSettingsStillRefused = "still refused: a dashboard value config.yaml overrides breaks a rule; mooring starts (it logs an error), but reloads and changes other than removals are refused"

// cliSettingsActor is the actor of a version the CLI stores (the audit row names the sudo caller).
const cliSettingsActor = "root"

// cliSettingsBeforeAppend, when set (tests only), runs right before each Append.
var cliSettingsBeforeAppend func()

// cliSettingsOut is where a settings command writes.
type cliSettingsOut struct{ out, err io.Writer }

// cliSettingsArgs is a parsed command line.
type cliSettingsArgs struct {
	config     string
	section    string
	limit      int
	yes        bool
	unverified bool
	pos        []string
}

// cliSettingsCmd is one subcommand: the flags it takes besides --config, its positional arguments.
type cliSettingsCmd struct {
	flags []string
	args  []string // names, for the usage line
	// more: args may be given again any number of times (set's KEY VALUE pairs).
	more bool
	run  func(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error
}

var cliSettingsCmds = map[string]cliSettingsCmd{
	"list":    {flags: []string{"section"}, run: cliSettingsList},
	"get":     {args: []string{"KEY"}, run: cliSettingsGet},
	"set":     {args: []string{"KEY", "VALUE"}, more: true, run: cliSettingsSet},
	"unset":   {args: []string{"KEY"}, run: cliSettingsUnset},
	"export":  {run: cliSettingsExport},
	"import":  {args: []string{"FILE"}, run: cliSettingsImport},
	"history": {flags: []string{"limit"}, run: cliSettingsHistory},
	"show":    {args: []string{"ID"}, run: cliSettingsShow},
	"restore": {args: []string{"ID"}, flags: []string{"unverified", "yes"}, run: cliSettingsRestore},
	"verify":  {run: cliSettingsVerify},
	"reset":   {run: cliSettingsReset},
	"adopt":   {flags: []string{"yes"}, run: cliSettingsAdopt},
}

func cmdSettings(args []string) error { return runSettings(args, os.Stdout, os.Stderr) }

// runSettings is `mooring settings`. Exit status: 0 done, 1 refused or failed, 2 wrong invocation.
func runSettings(args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		return usageError("%s", cliSettingsUsage)
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(out, strings.Replace(cliSettingsUsage, "usage: mooring settings <command>", "usage: sudo mooring settings <command>", 1))
		return nil
	}
	c, ok := cliSettingsCmds[args[0]]
	if !ok {
		return usageError("unknown settings command %q\n%s", args[0], cliSettingsUsage)
	}
	a, help, err := cliSettingsParse(args[0], c, args[1:])
	if help {
		fmt.Fprintln(out, cliSettingsUsage)
		return nil
	}
	if err != nil {
		return err
	}
	return c.run(context.Background(), a, cliSettingsOut{out: out, err: errOut})
}

// cliSettingsFlagRe is an argument that is a flag: -name, --name or --name=value. Anything else is a
// positional argument (a value such as -1 or "- a" too); after -- every argument is one.
var cliSettingsFlagRe = regexp.MustCompile(`^--?([a-z][a-z-]*)(=(.*))?$`)

// cliSettingsParse reads args of the subcommand verb. Flags may come anywhere (before or after the
// positional arguments). help: -h was given.
func cliSettingsParse(verb string, c cliSettingsCmd, args []string) (a *cliSettingsArgs, help bool, err error) {
	a = &cliSettingsArgs{config: config.DefaultPath, limit: 20}
	use := "usage: mooring settings " + strings.TrimSpace(verb+" "+strings.Join(c.args, " "))
	if c.more {
		use += " [" + strings.Join(c.args, " ") + " …]"
	}
	for _, f := range c.flags {
		switch f {
		case "section":
			use += " [--section S]"
		case "limit":
			use += " [--limit N]"
		case "unverified":
			use += " [--unverified --yes]"
		case "yes":
			if !slices.Contains(c.flags, "unverified") {
				use += " [--yes]"
			}
		}
	}
	use += " [--config PATH]"
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			a.pos = append(a.pos, args[i+1:]...)
			break
		}
		m := cliSettingsFlagRe.FindStringSubmatch(arg)
		if m == nil {
			a.pos = append(a.pos, arg)
			continue
		}
		name, hasValue, value := m[1], m[2] != "", m[3]
		if name == "h" || name == "help" {
			return a, true, nil
		}
		if name != "config" && !slices.Contains(c.flags, name) {
			return nil, false, usageError("settings %s: unknown flag %s\n%s", verb, "--"+name, use)
		}
		if name == "yes" || name == "unverified" {
			on := !hasValue || value == "true"
			if hasValue && value != "true" && value != "false" {
				return nil, false, usageError("settings %s: --%s takes no value\n%s", verb, name, use)
			}
			if name == "yes" {
				a.yes = on
			} else {
				a.unverified = on
			}
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return nil, false, usageError("settings %s: --%s needs a value\n%s", verb, name, use)
			}
			i++
			value = args[i]
		}
		switch name {
		case "config":
			a.config = value
		case "section":
			if !slices.Contains(config.Sections, config.Section(value)) {
				return nil, false, usageError("settings %s: no section %q (sections: %s)", verb, value, cliSettingsSectionNames())
			}
			a.section = value
		case "limit":
			n, perr := strconv.Atoi(value)
			if perr != nil || n < 1 || n > settingsstore.KeepVersions {
				return nil, false, usageError("settings %s: --limit is a number from 1 to %d", verb, settingsstore.KeepVersions)
			}
			a.limit = n
		}
	}
	if n := len(c.args); len(a.pos) != n && (!c.more || len(a.pos) < n || len(a.pos)%n != 0) {
		return nil, false, usageError("%s", use)
	}
	return a, false, nil
}

func cliSettingsSectionNames() string {
	names := make([]string, len(config.Sections))
	for i, s := range config.Sections {
		names[i] = string(s)
	}
	return strings.Join(names, ", ")
}

// cliSettingsSectionTitles are the page's section names.
var cliSettingsSectionTitles = map[config.Section]string{
	config.SectionGeneral:      "General",
	config.SectionEdge:         "Edge & TLS",
	config.SectionAlerts:       "Alerts",
	config.SectionUpkeep:       "Server upkeep",
	config.SectionStartGate:    "Start gate",
	config.SectionBackups:      "Backups",
	config.SectionAuditRetain:  "Audit retention",
	config.SectionSecurityLogs: "Security logs",
}

// cliSettingsKey checks that key is a dashboard setting. A key only config.yaml sets is a refusal
// (exit 1); anything else that isn't a setting is a wrong invocation (exit 2).
func cliSettingsKey(key string) (config.MovableKey, error) {
	if k, ok := config.MovableByPath(key); ok {
		return k, nil
	}
	for _, f := range config.FileOnly {
		if key == f || strings.HasPrefix(key, f+".") || strings.HasPrefix(key, f+"[") {
			return config.MovableKey{}, fmt.Errorf("%s can only be set in config.yaml", key)
		}
	}
	var under []string
	for _, k := range config.Movable {
		if strings.HasPrefix(key, k.Path+".") || strings.HasPrefix(key, k.Path+"[") {
			return config.MovableKey{}, usageError("%s is part of the setting %s: give the whole value of %s", key, k.Path, k.Path)
		}
		if strings.HasPrefix(k.Path, key+".") {
			under = append(under, k.Path)
		}
	}
	if len(under) > 0 {
		if len(under) > 3 {
			under = append(under[:3], "…")
		}
		return config.MovableKey{}, usageError("%s is a group of settings: name one of them (%s; see: sudo mooring settings list)", key, strings.Join(under, ", "))
	}
	paths := make([]string, len(config.Movable))
	for i, k := range config.Movable {
		paths[i] = k.Path
	}
	hint := ""
	if s := yamldiag.Suggest(key, paths); s != "" {
		hint = " (did you mean " + s + "?)"
	}
	return config.MovableKey{}, usageError("%q is not a dashboard setting%s; see: sudo mooring settings list", key, hint)
}

// cliSettingsApply says when a change of a key made here takes effect: the service reads a version
// the CLI stores at its next reload (live keys) or start.
func cliSettingsApply(k config.MovableKey) string {
	switch k.Apply {
	case config.SettingLive:
		return "after a reload"
	case config.SettingRevokeLive:
		return "off: after a reload; on: at restart"
	}
	return "at restart"
}

func cliSettingsTier(k config.MovableKey) string {
	if k.Tier == config.TierSecurity {
		return "security"
	}
	return "owner"
}

// --- reading -------------------------------------------------------------------------------------

// cliSettingsView is one read of the settings: config.yaml, the newest stored version, the config
// they make together.
type cliSettingsView struct {
	path    string
	raw     []byte
	file    *config.Config // config.yaml alone (file phase, with the defaults)
	st      settingsState
	cfg     *config.Config // the effective config; nil when it is refused
	src     config.Sources
	refusal error // why the effective config is refused; nil when it is accepted
}

// cliSettingsRead reads the settings without writing anything (loadEffectiveReadOnly). err is only
// an error of config.yaml alone.
func cliSettingsRead(ctx context.Context, path string) (*cliSettingsView, error) {
	cfg, src, st, raw, err := loadEffectiveReadOnly(ctx, path)
	if raw == nil {
		return nil, err
	}
	file, ferr := config.ParseNamed(raw, path)
	if ferr != nil {
		return nil, ferr
	}
	v := &cliSettingsView{path: path, raw: raw, file: file, st: st, cfg: cfg, src: src, refusal: err}
	if src == nil {
		// The stored document itself is refused: show where config.yaml and the defaults put each key.
		_, v.src, _ = config.Effective(raw, nil, path)
	}
	return v, nil
}

// cliSettingsKeyMismatch reports whether encryption_key fails to open the database's key check
// (read-only; false when it can't be told). settingsState.checkKey calls it.
func cliSettingsKeyMismatch(ctx context.Context, file *config.Config) bool {
	c, err := openCipher(file)
	if err != nil {
		return false
	}
	err = cliSettingsReadOnly(ctx, filepath.Join(file.DataDir, "mooring.db"), func(db *store.DB) error {
		_, err := checkSentinel(c, db)
		return err
	})
	return errors.Is(err, errKeyMismatch)
}

// state is the line that says which stored settings this read applied.
func (v *cliSettingsView) state() string {
	st := v.st
	switch {
	case st.NoDB:
		return "dashboard settings: none (no database yet at " + filepath.Join(v.file.DataDir, "mooring.db") + "): config.yaml and the defaults apply"
	case st.NoTable && st.NotMigrated:
		return "dashboard settings: none (" + settingsNotMigratedText + "): config.yaml and the defaults apply"
	case st.NoTable:
		return "dashboard settings: none yet (the database is from before v0.37.0; the service adds the table at its next start)"
	case st.ReadErr != nil:
		return "dashboard settings: can't be read (" + st.ReadErr.Error() + "): showing config.yaml and the defaults"
	case st.KeyMismatch:
		return fmt.Sprintf("dashboard settings: version %d can't be checked: the configured encryption_key does not open this database's key check; showing config.yaml and the defaults", st.Version.ID)
	case st.Leaked:
		return fmt.Sprintf("dashboard settings: version %d is signed with encryption_key_previous, which is declared leaked, and is not applied: showing config.yaml and the defaults\n  %s", st.Version.ID, v.tamperedAdvice())
	case st.Tampered:
		return fmt.Sprintf("dashboard settings: version %d fails its integrity check and is not applied: showing config.yaml and the defaults\n  %s", st.Version.ID, v.tamperedAdvice())
	case st.Version == nil:
		return "dashboard settings: none stored"
	}
	return "dashboard settings: version " + cliSettingsVersionLine(st.Version)
}

func cliSettingsVersionLine(v *settingsstore.Version) string {
	return fmt.Sprintf("%d (%s, %s, %s)", v.ID, v.CreatedAt.Format("2006-01-02 15:04 UTC"), cliSettingsText(v.Actor, 64), cliSettingsText(v.Source, 16))
}

// value is the text of path's value in force: the effective config's, with the defaults the
// service applies (cliSettingsInForce).
func (v *cliSettingsView) value(path string) string {
	if v.cfg != nil {
		return cliSettingsInForceValue(v.cfg, path)
	}
	if v.src[path].Kind == config.SourceDashboard {
		if text, ok, err := config.DocumentGet(v.st.doc(), path); err == nil && ok {
			return cliSettingsFlow(text)
		}
		return "(can't be shown)"
	}
	return cliSettingsInForceValue(v.file, path)
}

// from says where path's value comes from.
func (v *cliSettingsView) from(path string) string {
	s := v.src[path]
	switch s.Kind {
	case config.SourceFile:
		f := "config.yaml"
		if s.Line > 0 {
			f += " line " + strconv.Itoa(s.Line)
		}
		if s.Overridden {
			f += " (overrides the dashboard value)"
		}
		return f
	case config.SourceDashboard:
		return "dashboard"
	}
	return "default"
}

// tamperedAdvice is what to do about a newest version that fails its check: restore a valid version
// or reset; when config.yaml alone is refused (and so a reset would be), restore or set the missing
// keys in config.yaml.
func (v *cliSettingsView) tamperedAdvice() string {
	if v.st.Leaked {
		advice := settingsLeakedAcceptWhen(v.st.Version.ID, v.st.Unfinished)
		if v.refusal != nil {
			advice = "set the missing keys in config.yaml" + cliSettingsKeysNote(v.missing()) + ", or " + advice
		}
		return advice
	}
	if v.refusal != nil {
		return tamperedRecoverFix(v.missing())
	}
	return strings.TrimPrefix(cliSettingsTamperedAdvice, settingsTamperedText+": ")
}

// missing is the keys the refusal finds missing (settingsMissingKeys).
func (v *cliSettingsView) missing() []string { return settingsMissingKeys(v.refusal, v.src) }

// cliSettingsKeysNote is " (a, b)" for keys, "" for none.
func cliSettingsKeysNote(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	return " (" + strings.Join(keys, ", ") + ")"
}

// overridden is what the refusal owes to stored values config.yaml overrides (overriddenRefusal):
// start is set when they are its only problems, and the service then starts (it logs an error).
func (v *cliSettingsView) overridden() overriddenAdvice {
	return overriddenRefusal(v.raw, v.st.doc(), v.path, v.refusal, v.src)
}

// finish ends a reader: it prints why the effective config is refused (exit 1) or why the stored
// settings couldn't be read (exit 1).
func (v *cliSettingsView) finish(w cliSettingsOut) error {
	if v.refusal != nil {
		refusal := strings.TrimRight(refusalText(v.refusal), "\n")
		if over := v.overridden(); over.start != nil {
			fmt.Fprintf(w.out, "\nthe config these settings make is refused: mooring starts with it (it logs an error), but will not reload with it\n%s\nTo fix it: %s\n", refusal, settingsUnsetFix(over.keys))
		} else {
			fmt.Fprintf(w.out, "\nthe config these settings make is refused: mooring will not start or reload with it\n%s\n", refusal)
			switch {
			case errors.Is(v.refusal, config.ErrDocument):
				fmt.Fprintf(w.out, "To fix it: %s\n", cliSettingsUnreadableFix)
			case len(over.keys) > 0:
				fmt.Fprintf(w.out, "%s%s\n", cliSettingsOverriddenFix, settingsUnsetFix(over.keys))
			}
		}
		return &exitError{code: 1, err: v.refusal, printed: true}
	}
	if v.st.ReadErr != nil {
		return &exitError{code: 1, err: v.st.ReadErr, printed: true}
	}
	return nil
}

func cliSettingsList(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	v, err := cliSettingsRead(ctx, a.config)
	if err != nil {
		return err
	}
	fmt.Fprintf(w.out, "config.yaml: %s\n%s\n", a.config, v.state())
	type row struct {
		section                         config.Section
		key, value, from, applies, tier string
	}
	head := row{"", "KEY", "VALUE", "FROM", "APPLIES", "TIER"}
	var rows []row
	widths := [4]int{len(head.key), len(head.value), len(head.from), len(head.applies)}
	for _, k := range config.Movable {
		if a.section != "" && string(k.Section) != a.section {
			continue
		}
		r := row{k.Section, k.Path, cliSettingsCut(v.value(k.Path), 60), v.from(k.Path), cliSettingsApply(k), cliSettingsTier(k)}
		rows = append(rows, r)
		for i, s := range []string{r.key, r.value, r.from, r.applies} {
			widths[i] = max(widths[i], len([]rune(s)))
		}
	}
	line := func(r row) string {
		pad := func(s string, n int) string { return s + strings.Repeat(" ", n-len([]rune(s))) }
		return pad(r.key, widths[0]) + "  " + pad(r.value, widths[1]) + "  " + pad(r.from, widths[2]) + "  " + pad(r.applies, widths[3]) + "  " + r.tier
	}
	for i, r := range rows {
		if i == 0 || r.section != rows[i-1].section {
			fmt.Fprintf(w.out, "\n%s\n%s\n", cliSettingsSectionTitles[r.section], line(head))
		}
		fmt.Fprintln(w.out, line(r))
	}
	return v.finish(w)
}

func cliSettingsGet(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	k, err := cliSettingsKey(a.pos[0])
	if err != nil {
		return err
	}
	v, err := cliSettingsRead(ctx, a.config)
	if err != nil {
		return err
	}
	fmt.Fprintf(w.out, "%s: %s\n", k.Path, v.value(k.Path))
	from := v.from(k.Path)
	switch from {
	case "dashboard":
		from = "the dashboard settings, version " + strconv.FormatInt(v.st.Version.ID, 10)
	case "default":
		from = "the default"
	}
	fmt.Fprintf(w.out, "  from: %s\n  applies: %s\n  tier: %s\n", from, cliSettingsApply(k), cliSettingsTier(k))
	if v.st.Tampered || v.st.ReadErr != nil || v.st.NoDB || v.st.NoTable {
		fmt.Fprintln(w.out, v.state())
	}
	return v.finish(w)
}

func cliSettingsExport(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	v, err := cliSettingsRead(ctx, a.config)
	if err != nil {
		return err
	}
	switch {
	case v.st.KeyMismatch:
		return errors.New(settingsKeyMismatchText + ": the stored settings can't be checked with it (see: sudo mooring verify-key)")
	case v.st.Leaked:
		return errors.New(settingsLeakedText(v.st.Version.ID) + ": " + v.tamperedAdvice())
	case v.st.Tampered:
		return errors.New(settingsTamperedText + ": " + v.tamperedAdvice())
	case v.st.ReadErr != nil:
		return fmt.Errorf("the dashboard settings can't be read: %w", v.st.ReadErr)
	case v.st.Version == nil || len(v.st.Version.Doc) == 0:
		fmt.Fprintln(w.err, "no dashboard settings are stored")
		return nil
	}
	if err := v.unreadable(); err != nil {
		return err
	}
	b, err := config.DocumentExport(v.st.Version.Doc, v.raw)
	if err != nil {
		return err
	}
	_, err = w.out.Write(b)
	return err
}

// unreadable is the refusal of a reader that needs the newest stored version's keys (export, adopt
// without --yes) when this release can't read that version (another release stored it; it verifies);
// nil otherwise.
func (v *cliSettingsView) unreadable() error {
	if v.st.Version == nil || v.st.Tampered || v.st.KeyMismatch {
		return nil
	}
	if _, err := config.ParseDocument(v.st.Version.Doc); err != nil {
		return fmt.Errorf(cliSettingsUnreadableRead, v.st.Version.ID, cliSettingsUnreadableFix)
	}
	return nil
}

// cliSettingsReadOnly runs fn on a read-only connection to dbPath that never creates, migrates or
// writes anything and leaves no file beside the database, the way settingsstore.ReadLatest reads:
// through the log when the database has one (a process has it open), else immutable, read again when
// a writer changed the file meanwhile. fn may run more than once.
func cliSettingsReadOnly(ctx context.Context, dbPath string, fn func(db *store.DB) error) error {
	for range 3 {
		before, err := os.Stat(dbPath)
		if err != nil {
			return err
		}
		if cliSettingsDBInUse(dbPath) {
			return cliSettingsReadOnlyOnce(ctx, dbPath, "mode=ro", fn)
		}
		// Intentional: immutable=1, not mode=ro alone: a read-only open of a WAL database with no -wal
		// file creates -wal and -shm and can't remove them (settingsstore.ReadLatest's reason).
		err = cliSettingsReadOnlyOnce(ctx, dbPath, "mode=ro&immutable=1", fn)
		if after, serr := os.Stat(dbPath); serr == nil && !cliSettingsDBInUse(dbPath) && os.SameFile(before, after) &&
			before.Size() == after.Size() && before.ModTime().Equal(after.ModTime()) {
			return err
		}
	}
	return errors.New("the database kept changing while it was read")
}

func cliSettingsDBInUse(dbPath string) bool {
	for _, side := range []string{"-wal", "-journal"} {
		if _, err := os.Lstat(dbPath + side); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

func cliSettingsReadOnlyOnce(ctx context.Context, dbPath, mode string, fn func(db *store.DB) error) error {
	sqldb, err := sql.Open("sqlite", "file:"+dbPath+"?"+mode+"&_pragma=busy_timeout(2000)&_pragma=query_only(ON)")
	if err != nil {
		return err
	}
	defer sqldb.Close()
	sqldb.SetMaxOpenConns(1)
	if err := sqldb.PingContext(ctx); err != nil {
		return err
	}
	return fn(&store.DB{DB: sqldb, Path: dbPath})
}

// cliSettingsStored is what history and verify read: stored versions, newest first.
type cliSettingsStored struct {
	vs []settingsstore.Version
	// leaked holds the ids of the versions that fail their check and verify under
	// encryption_key_previous, declared leaked (settingsSignedByLeaked).
	leaked map[int64]bool
	// mismatch: the configured key doesn't open the database's key check.
	mismatch bool
	// unfinished: the key-change record is an unfinished change; every settings writer, restore
	// included, is refused until it is complete (checkKeyForSecretWrite).
	unfinished bool
}

// cliSettingsReadVersions reads up to limit stored versions, newest first, read-only. settingsstore.
// ErrNoTable for a database from before the settings table, settingsstore.ErrNoSettings for one that was
// never migrated (store.Migrated).
func cliSettingsReadVersions(ctx context.Context, file *config.Config, limit int) (out cliSettingsStored, err error) {
	cur, prev, err := configKeys(file)
	if err != nil {
		return out, err
	}
	c, err := openCipher(file)
	if err != nil {
		return out, err
	}
	err = cliSettingsReadOnly(ctx, filepath.Join(file.DataDir, "mooring.db"), func(db *store.DB) error {
		out = cliSettingsStored{leaked: map[int64]bool{}}
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings_versions'`).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			switch migrated, err := store.Migrated(ctx, db.DB); {
			case err != nil:
				return err
			case !migrated:
				return settingsstore.ErrNoSettings
			}
			return settingsstore.ErrNoTable
		}
		if err != nil {
			return err
		}
		ks, err := readKeyState(db)
		if err != nil {
			return err
		}
		out.unfinished = ks.rec.moving()
		sigPrev := signaturePrevious(file, ks, prev)
		st, err := settingsstore.New(db, cur, sigPrev)
		if err != nil {
			return err
		}
		if out.vs, err = st.History(ctx, limit); err != nil {
			return err
		}
		for _, v := range out.vs {
			if v.Valid {
				continue
			}
			leaked, err := settingsSignedByLeaked(ctx, st, v.ID, prev, sigPrev)
			if err != nil {
				return err
			}
			out.leaked[v.ID] = leaked
		}
		_, serr := checkSentinel(c, db)
		out.mismatch = errors.Is(serr, errKeyMismatch)
		return nil
	})
	return out, err
}

// checkWord is a version's CHECK in settings history.
func (s cliSettingsStored) checkWord(v settingsstore.Version) string {
	switch {
	case v.Valid:
		return "ok"
	case s.leaked[v.ID]:
		return "LEAKED KEY"
	}
	return "FAILS"
}

// restoreUnverifiedNote is how versions that fail their check can still be taken, for history and verify:
// after a review, with restore --unverified --yes, which every writer's key check refuses while a key
// change is unfinished.
func (s cliSettingsStored) restoreUnverifiedNote() string {
	if s.unfinished {
		return "sudo mooring settings restore is refused until the key change is complete; after that, review one with sudo mooring settings show ID, then accept it with sudo mooring settings restore ID --unverified --yes"
	}
	return "review one with sudo mooring settings show ID, then accept it with sudo mooring settings restore ID --unverified --yes"
}

func cliSettingsHistory(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	file, _, err := loadFileAndRaw(a.config)
	if err != nil {
		return err
	}
	dbPath := filepath.Join(file.DataDir, "mooring.db")
	if _, err := os.Stat(dbPath); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(w.out, "there is no database yet (%s): no dashboard settings are stored\n", dbPath)
		return nil
	}
	// One more than shown: the oldest shown version's changes are against the one before it.
	stored, err := cliSettingsReadVersions(ctx, file, min(a.limit+1, settingsstore.KeepVersions))
	if errors.Is(err, settingsstore.ErrNoSettings) {
		fmt.Fprintln(w.out, "no dashboard settings are stored ("+settingsNotMigratedText+")")
		return nil
	}
	if errors.Is(err, settingsstore.ErrNoTable) {
		fmt.Fprintln(w.out, "no dashboard settings are stored (the database is from before v0.37.0)")
		return nil
	}
	if err != nil {
		return fmt.Errorf("the dashboard settings can't be read: %w", err)
	}
	vs := stored.vs
	if len(vs) == 0 {
		fmt.Fprintln(w.out, "no dashboard settings are stored")
		return nil
	}
	tw := tabwriter.NewWriter(w.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIME\tACTOR\tSOURCE\tCHECK\tCHANGED\tNOTE")
	shown := vs[:min(a.limit, len(vs))]
	leaked := false
	for i, v := range shown {
		var before []byte
		if i+1 < len(vs) {
			before = vs[i+1].Doc
		}
		changed := "(older versions are not kept)"
		if i+1 < len(vs) || len(vs) < settingsstore.KeepVersions {
			changed = cliSettingsChangedText(before, v.Doc)
		}
		leaked = leaked || stored.leaked[v.ID]
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", v.ID, v.CreatedAt.Format("2006-01-02 15:04 UTC"),
			cliSettingsText(v.Actor, 64), cliSettingsText(v.Source, 16), stored.checkWord(v), changed, cliSettingsText(v.Note, 120))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if stored.mismatch {
		fmt.Fprintln(w.out, "\nthe configured encryption_key does not open this database's key check: no version can be checked with it")
	}
	if leaked {
		fmt.Fprintf(w.out, "\nLEAKED KEY: signed with a key declared leaked (encryption_key_previous); the service does not use such a version: %s\n", stored.restoreUnverifiedNote())
	}
	return nil
}

// cliSettingsShow is `settings show ID`: one stored version whatever its check says, which key it
// verifies under, and its document as stored, for a review before `restore ID --unverified --yes`.
// Read-only, like history.
func cliSettingsShow(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	id, err := cliSettingsID("show", a.pos[0])
	if err != nil {
		return err
	}
	file, _, err := loadFileAndRaw(a.config)
	if err != nil {
		return err
	}
	dbPath := filepath.Join(file.DataDir, "mooring.db")
	if _, err := os.Stat(dbPath); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("there is no database yet (%s): no dashboard settings are stored", dbPath)
	}
	cur, prev, err := configKeys(file)
	if err != nil {
		return err
	}
	c, err := openCipher(file)
	if err != nil {
		return err
	}
	var (
		v                *settingsstore.Version
		who              settingsstore.Signer
		leaked, mismatch bool
	)
	err = cliSettingsReadOnly(ctx, dbPath, func(db *store.DB) error {
		var one int
		err := db.QueryRowContext(ctx, `SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings_versions'`).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return settingsstore.ErrNotFound // a database from before the settings table holds no version
		}
		if err != nil {
			return err
		}
		ks, err := readKeyState(db)
		if err != nil {
			return err
		}
		sigPrev := signaturePrevious(file, ks, prev)
		leaked = previousLeaked(file, ks, prev)
		st, err := settingsstore.New(db, cur, sigPrev)
		if err != nil {
			return err
		}
		if v, who, err = st.GetUnverified(ctx, id, prev); err != nil {
			return err
		}
		_, serr := checkSentinel(c, db)
		mismatch = errors.Is(serr, errKeyMismatch)
		return nil
	})
	if errors.Is(err, settingsstore.ErrNotFound) {
		return fmt.Errorf("there is no settings version %d (see: sudo mooring settings history)", id)
	}
	if err != nil {
		return err
	}
	signer := "neither key (not accepted)"
	switch {
	case who == settingsstore.SignedByCurrent:
		signer = "encryption_key"
	case who == settingsstore.SignedByOther && leaked:
		signer = "encryption_key_previous (declared leaked)"
	case who == settingsstore.SignedByOther:
		signer = "encryption_key_previous"
	}
	fmt.Fprintf(w.out, "version %d\n  time: %s\n  actor: %s\n  source: %s\n  note: %s\n  verifies under: %s\n", v.ID, v.CreatedAt.Format("2006-01-02 15:04 UTC"),
		cliSettingsText(v.Actor, 64), cliSettingsText(v.Source, 16), cliSettingsText(v.Note, 200), signer)
	switch {
	case mismatch:
		fmt.Fprintln(w.out, "  the configured encryption_key does not open this database's key check: the version can't be checked with it (see: sudo mooring verify-key)")
	case who == settingsstore.SignedByOther && leaked:
		fmt.Fprintf(w.out, "  not accepted: after a review, store it as the newest settings with: sudo mooring settings restore %d --unverified --yes\n", v.ID)
	case who == settingsstore.SignedByNeither:
		fmt.Fprintln(w.out, "  not accepted: it changed after it was signed, or a key this configuration does not have signed it")
	}
	fmt.Fprintln(w.out)
	if len(v.Doc) == 0 {
		fmt.Fprintln(w.out, "(an empty document: no dashboard setting is set)")
		return nil
	}
	doc, replaced := cliSettingsPrintable(v.Doc)
	fmt.Fprint(w.out, doc)
	if !strings.HasSuffix(doc, "\n") {
		fmt.Fprintln(w.out)
	}
	if replaced > 0 {
		fmt.Fprintf(w.out, "\nnote: %d character(s) that can't be shown are printed as ?\n", replaced)
	}
	if _, err := config.ParseDocument(v.Doc); err != nil {
		fmt.Fprintf(w.out, "\nnote: this version of Mooring can't read the document: %s\n", strings.Join(strings.Fields(err.Error()), " "))
	}
	return nil
}

// cliSettingsPrintable is doc with every character a terminal would not show as text (control
// characters but newline and tab, invalid UTF-8) as ?, and how many were replaced. A version that
// fails its check may hold anything.
func cliSettingsPrintable(doc []byte) (string, int) {
	var b strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(string(doc), "\uFFFD") {
		if r == '\n' || r == '\t' || (r != utf8.RuneError && unicode.IsPrint(r)) {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('?')
		n++
	}
	return b.String(), n
}

// cliSettingsChangedText is the paths a version changed against the one before it.
func cliSettingsChangedText(before, after []byte) string {
	changed, err := config.DocumentChanged(before, after)
	switch {
	case err != nil:
		return "(can't be read)"
	case len(changed) == 0:
		return "-"
	case len(changed) > 6:
		return strings.Join(changed[:6], ", ") + fmt.Sprintf(" and %d more", len(changed)-6)
	}
	return strings.Join(changed, ", ")
}

func cliSettingsVerify(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	v, err := cliSettingsRead(ctx, a.config)
	if err != nil {
		return err
	}
	failed := false
	fail := func(format string, args ...any) {
		failed = true
		fmt.Fprintf(w.out, format+"\n", args...)
	}
	switch {
	case v.st.NoDB:
		fmt.Fprintf(w.out, "there is no database yet (%s): no dashboard settings are stored\n", filepath.Join(v.file.DataDir, "mooring.db"))
	case v.st.NoTable && v.st.NotMigrated:
		fmt.Fprintln(w.out, "no dashboard settings are stored ("+settingsNotMigratedText+")")
	case v.st.NoTable:
		fmt.Fprintln(w.out, "no dashboard settings are stored (the database is from before v0.37.0)")
	case v.st.ReadErr != nil:
		fail("the dashboard settings can't be read: %v", v.st.ReadErr)
	default:
		stored, err := cliSettingsReadVersions(ctx, v.file, settingsstore.KeepVersions)
		if err != nil {
			return fmt.Errorf("read the stored versions: %w", err)
		}
		vs := stored.vs
		if len(vs) == 0 {
			fmt.Fprintln(w.out, "no dashboard settings are stored")
			break
		}
		bad, leaked := 0, 0
		for _, ver := range vs {
			check := "ok"
			switch {
			case ver.Valid:
			case stored.leaked[ver.ID]:
				check, leaked = "signed with a key declared leaked", leaked+1
			default:
				check, bad = "FAILS its integrity check", bad+1
			}
			fmt.Fprintf(w.out, "version %s  %s\n", cliSettingsVersionLine(&ver), check)
		}
		newest := vs[0]
		switch {
		case v.st.Version == nil || v.st.Version.ID != newest.ID:
			fail("the settings changed while they were checked: run this again")
		case stored.mismatch:
			fail("\nthe configured encryption_key does not open this database's key check: the versions can't be checked with it (see: sudo mooring verify-key)")
		case !newest.Valid && v.st.Leaked:
			fail("\nthe newest version (%d) is signed with encryption_key_previous, which is declared leaked: the service does not use the stored settings and runs on config.yaml and the defaults\n%s", newest.ID, v.tamperedAdvice())
		case !newest.Valid && v.refusal != nil:
			fail("\nthe newest version (%d) fails its integrity check: the service ignores the stored settings, and config.yaml with the defaults alone is refused\nrestore a version that is ok (sudo mooring settings restore ID), or set the missing keys in config.yaml%s", newest.ID, cliSettingsKeysNote(v.missing()))
		case !newest.Valid:
			fail("\nthe newest version (%d) fails its integrity check: the service ignores the stored settings and runs on config.yaml and the defaults\nrestore a version that is ok (sudo mooring settings restore ID) or store an empty one (sudo mooring settings reset)", newest.ID)
		default:
			fmt.Fprintf(w.out, "\nthe newest version (%d) is ok\n", newest.ID)
			// Intentional: restore --unverified takes either kind after a review (owner decision
			// 2026-12-25); a plain restore takes neither.
			if leaked > 0 {
				fmt.Fprintf(w.out, "%d older version(s) are signed with a key declared leaked (encryption_key_previous): a plain restore refuses them; %s\n", leaked, stored.restoreUnverifiedNote())
			}
			if bad > 0 {
				fmt.Fprintf(w.out, "%d older version(s) fail their integrity check: a plain restore refuses them; %s\n", bad, stored.restoreUnverifiedNote())
			}
		}
	}
	if v.refusal != nil {
		what := "the config these settings make with config.yaml is refused"
		if v.st.doc() == nil {
			what = "config.yaml with the defaults alone is refused"
		}
		refusal := strings.TrimRight(refusalText(v.refusal), "\n")
		if over := v.overridden(); over.start != nil {
			fail("\n%s: mooring starts with it (it logs an error), but will not reload with it\n%s", what, refusal)
			fmt.Fprintf(w.out, "To fix it: %s\n", settingsUnsetFix(over.keys))
		} else {
			fail("\n%s: mooring will not start or reload with it\n%s", what, refusal)
			switch {
			case errors.Is(v.refusal, config.ErrDocument):
				// set and unset are refused over a version this release can't read.
				fmt.Fprintf(w.out, "To fix it: %s\n", cliSettingsUnreadableFix)
			case v.st.doc() != nil:
				fmt.Fprintln(w.out, "change a dashboard value with sudo mooring settings set|unset KEY, or restore a version")
				if len(over.keys) > 0 {
					fmt.Fprintf(w.out, "%s%s\n", cliSettingsOverriddenFix, settingsUnsetFix(over.keys))
				}
			}
		}
	} else if v.st.doc() != nil {
		fmt.Fprintln(w.out, "the config these settings make with config.yaml is accepted")
	} else {
		fmt.Fprintln(w.out, "config.yaml with the defaults is accepted")
	}
	if v.cfg != nil {
		for _, warn := range v.cfg.LoadWarnings {
			fmt.Fprintf(w.out, "warning: %s\n", warn)
		}
	}
	if failed {
		return &exitError{code: 1, err: errors.New("the dashboard settings failed the check"), printed: true}
	}
	return nil
}

// --- values --------------------------------------------------------------------------------------

var (
	cliSettingsDurationType = reflect.TypeOf(config.Duration(0))
	cliSettingsDNS01Type    = reflect.TypeOf(config.EdgeDNS01{})
)

// cliSettingsField is the field of c at a dotted yaml path.
func cliSettingsField(c *config.Config, path string) (reflect.Value, bool) {
	v := reflect.ValueOf(c).Elem()
	for _, seg := range strings.Split(path, ".") {
		for v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return reflect.Value{}, false
		}
		found := false
		for i := 0; i < v.NumField(); i++ {
			if cliSettingsYAMLKey(v.Type().Field(i)) == seg {
				v, found = v.Field(i), true
				break
			}
		}
		if !found {
			return reflect.Value{}, false
		}
	}
	return v, true
}

func cliSettingsYAMLKey(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
	if !f.IsExported() || name == "-" {
		return ""
	}
	return name
}

// cliSettingsValue is the value at path in c as one line of YAML, as `set` takes it: a duration in
// its largest whole unit, a list or an object in flow style. A dns01 shows the name of its credential,
// never a token.
func cliSettingsValue(c *config.Config, path string) string {
	v, ok := cliSettingsField(c, path)
	if !ok {
		return "(not set)"
	}
	n := cliSettingsNode(v)
	if n == nil {
		return "(not set)"
	}
	return cliSettingsEncode(n)
}

// cliSettingsInForceValue is the value of path in force in c, as one line of YAML: through the
// accessor the service reads it with when there is one (cliSettingsInForce), else the field.
func cliSettingsInForceValue(c *config.Config, path string) string {
	if f, ok := cliSettingsInForce[path]; ok {
		if n := cliSettingsNode(reflect.ValueOf(f(c))); n != nil {
			return cliSettingsEncode(n)
		}
	}
	return cliSettingsValue(c, path)
}

// cliSettingsDur is d as the type a settings value has.
func cliSettingsDur(d time.Duration) any { return config.Duration(d) }

// cliSettingsInForce gives the value in force of the keys whose field leaves its default (or a bound)
// to the code that reads it: the accessors the service uses, as the Settings page shows them (and a
// few the service applies where it reads the key: the check intervals, the write-plane gate).
var cliSettingsInForce = map[string]func(c *config.Config) any{
	"server.version_check_enabled": func(c *config.Config) any { return c.Server.VersionCheckOn() },
	// The check intervals: serve's default when unset, and the runners' 1h floor.
	"server.version_check_interval": func(c *config.Config) any { return cliSettingsInterval(c.Server.VersionCheckInterval, 6*time.Hour) },
	"server.image_scan_enabled":     func(c *config.Config) any { return c.Server.ImageScanOn() },
	"server.image_scan_interval":    func(c *config.Config) any { return cliSettingsInterval(c.Server.ImageScanInterval, 24*time.Hour) },
	"server.host_scan_enabled":      func(c *config.Config) any { return c.Server.HostScanOn() },
	"server.image_update_check_enabled": func(c *config.Config) any {
		return c.Server.ImageUpdateCheckOn()
	},
	"server.image_update_interval": func(c *config.Config) any { return cliSettingsInterval(c.Server.ImageUpdateInterval, 24*time.Hour) },
	"server.disk_gc_enabled":       func(c *config.Config) any { return c.Server.DiskGCOn() },
	"server.disk_gc_threshold":     func(c *config.Config) any { return c.Server.DiskGCThresholdPct() },
	"server.route_error_log_enabled": func(c *config.Config) any {
		return c.Server.RouteErrorLogOn()
	},
	"server.service_log_enabled":     func(c *config.Config) any { return c.Server.ServiceLogOn() },
	"server.service_log_max_retain":  func(c *config.Config) any { return cliSettingsDur(c.Server.ServiceLogLimits().MaxRetain) },
	"server.service_log_max_lines":   func(c *config.Config) any { return c.Server.ServiceLogLimits().MaxLines },
	"server.service_log_max_disk_mb": func(c *config.Config) any { return c.Server.ServiceLogLimits().MaxDiskBytes >> 20 },
	"server.build_cache_keep_enabled": func(c *config.Config) any {
		return c.Server.BuildCacheGCOn()
	},
	"server.build_cache_keep": func(c *config.Config) any { return c.Server.BuildCacheKeepSize() },
	"server.build_concurrency": func(c *config.Config) any {
		if v := strings.TrimSpace(c.Server.BuildConcurrency); v != "" {
			return v
		}
		return "auto"
	},
	"docker.write_plane_min_mb": func(c *config.Config) any {
		if b := c.Docker.WritePlaneFloorBytes(); b > 0 {
			return b >> 20
		}
		return defaultWritePlaneGate >> 20
	},
	"server.start_gate.enabled":        func(c *config.Config) any { return c.Server.StartGateSettings().Enabled },
	"server.start_gate.deploy_wait":    func(c *config.Config) any { return cliSettingsDur(c.Server.StartGateSettings().DeployWait) },
	"server.start_gate.service_settle": func(c *config.Config) any { return cliSettingsDur(c.Server.StartGateSettings().ServiceSettle) },
	"server.start_gate.rollout_budget": func(c *config.Config) any { return cliSettingsDur(c.Server.StartGateSettings().RolloutBudget) },
	"server.start_gate.max_settle":     func(c *config.Config) any { return cliSettingsDur(c.Server.StartGateSettings().MaxSettle) },
	"server.start_gate.cpu_busy_pct":   func(c *config.Config) any { return int(c.Server.StartGateSettings().CPUBusyPct) },
	"server.start_gate.settle_grace":   func(c *config.Config) any { return cliSettingsDur(c.Server.StartGateSettings().SettleGrace) },
	"server.start_gate.cpu_settle_pct": func(c *config.Config) any { return int(c.Server.StartGateSettings().CPUSettlePct) },
	"server.start_gate.max_wait":       func(c *config.Config) any { return cliSettingsDur(c.Server.StartGateSettings().MaxWait) },
	"backups.schedule":                 func(c *config.Config) any { return cliSettingsDur(c.BackupSchedule()) },
	"backups.retention":                func(c *config.Config) any { return c.BackupRetention() },
	"backups.helper_image":             func(c *config.Config) any { return c.BackupHelperImage() },
	"security_logs.enabled":            func(c *config.Config) any { return c.SecurityLogs.On() },
	"security_logs.hot_retention":      func(c *config.Config) any { return cliSettingsDur(c.SecurityLogs.HotRetentionOrDefault()) },
	"security_logs.hot_max_disk_mb":    func(c *config.Config) any { return c.SecurityLogs.HotMaxDiskBytes() >> 20 },
	"security_logs.archive.retention": func(c *config.Config) any {
		return cliSettingsDur(c.SecurityLogs.Archive.RetentionOrDefault())
	},
	"security_logs.host_logs.enabled":          func(c *config.Config) any { return c.SecurityLogs.HostLogs.On() },
	"security_logs.feeds.geoip":                func(c *config.Config) any { return c.SecurityFeedGeoIP() },
	"security_logs.feeds.spamhaus":             func(c *config.Config) any { return c.SecurityFeedSpamhaus() },
	"security_logs.feeds.tor":                  func(c *config.Config) any { return c.SecurityFeedTor() },
	"security_logs.detection.enabled":          func(c *config.Config) any { return c.SecurityDetectionOn() },
	"security_logs.detection.patterns.enabled": func(c *config.Config) any { return c.SecurityPatternsOn() },
	"security_logs.detection.patterns.max_cpu_percent": func(c *config.Config) any {
		return c.SecurityLogs.Detection.Patterns.MaxCPUPercentOrDefault()
	},
	"security_logs.response.mode": func(c *config.Config) any { return c.SecurityResponseMode() },
	"security_logs.response.max_blocks_per_hour": func(c *config.Config) any {
		return c.SecurityLogs.Response.MaxBlocksPerHourOrDefault()
	},
	"security_logs.response.max_revokes_per_hour": func(c *config.Config) any {
		return c.SecurityLogs.Response.MaxRevokesPerHourOrDefault()
	},
	"security_logs.response.max_block_duration": func(c *config.Config) any {
		return cliSettingsDur(c.SecurityLogs.Response.MaxBlockDurationOrDefault())
	},
	"security_logs.blocking.max_entries": func(c *config.Config) any { return c.SecurityLogs.Blocking.MaxEntriesOrDefault() },
	"security_logs.blocking.manual_max_duration": func(c *config.Config) any {
		return cliSettingsDur(c.SecurityLogs.Blocking.ManualMaxDurationOrDefault())
	},
}

// cliSettingsInterval is a check interval as the service runs it: def when unset, at least an hour.
func cliSettingsInterval(d config.Duration, def time.Duration) any {
	iv := d.D()
	if iv <= 0 {
		iv = def
	}
	return config.Duration(max(iv, time.Hour))
}

func cliSettingsNode(v reflect.Value) *yaml.Node {
	scalar := func(tag, s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: s} }
	switch {
	case v.Type() == cliSettingsDurationType:
		return scalar("!!str", cliSettingsDuration(time.Duration(v.Int())))
	case v.Type() == cliSettingsDNS01Type:
		d := v.Interface().(config.EdgeDNS01)
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle}
		switch {
		case d.Credential != "":
			m.Content = append(m.Content, scalar("!!str", "credential"), scalar("!!str", d.Credential))
		case d.Provider != "" || d.APIToken != "":
			// Intentional: an inline token is never shown, only that config.yaml holds one.
			m.Content = append(m.Content, scalar("!!str", "provider"), scalar("!!str", d.Provider),
				scalar("!!str", "api_token"), scalar("!!str", "(in config.yaml, not shown)"))
		}
		return m
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return cliSettingsNode(v.Elem())
	case reflect.Bool:
		return scalar("!!bool", strconv.FormatBool(v.Bool()))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return scalar("!!int", strconv.FormatInt(v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return scalar("!!int", strconv.FormatUint(v.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		return scalar("!!float", strconv.FormatFloat(v.Float(), 'g', -1, 64))
	case reflect.String:
		return scalar("!!str", v.String())
	case reflect.Slice:
		n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
		for i := 0; i < v.Len(); i++ {
			if e := cliSettingsNode(v.Index(i)); e != nil {
				n.Content = append(n.Content, e)
			}
		}
		return n
	case reflect.Struct:
		n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle}
		for i := 0; i < v.NumField(); i++ {
			key := cliSettingsYAMLKey(v.Type().Field(i))
			if key == "" || v.Field(i).IsZero() {
				continue
			}
			if e := cliSettingsNode(v.Field(i)); e != nil {
				n.Content = append(n.Content, scalar("!!str", key), e)
			}
		}
		return n
	}
	return scalar("!!str", "(can't be shown)")
}

// cliSettingsDuration writes d as a settings document does: whole days as "30d", else the largest
// whole unit up to hours ("12h", "90m", "45s", "250ms").
func cliSettingsDuration(d time.Duration) string {
	const day = 24 * time.Hour
	switch {
	case d == 0:
		return "0s"
	case d < 0:
		return d.String()
	case d%day == 0 && d/day <= 36500:
		return strconv.FormatInt(int64(d/day), 10) + "d"
	}
	for _, u := range []struct {
		d    time.Duration
		name string
	}{{time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}, {time.Millisecond, "ms"}} {
		if d%u.d == 0 {
			return strconv.FormatInt(int64(d/u.d), 10) + u.name
		}
	}
	return d.String()
}

// cliSettingsEncode writes n as one line of YAML (lists and objects in flow style).
func cliSettingsEncode(n *yaml.Node) string {
	var flow func(*yaml.Node)
	flow = func(n *yaml.Node) {
		if n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode {
			n.Style = yaml.FlowStyle
		}
		for _, c := range n.Content {
			flow(c)
		}
	}
	flow(n)
	b, err := yaml.Marshal(n)
	if err != nil {
		return "(can't be shown)"
	}
	return strings.TrimSuffix(string(b), "\n")
}

// cliSettingsFlow is YAML text (DocumentGet's) as one line.
func cliSettingsFlow(text string) string {
	var n yaml.Node
	if err := yamldiag.Safe(func() error { return yaml.Unmarshal([]byte(text), &n) }); err != nil || len(n.Content) == 0 {
		return "(can't be shown)"
	}
	return cliSettingsEncode(n.Content[0])
}

// cliSettingsCut shortens s to n runes.
func cliSettingsCut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// cliSettingsText is text read from the database for a terminal: printable characters only, at most
// n runes (a row a database writer edited can hold anything).
func cliSettingsText(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return cliSettingsCut(b.String(), n)
}

// --- writing -------------------------------------------------------------------------------------

// cliSettingsSession is one writer's view: config.yaml as read, and the open store.
type cliSettingsSession struct {
	path  string
	raw   []byte
	file  *config.Config
	ix    *yamldiag.Index        // nil: config.yaml can't be examined, and every key counts as set in it
	has   func(path string) bool // config.FileSets of raw: which keys config.yaml sets (nil with ix)
	store *settingsstore.Store
	// prev is encryption_key_previous as configured (nil: not set), and sigPrev the key the store was
	// given besides encryption_key (signaturePrevious): nil while prev is declared leaked.
	prev, sigPrev []byte
	// fileRefused: config.yaml with the defaults alone is refused, for want of missing (the keys it
	// leaves to the dashboard settings; settingsMissingKeys); fileOther: for other problems too.
	fileRefused bool
	missing     []string
	fileOther   bool
}

// tamperedRefusal is the refusal of a writer while the newest version fails its check; leakedID (0:
// none) is that version when it verifies only under encryption_key_previous, declared leaked.
func (s *cliSettingsSession) tamperedRefusal(leakedID int64) error {
	if leakedID > 0 {
		how := settingsLeakedAccept(leakedID) + ", or restore a version that verifies (sudo mooring settings history, then sudo mooring settings restore ID)"
		if s.fileRefused {
			how += ", or set the missing keys in config.yaml" + cliSettingsKeysNote(s.missing)
		}
		return errors.New(settingsLeakedText(leakedID) + ": " + how)
	}
	if s.fileRefused {
		return errors.New(settingsTamperedText + ", and config.yaml alone is refused: " + tamperedRecoverFix(s.missing))
	}
	return errors.New(cliSettingsTamperedAdvice)
}

// fileSets reports whether config.yaml sets path, and on which line (0: unknown).
func (s *cliSettingsSession) fileSets(path string) (int, bool) {
	if s.ix == nil || s.has == nil {
		return 0, true
	}
	if !s.has(path) {
		return 0, false
	}
	pos, _ := s.ix.Pos(path)
	return pos.Line, true
}

// refuseFileKey is the refusal of a write to a key config.yaml sets (it wins, so the write would do
// nothing).
func (s *cliSettingsSession) refuseFileKey(key, also string) error {
	line, ok := s.fileSets(key)
	if !ok {
		return nil
	}
	if line > 0 {
		return fmt.Errorf("%s is set in config.yaml (line %d); change it there%s", key, line, also)
	}
	return fmt.Errorf("%s is set in config.yaml; change it there%s", key, also)
}

// cliSettingsChange is what a writer stores.
type cliSettingsChange struct {
	doc     []byte // the new document
	note    string // the version's note
	detail  string // what the command did, for the audit detail ("import", "restored from version 2")
	nothing string // what is printed when nothing changes
}

// cliSettingsWriter is one writing command.
type cliSettingsWriter struct {
	verb, source, action string
	// allowTampered: the command may store a version while the newest fails its check, or while the
	// version it compares with can't be read by this release (reset, and restore of a valid version:
	// the ways out of either).
	allowTampered bool
	// pre runs before the database is opened: refusals that need only config.yaml.
	pre func(s *cliSettingsSession) error
	// build makes the new document from cur, the document in force (nil: none, or the newest fails
	// its check).
	build func(ctx context.Context, s *cliSettingsSession, cur []byte) (*cliSettingsChange, error)
	// after prints what the command adds (adopt's lines to delete); stored: a version was stored.
	after func(w io.Writer, s *cliSettingsSession, stored bool)
	// afterSaysOverridden: after names the keys config.yaml still sets, so the report doesn't.
	afterSaysOverridden bool
	// guardProxies: refuse a change of edge.trusted_proxies while config.yaml sets
	// edge.client_ip_header and not edge.trusted_proxies, as the dashboard does (set, import, restore;
	// adopt changes only keys config.yaml sets, so it never meets the case).
	guardProxies bool
}

// cliSettingsTamperedBase is what a change is compared with while the newest version fails its check
// (owner decision): the newest version that verifies (id), or an empty document when none does (id
// 0). A baseline only: what the service runs on meanwhile is not known here.
func cliSettingsTamperedBase(ctx context.Context, st *settingsstore.Store) (doc []byte, id int64, err error) {
	v, err := st.LatestValid(ctx)
	switch {
	case errors.Is(err, settingsstore.ErrNotFound):
		return []byte{}, 0, nil
	case err != nil:
		return nil, 0, err
	}
	return v.Doc, v.ID, nil
}

// cliSettingsWrite runs a writer: config.yaml (file phase), the database opened as `secret import`
// opens it and the same key check (a version is signed under encryption_key, which must not happen
// in the middle of a key change), the new document checked by config.EffectiveAfterRemoval, Append
// against the version read (a save meanwhile: read again and try once more), then the audit row, the
// alert for a security-tier key, and what applies when.
func cliSettingsWrite(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut, wr cliSettingsWriter) error {
	file, raw, err := loadFileAndRaw(a.config)
	if err != nil {
		return err
	}
	s := &cliSettingsSession{path: a.config, raw: raw, file: file}
	if ix, ierr := yamldiag.NewIndex(raw); ierr == nil {
		s.ix, s.has = ix, config.FileSets(raw)
	}
	if _, src, ferr := config.Effective(raw, nil, a.config); ferr != nil {
		s.fileRefused, s.missing = true, settingsMissingKeys(ferr, src)
		s.fileOther = refusedForMore(ferr, s.missing)
	}
	if wr.pre != nil {
		if err := wr.pre(s); err != nil {
			return err
		}
	}
	dbPath := filepath.Join(file.DataDir, "mooring.db")
	if _, err := os.Stat(dbPath); errors.Is(err, fs.ErrNotExist) {
		// Intentional: never created here. A database root creates is root's, and the service (its
		// own user) could not open it.
		switch {
		case len(s.missing) > 0:
			// The first start would be refused: config.yaml is the only place for these keys yet.
			them, more := "them", ""
			if len(s.missing) == 1 {
				them = "it"
			}
			if s.fileOther {
				more = noDBOtherProblems
			}
			return fmt.Errorf("there is no database yet (%s), and the first start needs %s: set %s in config.yaml (sudo mooring config edit)%s", dbPath, andList(s.missing), them, more)
		case s.fileRefused:
			// Refused through a rule that pairs two keys (edge.catch_all needs edge.dns01, say): no key
			// is missing to name, and a start would be refused too.
			return fmt.Errorf("there is no database yet (%s), and config.yaml alone is refused, so the first start would be too: edit it with sudo mooring config edit (%s says why)", dbPath, checkCommand)
		}
		return fmt.Errorf("there is no database yet (%s): start the service once (sudo systemctl start mooring), then run this again", dbPath)
	} else if err != nil {
		return err
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := checkKeyForSecretWrite(file, db); err != nil {
		return err
	}
	cur, prev, err := configKeys(file)
	if err != nil {
		return err
	}
	ks, err := readKeyState(db)
	if err != nil {
		return err
	}
	sigPrev := signaturePrevious(file, ks, prev)
	s.prev, s.sigPrev = prev, sigPrev
	if s.store, err = settingsstore.New(db, cur, sigPrev); err != nil {
		return err
	}
	for attempt := 1; ; attempt++ {
		latest, lerr := s.store.Latest(ctx)
		tampered := errors.Is(lerr, settingsstore.ErrTampered)
		if lerr != nil && !tampered {
			return lerr
		}
		if tampered && !wr.allowTampered {
			var leakedID int64
			if leaked, err := settingsSignedByLeaked(ctx, s.store, latest.ID, prev, sigPrev); err != nil {
				return err
			} else if leaked {
				leakedID = latest.ID
			}
			return s.tamperedRefusal(leakedID)
		}
		var curDoc []byte
		var expect int64
		if latest != nil {
			expect = latest.ID
			if !tampered {
				curDoc = latest.Doc
			}
		}
		// A newest version another release stored, which this one can't read: a change made to it
		// can't be built or compared, so only restore and reset (allowTampered) go on.
		if latest != nil && !tampered && !wr.allowTampered {
			if _, perr := config.ParseDocument(curDoc); perr != nil {
				return fmt.Errorf(cliSettingsUnreadableRefusal, latest.ID, cliSettingsUnreadableFix)
			}
		}
		// base is what the change is compared with: the document in force or, while the newest version
		// fails its check, the newest version that verifies (an empty document when none does).
		base, baseID := curDoc, int64(0)
		if tampered {
			var berr error
			if base, baseID, berr = cliSettingsTamperedBase(ctx, s.store); berr != nil {
				return berr
			}
		}
		// unread: the id of the version to compare with when this release can't read it (a newer release
		// stored it). Intentional (owner decision): restore and reset then compare with no settings and
		// say so, so they can still replace it. The other writers were refused above.
		var unread int64
		if _, perr := config.ParseDocument(base); perr != nil && wr.allowTampered {
			unread = baseID
			if !tampered && latest != nil {
				unread = latest.ID
			}
			base, baseID = []byte{}, 0
		}
		ch, err := wr.build(ctx, s, curDoc)
		if err != nil {
			return err
		}
		changed, err := config.DocumentChanged(base, ch.doc)
		if err != nil {
			return err
		}
		// A tampered newest version, or one this release can't read, is replaced even when nothing
		// changed against base.
		if len(changed) == 0 && !tampered && unread == 0 {
			fmt.Fprintln(w.out, ch.nothing)
			if wr.after != nil {
				wr.after(w.out, s, false)
			}
			return nil
		}
		// Intentional (owner decision): skipped over a version this release can't read. Compared with
		// no settings every trusted_proxies counts as changed, so a restore would always be refused; the
		// result is still checked with config.yaml below.
		if wr.guardProxies && unread == 0 && slices.Contains(changed, "edge.trusted_proxies") {
			_, header := s.fileSets("edge.client_ip_header")
			// A document value config.yaml overrides changes nothing, so there is nothing to refuse.
			if _, proxies := s.fileSets("edge.trusted_proxies"); header && !proxies {
				return errors.New("config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here (set edge.trusted_proxies in config.yaml too); nothing was saved")
			}
		}
		// Intentional (owner decision): a change that only removes dashboard values is judged against
		// the document in force, so one value config.yaml overrides that breaks a rule can be removed
		// while another is stored. While the newest version fails its check none is in force (curDoc
		// is nil), and one this release can't read never parses: restore and reset are then judged as
		// any other change (config.Effective).
		eff, src, err := config.EffectiveAfterRemoval(raw, curDoc, ch.doc, a.config)
		if err != nil {
			fmt.Fprintln(w.err, strings.TrimRight(refusalText(err), "\n"))
			if over := overriddenRefusal(raw, ch.doc, a.config, err, src); over.start != nil {
				fmt.Fprintf(w.err, "\nnothing was saved: mooring would start with these settings (it logs an error), but would not reload with them\n")
				if keys := cliSettingsStoredKeys(curDoc, ch.doc, over.keys); len(keys) > 0 {
					fmt.Fprintf(w.err, "To fix it: %s\n", settingsUnsetFix(keys))
				}
			} else {
				fmt.Fprintf(w.err, "\nnothing was saved: mooring would not start or reload with these settings\n")
				if keys := cliSettingsStoredKeys(curDoc, ch.doc, over.keys); len(keys) > 0 {
					fmt.Fprintf(w.err, "%s%s\n", cliSettingsOverriddenFix, settingsUnsetFix(keys))
				}
			}
			if tampered && s.fileRefused {
				fmt.Fprintf(w.err, "%s, and config.yaml alone is refused: %s\n", settingsTamperedText, tamperedRecoverFix(s.missing))
			}
			return &exitError{code: 1, err: err, printed: true}
		}
		if cliSettingsBeforeAppend != nil {
			cliSettingsBeforeAppend()
		}
		what := ch.detail
		if unread > 0 {
			if what != "" {
				what += "; "
			}
			what += fmt.Sprintf("against no settings: version %d can't be read", unread)
		}
		v, err := s.store.Append(ctx, ch.doc, cliSettingsActor, wr.source, ch.note, expect)
		if errors.Is(err, settingsstore.ErrConflict) {
			if attempt < 2 {
				continue
			}
			return errors.New("the dashboard settings changed while this ran, twice: nothing was saved; run it again")
		}
		if err != nil {
			cliAudit(db, audit.Event{Action: wr.action, Target: "settings", Outcome: audit.Error, Detail: cliSettingsDetail(0, what, changed)})
			return err
		}
		cliAudit(db, audit.Event{Action: wr.action, Target: "settings", Outcome: audit.OK, Detail: cliSettingsDetail(v.ID, what, changed)})
		cliSettingsAlert(ctx, db, file, v, wr.verb, changed, expect, unread, w)
		// Only the warnings this change brings: config.yaml's own are not news here. The baseline's are
		// those of the config a start makes of it; when even a start refuses it, config.yaml's own.
		before := s.file.LoadWarnings
		if prevEff, _, _, perr := config.EffectiveAtStart(raw, base, a.config); perr == nil {
			before = prevEff.LoadWarnings
		}
		var warnings []string
		for _, warn := range eff.LoadWarnings {
			if !slices.Contains(before, warn) {
				warnings = append(warnings, warn)
			}
		}
		var against, note string
		if tampered {
			if baseID > 0 {
				against = fmt.Sprintf(" against version %d, the newest version that verifies", baseID)
			}
			if _, lerr := s.store.Latest(ctx); lerr == nil {
				note = cliSettingsVerifiedNote
			}
		}
		if unread > 0 {
			fmt.Fprintf(w.out, "version %d can't be read by this version of Mooring, so changes are listed against no settings\n", unread)
		}
		cliSettingsReport(w.out, s, v, changed, against, note, !wr.afterSaysOverridden, warnings)
		// A removal is stored while another value config.yaml overrides still breaks a rule (removals
		// are always allowed): name what is left to remove.
		if _, _, over, aerr := config.EffectiveAtStart(raw, ch.doc, a.config); aerr == nil && len(over) > 0 {
			fmt.Fprintf(w.out, "%s\nTo fix it: %s\n", cliSettingsStillRefused, settingsUnsetFix(overriddenKeys(over)))
		}
		if wr.after != nil {
			wr.after(w.out, s, true)
		}
		return nil
	}
}

// cliSettingsStoredKeys is the keys of keys that doc holds with the value stored holds: removing
// such a value from the stored settings is a fix, while one the command brings (a restored version's)
// is not stored to remove.
func cliSettingsStoredKeys(stored, doc []byte, keys []string) []string {
	var out []string
	for _, k := range keys {
		was, inStored, err := config.DocumentGet(stored, k)
		if err != nil || !inStored {
			continue
		}
		if now, inDoc, err := config.DocumentGet(doc, k); err == nil && inDoc && now == was {
			out = append(out, k)
		}
	}
	return out
}

// cliSettingsDetail is an audit row's detail, in the dashboard's form: "version N: paths", with what
// the command did in brackets after the version ("version 4 (restored from version 2): …"). id 0:
// nothing was saved. Never a value.
func cliSettingsDetail(id int64, what string, changed []string) string {
	head := "version " + strconv.FormatInt(id, 10)
	if id == 0 {
		head = "not saved"
	}
	if what != "" {
		head += " (" + what + ")"
	}
	paths := strings.Join(changed, ", ")
	if len(changed) == 0 {
		paths = "none"
	}
	return head + ": " + paths
}

// cliSettingsVerifiedNote is printed after a restore or reset that replaced a newest version that
// failed its check.
// Intentional: the CLI leaves the settings_tampered alert open (owner decision). The service runs as
// it started until a reload or a restart reads settings that verify, and that closes the alert.
const cliSettingsVerifiedNote = "The newest stored settings verify again. A running Mooring applies them at a reload (" + reloadCommand + ": the keys a reload applies) or a restart (" + restartCommand + ": all of them); the " + settingsstore.AlertTampered + " alert closes then."

// cliSettingsAlert queues the settings_changed alert when a security-tier key changed, or may have:
// replaced is the version v replaces; unread (0: none) the version changed was not compared with, as
// this release can't read it. While the newest version fails its check the two differ: that one is
// replaced, the newest that verifies is the one compared with.
func cliSettingsAlert(ctx context.Context, db *store.DB, file *config.Config, v *settingsstore.Version, verb string, changed []string, replaced, unread int64, w cliSettingsOut) {
	var sec []string
	for _, p := range changed {
		if k, ok := config.MovableByPath(p); ok && k.Tier == config.TierSecurity {
			sec = append(sec, p)
		}
	}
	var summary string
	switch {
	case len(sec) > 0:
		list := sec
		if len(list) > 10 {
			list = append(slices.Clone(list[:10]), fmt.Sprintf("and %d more", len(sec)-10))
		}
		ver := "version " + strconv.FormatInt(v.ID, 10)
		if unread > 0 {
			ver += fmt.Sprintf(", against no settings: version %d can't be read", unread)
		}
		summary = fmt.Sprintf("security settings changed by %s with `mooring settings %s` (%s): %s", cliActor(), verb, ver, strings.Join(list, ", "))
	case unread > 0:
		// Intentional (owner decision): alert anyway. Against no settings, a security key the version
		// replaced set and this one doesn't is not in changed.
		summary = fmt.Sprintf("security settings may have changed by %s with `mooring settings %s` (version %d replaces version %d, which can't be read)", cliActor(), verb, v.ID, unread)
		if replaced != unread {
			summary = fmt.Sprintf("security settings may have changed by %s with `mooring settings %s` (version %d replaces version %d; compared with no settings: version %d can't be read)", cliActor(), verb, v.ID, replaced, unread)
		}
	default:
		return
	}
	c, err := openCipher(file)
	if err == nil {
		err = alertstore.New(db, c).EnqueueInfra(ctx, alert.Outbox{
			Target: "settings", Kind: settingsstore.AlertChanged, Level: alert.LevelWarning, Transition: "firing",
			Summary: summary, DedupeKey: fmt.Sprintf("%s:%d", settingsstore.AlertChanged, v.ID),
		})
	}
	if err != nil {
		fmt.Fprintf(w.err, "warning: could not queue the %s alert: %v\n", settingsstore.AlertChanged, err)
	}
}

// cliSettingsReport prints what a stored version changed and when it applies. note ("": none) follows
// the first line; against (" against version N, …", or "") says what changed is compared with.
func cliSettingsReport(out io.Writer, s *cliSettingsSession, v *settingsstore.Version, changed []string, against, note string, sayOverridden bool, warnings []string) {
	fmt.Fprintf(out, "saved as dashboard settings version %d\n", v.ID)
	if note != "" {
		fmt.Fprintln(out, note)
	}
	if len(changed) == 0 {
		fmt.Fprintf(out, "no setting changed%s\n", against)
	} else {
		fmt.Fprintf(out, "changed%s: %s\n", against, strings.Join(changed, ", "))
	}
	var live, restart, overridden []string
	for _, p := range changed {
		if line, ok := s.fileSets(p); ok {
			if line > 0 {
				p += fmt.Sprintf(" (line %d)", line)
			}
			overridden = append(overridden, p)
			continue
		}
		k, _ := config.MovableByPath(p)
		switch k.Apply {
		case config.SettingLive:
			live = append(live, p)
		case config.SettingRevokeLive:
			restart = append(restart, p+" (turned off: a reload applies it)")
		default:
			restart = append(restart, p)
		}
	}
	if len(overridden) > 0 && sayOverridden {
		fmt.Fprintf(out, "config.yaml also sets %s: its value stays in force until it is deleted there\n", strings.Join(overridden, ", "))
	}
	if len(live) > 0 {
		fmt.Fprintf(out, "applies after a reload: %s\n  run: %s\n", strings.Join(live, ", "), reloadCommand)
	}
	if len(restart) > 0 {
		fmt.Fprintf(out, "applies at the next restart: %s\n  run: %s\n", strings.Join(restart, ", "), restartCommand)
		if len(live) > 0 {
			fmt.Fprintln(out, "  a restart applies both")
		}
	}
	for _, warn := range warnings {
		fmt.Fprintf(out, "warning: %s\n", warn)
	}
}

// cliSettingsValueArg is VALUE as given, or the contents of FILE for @FILE.
func cliSettingsValueArg(value string) (string, error) {
	name, ok := strings.CutPrefix(value, "@")
	if !ok {
		return value, nil
	}
	f, err := os.Open(name) // #nosec G304 -- the file the operator named on the command line (@FILE)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, config.MaxDocumentBytes+1))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	if len(b) > config.MaxDocumentBytes {
		return "", fmt.Errorf("%s is larger than %d KiB", name, config.MaxDocumentBytes>>10)
	}
	return string(b), nil
}

// cliSettingsSet is `settings set KEY VALUE [KEY VALUE…]`: every pair goes into one version, so keys
// the service needs together (edge.acme_email and edge.acme_ca) can be set although either alone is
// refused.
func cliSettingsSet(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	type pair struct{ key, value string }
	var pairs []pair
	for i := 0; i+1 < len(a.pos); i += 2 {
		k, err := cliSettingsKey(a.pos[i])
		if err != nil {
			return err
		}
		for _, p := range pairs {
			if p.key == k.Path {
				return usageError("settings set: %s is given twice", k.Path)
			}
		}
		value, err := cliSettingsValueArg(a.pos[i+1])
		if err != nil {
			return err
		}
		pairs = append(pairs, pair{k.Path, value})
	}
	nothing := pairs[0].key + " already has this value; nothing changed"
	if len(pairs) > 1 {
		nothing = "these settings already have these values; nothing changed"
	}
	return cliSettingsWrite(ctx, a, w, cliSettingsWriter{
		verb: "set", source: settingsstore.SourceCLI, action: settingsstore.AuditSave, guardProxies: true,
		pre: func(s *cliSettingsSession) error {
			for _, p := range pairs {
				if err := s.refuseFileKey(p.key, ""); err != nil {
					return err
				}
			}
			return nil
		},
		build: func(_ context.Context, _ *cliSettingsSession, cur []byte) (*cliSettingsChange, error) {
			doc := cur
			for _, p := range pairs {
				var err error
				if doc, err = config.DocumentSet(doc, p.key, p.value); err != nil {
					return nil, err
				}
			}
			return &cliSettingsChange{doc: doc, nothing: nothing}, nil
		},
	})
}

func cliSettingsUnset(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	k, err := cliSettingsKey(a.pos[0])
	if err != nil {
		return err
	}
	// Intentional: unset is not refused for a key config.yaml sets. The dashboard value of such a key
	// is overridden and unused; removing it is the clean-up the dashboard offers too.
	return cliSettingsWrite(ctx, a, w, cliSettingsWriter{
		verb: "unset", source: settingsstore.SourceCLI, action: settingsstore.AuditSave,
		build: func(_ context.Context, s *cliSettingsSession, cur []byte) (*cliSettingsChange, error) {
			doc, err := config.DocumentUnset(cur, k.Path)
			if err != nil {
				return nil, err
			}
			nothing := k.Path + " is not set in the dashboard settings; nothing changed"
			if line, ok := s.fileSets(k.Path); ok && line > 0 {
				nothing += fmt.Sprintf(" (config.yaml sets it, line %d)", line)
			}
			return &cliSettingsChange{doc: doc, nothing: nothing}, nil
		},
	})
}

func cliSettingsImport(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	name := a.pos[0]
	f, err := os.Open(name) // #nosec G304 -- the file the operator named on the command line
	if err != nil {
		return err
	}
	in, err := io.ReadAll(io.LimitReader(f, config.MaxDocumentBytes+1))
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	paths, err := config.ParseDocument(in)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	// The stored document is the canonical form of the file's: its comments and layout are dropped.
	doc := []byte{}
	for _, p := range paths {
		text, _, gerr := config.DocumentGet(in, p)
		if gerr == nil {
			doc, gerr = config.DocumentSet(doc, p, text)
		}
		if gerr != nil {
			return fmt.Errorf("%s: %w", name, gerr)
		}
	}
	return cliSettingsWrite(ctx, a, w, cliSettingsWriter{
		verb: "import", source: settingsstore.SourceCLI, action: settingsstore.AuditSave, guardProxies: true,
		pre: func(s *cliSettingsSession) error {
			for _, p := range paths {
				if err := s.refuseFileKey(p, ", or take it out of "+name); err != nil {
					return err
				}
			}
			return nil
		},
		build: func(context.Context, *cliSettingsSession, []byte) (*cliSettingsChange, error) {
			return &cliSettingsChange{doc: doc, detail: "import", nothing: "the dashboard settings already hold exactly these values; nothing changed"}, nil
		},
	})
}

// cliSettingsID is the version number of a command's ID argument.
func cliSettingsID(verb, arg string) (int64, error) {
	id, err := strconv.ParseInt(arg, 10, 64)
	if err != nil || id < 1 {
		return 0, usageError("settings %s: ID is a version number (see: sudo mooring settings history)", verb)
	}
	return id, nil
}

// cliSettingsRestore is `settings restore ID [--unverified --yes]`. --unverified (owner decision
// 2026-12-25) also takes a version that fails its integrity check, signed with an encryption_key_previous
// declared leaked or with neither key, once the operator has reviewed it (`settings show ID`): it is
// stored as a new version signed with encryption_key, after the checks every restore gets.
func cliSettingsRestore(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	id, err := cliSettingsID("restore", a.pos[0])
	if err != nil {
		return err
	}
	if a.yes && !a.unverified {
		return usageError("settings restore: --yes confirms --unverified; a version that verifies is restored without either")
	}
	if a.unverified && !a.yes {
		return fmt.Errorf("settings restore --unverified stores version %d as the newest settings, signed with encryption_key, whatever its integrity check says. "+
			"Review it first: sudo mooring settings show %d; then run: sudo mooring settings restore %d --unverified --yes", id, id, id)
	}
	accepted := false // a version that fails its check was taken (--unverified)
	return cliSettingsWrite(ctx, a, w, cliSettingsWriter{
		verb: "restore", source: settingsstore.SourceRestore, action: settingsstore.AuditRestore, allowTampered: true, guardProxies: true,
		build: func(ctx context.Context, s *cliSettingsSession, _ []byte) (*cliSettingsChange, error) {
			v, who, err := s.store.GetUnverified(ctx, id, s.prev)
			if errors.Is(err, settingsstore.ErrNotFound) {
				return nil, fmt.Errorf("there is no settings version %d (see: sudo mooring settings history)", id)
			}
			if err != nil {
				return nil, err
			}
			// Intentional: GetUnverified never refuses a version that fails its check; restoring one
			// would sign what a database writer, or whoever holds a leaked key, put there. Only
			// --unverified --yes, after a review, does.
			switch {
			case v.Valid:
			case a.unverified:
				accepted = true
			case who == settingsstore.SignedByOther:
				return nil, fmt.Errorf("version %d is signed with encryption_key_previous, which is declared leaked, so it is not restored: review it with sudo mooring settings show %d, then accept it with sudo mooring settings restore %d --unverified --yes", id, id, id)
			default:
				other := " or run sudo mooring settings reset"
				if s.fileRefused {
					other = ", or set the missing keys in config.yaml" + cliSettingsKeysNote(s.missing)
				}
				return nil, fmt.Errorf("version %d fails its integrity check and can't be restored: pick a version that is ok (sudo mooring settings history)%s", id, other)
			}
			if _, err := config.ParseDocument(v.Doc); err != nil {
				return nil, fmt.Errorf("version %d can't be restored: %w", id, err)
			}
			note := fmt.Sprintf("restored from version %d", id)
			if accepted {
				note += " without verification"
			}
			return &cliSettingsChange{doc: v.Doc, note: note, detail: note,
				nothing: fmt.Sprintf("version %d holds the settings already in force; nothing changed", id)}, nil
		},
		after: func(out io.Writer, _ *cliSettingsSession, stored bool) {
			if stored && accepted {
				fmt.Fprintf(out, "version %d was taken without verification: the new version is signed with encryption_key\n", id)
			}
		},
	})
}

func cliSettingsReset(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	return cliSettingsWrite(ctx, a, w, cliSettingsWriter{
		verb: "reset", source: settingsstore.SourceReset, action: settingsstore.AuditReset, allowTampered: true,
		build: func(context.Context, *cliSettingsSession, []byte) (*cliSettingsChange, error) {
			return &cliSettingsChange{doc: []byte{}, detail: "reset", nothing: "no dashboard settings are stored; nothing changed"}, nil
		},
	})
}

// --- adopt ---------------------------------------------------------------------------------------

// cliSettingsAdoptPlan is what adopt copies: every Movable key config.yaml sets (config.
// DocumentFromFile), the keys it can't take, and the config.yaml lines to delete afterwards.
type cliSettingsAdoptPlan struct {
	fileDoc  []byte   // the file's Movable keys as a document
	paths    []string // the keys adopted, in Movable order
	skipped  []string // keys config.yaml sets that a document can't hold
	ranges   []cliSettingsRange
	unplaced []string // adopted keys whose lines weren't found (written through an alias or a merge key)
	// byHand: adopted keys whose lines also hold keys adopt leaves (a flow-style mapping such as
	// `edge: {mode: external, acme_email: …}`): deleting the lines would delete those too.
	byHand []cliSettingsRange
}

// cliSettingsRange is lines from..to of config.yaml (1-based, inclusive) and what they hold.
type cliSettingsRange struct {
	from, to int
	what     string
}

func cliSettingsNewAdoptPlan(raw []byte) (*cliSettingsAdoptPlan, error) {
	doc, paths, skipped, err := config.DocumentFromFile(raw)
	if err != nil {
		return nil, err
	}
	p := &cliSettingsAdoptPlan{fileDoc: doc, paths: paths, skipped: skipped}
	p.ranges, p.byHand, p.unplaced = cliSettingsAdoptLines(raw, paths)
	return p, nil
}

// merge is cur with every adopted key set to config.yaml's value; cur's other keys stay.
func (p *cliSettingsAdoptPlan) merge(cur []byte) ([]byte, error) {
	doc := cur
	for _, path := range p.paths {
		text, _, err := config.DocumentGet(p.fileDoc, path)
		if err == nil {
			doc, err = config.DocumentSet(doc, path, text)
		}
		if err != nil {
			return nil, err
		}
	}
	return doc, nil
}

// cliSettingsAdoptLines finds the lines of config.yaml that hold paths. A section whose every key is
// adopted is deleted whole (its own line too), so no empty section is left behind. Lines that also
// hold a key adopt leaves in config.yaml are not to be deleted: their keys are returned in byHand.
func cliSettingsAdoptLines(raw []byte, paths []string) (ranges, byHand []cliSettingsRange, unplaced []string) {
	var top yaml.Node
	if err := yamldiag.Safe(func() error { return yaml.Unmarshal(raw, &top) }); err != nil ||
		len(top.Content) == 0 || top.Content[0].Kind != yaml.MappingNode {
		return nil, nil, paths
	}
	root := top.Content[0]
	lines := strings.Split(string(raw), "\n")
	var starts []int // the first line of every key and list entry
	var collect func(n *yaml.Node)
	collect = func(n *yaml.Node) {
		switch n.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				starts = append(starts, n.Content[i].Line)
				collect(n.Content[i+1])
			}
		case yaml.SequenceNode:
			for _, c := range n.Content {
				starts = append(starts, c.Line)
				collect(c)
			}
		}
	}
	collect(root)
	slices.Sort(starts)
	var lastLine func(n *yaml.Node) int
	lastLine = func(n *yaml.Node) int {
		l := n.Line
		for _, c := range n.Content {
			l = max(l, lastLine(c))
		}
		return l
	}
	find := func(path string) (k, v *yaml.Node, ok bool) {
		m := root
		segs := strings.Split(path, ".")
		for i, seg := range segs {
			if m.Kind != yaml.MappingNode {
				return nil, nil, false
			}
			k = nil
			for j := 0; j+1 < len(m.Content); j += 2 {
				if c := m.Content[j]; c.Kind == yaml.ScalarNode && c.Value == seg {
					k, v = c, m.Content[j+1]
					break
				}
			}
			if k == nil {
				return nil, nil, false
			}
			if i < len(segs)-1 {
				m = v
			}
		}
		return k, v, true
	}
	extent := func(k, v *yaml.Node, what string) cliSettingsRange {
		last := max(k.Line, lastLine(v))
		to := len(lines)
		for _, s := range starts {
			if s > last {
				to = s - 1
				break
			}
		}
		// The blank lines and comments before the next key are not the value's (a comment there is
		// usually about the next key). A block scalar's lines are its value, comment-like or not.
		block := v.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0
		for to > last && (strings.TrimSpace(lines[to-1]) == "" || !block && strings.HasPrefix(strings.TrimSpace(lines[to-1]), "#")) {
			to--
		}
		return cliSettingsRange{from: k.Line, to: to, what: what}
	}

	adopted := map[string]bool{}
	for _, p := range paths {
		if _, _, ok := find(p); ok {
			adopted[p] = true
		} else {
			unplaced = append(unplaced, p)
		}
	}
	// Sections, deepest first: one is emptied when every key under it is adopted or emptied.
	var parents []string
	for p := range adopted {
		segs := strings.Split(p, ".")
		for i := len(segs) - 1; i >= 1; i-- {
			if q := strings.Join(segs[:i], "."); !slices.Contains(parents, q) {
				parents = append(parents, q)
			}
		}
	}
	slices.SortFunc(parents, func(a, b string) int { return strings.Count(b, ".") - strings.Count(a, ".") })
	emptied := map[string]bool{}
	for _, q := range parents {
		_, v, ok := find(q)
		if !ok || v.Kind != yaml.MappingNode || len(v.Content) == 0 {
			continue
		}
		all := true
		for j := 0; j+1 < len(v.Content); j += 2 {
			if c := q + "." + v.Content[j].Value; !adopted[c] && !emptied[c] {
				all = false
				break
			}
		}
		emptied[q] = all
	}
	// kept: every line of a key that stays in config.yaml; of a section with adopted keys under it,
	// its own line only.
	kept := map[int]bool{}
	var keep func(prefix string, m *yaml.Node)
	keep = func(prefix string, m *yaml.Node) {
		for j := 0; j+1 < len(m.Content); j += 2 {
			k, v := m.Content[j], m.Content[j+1]
			p := k.Value
			if prefix != "" {
				p = prefix + "." + p
			}
			under := false
			for q := range adopted {
				under = under || strings.HasPrefix(q, p+".")
			}
			switch {
			case adopted[p] || emptied[p]:
			case under && v.Kind == yaml.MappingNode:
				kept[k.Line] = true
				keep(p, v)
			default:
				for l := k.Line; l <= max(k.Line, lastLine(v)); l++ {
					kept[l] = true
				}
			}
		}
	}
	keep("", root)
	done := map[string]bool{}
	for _, p := range paths {
		if !adopted[p] {
			continue
		}
		at, what := p, p
		segs := strings.Split(p, ".")
		for i := 1; i < len(segs); i++ {
			if q := strings.Join(segs[:i], "."); emptied[q] {
				at, what = q, q+" (nothing else is under it)"
				break
			}
		}
		if done[at] {
			continue
		}
		done[at] = true
		k, v, _ := find(at)
		r := extent(k, v, what)
		shared := false
		for l := r.from; l <= r.to; l++ {
			shared = shared || kept[l]
		}
		if shared {
			byHand = append(byHand, cliSettingsRange{from: k.Line, to: k.Line, what: at})
			continue
		}
		ranges = append(ranges, r)
	}
	slices.SortFunc(ranges, func(a, b cliSettingsRange) int { return a.from - b.from })
	return ranges, byHand, unplaced
}

// cliSettingsDeleteLines is raw without the lines of ranges.
func cliSettingsDeleteLines(raw []byte, ranges []cliSettingsRange) []byte {
	var b strings.Builder
	for i, l := range strings.SplitAfter(string(raw), "\n") {
		n, del := i+1, false
		for _, r := range ranges {
			del = del || (n >= r.from && n <= r.to)
		}
		if !del {
			b.WriteString(l)
		}
	}
	return []byte(b.String())
}

// cliSettingsSkipReason says why adopt leaves path in config.yaml.
func cliSettingsSkipReason(file *config.Config, path string) string {
	inline := func(d *config.EdgeDNS01) bool { return d != nil && d.Credential == "" }
	const move = "move the token to edge.dns01_credentials, write dns01: {credential: NAME}, then adopt it"
	switch path {
	case "edge.dns01":
		if inline(file.Edge.DNS01) {
			return "its dns01 block has an inline api_token: " + move
		}
	case "edge.base_domains":
		for _, d := range file.Edge.BaseDomains {
			if inline(d.DNS01) {
				return "an entry's dns01 block has an inline api_token: " + move
			}
		}
	case "edge.trusted_proxies":
		return "the dashboard settings hold only [] or [cloudflare]; other trusted proxies stay in config.yaml"
	}
	for _, w := range file.LoadWarnings {
		if strings.HasPrefix(w, path+": ") {
			return "the dashboard settings would refuse its value (" + w + "): fix the value in config.yaml, then adopt it"
		}
	}
	return "it is written without a value"
}

// print writes the plan: the lines to delete once newDoc is stored, a check that deleting them keeps
// every setting as it is, and what stays in config.yaml.
func (p *cliSettingsAdoptPlan) print(out io.Writer, path string, raw []byte, file *config.Config, newDoc []byte) {
	if len(p.paths) > 0 {
		fmt.Fprintf(out, "config.yaml still sets these keys, so its values stay in force until they are deleted there.\n")
		what := "lines"
		if len(p.ranges) == 0 {
			what = "keys"
		}
		fmt.Fprintf(out, "delete these %s from %s (sudo mooring config edit):\n", what, path)
		for _, r := range p.ranges {
			at := fmt.Sprintf("line %d", r.from)
			if r.to > r.from {
				at = fmt.Sprintf("lines %d-%d", r.from, r.to)
			}
			fmt.Fprintf(out, "  %-12s %s\n", at, r.what)
		}
		for _, u := range p.unplaced {
			fmt.Fprintf(out, "  %-12s %s (written through an alias or a merge key: delete it by hand)\n", "?", u)
		}
		for _, b := range p.byHand {
			fmt.Fprintf(out, "  %-12s %s: line %d also holds keys that stay in config.yaml; delete only this key there\n", "by hand", b.what, b.from)
		}
		fmt.Fprintf(out, "then check the file: %s\n", checkCommand)
		if !cliSettingsSameAfterDelete(path, raw, p.ranges, newDoc) {
			fmt.Fprintln(out, "warning: with these lines deleted, the settings would not be exactly as they are now: check each key after the edit (sudo mooring settings list)")
		}
	}
	if len(p.skipped) > 0 {
		fmt.Fprintln(out, "not adopted (they stay in config.yaml):")
		for _, s := range p.skipped {
			fmt.Fprintf(out, "  %s: %s\n", s, cliSettingsSkipReason(file, s))
		}
	}
}

// cliSettingsSameAfterDelete reports whether config.yaml without ranges, with newDoc, makes a config
// that is accepted and is the config of now: every key, config.yaml's own too (its warnings aside).
func cliSettingsSameAfterDelete(path string, raw []byte, ranges []cliSettingsRange, newDoc []byte) bool {
	now, _, err := config.Effective(raw, newDoc, path)
	if err != nil {
		return false
	}
	after, _, err := config.Effective(cliSettingsDeleteLines(raw, ranges), newDoc, path)
	if err != nil {
		return false
	}
	now.LoadWarnings, after.LoadWarnings = nil, nil
	return reflect.DeepEqual(now, after)
}

func cliSettingsAdopt(ctx context.Context, a *cliSettingsArgs, w cliSettingsOut) error {
	if !a.yes {
		// Without --yes adopt is a reader: it shows the plan and writes nothing.
		v, err := cliSettingsRead(ctx, a.config)
		if err != nil {
			return err
		}
		plan, err := cliSettingsNewAdoptPlan(v.raw)
		if err != nil {
			return err
		}
		if len(plan.paths) == 0 {
			fmt.Fprintln(w.out, "config.yaml sets no key the dashboard settings can hold; nothing to adopt")
			plan.print(w.out, a.config, v.raw, v.file, nil)
			return nil
		}
		if err := v.unreadable(); err != nil {
			return err
		}
		newDoc, err := plan.merge(v.st.doc())
		if err != nil {
			return err
		}
		fmt.Fprintf(w.out, "adopt copies these keys from config.yaml into the dashboard settings: %s\n", strings.Join(plan.paths, ", "))
		plan.print(w.out, a.config, v.raw, v.file, newDoc)
		if v.st.Tampered {
			fmt.Fprintln(w.out, v.state())
		}
		fmt.Fprintln(w.out, "nothing is stored without --yes: sudo mooring settings adopt --yes")
		return nil
	}
	var plan *cliSettingsAdoptPlan
	var newDoc []byte
	return cliSettingsWrite(ctx, a, w, cliSettingsWriter{
		verb: "adopt", source: settingsstore.SourceCLI, action: settingsstore.AuditAdopt,
		pre: func(s *cliSettingsSession) error {
			var err error
			plan, err = cliSettingsNewAdoptPlan(s.raw)
			return err
		},
		build: func(_ context.Context, _ *cliSettingsSession, cur []byte) (*cliSettingsChange, error) {
			var err error
			if newDoc, err = plan.merge(cur); err != nil {
				return nil, err
			}
			nothing := "the dashboard settings already hold config.yaml's value of every key it sets; nothing changed"
			if len(plan.paths) == 0 {
				nothing = "config.yaml sets no key the dashboard settings can hold; nothing to adopt"
			}
			return &cliSettingsChange{doc: newDoc, detail: "adopted " + strconv.Itoa(len(plan.paths)) + " keys", nothing: nothing}, nil
		},
		after: func(out io.Writer, s *cliSettingsSession, _ bool) {
			plan.print(out, s.path, s.raw, s.file, newDoc)
		},
		afterSaysOverridden: true,
	})
}
