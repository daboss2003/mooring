package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/yamldiag"
)

// The Settings page (owner only, requirePerm("admin")): the config.yaml keys the dashboard may set
// (config.Movable), where each value comes from, and one form per section. config.yaml wins: a key
// the file sets is read-only here. Saves, the history, restores and Restart Mooring are in
// settings_save.go and settings_restart.go.

const settingsTampered = "The stored settings fail their integrity check. Mooring runs on config.yaml and the defaults. See sudo mooring settings verify."

// settingsLeakedText is settingsTampered when the newest version (id) is signed with a key declared
// leaked. unfinished: the key change is not complete, so every settings restore is refused until it is.
func settingsLeakedText(id int64, unfinished bool) string {
	if unfinished {
		return fmt.Sprintf("The newest stored settings (version %d) are signed with encryption_key_previous, which is declared leaked. Mooring runs on config.yaml and the defaults. "+
			"The key change is not complete, so sudo mooring settings restore is refused until it is: set the keys in config.yaml, then restart Mooring (sudo systemctl restart mooring). "+
			"After that, review them (sudo mooring settings show %d) and accept them (sudo mooring settings restore %d --unverified --yes).", id, id, id)
	}
	return fmt.Sprintf("The newest stored settings (version %d) are signed with encryption_key_previous, which is declared leaked. Mooring runs on config.yaml and the defaults until they are reviewed (sudo mooring settings show %d) and accepted (sudo mooring settings restore %d --unverified --yes).", id, id, id)
}

// settingsState is what one request reads: config.yaml as it is now, the newest stored settings and
// the effective config of the two.
type settingsState struct {
	fileRaw  []byte
	fileCfg  *config.Config // config.yaml alone; nil when it doesn't load
	fileIx   *yamldiag.Index
	fileHas  func(path string) bool // config.FileSets of fileRaw: which keys config.yaml sets
	latest   *settingsstore.Version // nil: no version stored
	tampered bool
	leaked   bool // with tampered: the newest version is signed with a key declared leaked
	// unfinished (with leaked): the key change is not complete, so every settings restore is refused
	unfinished bool
	leak       *settingsLeakProbe // asks SignedByLeaked for this page view
	readErr    bool               // the store could not be read
	doc        []byte             // the newest document (nil when none, tampered or unreadable)
	eff        *config.Config     // nil when the effective config is refused
	src        config.Sources     // nil when unknown
	effErr     error
}

func (st *settingsState) id() int64 {
	if st.latest == nil {
		return 0
	}
	return st.latest.ID
}

// settingsLoad reads the settings state. config.yaml is read fresh, with the same checks the service
// starts with.
func (s *Server) settingsLoad(ctx context.Context) *settingsState {
	return s.settingsLoadWith(ctx, &settingsLeakProbe{ask: s.settings.SignedByLeaked, log: s.log})
}

// settingsReload is settingsLoad again in the same page view as prev: it asks SignedByLeaked through
// prev's probe, so a failure is logged once per page view.
func (s *Server) settingsReload(ctx context.Context, prev *settingsState) *settingsState {
	return s.settingsLoadWith(ctx, prev.leak)
}

// settingsLoadWith is settingsLoad, asking SignedByLeaked through leak.
func (s *Server) settingsLoadWith(ctx context.Context, leak *settingsLeakProbe) *settingsState {
	// tampered is what the store says now, not s.settings.Tampered (the start): settings restored with
	// the CLI since can be saved again.
	st := &settingsState{leak: leak}
	if s.configPath != "" {
		if fc, err := config.Load(s.configPath); err != nil {
			s.log.Warn("settings page: config.yaml does not load", "err", err)
		} else if raw, err := os.ReadFile(s.configPath); err != nil { // #nosec G304 -- the host config path the service runs with; config.Load just checked its owner and mode
			s.log.Warn("settings page: can't read config.yaml", "err", err)
		} else {
			st.fileCfg, st.fileRaw = fc, raw
			st.fileIx, _ = yamldiag.NewIndex(raw)
			st.fileHas = config.FileSets(raw)
		}
	}
	if s.settings.Store != nil {
		v, err := s.settings.Store.Latest(ctx)
		switch {
		case errors.Is(err, settingsstore.ErrTampered):
			st.tampered, st.latest = true, v
			st.leaked, st.unfinished = leak.of(ctx, v.ID)
		case err != nil:
			s.log.Warn("settings page: can't read the stored settings", "err", err)
			st.readErr = true
		default:
			st.latest = v
		}
	}
	if st.latest != nil && !st.tampered && !st.readErr {
		st.doc = st.latest.Doc
	}
	if st.fileCfg != nil {
		st.eff, st.src, st.effErr = config.Effective(st.fileRaw, st.doc, s.configPath)
	}
	if st.src == nil {
		st.src = s.settings.Sources
	}
	return st
}

// settingsLeakProbe asks SettingsDeps.SignedByLeaked about the stored versions one page view shows: each
// version once, and a failure is logged once (the history asks about every version that fails its check).
type settingsLeakProbe struct {
	ask    func(ctx context.Context, id int64) (leaked, unfinished bool, err error) // nil: never leaked
	log    *slog.Logger
	seen   map[int64][2]bool
	warned bool
}

// of reports whether stored version id (failing its check) is signed with a key declared leaked, and
// whether the key change is unfinished. false when that can't be told: the words are then the integrity
// failure's, and saves are refused either way.
func (p *settingsLeakProbe) of(ctx context.Context, id int64) (leaked, unfinished bool) {
	if p == nil || p.ask == nil {
		return false, false
	}
	if r, ok := p.seen[id]; ok {
		return r[0], r[1]
	}
	leaked, unfinished, err := p.ask(ctx, id)
	if err != nil {
		if !p.warned {
			p.log.Warn("settings page: can't tell which key signed a stored version", "version", id, "err", err)
		}
		p.warned = true
		leaked, unfinished = false, false
	}
	if p.seen == nil {
		p.seen = map[int64][2]bool{}
	}
	p.seen[id] = [2]bool{leaked, unfinished}
	return leaked, unfinished
}

// tamperedText is why saves are refused while the newest version fails its check.
func (st *settingsState) tamperedText() string {
	if st.leaked {
		return settingsLeakedText(st.id(), st.unfinished)
	}
	return settingsTampered
}

// settingsLock is settings_lock: the stricter of the value the service started with and config.yaml's
// now, so a lock added to the file holds at once and one removed holds until the next start.
func (s *Server) settingsLock(st *settingsState) config.SettingsLock {
	rank := func(l config.SettingsLock) int {
		switch l {
		case config.SettingsLockAll:
			return 2
		case config.SettingsLockSecurity:
			return 1
		}
		return 0
	}
	lock := s.cfg.SettingsLock
	if st.fileCfg != nil && rank(st.fileCfg.SettingsLock) > rank(lock) {
		lock = st.fileCfg.SettingsLock
	}
	if rank(lock) == 0 {
		return config.SettingsLockNone
	}
	return lock
}

// settingsBlocked is why no save or restore is possible now ("" when they are).
func (s *Server) settingsBlocked(st *settingsState) string {
	switch {
	case s.settings.Store == nil:
		return "The dashboard settings are not available in this service."
	case st.tampered:
		return st.tamperedText()
	case st.readErr:
		return "The stored settings could not be read, so nothing can be saved. The service log has the reason."
	case st.fileCfg == nil:
		return "config.yaml does not load, so nothing can be saved. Run sudo mooring config check."
	case errors.Is(st.effErr, config.ErrDocument):
		return "The newest stored settings can't be read by this version of Mooring, so nothing can be saved. See sudo mooring settings verify."
	case s.settingsLock(st) == config.SettingsLockAll:
		return "settings_lock: all is set in config.yaml, so the dashboard can't change settings."
	}
	return ""
}

// settingsCredentials are the names in edge.dns01_credentials (config.yaml).
func (s *Server) settingsCredentials(st *settingsState) []string {
	c := s.cfg
	if st.fileCfg != nil {
		c = st.fileCfg
	}
	out := make([]string, 0, len(c.Edge.DNS01Credentials))
	for _, cr := range c.Edge.DNS01Credentials {
		out = append(out, cr.Name)
	}
	return out
}

// settingsFileSets reports whether config.yaml sets path (any key, file-only ones included).
func (st *settingsState) fileSets(path string) bool {
	if src, ok := st.src[path]; ok && src.Kind == config.SourceFile {
		return true
	}
	return st.fileIx != nil && (st.fileHas == nil || st.fileHas(path))
}

// settingsDashboardSub is admin.subdomain: set, a base_domain change moves the dashboard.
func (s *Server) settingsDashboardSub(st *settingsState) string {
	if st.fileCfg != nil {
		if sub := strings.TrimSpace(st.fileCfg.Admin.Subdomain); sub != "" {
			return sub
		}
	}
	return strings.TrimSpace(s.cfg.Admin.Subdomain)
}

// --- view ---

type settingsPage struct {
	tmplData
	Set  *settingsView
	Hist *settingsHistoryView
	// RestartNotes are the Restarting page's notes (Restart's), plain text.
	RestartNotes []string
}

type settingsView struct {
	Unavailable string // the page shows only this (no settings store)
	Tampered    bool
	Leaked      bool   // with Tampered: the newest version is signed with a key declared leaked
	Unfinished  bool   // with Leaked: the key change is not complete (every settings restore is refused)
	StartedBad  bool   // the newest stored version failed its check at start, and verifies now: a notice
	Blocked     string // saves are refused: why (tampered and unavailable have their own banners)
	Lock        string // "security" or "all" ("" none)
	Version     int64  // the newest version's id: every form sends it back
	VersionAt   int64
	VersionBy   string
	Sections    []*settingsSectionView
	Problems    []string // the effective config is refused: its problems no row shows
	Flash       string
	Err         string // a refused save or restart
	Pending     []string
	CanRestart  bool
	Has2FA      bool
	Token       string // the CSRF token, for the restart panel's form
}

type settingsSectionView struct {
	ID       string
	Title    string
	Rows     []*settingsRowView
	Editable bool // a field or an unset button to send
	Security bool // an editable security-tier row: the form asks for the password and code
	Err      string
	MoveSub  string // admin.subdomain when this section's base_domain field moves the dashboard
}

type settingsRowView struct {
	Path       string
	Label      string
	Value      string // in force once nothing waits for a restart
	Running    string // what the service runs until the next restart ("" when nothing waits)
	NotApplied string // a live key: what the service runs until a reload ("" when Value is in force)
	Source     string // "file", "dashboard" or "default"
	Line       int
	Overridden bool
	Apply      string // "now", "restart" or "revoke"
	Security   bool
	Editable   bool
	CanUnset   bool   // overridden: the dashboard value can be removed
	Masked     bool   // a masked key (settingsMaskedPaths) the dashboard settings hold: the field is empty, empty keeps it
	Why        string // why it can't be edited here
	Kind       string
	Field      string
	Input      string
	Options    []settingsOption
	Problems   []string
	Help       string
}

type settingsOption struct {
	Value, Label string
	Selected     bool
}

// settingsBase is the config whose values the page shows: the effective one, else (it is refused)
// the one the service runs.
func (s *Server) settingsBase(st *settingsState) *config.Config {
	if st.eff != nil {
		return st.eff
	}
	return s.Live()
}

// settingsPendingRestart reports what the service runs for k until its next start, when that differs
// from the effective value.
func (s *Server) settingsPendingRestart(st *settingsState, k config.MovableKey) (running string, pending bool) {
	if st.eff == nil {
		return "", false
	}
	switch k.Apply {
	case config.SettingLive:
		return "", false
	case config.SettingRevokeLive:
		return s.settingsRevokePending(st.eff, k.Path)
	}
	now, next := settingsShown(s.cfg, k.Path), settingsShown(st.eff, k.Path)
	return now, now != next
}

// settingsNotApplied reports what the service runs for a SettingLive key k when that differs from the
// effective value: a raised session.idle_timeout that could not be applied (SetLive keeps the old
// one), or a change made with the root CLI or in config.yaml, which applies at the next reload. Both
// sides go through settingsShown, the accessors the service reads, so one value written two ways
// ("30m", "0h30m0s"; unset and its default) compares equal.
func (s *Server) settingsNotApplied(st *settingsState, k config.MovableKey) (running string, pending bool) {
	// Intentional: nothing while the stored settings fail their check or can't be read. st.eff is
	// then config.yaml and the defaults alone, which the page's banner already says, and a live key
	// stored before would show as "not applied" though it is what the service runs.
	if st.eff == nil || st.tampered || st.readErr || k.Apply != config.SettingLive {
		return "", false
	}
	now, next := settingsShown(s.Live(), k.Path), settingsShown(st.eff, k.Path)
	return now, now != next
}

// settingsRevokePending is settingsPendingRestart for a SettingRevokeLive key: a consent turned off
// is in force already, anything else waits for the restart.
func (s *Server) settingsRevokePending(eff *config.Config, path string) (string, bool) {
	switch path {
	case "edge.catch_all":
		return onOff(s.cfg.Edge.CatchAll), eff.Edge.CatchAll && !s.cfg.Edge.CatchAll
	case "edge.base_domains":
		effCA := map[string]bool{}
		for _, d := range eff.Edge.BaseDomains {
			effCA[d.Name+"\x00"+d.Domain] = d.CatchAll
		}
		running := make([]config.EdgeBaseDomain, len(s.cfg.Edge.BaseDomains))
		copy(running, s.cfg.Edge.BaseDomains)
		for i := range running {
			running[i].CatchAll = running[i].CatchAll && effCA[running[i].Name+"\x00"+running[i].Domain]
		}
		probe := *eff
		probe.Edge.BaseDomains = running
		now, next := settingsShown(&probe, path), settingsShown(eff, path)
		return settingsShown(s.cfg, path), now != next
	}
	return "", false
}

func settingsApplyName(a config.SettingApply) string {
	switch a {
	case config.SettingLive:
		return "now"
	case config.SettingRevokeLive:
		return "revoke"
	}
	return "restart"
}

// settingsProblems splits the effective config's refusal into messages per Movable path and the rest.
// Messages never quote a value (config.Effective's contract); the excerpt is not used.
func settingsProblems(err error) (byPath map[string][]string, rest []string) {
	byPath = map[string][]string{}
	if err == nil {
		return byPath, nil
	}
	var d *yamldiag.Diagnostics
	if !errors.As(err, &d) {
		if errors.Is(err, config.ErrDocument) {
			return byPath, []string{err.Error()}
		}
		return byPath, []string{"The settings do not make a valid configuration."}
	}
	for _, p := range d.Problems {
		msg := p.Msg
		if p.Hint != "" {
			msg += " (" + p.Hint + ")"
		}
		if k, ok := settingsKeyOf(p.Path); ok {
			byPath[k] = append(byPath[k], msg)
			continue
		}
		if p.Path != "" && !strings.Contains(msg, p.Path) {
			msg = p.Path + ": " + msg
		}
		rest = append(rest, msg)
	}
	if d.More > 0 {
		rest = append(rest, fmt.Sprintf("and %d more problems", d.More))
	}
	return byPath, rest
}

// settingsKeyOf is the Movable key a problem's path is under.
func settingsKeyOf(path string) (string, bool) {
	for _, k := range config.Movable {
		if path == k.Path || strings.HasPrefix(path, k.Path+".") || strings.HasPrefix(path, k.Path+"[") {
			return k.Path, true
		}
	}
	return "", false
}

// settingsBuildView is the Settings page for st. fieldProblems are a refused save's messages per path.
func (s *Server) settingsBuildView(st *settingsState, username string, fieldProblems map[string][]string) *settingsView {
	v := &settingsView{
		Tampered:   st.tampered,
		Leaked:     st.leaked,
		Unfinished: st.leaked && st.unfinished,
		StartedBad: s.settings.Tampered && !st.tampered,
		Version:    st.id(),
		CanRestart: s.settings.Restart != nil,
		Has2FA:     s.security().totpEnabled(username),
	}
	if s.settings.Store == nil {
		v.Unavailable = "The dashboard settings are not available in this service. Settings come from config.yaml only."
		return v
	}
	if st.latest != nil && st.latest.Valid {
		v.VersionAt, v.VersionBy = st.latest.CreatedAt.Unix(), st.latest.Actor
	}
	blocked := s.settingsBlocked(st)
	if !st.tampered {
		v.Blocked = blocked
	}
	lock := s.settingsLock(st)
	v.Lock = string(lock)
	byPath, rest := settingsProblems(st.effErr)
	if !errors.Is(st.effErr, config.ErrDocument) {
		v.Problems = rest
	}
	for p, msgs := range fieldProblems {
		byPath[p] = append(byPath[p], msgs...)
	}
	base := s.settingsBase(st)
	creds := s.settingsCredentials(st)
	sub := s.settingsDashboardSub(st)
	for _, secID := range config.Sections {
		sec := &settingsSectionView{ID: string(secID), Title: settingsSectionTitles[secID]}
		for _, k := range config.Movable {
			if k.Section != secID {
				continue
			}
			row := s.settingsRow(st, k, base, creds, blocked, lock)
			row.Problems = byPath[k.Path]
			if row.Editable || row.CanUnset {
				sec.Editable = true
				if row.Security {
					sec.Security = true
				}
			}
			if k.Path == "edge.base_domain" && row.Editable && sub != "" {
				sec.MoveSub = sub
			}
			if row.Running != "" {
				v.Pending = append(v.Pending, row.Label)
			}
			sec.Rows = append(sec.Rows, row)
		}
		v.Sections = append(v.Sections, sec)
	}
	return v
}

func (s *Server) settingsRow(st *settingsState, k config.MovableKey, base *config.Config, creds []string, blocked string, lock config.SettingsLock) *settingsRowView {
	kind := settingsKindOf(k.Path)
	row := &settingsRowView{
		Path:     k.Path,
		Label:    settingsLabels[k.Path],
		Value:    settingsShown(base, k.Path),
		Apply:    settingsApplyName(k.Apply),
		Security: k.Tier == config.TierSecurity,
		Kind:     string(kind),
		Field:    "v." + k.Path,
		Input:    settingsInputValue(st.doc, k.Path, kind),
		Source:   "default",
	}
	if row.Label == "" {
		row.Label = k.Path
	}
	if running, pending := s.settingsPendingRestart(st, k); pending {
		row.Running = running
	}
	if running, pending := s.settingsNotApplied(st, k); pending {
		row.NotApplied = running
	}
	src := st.src[k.Path]
	switch src.Kind {
	case config.SourceFile:
		row.Source, row.Line, row.Overridden = "file", src.Line, src.Overridden
	case config.SourceDashboard:
		row.Source = "dashboard"
	}
	locked := lock == config.SettingsLockAll || (lock == config.SettingsLockSecurity && row.Security)
	switch {
	case blocked != "":
		// The page says why once.
	case locked:
		row.Why = "Read-only: settings_lock: " + string(lock) + " in config.yaml."
	case src.Kind == config.SourceFile:
		row.Why = "Set in config.yaml"
		if src.Line > 0 {
			row.Why += ", line " + strconv.Itoa(src.Line)
		}
		row.Why += ". Change it there."
		row.CanUnset = src.Overridden
	case kind == "":
		row.Why = "Change it in config.yaml."
	case kind == settingsKindProxies && st.fileSets("edge.client_ip_header"):
		row.Why = "config.yaml sets edge.client_ip_header, so set edge.trusted_proxies there too."
	case kind == settingsKindDNS01 && len(creds) == 0 && row.Input == "":
		row.Why = "Add a credential under edge.dns01_credentials in config.yaml (name, provider, api_token) to choose it here."
	default:
		row.Editable = true
	}
	switch kind {
	case settingsKindBool:
		row.Options = []settingsOption{
			{Value: "", Label: "Default", Selected: row.Input == ""},
			{Value: "true", Label: "On", Selected: row.Input == "true"},
			{Value: "false", Label: "Off", Selected: row.Input == "false"},
		}
	case settingsKindDNS01:
		row.Options = []settingsOption{{Value: "", Label: "Not set", Selected: row.Input == ""}}
		for _, c := range creds {
			row.Options = append(row.Options, settingsOption{Value: c, Label: c, Selected: c == row.Input})
		}
		if row.Input != "" && !slices.Contains(creds, row.Input) {
			row.Options = append(row.Options, settingsOption{Value: row.Input, Label: row.Input + " (not in config.yaml)", Selected: true})
		}
	case settingsKindProxies:
		row.Help = "Apps get the client's address from the CF-Connecting-IP header that Cloudflare sets. Turn it on only when every request reaches this server through Cloudflare."
	case settingsKindDomains:
		row.Help = "One entry per namespace: name, domain, and optionally dns01: {credential: NAME} and catch_all: true."
	case settingsKindList:
		row.Help = "One entry per line."
	}
	if settingsIsMasked(k.Path) {
		// Never the full value: not as text, not in the field (the page's HTML is the browser's).
		row.Value, row.Running, row.NotApplied = settingsMaskURL(row.Value), settingsMaskURL(row.Running), settingsMaskURL(row.NotApplied)
		row.Masked, row.Input = row.Input != "", ""
		row.Help = "Shown as scheme and host only."
		if row.Masked {
			row.Help += " Leave it empty to keep the stored URL."
		}
	}
	return row
}

// --- handlers ---

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, status int, name, title string, p *settingsPage) {
	// Intentional: the same shell backfill as render (handlers.go), which only takes tmplData; this
	// page carries its own model beside it.
	p.Title = title + " — Mooring"
	p.CSRFToken = CSRFToken(r.Context())
	p.Username = sessionUser(r)
	p.EdgeMode = string(s.cfg.Edge.Mode)
	p.IdleTimeoutMs = s.Live().Session.IdleTimeout.D().Milliseconds()
	p.UpdateBanner = s.updateBanner()
	p.CanAdmin = s.canAdmin(p.Username)
	if p.Set != nil {
		p.Set.Token = p.CSRFToken
	}
	var buf bytes.Buffer
	if err := s.templates.ExecuteTemplate(&buf, name, p); err != nil {
		s.log.Warn("settings page: template failed", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// handleSettings is GET /settings.
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	st := s.settingsLoad(r.Context())
	v := s.settingsBuildView(st, sessionUser(r), nil)
	v.Flash = s.settingsFlash(r)
	s.renderSettings(w, r, http.StatusOK, "settings.html", "Settings", &settingsPage{Set: v})
}

// settingsFlash is the note a save's redirect asks for. It is built here from the stored version
// (paths, never values), so nothing the address bar carries is shown as text.
func (s *Server) settingsFlash(r *http.Request) string {
	q := r.URL.Query()
	if q.Get("unchanged") == "1" {
		return "Nothing changed, so nothing was saved."
	}
	id, err := strconv.ParseInt(q.Get("saved"), 10, 64)
	if err != nil || id <= 0 || s.settings.Store == nil {
		return ""
	}
	hist, err := s.settings.Store.History(r.Context(), settingsstore.KeepVersions)
	if err != nil {
		return ""
	}
	for i, v := range hist {
		if v.ID != id || !v.Valid {
			continue
		}
		var prev []byte
		if i+1 < len(hist) {
			if !hist[i+1].Valid {
				return fmt.Sprintf("Saved as version %d.", id)
			}
			prev = hist[i+1].Doc
		}
		changed, err := config.DocumentChanged(prev, v.Doc)
		if err != nil {
			return fmt.Sprintf("Saved as version %d.", id)
		}
		var now, later []string
		for _, p := range changed {
			k, _ := config.MovableByPath(p)
			switch k.Apply {
			case config.SettingLive:
				now = append(now, p)
			case config.SettingRevokeLive:
				off, other := settingsRevokeSplit(prev, v.Doc, p)
				if off {
					now = append(now, p)
				}
				if other {
					later = append(later, p)
				}
			default:
				later = append(later, p)
			}
		}
		msg := fmt.Sprintf("Saved as version %d.", id)
		if v.Source == settingsstore.SourceRestore && v.Note != "" {
			msg = fmt.Sprintf("Saved as version %d (%s).", id, v.Note)
		}
		if len(now) > 0 {
			msg += " In force now: " + strings.Join(now, ", ") + "."
		}
		if len(later) > 0 {
			msg += " Applies at the next restart: " + strings.Join(later, ", ") + "."
		}
		return msg
	}
	return ""
}

// settingsRevokeSplit tells apart the parts of a change of a SettingRevokeLive key (edge.catch_all,
// edge.base_domains) from the document prev to next: off, a catch-all consent turned off (in force at
// once; a base_domains entry is matched by name, like config.CatchAllConsent), and other, any other
// change (at the next restart). A value that can't be read counts as other.
func settingsRevokeSplit(prev, next []byte, path string) (off, other bool) {
	read := func(doc []byte, into any) bool {
		text, ok, err := config.DocumentGet(doc, path)
		if err != nil {
			return false
		}
		return !ok || yaml.Unmarshal([]byte(text), into) == nil
	}
	switch path {
	case "edge.catch_all":
		var was, is bool
		if !read(prev, &was) || !read(next, &is) {
			return false, true
		}
		return was && !is, !(was && !is)
	case "edge.base_domains":
		var was, is []config.EdgeBaseDomain
		if !read(prev, &was) || !read(next, &is) {
			return false, true
		}
		wasOn := map[string]bool{}
		for _, d := range was {
			wasOn[d.Name] = d.CatchAll
		}
		// next with the consents it turned off put back: what else changed.
		rest := make([]config.EdgeBaseDomain, len(is))
		for i, d := range is {
			if wasOn[d.Name] && !d.CatchAll {
				off = true
				d.CatchAll = true
			}
			rest[i] = d
		}
		if len(was) == 0 {
			was = nil
		}
		if len(rest) == 0 {
			rest = nil
		}
		return off, !reflect.DeepEqual(was, rest)
	}
	return false, true
}

// handleSettingsExport is GET /settings/export.yaml: the newest stored settings as a config.yaml
// fragment (a key config.yaml also sets is commented out; a masked key is left out with a comment).
func (s *Server) handleSettingsExport(w http.ResponseWriter, r *http.Request) {
	if s.settings.Store == nil {
		http.NotFound(w, r)
		return
	}
	st := s.settingsLoad(r.Context())
	switch {
	case st.tampered:
		http.Error(w, st.tamperedText(), http.StatusConflict)
		return
	case st.readErr:
		http.Error(w, "the stored settings could not be read", http.StatusInternalServerError)
		return
	}
	doc := st.doc
	var masked []string
	for _, p := range settingsMaskedPaths {
		_, set, err := config.DocumentGet(doc, p)
		if err == nil && set {
			doc, err = config.DocumentUnset(doc, p)
		}
		if err != nil {
			s.log.Warn("settings export failed", "err", err)
			http.Error(w, "the stored settings could not be exported", http.StatusInternalServerError)
			return
		}
		if set {
			masked = append(masked, p)
		}
	}
	out, err := config.DocumentExport(doc, st.fileRaw)
	if err != nil {
		s.log.Warn("settings export failed", "err", err)
		http.Error(w, "the stored settings could not be exported", http.StatusInternalServerError)
		return
	}
	if len(bytes.TrimSpace(out)) == 0 && len(masked) == 0 {
		out = []byte("# No dashboard settings are stored.\n")
	}
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	for _, p := range masked {
		out = append(out, "# "+p+" is set (left out here): sudo mooring settings get "+p+" shows it.\n"...)
	}
	h := w.Header()
	h.Set("Content-Type", "text/yaml; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="mooring-settings.yaml"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(out)
}
