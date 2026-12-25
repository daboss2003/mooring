package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// Saving the dashboard settings: POST /settings/{section} (one section's fields) and POST
// /settings/restore (an older version) each store ONE new version, after the same checks: the
// effective config with config.yaml as it is now must pass, a security-tier change needs the
// password and 2FA code, a base_domain change that moves the dashboard must be confirmed and, once
// the password and code passed, must resolve to this server only.

const settingsConflict = "The settings changed since you opened the page, so nothing was saved. Reload the page and make your change again."

// settingsRefusal is a refused save: the HTTP status, a page-level message and messages per path.
type settingsRefusal struct {
	status int
	msg    string
	fields map[string][]string
	// tampered: refused because the newest stored version fails its check (msg is tamperedText), which
	// the page's banner says already.
	tampered bool
}

// shown is the refusal's message on a page about st: nothing (what was not done, the banner says why)
// when it is the banner's text.
func (e *settingsRefusal) shown(st *settingsState, nothing string) string {
	if e.tampered && st.tampered {
		return nothing
	}
	return e.msg
}

// settingsRefuseBlocked is the refusal of a save or restore while settingsBlocked says why not.
func settingsRefuseBlocked(st *settingsState, why string) *settingsRefusal {
	r := settingsRefuse(http.StatusConflict, "%s", why)
	r.tampered = st.tampered
	return r
}

func (e *settingsRefusal) Error() string { return e.msg }

func settingsRefuse(status int, format string, a ...any) *settingsRefusal {
	return &settingsRefusal{status: status, msg: fmt.Sprintf(format, a...)}
}

// handleSettingsSave is POST /settings/{section}.
func (s *Server) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	sec := config.Section(r.PathValue("section"))
	if !slices.Contains(config.Sections, sec) {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	st := s.settingsLoad(r.Context())
	id, rerr := s.settingsSaveSection(r, st, sec)
	if rerr != nil {
		s.settingsRenderRefusal(w, r, st, string(sec), rerr)
		return
	}
	if id == 0 {
		http.Redirect(w, r, "/settings?unchanged=1#"+string(sec), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?saved="+strconv.FormatInt(id, 10)+"#"+string(sec), http.StatusSeeOther)
}

// settingsRenderRefusal shows the Settings page again with the refusal; the fields show the stored
// values, never the submitted ones.
func (s *Server) settingsRenderRefusal(w http.ResponseWriter, r *http.Request, st *settingsState, section string, rerr *settingsRefusal) {
	if rerr.status == http.StatusConflict {
		st = s.settingsReload(r.Context(), st)
	}
	v := s.settingsBuildView(st, sessionUser(r), rerr.fields)
	v.Err = rerr.shown(st, "Nothing was saved.")
	for _, sv := range v.Sections {
		if sv.ID == section {
			sv.Err = v.Err
		}
	}
	s.renderSettings(w, r, rerr.status, "settings.html", "Settings", &settingsPage{Set: v})
}

// settingsExpectID is the version the form was rendered from.
func settingsExpectID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("version")), 10, 64)
	return id, err == nil && id >= 0
}

// settingsSaveSection applies section's fields of the form to the newest document and commits it.
// It returns the new version's id (0: nothing changed).
func (s *Server) settingsSaveSection(r *http.Request, st *settingsState, sec config.Section) (int64, *settingsRefusal) {
	if why := s.settingsBlocked(st); why != "" {
		return 0, settingsRefuseBlocked(st, why)
	}
	expect, ok := settingsExpectID(r)
	if !ok {
		return 0, settingsRefuse(http.StatusBadRequest, "The form is incomplete. Reload the page and try again.")
	}
	if expect != st.id() {
		return 0, settingsRefuse(http.StatusConflict, settingsConflict)
	}
	unset := r.PostForm["unset"]
	for _, p := range unset {
		if k, ok := config.MovableByPath(p); !ok || k.Section != sec {
			return 0, settingsRefuse(http.StatusBadRequest, "The form asks to remove a setting that is not in this section.")
		}
	}
	creds := s.settingsCredentials(st)
	doc := st.doc
	fields := map[string][]string{}
	var sentMasked []string
	for _, k := range config.Movable {
		if k.Section != sec {
			continue
		}
		var err error
		if slices.Contains(unset, k.Path) {
			if doc, err = config.DocumentUnset(doc, k.Path); err != nil {
				return 0, settingsRefuse(http.StatusInternalServerError, "The stored settings could not be changed.")
			}
			continue
		}
		vals, sent := r.PostForm["v."+k.Path]
		if !sent {
			continue
		}
		kind := settingsKindOf(k.Path)
		raw := strings.ReplaceAll(vals[len(vals)-1], "\r\n", "\n")
		stored := settingsInputValue(st.doc, k.Path, kind)
		switch {
		case settingsIsMasked(k.Path) && strings.TrimSpace(raw) == "":
			// Intentional: the page shows this field empty (the value is never sent to the browser), so
			// empty keeps the stored value; "Remove the dashboard value" removes it.
			continue
		case settingsIsMasked(k.Path):
			// Intentional: any value sent is a change, also one equal to the stored value. The page
			// showed the field empty; comparing with the stored value would let a request without the
			// password and 2FA code test guesses of it.
			sentMasked = append(sentMasked, k.Path)
		case strings.TrimSpace(raw) == strings.TrimSpace(stored):
			continue // the field as the page showed it: not a change
		case kind == settingsKindProxies && (strings.TrimSpace(raw) == "on") == (stored == "on"):
			// The switch as it was: a stored [] is off too, the same as unset.
			continue
		}
		valueYAML, toUnset, msg := settingsFormYAML(kind, raw, creds)
		switch {
		case msg != "":
			fields[k.Path] = append(fields[k.Path], msg)
			continue
		case toUnset:
			doc, err = config.DocumentUnset(doc, k.Path)
		default:
			doc, err = config.DocumentSet(doc, k.Path, valueYAML)
		}
		if err != nil {
			fields[k.Path] = append(fields[k.Path], settingsDocMessage(err, k.Path))
		}
	}
	if len(fields) > 0 {
		return 0, &settingsRefusal{status: http.StatusUnprocessableEntity, msg: "Nothing was saved. Fix the fields marked below.", fields: fields}
	}
	changed, err := config.DocumentChanged(st.doc, doc)
	if err != nil {
		return 0, settingsRefuse(http.StatusInternalServerError, "The stored settings could not be compared.")
	}
	if len(sentMasked) > 0 {
		var all []string
		for _, k := range config.Movable {
			if slices.Contains(changed, k.Path) || slices.Contains(sentMasked, k.Path) {
				all = append(all, k.Path)
			}
		}
		changed = all
	}
	if len(changed) == 0 {
		return 0, nil
	}
	for _, p := range changed {
		if st.fileSets(p) && !slices.Contains(unset, p) {
			return 0, settingsRefuse(http.StatusForbidden, "%s is set in config.yaml, so it can't be changed here. Nothing was saved.", p)
		}
	}
	if rerr := settingsProxiesGuard(st, changed); rerr != nil {
		return 0, rerr
	}
	return s.settingsCommit(r, st, doc, changed, expect, settingsstore.SourceDashboard, "", settingsstore.AuditSave)
}

// settingsProxiesGuard refuses a change of edge.trusted_proxies (Behind Cloudflare) while config.yaml
// sets edge.client_ip_header and the stored value is in force (config.yaml doesn't set
// edge.trusted_proxies): the two belong together, in config.yaml. A stored value config.yaml overrides
// changes nothing in force, so removing or restoring it is not refused.
func settingsProxiesGuard(st *settingsState, changed []string) *settingsRefusal {
	if slices.Contains(changed, "edge.trusted_proxies") && st.fileSets("edge.client_ip_header") && !st.fileSets("edge.trusted_proxies") {
		return settingsRefuse(http.StatusForbidden, "config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here. Nothing was saved.")
	}
	return nil
}

// settingsDocMessage is a document refusal's message without the path it is about. A message about
// a part of the key (an entry of a list, a key of an object) keeps that part: "[0].dns01: …".
func settingsDocMessage(err error, path string) string {
	msg := err.Error()
	if i := strings.Index(msg, path+": "); i >= 0 {
		return msg[i+len(path)+2:]
	}
	for _, sub := range []string{path + "[", path + "."} {
		if i := strings.Index(msg, sub); i >= 0 {
			return msg[i+len(path):]
		}
	}
	return "is not a valid value"
}

// settingsCommit runs the checks every save and restore share and stores newDoc as a new version.
func (s *Server) settingsCommit(r *http.Request, st *settingsState, newDoc []byte, changed []string, expect int64, source, note, action string) (int64, *settingsRefusal) {
	ctx := r.Context()
	lock := s.settingsLock(st)
	var security, live bool
	for _, p := range changed {
		k, _ := config.MovableByPath(p)
		if k.Tier == config.TierSecurity {
			security = true
		}
		if k.Apply != config.SettingRestart {
			live = true
		}
	}
	if lock == config.SettingsLockAll || (lock == config.SettingsLockSecurity && security) {
		return 0, settingsRefuse(http.StatusForbidden, "settings_lock: %s is set in config.yaml, so these settings can't be changed here. Nothing was saved.", lock)
	}
	// Intentional: whether a change only removes values (owner decision: such a change is stored when a
	// start would run on the result) is judged from changed, not only from the documents. A hidden
	// value sent equal to the stored one changes no document but is in changed and still set, so it
	// gets the normal check: a request without the password can't tell a right guess from a wrong one.
	removes := true
	for _, p := range changed {
		if _, set, gerr := config.DocumentGet(newDoc, p); gerr != nil || set {
			removes = false
		}
	}
	var newEff *config.Config
	var err error
	if removes {
		newEff, _, err = config.EffectiveAfterRemoval(st.fileRaw, st.doc, newDoc, s.configPath)
	} else {
		newEff, _, err = config.Effective(st.fileRaw, newDoc, s.configPath)
	}
	if err != nil {
		byPath, rest := settingsProblems(err)
		msg := "Nothing was saved: with this change the configuration is not valid."
		if len(rest) > 0 {
			msg += " " + strings.Join(rest, "; ") + "."
		}
		return 0, &settingsRefusal{status: http.StatusUnprocessableEntity, msg: msg, fields: byPath}
	}
	var moveHost string
	if slices.Contains(changed, "edge.base_domain") {
		moveHost = s.settingsMoveHost(st, newEff)
		if rerr := settingsConfirmTyped(moveHost, r.PostFormValue("confirm_host")); rerr != nil {
			return 0, rerr
		}
	}
	actor := sessionUser(r)
	if security {
		// Intentional: an empty password is refused before the check, without counting toward the
		// lockout: it is a form sent without the fields, not a guess.
		if s.security().totpEnabled(actor) && r.PostFormValue("password") == "" {
			return 0, settingsRefuse(http.StatusUnprocessableEntity, "Changing a security setting needs your password and 2FA code. Nothing was saved.")
		}
		switch s.reauth(r, action, "settings", true) {
		case reauthOK:
		case reauthNo2FA:
			return 0, settingsRefuse(http.StatusForbidden, "Set up two-factor sign-in to change security settings. Nothing was saved.")
		case reauthLocked:
			return 0, settingsRefuse(http.StatusTooManyRequests, "Too many attempts. Try again later. Nothing was saved.")
		case reauthReused:
			return 0, settingsRefuse(http.StatusUnprocessableEntity, "%s Nothing was saved.", reauthCodeUsed)
		case reauthUnavailable:
			return 0, settingsRefuse(http.StatusServiceUnavailable, "Mooring could not check the sign-in lockout. Try again in a moment. Nothing was saved.")
		case reauthBusy:
			return 0, settingsRefuse(http.StatusServiceUnavailable, "The server is busy. Try again in a moment. Nothing was saved.")
		default:
			return 0, settingsRefuse(http.StatusForbidden, "The password or 2FA code is incorrect. Nothing was saved.")
		}
	}
	// Intentional: the DNS check runs only after the password and 2FA code passed (edge.base_domain is
	// a security setting): its lookups and its refusal, which names this server's addresses, are not
	// for a request without them.
	if moveHost != "" {
		if rerr := s.settingsCheckMove(ctx, moveHost); rerr != nil {
			return 0, rerr
		}
	}
	v, err := s.settings.Store.Append(ctx, newDoc, actor, source, note, expect)
	if errors.Is(err, settingsstore.ErrConflict) {
		return 0, settingsRefuse(http.StatusConflict, settingsConflict)
	}
	if err != nil {
		s.log.Warn("settings save failed", "err", err)
		return 0, settingsRefuse(http.StatusInternalServerError, "The settings could not be stored. Nothing was saved.")
	}
	level := audit.Info
	if security {
		level = audit.Security
	}
	detail := fmt.Sprintf("version %d: %s", v.ID, strings.Join(changed, ", "))
	if note != "" {
		detail = fmt.Sprintf("version %d (%s): %s", v.ID, note, strings.Join(changed, ", "))
	}
	peer := ClientIP(ctx).String()
	_ = s.audit.Log(ctx, audit.Event{Actor: actor, IP: peer, Action: action, Target: "settings", Outcome: audit.OK, Level: level, Detail: detail})
	if security && s.alertStore != nil {
		var secPaths []string
		for _, p := range changed {
			if k, _ := config.MovableByPath(p); k.Tier == config.TierSecurity {
				secPaths = append(secPaths, p)
			}
		}
		how := "changed"
		if source == settingsstore.SourceRestore {
			how = note // "restored from version N"
		}
		_ = s.alertStore.EnqueueInfra(context.WithoutCancel(ctx), alert.Outbox{
			Target: "settings", Kind: settingsstore.AlertChanged, Level: alert.LevelWarning, Transition: "firing",
			DedupeKey: settingsstore.AlertChanged + ":" + strconv.FormatInt(v.ID, 10),
			Summary:   fmt.Sprintf("Security settings %s in the dashboard by %s: %s (version %d)", how, actor, strings.Join(secPaths, ", "), v.ID),
		})
	}
	if live {
		s.SetLive(newEff)
		if s.settings.ApplyLive != nil {
			s.settings.ApplyLive(newEff)
		}
	}
	return v.ID, nil
}

// --- base_domain moves the dashboard ---

const settingsResolveTimeout = 5 * time.Second

func (s *Server) settingsLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if s.settingsResolve != nil {
		return s.settingsResolve(ctx, host)
	}
	ctx, cancel := context.WithTimeout(ctx, settingsResolveTimeout)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// settingsCountable reports whether a can be an address of this server for the move check: loopback,
// link-local and unspecified addresses never are.
func settingsCountable(a netip.Addr) bool {
	return a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() && !a.IsUnspecified()
}

// settingsIface is a network interface's name and addresses.
type settingsIface struct {
	name  string
	addrs []netip.Addr
}

// settingsDockerIface reports whether name is one of Docker's interfaces (the default bridge, a
// compose network's bridge, a container's veth): their addresses are not reachable from outside.
func settingsDockerIface(name string) bool {
	return strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "veth")
}

// settingsIfaceAddrs are the addresses of ifaces that count as this server's (settingsCountable, not
// on a Docker interface), unmapped.
func settingsIfaceAddrs(ifaces []settingsIface) []netip.Addr {
	var out []netip.Addr
	for _, ifc := range ifaces {
		if settingsDockerIface(ifc.name) {
			continue
		}
		for _, a := range ifc.addrs {
			if a = a.Unmap(); settingsCountable(a) && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// settingsHostIfaces lists this server's network interfaces.
func settingsHostIfaces() []settingsIface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]settingsIface, 0, len(ifs))
	for _, ifc := range ifs {
		as, err := ifc.Addrs()
		if err != nil {
			continue
		}
		one := settingsIface{name: ifc.Name}
		for _, a := range as {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				one.addrs = append(one.addrs, addr)
			}
		}
		out = append(out, one)
	}
	return out
}

// settingsServerAddrs are this server's interface addresses that count (settingsIfaceAddrs).
func (s *Server) settingsServerAddrs() []netip.Addr {
	if s.settingsLocalAddrs == nil {
		return settingsIfaceAddrs(settingsHostIfaces())
	}
	addrs, _ := s.settingsLocalAddrs()
	return settingsIfaceAddrs([]settingsIface{{name: "test", addrs: addrs}})
}

// settingsMoveHost is the dashboard's new address when a base_domain change moves it (admin.subdomain
// is set and the new address differs), else "".
func (s *Server) settingsMoveHost(st *settingsState, newEff *config.Config) string {
	if s.settingsDashboardSub(st) == "" {
		return ""
	}
	oldHost, newHost := s.cfg.AdminHostnameResolved(), newEff.AdminHostnameResolved()
	if newHost == "" || strings.EqualFold(oldHost, newHost) {
		return ""
	}
	return newHost
}

// settingsConfirmTyped checks that the owner typed the dashboard's new address (no lookups: it runs
// before the password check).
func settingsConfirmTyped(newHost, typed string) *settingsRefusal {
	if newHost == "" {
		return nil
	}
	typed = strings.TrimSuffix(strings.TrimSpace(typed), ".")
	if strings.EqualFold(typed, newHost) {
		return nil
	}
	rerr := settingsRefuse(http.StatusUnprocessableEntity, "This change moves the dashboard to %s at the next restart. Type %s in the confirm field to save it. Nothing was saved.", newHost, newHost)
	rerr.fields = map[string][]string{"edge.base_domain": {"moves the dashboard to " + newHost + ": type that address to confirm"}}
	return rerr
}

// settingsNextCode ends a refusal given after the 2FA code was accepted: each code works once.
const settingsNextCode = "Wait for the next 2FA code before you save again: each code works once. Nothing was saved."

// settingsCheckMove checks that every address newHost resolves to is an address of this server: one
// of its interfaces (Docker's left out), or one the current dashboard address resolves to (behind
// NAT). Loopback, link-local and unspecified addresses never count. It runs after the password check.
func (s *Server) settingsCheckMove(ctx context.Context, newHost string) *settingsRefusal {
	found, err := s.settingsLookup(ctx, newHost)
	if err != nil || len(found) == 0 {
		return settingsRefuse(http.StatusUnprocessableEntity, "%s does not resolve to an address. Add an A or AAAA record for it that points at this server. %s", newHost, settingsNextCode)
	}
	mine := s.settingsServerAddrs()
	if oldHost := s.cfg.AdminHostnameResolved(); oldHost != "" {
		if cur, err := s.settingsLookup(ctx, oldHost); err == nil {
			for _, a := range cur {
				// Intentional: filtered like the interfaces: Debian's /etc/hosts maps the host's own
				// name to 127.0.1.1, which would make any name resolving to it "this server".
				if a = a.Unmap(); settingsCountable(a) && !slices.Contains(mine, a) {
					mine = append(mine, a)
				}
			}
		}
	}
	var foreign []netip.Addr
	for _, a := range found {
		if !slices.Contains(mine, a.Unmap()) {
			foreign = append(foreign, a)
		}
	}
	if len(foreign) == 0 {
		return nil
	}
	names := func(as []netip.Addr) string {
		out := make([]string, 0, len(as))
		for _, a := range as {
			if t := a.Unmap().String(); !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
		if len(out) == 0 {
			return "none found"
		}
		return strings.Join(out, ", ")
	}
	return settingsRefuse(http.StatusUnprocessableEntity,
		"%s resolves to %s, and every address it resolves to must be an address of this server (this server: %s; not this server: %s). Point its DNS records at this server. %s",
		newHost, names(found), names(mine), names(foreign), settingsNextCode)
}

// --- history and restore ---

type settingsHistoryView struct {
	Unavailable string
	Blocked     string
	Tampered    bool
	Leaked      bool // with Tampered: the newest version is signed with a key declared leaked
	Unfinished  bool // with Leaked: the key change is not complete (every settings restore is refused)
	Version     int64
	Rows        []*settingsHistoryRow
	Has2FA      bool
	Err         string
	Keep        int // versions kept (settingsstore.KeepVersions)
}

type settingsHistoryRow struct {
	ID         int64
	At         int64
	Actor      string
	Source     string
	Note       string
	Valid      bool
	Leaked     bool     // not Valid: signed with a key declared leaked
	Changed    []string // vs the version before it (an empty document for the oldest kept)
	Oldest     bool
	Current    bool
	CanRestore bool
	Security   bool   // restoring it changes a security-tier key: password and 2FA code
	MoveHost   string // restoring it moves the dashboard to this address: confirm field
	RestoreWhy string
	SameAsNow  bool
}

func (s *Server) settingsBuildHistory(ctx context.Context, st *settingsState, username string) *settingsHistoryView {
	v := &settingsHistoryView{Tampered: st.tampered, Leaked: st.leaked, Unfinished: st.leaked && st.unfinished, Version: st.id(), Has2FA: s.security().totpEnabled(username), Keep: settingsstore.KeepVersions}
	if s.settings.Store == nil {
		v.Unavailable = "The dashboard settings are not available in this service. Settings come from config.yaml only."
		return v
	}
	if !st.tampered {
		v.Blocked = s.settingsBlocked(st)
	}
	hist, err := s.settings.Store.History(ctx, settingsstore.KeepVersions)
	if err != nil {
		s.log.Warn("settings history: read failed", "err", err)
		v.Err = "The settings history could not be read."
		return v
	}
	lock := s.settingsLock(st)
	sub := s.settingsDashboardSub(st)
	for i, h := range hist {
		row := &settingsHistoryRow{ID: h.ID, At: h.CreatedAt.Unix(), Actor: h.Actor, Source: h.Source, Note: h.Note, Valid: h.Valid, Current: i == 0}
		if h.Valid {
			var prev []byte
			prevOK := true
			if i+1 < len(hist) {
				prev, prevOK = hist[i+1].Doc, hist[i+1].Valid
			} else {
				row.Oldest = true
			}
			if prevOK {
				row.Changed, _ = config.DocumentChanged(prev, h.Doc)
			}
		}
		var leaked, unfinished bool
		if !h.Valid {
			leaked, unfinished = st.leak.of(ctx, h.ID)
		}
		switch {
		case leaked && unfinished:
			row.Leaked = true
			row.RestoreWhy = fmt.Sprintf("Review it with sudo mooring settings show %d. The key change is not complete, so sudo mooring settings restore is refused until it is; after that, accept it with sudo mooring settings restore %d --unverified --yes", h.ID, h.ID)
		case leaked:
			row.Leaked = true
			row.RestoreWhy = fmt.Sprintf("Review it with sudo mooring settings show %d; accept it with sudo mooring settings restore %d --unverified --yes", h.ID, h.ID)
		case !h.Valid:
			row.RestoreWhy = "Fails its integrity check"
		case row.Current:
		case v.Blocked != "" || st.tampered:
		default:
			vsNow, err := config.DocumentChanged(st.doc, h.Doc)
			switch {
			case err != nil:
				row.RestoreWhy = "Can't be read by this version"
			case len(vsNow) == 0:
				row.SameAsNow = true
			default:
				row.CanRestore = true
				for _, p := range vsNow {
					if k, _ := config.MovableByPath(p); k.Tier == config.TierSecurity {
						row.Security = true
					}
				}
				if row.Security && lock == config.SettingsLockSecurity {
					row.CanRestore, row.RestoreWhy = false, "Changes a security setting (settings_lock: security)"
				}
				if slices.Contains(vsNow, "edge.base_domain") && sub != "" && !st.fileSets("edge.base_domain") {
					if base := settingsInputValue(h.Doc, "edge.base_domain", settingsKindText); base != "" {
						row.MoveHost = sub + "." + base
					}
				}
			}
		}
		v.Rows = append(v.Rows, row)
	}
	return v
}

// handleSettingsHistory is GET /settings/history.
func (s *Server) handleSettingsHistory(w http.ResponseWriter, r *http.Request) {
	st := s.settingsLoad(r.Context())
	h := s.settingsBuildHistory(r.Context(), st, sessionUser(r))
	s.renderSettings(w, r, http.StatusOK, "settings_history.html", "Settings history", &settingsPage{Hist: h})
}

// handleSettingsRestore is POST /settings/restore: an older version's document becomes a new version.
func (s *Server) handleSettingsRestore(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	st := s.settingsLoad(r.Context())
	id, rerr := s.settingsRestore(r, st)
	if rerr != nil {
		if rerr.status == http.StatusConflict {
			st = s.settingsReload(r.Context(), st)
		}
		h := s.settingsBuildHistory(r.Context(), st, sessionUser(r))
		h.Err = rerr.shown(st, "Nothing was restored.")
		paths := make([]string, 0, len(rerr.fields))
		for p := range rerr.fields {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		for _, p := range paths {
			h.Err += " " + p + ": " + strings.Join(rerr.fields[p], "; ") + "."
		}
		s.renderSettings(w, r, rerr.status, "settings_history.html", "Settings history", &settingsPage{Hist: h})
		return
	}
	if id == 0 {
		http.Redirect(w, r, "/settings?unchanged=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?saved="+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Server) settingsRestore(r *http.Request, st *settingsState) (int64, *settingsRefusal) {
	if why := s.settingsBlocked(st); why != "" {
		return 0, settingsRefuseBlocked(st, why)
	}
	expect, ok := settingsExpectID(r)
	from, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("id")), 10, 64)
	if !ok || err != nil || from <= 0 {
		return 0, settingsRefuse(http.StatusBadRequest, "The form is incomplete. Reload the page and try again.")
	}
	if expect != st.id() {
		return 0, settingsRefuse(http.StatusConflict, settingsConflict)
	}
	v, err := s.settings.Store.Get(r.Context(), from)
	if errors.Is(err, settingsstore.ErrNotFound) {
		return 0, settingsRefuse(http.StatusNotFound, "Version %d is not in the history. Nothing was restored.", from)
	}
	if err != nil {
		s.log.Warn("settings restore: read failed", "err", err)
		return 0, settingsRefuse(http.StatusInternalServerError, "Version %d could not be read. Nothing was restored.", from)
	}
	if !v.Valid {
		switch leaked, unfinished := st.leak.of(r.Context(), from); {
		case leaked && unfinished:
			return 0, settingsRefuse(http.StatusConflict, "Version %d is signed with encryption_key_previous, which is declared leaked, so it can't be restored here. Review it with sudo mooring settings show %d. The key change is not complete, so sudo mooring settings restore is refused until it is; after that, accept it with sudo mooring settings restore %d --unverified --yes.", from, from, from)
		case leaked:
			return 0, settingsRefuse(http.StatusConflict, "Version %d is signed with encryption_key_previous, which is declared leaked, so it can't be restored here. Review it with sudo mooring settings show %d; accept it with sudo mooring settings restore %d --unverified --yes.", from, from, from)
		}
		return 0, settingsRefuse(http.StatusConflict, "Version %d fails its integrity check, so it can't be restored.", from)
	}
	changed, err := config.DocumentChanged(st.doc, v.Doc)
	if err != nil {
		return 0, settingsRefuse(http.StatusConflict, "Version %d can't be read by this version of Mooring, so it can't be restored.", from)
	}
	if len(changed) == 0 {
		return 0, nil
	}
	if rerr := settingsProxiesGuard(st, changed); rerr != nil {
		return 0, rerr
	}
	return s.settingsCommit(r, st, v.Doc, changed, expect, settingsstore.SourceRestore, fmt.Sprintf("restored from version %d", from), settingsstore.AuditRestore)
}
