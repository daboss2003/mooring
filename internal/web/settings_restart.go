package web

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/settingsstore"
)

// The Restart Mooring button: POST /settings/restart (owner, password and 2FA code). Deps.Settings.
// Restart checks the effective config and stops the service so that systemd starts it again. Once it
// has, any further request is answered "Mooring is restarting." before the password check.

const settingsRestartTimeout = 30 * time.Second

// restartBlockers names the work a restart now would cut short: deploys, app deletes and setup runs
// (their marks; a setup run from beginSetupRun to endSetupRun, its script and its save included), what
// holds the deploy slot (a deploy, a git fetch, a rollback, an app delete), the apps whose containers an
// operation is stopping and starting on purpose (the expected_down lease), and a settings save or restore.
func (s *Server) restartBlockers() []string {
	var out []string
	add := func(what string) {
		if !slices.Contains(out, what) {
			out = append(out, what)
		}
	}
	s.heldDownMu.Lock()
	for slug, held := range s.heldDown {
		if held[deployMarkID] > 0 {
			add("a deploy of " + slug)
		}
		if held[deleteMarkID] > 0 {
			add("the delete of " + slug)
		}
		for k := range held {
			if strings.HasPrefix(k, setupRunMarkPrefix) {
				add("a setup run of " + slug)
				break
			}
		}
	}
	s.heldDownMu.Unlock()
	s.leaseMu.Lock()
	for slug, n := range s.leaseHolders {
		if n > 0 {
			add("an operation on " + slug + " (a start, restart, rollout, deploy or certificate change)")
		}
	}
	s.leaseMu.Unlock()
	slices.Sort(out)
	if s.gitDeploy != nil {
		if s.gitDeploy.TryAcquire() {
			s.gitDeploy.Release()
		} else if len(out) == 0 {
			add("a deploy, git fetch, rollback or app delete")
		}
	}
	if s.settingsMu.TryLock() {
		s.settingsMu.Unlock()
	} else {
		add("a settings save or restore")
	}
	if len(out) == 0 && s.ForegroundBusy() {
		add("an operation started from the dashboard")
	}
	return out
}

// settingsRestartState is the Restart Mooring button's state for one Server.
type settingsRestartState struct {
	mu        sync.Mutex // one restart request at a time
	requested bool       // Restart returned nil: the service is stopping
	notes     []string   // what the check found that the start goes ahead with (Restart's notes)
}

// renderSettingsRestarting is the Restarting page. With notes it lists them and stays open (no reload
// after 10 s), so they can be read; without, it opens the settings again by itself.
func (s *Server) renderSettingsRestarting(w http.ResponseWriter, r *http.Request, status int, notes []string) {
	p := &settingsPage{tmplData: tmplData{SettingsRefresh: len(notes) == 0}}
	for _, n := range notes {
		p.RestartNotes = append(p.RestartNotes, restartNoteText(n))
	}
	s.renderSettings(w, r, status, "settings_restarting.html", "Restarting", p)
}

// restartNoteText is a note of Restart's as a sentence for the page: its first letter in upper case.
func restartNoteText(n string) string {
	if n != "" && n[0] >= 'a' && n[0] <= 'z' {
		return string(n[0]-'a'+'A') + n[1:]
	}
	return n
}

func (s *Server) settingsRestartRefused(w http.ResponseWriter, r *http.Request, status int, msg string) {
	st := s.settingsLoad(r.Context())
	v := s.settingsBuildView(st, sessionUser(r), nil)
	v.Err = msg
	s.renderSettings(w, r, status, "settings.html", "Settings", &settingsPage{Set: v})
}

// handleSettingsRestart is POST /settings/restart.
func (s *Server) handleSettingsRestart(w http.ResponseWriter, r *http.Request) {
	if s.settings.Restart == nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	rs := &s.settingsRestart
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.requested {
		// Before the password check: a double submit sends the same 2FA code again, which must not
		// count as a failed sign-in. The browser shows this answer, not the first one: the notes again.
		s.renderSettingsRestarting(w, r, http.StatusConflict, rs.notes)
		return
	}
	busy := func() bool {
		if b := s.restartBlockers(); len(b) > 0 {
			s.settingsRestartRefused(w, r, http.StatusConflict, "Mooring was not restarted: "+strings.Join(b, ", ")+" is running. Try again when it ends.")
			return true
		}
		return false
	}
	if busy() {
		return
	}
	switch s.reauth(r, settingsstore.AuditRestart, "mooring", true) {
	case reauthOK:
	case reauthNo2FA:
		s.settingsRestartRefused(w, r, http.StatusForbidden, "Set up two-factor sign-in to restart Mooring from the dashboard. Mooring was not restarted.")
		return
	case reauthLocked:
		s.settingsRestartRefused(w, r, http.StatusTooManyRequests, "Too many attempts. Try again later. Mooring was not restarted.")
		return
	case reauthReused:
		s.settingsRestartRefused(w, r, http.StatusUnprocessableEntity, reauthCodeUsed+" Mooring was not restarted.")
		return
	case reauthUnavailable:
		s.settingsRestartRefused(w, r, http.StatusServiceUnavailable, "Mooring could not check the sign-in lockout. Try again in a moment. Mooring was not restarted.")
		return
	case reauthBusy:
		s.settingsRestartRefused(w, r, http.StatusServiceUnavailable, "The server is busy. Try again in a moment. Mooring was not restarted.")
		return
	default:
		s.settingsRestartRefused(w, r, http.StatusForbidden, "The password or 2FA code is incorrect. Mooring was not restarted.")
		return
	}
	// Checked again: the password check takes a moment, and work may have started meanwhile.
	if busy() {
		return
	}
	actor := sessionUser(r)
	peer := ClientIP(r.Context()).String()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsRestartTimeout)
	defer cancel()
	notes, err := s.settings.Restart(ctx, actor)
	if err != nil {
		_ = s.audit.Log(ctx, audit.Event{Actor: actor, IP: peer, Action: settingsstore.AuditRestart, Target: "mooring", Outcome: audit.Error, Level: audit.Security, Detail: "refused: " + err.Error()})
		s.settingsRestartRefused(w, r, http.StatusConflict, "Mooring was not restarted: "+err.Error())
		return
	}
	rs.requested, rs.notes = true, notes
	_ = s.audit.Log(ctx, audit.Event{Actor: actor, IP: peer, Action: settingsstore.AuditRestart, Target: "mooring", Outcome: audit.OK, Level: audit.Security, Detail: "restart requested from the dashboard"})
	s.renderSettingsRestarting(w, r, http.StatusOK, notes)
}
