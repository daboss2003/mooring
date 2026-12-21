package web

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
)

// The Backups screen lets the operator take, review, download, and delete encrypted
// snapshots of Mooring's own state (every app's config, definitions, routes, and
// already-encrypted secrets). The archive is AES-256-GCM-encrypted with the master
// key, so it's safe to keep or move off-box; restoring needs that same key.

type backupRow struct {
	ID       string
	When     int64 // unix seconds; the "ts" template renders it localised
	Size     string
	SHA      string
	Kind     string // "mooring-state" | "volume" | "postgres" | "mysql"
	Scope    string // "Mooring state" or "<app> / <volume>"
	Location string // "local" | "local+s3"
}

// BackupS3Status is the state of the backups.s3 destination, for the Backups page's status line.
// Sentence and Hint are plain operator text (s3.Explain's): never a provider's response, a
// credential or an object key.
type BackupS3Status struct {
	Configured bool // backups.s3 is set
	Bucket     string
	Endpoint   string
	Checked    bool      // a check has finished since Mooring started, or the uploads have shown the bucket's state
	OK         bool      // the bucket can be used
	At         time.Time // when that was last learned
	Sentence   string    // not OK: what is wrong. OK: a warning that doesn't stop uploads, or ""
	Hint       string    // what to do about Sentence
	// The last upload failed and none has worked since (zero and "" otherwise). One failed upload
	// does not make the bucket not OK.
	UploadFailedAt time.Time
	UploadProblem  string
}

// backupS3View is the status line as the template renders it. State is one of "off" (backups.s3
// not set), "pending" (not checked yet), "ok" and "failing".
type backupS3View struct {
	State    string
	Detail   bool // the viewer may see the bucket, the endpoint and the problem's text (see summary)
	Bucket   string
	Endpoint string
	At       int64  // unix seconds; the "ts" template renders it localised
	Problem  string // failing: what is wrong; ok: a warning, or ""
	Hint     string
	// The last upload failed and none has worked since. Not set while failing: Problem says it.
	UploadFailed   bool
	UploadFailedAt int64  // unix seconds
	UploadProblem  string // what went wrong; "" for a viewer without Detail
}

func backupS3ViewOf(src func() BackupS3Status) backupS3View {
	if src == nil {
		return backupS3View{State: "off"}
	}
	st := src()
	if !st.Configured {
		return backupS3View{State: "off"}
	}
	v := backupS3View{State: "pending", Detail: true, Bucket: st.Bucket, Endpoint: st.Endpoint}
	if !st.UploadFailedAt.IsZero() && (!st.Checked || st.OK) {
		v.UploadFailed, v.UploadFailedAt = true, st.UploadFailedAt.Unix()
		if v.UploadProblem = endSentence(st.UploadProblem); v.UploadProblem == "" {
			v.UploadProblem = "the request to the bucket failed."
		}
	}
	if !st.Checked {
		return v
	}
	v.At = st.At.Unix()
	v.Problem, v.Hint = endSentence(st.Sentence), endSentence(st.Hint)
	v.State = "ok"
	if !st.OK {
		v.State = "failing"
		if v.Problem == "" {
			v.Problem = "the last request to the bucket failed."
		}
	}
	return v
}

// summary is v for a role without "admin": the state only, and that the last upload failed. The
// bucket, the endpoint and the problems' texts (they name the bucket) are what the admin-only Security page shows for the
// archive bucket, so the Backups page, which every role can open, shows them to the same roles.
func (v backupS3View) summary() backupS3View {
	out := backupS3View{State: v.State, At: v.At, UploadFailed: v.UploadFailed}
	if v.Problem != "" {
		out.Problem = "a problem" // the template shows only that there is one
	}
	return out
}

// endSentence is s ending in a full stop (or its own closing punctuation).
func endSentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasSuffix(s, ".") || strings.HasSuffix(s, "!") || strings.HasSuffix(s, "?") {
		return s
	}
	return s + "."
}

func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request) {
	if s.backups == nil {
		notFound(w)
		return
	}
	data := tmplData{
		Title:         "Backups — Mooring",
		CSRFToken:     CSRFToken(r.Context()),
		Username:      sessionUser(r),
		BackupEnabled: s.backups.Available(),
		BackupS3:      backupS3ViewOf(s.backupS3),
		Error:         r.URL.Query().Get("err"),
	}
	if !s.canAdmin(data.Username) {
		data.BackupS3 = data.BackupS3.summary()
	}
	recs, err := s.backups.List(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	for _, rc := range recs {
		sha := rc.SHA256
		if len(sha) > 12 {
			sha = sha[:12]
		}
		scope := "Mooring state"
		if rc.Project != "" {
			scope = rc.Project
			if rc.Target != "" {
				scope += " / " + rc.Target
			}
		}
		loc := rc.Location
		if loc == "" {
			loc = "local"
		}
		data.BackupRows = append(data.BackupRows, backupRow{
			ID:   rc.ID,
			When: rc.CreatedAt,
			Size: humanBytes(uint64(max(rc.SizeBytes, 0))),
			SHA:  sha,
			Kind: rc.Kind, Scope: scope, Location: loc,
		})
	}
	s.render(w, r, "backups.html", data)
}

func (s *Server) handleBackupCreate(w http.ResponseWriter, r *http.Request) {
	if s.backups == nil || !s.backups.Available() {
		http.Error(w, "backups unavailable", http.StatusServiceUnavailable)
		return
	}
	_, err := s.backups.Create(r.Context(), time.Now())
	outcome := audit.OK
	dest := "/settings/backups"
	if err != nil {
		outcome = audit.Error
		dest = "/settings/backups?err=" + url.QueryEscape("backup failed: "+err.Error())
	}
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "backup_create",
		Outcome: outcome, Level: audit.Security,
	})
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *Server) handleBackupDelete(w http.ResponseWriter, r *http.Request) {
	if s.backups == nil {
		notFound(w)
		return
	}
	id := r.PostFormValue("id")
	err := s.backups.Delete(r.Context(), id)
	outcome := audit.OK
	if err != nil {
		outcome = audit.Error
	}
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "backup_delete",
		Target: id, Outcome: outcome, Level: audit.Security,
	})
	http.Redirect(w, r, "/settings/backups", http.StatusSeeOther)
}

// handleBackupDownload streams the encrypted archive (ciphertext — safe off-box). The
// id selects a catalogued record; the served path is always a generated <id>.mbk
// confined to the backups dir, never a client-supplied path.
func (s *Server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	if s.backups == nil {
		notFound(w)
		return
	}
	rec, ok, err := s.backups.Get(r.Context(), r.URL.Query().Get("id"))
	if err != nil || !ok {
		notFound(w)
		return
	}
	f, err := os.Open(s.backups.FilePath(rec)) // #nosec G703 -- the client only picks a catalogued record by its 24-hex id (Get); FilePath is the backups dir joined with the base name of the stored file, which Mooring writes as <id>.mbk
	if err != nil {
		notFound(w)
		return
	}
	defer f.Close()
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "backup_download",
		Target: rec.ID, Outcome: audit.OK, Level: audit.Security,
	})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="mooring-backup-`+rec.ID+`.mbk"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, f)
}
