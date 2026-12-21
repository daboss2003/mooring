package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/backupstore"
)

// withBackups attaches an enabled backup store (same package, so we can set the
// unexported field) keyed with the test's 32-zero master key.
func withBackups(t *testing.T, e *testEnv) {
	t.Helper()
	e.srv.backups = backupstore.New(e.srv.db, t.TempDir(), make([]byte, 32))
	if !e.srv.backups.Available() {
		t.Fatal("backup store should be available")
	}
}

func TestBackupsScreenCreateListDelete(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	withBackups(t, e)
	sess, _ := e.login(t, "127.0.0.1:1", testPassword, "")

	// Empty state renders with the create action, and names the button as it is labelled.
	get := e.req(t, "GET", "/settings/backups", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil)
	if get.StatusCode != http.StatusOK {
		t.Fatalf("GET /settings/backups = %d", get.StatusCode)
	}
	csrf := cookieByName(get, e.srv.csrfCookieName())
	if csrf == nil {
		t.Fatal("no CSRF cookie on the backups page")
	}
	empty := readBody(get)
	if !strings.Contains(empty, `>Back up state now</button>`) || !strings.Contains(empty, "Click <strong>Back up state now</strong>") {
		t.Error("enabled backups screen should show the create action and name it as labelled")
	}
	if strings.Contains(empty, "Back up now") {
		t.Error("the empty state names a button that is not on the page")
	}
	// The restore commands scroll inside their own box on a narrow screen.
	if strings.Count(empty, `<div class="table-scroll"><pre class="mono">mooring restore`) != 2 {
		t.Error("the restore commands are not wrapped in .table-scroll")
	}

	// Create a backup via the real handler.
	post := e.req(t, "POST", "/settings/backups/create", "127.0.0.1:1",
		map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf},
		map[string][]string{"csrf_token": {csrf.Value}})
	if post.StatusCode != http.StatusSeeOther {
		t.Fatalf("create = %d, want 303", post.StatusCode)
	}
	recs, _ := e.srv.backups.List(context.Background())
	if len(recs) != 1 {
		t.Fatalf("expected 1 backup after create, got %d", len(recs))
	}
	id := recs[0].ID

	// It shows on the page with a download link.
	body := readBody(e.req(t, "GET", "/settings/backups", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil))
	if !strings.Contains(body, "/settings/backups/download?id="+id) {
		t.Error("created backup should appear with a download link")
	}

	// Download streams the (encrypted) archive.
	dl := e.req(t, "GET", "/settings/backups/download?id="+id, "127.0.0.1:1", nil, []*http.Cookie{sess}, nil)
	if dl.StatusCode != http.StatusOK || !strings.Contains(dl.Header.Get("Content-Disposition"), id) {
		t.Errorf("download = %d, disp %q", dl.StatusCode, dl.Header.Get("Content-Disposition"))
	}

	// Delete via the real handler.
	del := e.req(t, "POST", "/settings/backups/delete", "127.0.0.1:1",
		map[string]string{"Origin": "https://example.com"},
		[]*http.Cookie{sess, csrf},
		map[string][]string{"csrf_token": {csrf.Value}, "id": {id}})
	if del.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete = %d, want 303", del.StatusCode)
	}
	if recs, _ := e.srv.backups.List(context.Background()); len(recs) != 0 {
		t.Error("backup still listed after delete")
	}
}

// backupsPage renders the Backups page with src as the backups.s3 state.
func backupsPage(t *testing.T, src func() BackupS3Status) string {
	t.Helper()
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	withBackups(t, e)
	e.srv.backupS3 = src
	sess, _ := e.login(t, "127.0.0.1:1", testPassword, "")
	resp := e.req(t, "GET", "/settings/backups", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /settings/backups = %d", resp.StatusCode)
	}
	return readBody(resp)
}

// copiesLine is the page from the status line to the Snapshots panel.
func copiesLine(t *testing.T, body string) string {
	t.Helper()
	i := strings.Index(body, `id="backup-copies"`)
	j := strings.Index(body, `<section class="panel">`)
	if i < 0 || j < i {
		t.Fatalf("no status line on the Backups page:\n%s", body)
	}
	return body[i:j]
}

// The status line says where copies go and the state of the S3 bucket, in each state.
func TestBackupsPageS3StatusLine(t *testing.T) {
	at := time.Date(2026, 11, 25, 10, 30, 0, 0, time.UTC)
	ts := `<time data-ts="` + strconv.FormatInt(at.Unix(), 10) + `">`
	bucket := `in the S3 bucket <code>bk-one</code> at <code>s3.example.com</code>.`

	t.Run("not configured", func(t *testing.T) {
		for _, src := range []func() BackupS3Status{nil, func() BackupS3Status { return BackupS3Status{} }} {
			line := copiesLine(t, backupsPage(t, src))
			if !strings.Contains(line, "Copies are kept on this server only.") || !strings.Contains(line, "<code>backups.s3</code>") {
				t.Errorf("line = %s", line)
			}
			for _, bad := range []string{"pill", `role="alert"`, "notice", "S3 bucket <code>"} {
				if strings.Contains(line, bad) {
					t.Errorf("local-only line shows %q: %s", bad, line)
				}
			}
		}
	})
	t.Run("not checked yet", func(t *testing.T) {
		line := copiesLine(t, backupsPage(t, func() BackupS3Status {
			return BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com"}
		}))
		if !strings.Contains(line, bucket) || !strings.Contains(line, `<span class="muted">Not checked yet.</span>`) {
			t.Errorf("line = %s", line)
		}
		for _, bad := range []string{"pill", `role="alert"`, "notice", "<time"} {
			if strings.Contains(line, bad) {
				t.Errorf("unchecked line shows %q: %s", bad, line)
			}
		}
	})
	t.Run("ok", func(t *testing.T) {
		line := copiesLine(t, backupsPage(t, func() BackupS3Status {
			return BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com", Checked: true, OK: true, At: at}
		}))
		if !strings.Contains(line, bucket) || !strings.Contains(line, `<span class="pill pill-ok">OK</span> <span class="muted">checked `+ts) {
			t.Errorf("line = %s", line)
		}
		for _, bad := range []string{"pill-down", `role="alert"`, "notice", "Not checked"} {
			if strings.Contains(line, bad) {
				t.Errorf("ok line shows %q: %s", bad, line)
			}
		}
	})
	t.Run("ok with a warning", func(t *testing.T) {
		line := copiesLine(t, backupsPage(t, func() BackupS3Status {
			return BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com", Checked: true, OK: true, At: at,
				Sentence: "the key can't delete in bucket bk-one", Hint: "allow the key to delete"}
		}))
		if !strings.Contains(line, `<span class="pill pill-ok">OK</span>`) ||
			!strings.Contains(line, `<div class="notice notice-warn" role="status">The S3 bucket works, with one problem: the key can&#39;t delete in bucket bk-one. <strong>What to do:</strong> allow the key to delete.</div>`) {
			t.Errorf("line = %s", line)
		}
		if strings.Contains(line, `role="alert"`) || strings.Contains(line, "pill-down") {
			t.Errorf("a warning is shown as a failure: %s", line)
		}
	})
	t.Run("failing", func(t *testing.T) {
		line := copiesLine(t, backupsPage(t, func() BackupS3Status {
			return BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com", Checked: true, At: at,
				Sentence: "bucket bk-one doesn't exist", Hint: "create the bucket, or fix the name in config.yaml"}
		}))
		if !strings.Contains(line, "Copies should also go to the S3 bucket <code>bk-one</code> at <code>s3.example.com</code>.") ||
			!strings.Contains(line, `<span class="pill pill-down">Not working</span> <span class="muted">checked `+ts) ||
			!strings.Contains(line, `<div class="error" role="alert">New copies stay on this server only until the S3 bucket works. Reason: bucket bk-one doesn&#39;t exist. <strong>What to do:</strong> create the bucket, or fix the name in config.yaml.</div>`) {
			t.Errorf("line = %s", line)
		}
		// Next to "Not working" the line must not say copies are kept in the bucket.
		if strings.Contains(line, "Copies are kept") || strings.Contains(line, "and in the S3 bucket") {
			t.Errorf("a failing bucket is described as holding copies: %s", line)
		}
		if strings.Contains(line, "pill-ok") {
			t.Errorf("a failing bucket is shown as OK: %s", line)
		}
	})
	t.Run("escaped", func(t *testing.T) {
		line := copiesLine(t, backupsPage(t, func() BackupS3Status {
			return BackupS3Status{Configured: true, Bucket: "<b>bk</b>", Endpoint: `"><script>x</script>`, Checked: true, At: at,
				Sentence: "<img src=x onerror=alert(1)>", Hint: "<script>alert(2)</script>"}
		}))
		for _, bad := range []string{"<b>bk</b>", "<script>", "<img src=x"} {
			if strings.Contains(line, bad) {
				t.Errorf("unescaped %q in: %s", bad, line)
			}
		}
		if !strings.Contains(line, "&lt;img src=x onerror=alert(1)&gt;") {
			t.Errorf("the sentence is missing: %s", line)
		}
	})
}

// A role without "admin" (it can't open the Security page, which is where the archive bucket's
// problem is shown) sees the bucket's state, never its name, its endpoint or the problem's text.
func TestBackupsPageS3StatusLineForNonAdmins(t *testing.T) {
	at := time.Date(2026, 11, 25, 10, 30, 0, 0, time.UTC)
	states := map[string]struct {
		st   BackupS3Status
		want []string
	}{
		"not checked yet": {BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com"},
			[]string{"Copies are kept on this server and in an S3 bucket.", "Not checked yet."}},
		"ok": {BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com", Checked: true, OK: true, At: at},
			[]string{"Copies are kept on this server and in an S3 bucket.", `<span class="pill pill-ok">OK</span>`}},
		"ok with a warning": {BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com", Checked: true, OK: true, At: at,
			Sentence: "the key can't delete in bucket bk-one", Hint: "allow the key to delete"},
			[]string{`<span class="pill pill-ok">OK</span>`, `<div class="notice notice-warn" role="status">The S3 bucket works, with one problem. An owner sees what it is on this page.</div>`}},
		"failing": {BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com", Checked: true, At: at,
			Sentence: "bucket bk-one doesn't exist", Hint: "create the bucket, or fix the name in config.yaml"},
			[]string{"Copies should also go to an S3 bucket.", `<span class="pill pill-down">Not working</span>`, `<div class="error" role="alert">New copies stay on this server only until the S3 bucket works. Ask an owner: they see the reason on this page.</div>`}},
	}
	for name, tc := range states {
		for _, user := range []string{"vie", "dep"} {
			t.Run(name+"/"+user, func(t *testing.T) {
				e := securityEnv(t, nil)
				withBackups(t, e)
				e.srv.backupS3 = func() BackupS3Status { return tc.st }
				resp, body := e.get(t, "/settings/backups", e.loginAs(t, user))
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("GET /settings/backups = %d", resp.StatusCode)
				}
				line := copiesLine(t, body)
				for _, w := range tc.want {
					if !strings.Contains(line, w) {
						t.Errorf("missing %q in: %s", w, line)
					}
				}
				if name == "failing" && strings.Contains(line, "Copies are kept") {
					t.Errorf("a failing bucket is described as holding copies: %s", line)
				}
				for _, bad := range []string{"bk-one", "s3.example.com", "What to do", "Reason:", "allow the key", "create the bucket"} {
					if strings.Contains(body, bad) {
						t.Errorf("a %s sees %q: %s", user, bad, line)
					}
				}
				// The owner-only actions are not offered: those routes answer 403 for this role.
				for _, bad := range []string{"/settings/backups/create", "/settings/backups/download", "/settings/backups/delete", "Click <strong>Back up state now</strong>"} {
					if strings.Contains(body, bad) {
						t.Errorf("a %s is offered %q", user, bad)
					}
				}
				if !strings.Contains(body, "No backups yet. An owner can take one.") {
					t.Errorf("a %s is not told who can take a backup:\n%s", user, body)
				}
			})
		}
	}
	// The owner on the same server still sees the bucket and the reason.
	e := securityEnv(t, nil)
	withBackups(t, e)
	e.srv.backupS3 = func() BackupS3Status { return states["failing"].st }
	_, body := e.get(t, "/settings/backups", e.loginAs(t, "operator"))
	if line := copiesLine(t, body); !strings.Contains(line, "<code>bk-one</code> at <code>s3.example.com</code>") || !strings.Contains(line, "create the bucket") {
		t.Errorf("owner line = %s", line)
	}
	if !strings.Contains(body, `action="/settings/backups/create"`) || !strings.Contains(body, "Click <strong>Back up state now</strong>") {
		t.Errorf("the owner is not offered the backup action:\n%s", body)
	}
}

// With no encryption key there are no backups, so no status line either.
func TestBackupsPageNoStatusLineWhenUnavailable(t *testing.T) {
	e := buildServer(t, []string{"127.0.0.1/32"}, false, nil, "")
	e.srv.backups = backupstore.New(e.srv.db, t.TempDir(), nil)
	if e.srv.backups.Available() {
		t.Skip("a store without a key is available")
	}
	e.srv.backupS3 = func() BackupS3Status {
		return BackupS3Status{Configured: true, Bucket: "bk-one", Checked: true, OK: true}
	}
	sess, _ := e.login(t, "127.0.0.1:1", testPassword, "")
	body := readBody(e.req(t, "GET", "/settings/backups", "127.0.0.1:1", nil, []*http.Cookie{sess}, nil))
	if strings.Contains(body, `id="backup-copies"`) || !strings.Contains(body, "Backups are unavailable") {
		t.Error("the status line is shown although backups are unavailable")
	}
}

func TestBackupS3ViewOf(t *testing.T) {
	v := backupS3ViewOf(func() BackupS3Status { return BackupS3Status{Configured: true, Checked: true} })
	if v.State != "failing" || v.Problem == "" {
		t.Errorf("a failing bucket without a sentence: %+v", v)
	}
}

// One failed upload does not make the bucket "Not working": the page says the last upload failed,
// with the reason for an owner, next to whatever the bucket's state is, until an upload works. A
// bucket that is failing shows its reason instead.
func TestBackupsPageLastUploadFailed(t *testing.T) {
	at := time.Date(2026, 11, 25, 10, 30, 0, 0, time.UTC)
	failedAt := at.Add(2 * time.Hour)
	base := BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com",
		UploadFailedAt: failedAt, UploadProblem: "the storage provider is failing or throttling requests"}
	with := func(f func(*BackupS3Status)) BackupS3Status { st := base; f(&st); return st }
	const ownerStart = `<div class="notice notice-warn" role="status" id="backup-upload-failed">The last upload failed (<time data-ts="`
	ownerEnd := strconv.FormatInt(failedAt.Unix(), 10) + `">`
	const ownerText = `</time>): the storage provider is failing or throttling requests. It is tried again at the next backup.</div>`
	const otherText = `<div class="notice notice-warn" role="status" id="backup-upload-failed">The last upload failed. An owner sees the reason on this page.</div>`
	states := []struct {
		name    string
		st      BackupS3Status
		shown   bool
		alsoHas string
	}{
		{"not checked yet", base, true, "Not checked yet."},
		{"ok", with(func(st *BackupS3Status) { st.Checked, st.OK, st.At = true, true, at }), true, `<span class="pill pill-ok">OK</span>`},
		{"ok with a warning", with(func(st *BackupS3Status) {
			st.Checked, st.OK, st.At, st.Sentence = true, true, at, "the key can't delete in bucket bk-one"
		}), true, "The S3 bucket works, with one problem"},
		{"failing", with(func(st *BackupS3Status) { st.Checked, st.At, st.Sentence = true, at, "bucket bk-one doesn't exist" }), false,
			`<span class="pill pill-down">Not working</span>`},
		{"no failed upload", BackupS3Status{Configured: true, Bucket: "bk-one", Endpoint: "s3.example.com", Checked: true, OK: true, At: at}, false,
			`<span class="pill pill-ok">OK</span>`},
	}
	for _, tc := range states {
		t.Run(tc.name+"/owner", func(t *testing.T) {
			line := copiesLine(t, backupsPage(t, func() BackupS3Status { return tc.st }))
			i := strings.Index(line, ownerStart)
			if (i >= 0) != tc.shown || strings.Count(line, "backup-upload-failed") > 1 {
				t.Fatalf("notice shown = %v, want %v: %s", i >= 0, tc.shown, line)
			}
			if tc.shown && (!strings.HasPrefix(line[i+len(ownerStart):], ownerEnd) || !strings.Contains(line[i:], ownerText)) {
				t.Errorf("notice text: %s", line[i:])
			}
			if !strings.Contains(line, tc.alsoHas) {
				t.Errorf("missing %q: %s", tc.alsoHas, line)
			}
			// A failed upload alone never turns the line into "Not working".
			if tc.name != "failing" && (strings.Contains(line, "pill-down") || strings.Contains(line, `role="alert"`)) {
				t.Errorf("one failed upload is shown as a failing bucket: %s", line)
			}
		})
		t.Run(tc.name+"/not an owner", func(t *testing.T) {
			e := securityEnv(t, nil)
			withBackups(t, e)
			e.srv.backupS3 = func() BackupS3Status { return tc.st }
			_, body := e.get(t, "/settings/backups", e.loginAs(t, "vie"))
			line := copiesLine(t, body)
			if got := strings.Contains(line, otherText); got != tc.shown {
				t.Fatalf("notice shown = %v, want %v: %s", got, tc.shown, line)
			}
			for _, bad := range []string{"throttling", "bk-one", "s3.example.com", "It is tried again"} {
				if strings.Contains(body, bad) {
					t.Errorf("a viewer sees %q: %s", bad, line)
				}
			}
		})
	}
	t.Run("escaped and without a sentence", func(t *testing.T) {
		line := copiesLine(t, backupsPage(t, func() BackupS3Status {
			return with(func(st *BackupS3Status) { st.UploadProblem = "<script>alert(1)</script>" })
		}))
		if strings.Contains(line, "<script>") || !strings.Contains(line, "&lt;script&gt;alert(1)&lt;/script&gt;. It is tried again at the next backup.") {
			t.Errorf("line = %s", line)
		}
		line = copiesLine(t, backupsPage(t, func() BackupS3Status { return with(func(st *BackupS3Status) { st.UploadProblem = "" }) }))
		if !strings.Contains(line, "</time>): the request to the bucket failed. It is tried again at the next backup.") {
			t.Errorf("no sentence: %s", line)
		}
	})
}
