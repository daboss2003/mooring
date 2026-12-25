package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/compose"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/gitstore"
)

// M6 repo-path GitOps (plan §7.6). The read plane fetches the configured ref into
// a per-app bare object store and shows a hostile-data-safe diff; the write plane
// promotes ONE reviewed commit sha: §5.6-validate the cat-file'd compose bytes,
// archive-extract the pinned tree into a Mooring-owned run dir, materialize
// config files + env, then `docker compose up`. The webhook is FETCH-ONLY: it
// never reads a ref/sha from the payload and only triggers the same gated promote.

const (
	// webhookReplayWindow bounds how stale a signed webhook timestamp may be.
	webhookReplayWindow = 5 * time.Minute
	// webhookForwardSkew is the allowed clock skew INTO the future (a CI runner
	// whose clock runs slightly ahead). A timestamp is valid for an arrival window
	// of [ts-window, ts+window+skew]; the nonce must be remembered for at least
	// that full span (window+skew) or a skewed timestamp could be replayed in the
	// sliver after the nonce is forgotten but before the timestamp expires.
	webhookForwardSkew = 60 * time.Second
	// webhookNonceTTL keeps a used nonce at least as long as any timestamp signed
	// with it can remain valid.
	webhookNonceTTL = webhookReplayWindow + webhookForwardSkew
	// gitDeployTimeout caps a whole fetch → build → `docker compose up` for one deploy (both the
	// interactive stream and the webhook/poller background path use it). On expiry the exec wrapper
	// SIGKILLs the compose process group, surfacing as "docker compose up failed: signal: killed".
	// Sized for a cold, from-scratch build on a CPU-constrained box: `npm ci` + a bundler build for
	// several services, plus image export, can legitimately run past a quarter hour when the host CPU
	// is contended (a build competing with the running app). Too tight a cap kills an otherwise-healthy
	// deploy midway; 45m gives a slow box room while still bounding a genuinely stuck deploy.
	gitDeployTimeout = 45 * time.Minute
	// gitFetchTimeout caps a single network git fetch, independent of the larger
	// deploy cap. A read-plane fetch must never hold the shared single-flight gate for
	// a deploy-sized window — a slow/hostile repo endpoint (slow-loris, tarpit) would
	// otherwise block manual deploys, webhooks, and provisioning behind it.
	gitFetchTimeout = 90 * time.Second
	// maxWebhookNonceLen bounds the nonce header so a hostile client can't bloat
	// the in-memory replay cache key.
	maxWebhookNonceLen = 128
)

// deployLeaseEvery is how often a deploy renews the app's expected_down lease while it holds it (a variable so
// tests can shrink it).
var deployLeaseEvery = 5 * time.Minute

// --- in-memory webhook replay (nonce) cache ---

// nonceCache remembers recently-seen (token,nonce) pairs to make each signed
// webhook single-use within the replay window. It is self-sweeping (no background
// goroutine) and capacity-capped so a flood can't grow it unbounded.
type nonceCache struct {
	mu        sync.Mutex
	ttl       time.Duration
	seen      map[string]time.Time
	lastSweep time.Time
}

func newNonceCache(ttl time.Duration) *nonceCache {
	return &nonceCache{ttl: ttl, seen: make(map[string]time.Time), lastSweep: time.Now()}
}

// has reports whether key was recorded within the TTL, without recording it.
func (n *nonceCache) has(key string) bool {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	t, ok := n.seen[key]
	return ok && now.Sub(t) <= n.ttl
}

// seenOrAdd records key and reports whether it was already present within the TTL
// (a replay). Caller must have already verified the signature + timestamp window.
func (n *nonceCache) seenOrAdd(key string) bool {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	if now.Sub(n.lastSweep) > n.ttl {
		for k, t := range n.seen {
			if now.Sub(t) > n.ttl {
				delete(n.seen, k)
			}
		}
		n.lastSweep = now
	}
	if t, ok := n.seen[key]; ok && now.Sub(t) <= n.ttl {
		return true
	}
	if len(n.seen) > 100_000 { // flood backstop: window-based reset
		n.seen = make(map[string]time.Time)
	}
	n.seen[key] = now
	return false
}

// --- one-time webhook-token flash ---

// tokenFlash hands the freshly-rotated webhook URL token and signing secret to the
// operator's NEXT page render WITHOUT ever putting either in a URL/redirect (which
// would persist in browser history and any full-URL access log). The redirect
// carries only an opaque, single-use, short-lived handle; the values live
// server-side until the matching GET consumes them once. Bound to (handle, project,
// session) — a different page, or another signed-in user holding the handle,
// cannot pull them (review: token in redirect query param).
type tokenFlash struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]flashEntry
}

type flashEntry struct {
	token   string
	secret  string
	project string
	owner   string // flashOwner of the session that rotated
	exp     time.Time
}

func newTokenFlash(ttl time.Duration) *tokenFlash {
	return &tokenFlash{ttl: ttl, m: make(map[string]flashEntry)}
}

// put stores token and secret for (project, owner) and returns a fresh opaque handle.
func (f *tokenFlash) put(project, owner, token, secret string) string {
	handle := crypto.RandomToken(18)
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, e := range f.m { // opportunistic sweep
		if now.After(e.exp) {
			delete(f.m, k)
		}
	}
	if len(f.m) > 1024 { // flood backstop
		f.m = make(map[string]flashEntry)
	}
	f.m[handle] = flashEntry{token: token, secret: secret, project: project, owner: owner, exp: now.Add(f.ttl)}
	return handle
}

// take consumes the values for (handle, project, owner) exactly once.
func (f *tokenFlash) take(handle, project, owner string) (token, secret string, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, found := f.m[handle]
	if !found {
		return "", "", false
	}
	// Intentional: the handle is consumed even when the project, session or expiry check fails —
	// a wrong presenter must not leave the secret waiting for a second attempt.
	delete(f.m, handle)
	if time.Now().After(e.exp) || e.project != project {
		return "", "", false
	}
	// An empty binding never matches: a request without a session cookie gets nothing.
	if owner == "" || !crypto.ConstantTimeEqualString(e.owner, owner) {
		return "", "", false
	}
	return e.token, e.secret, true
}

// flashOwner identifies the session a webhook flash belongs to: a hash of the session cookie, so
// the raw session id is not kept in a second place. "" without the cookie. Both callers sit
// behind requireAuth/requirePerm, which have already validated that cookie.
func (s *Server) flashOwner(r *http.Request) string {
	c, err := r.Cookie(s.cookieName())
	if err != nil || c.Value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("webhook-flash\x00" + c.Value))
	return hex.EncodeToString(sum[:])
}

// --- repo layout (Mooring-owned) ---

// gitObjectDir is the per-app bare object store. It lives UNDER DataDir (which the
// §5.6 validator marks protected): an app bind can never reach it.
func (s *Server) gitObjectDir(slug string) string {
	return filepath.Join(s.cfg.DataDir, "git", slug+".git")
}

// appsRoot is the Mooring-owned tree holding every app's run dir. It is a
// SIBLING of DataDir (outside it) so legitimate binds under a run dir don't trip
// the "DataDir is protected" §5.6 defense-in-depth check, while the DB/keys (in
// DataDir) stay unreachable. Shared by git-backed (M6) and provisioned (M8) apps.
func (s *Server) appsRoot() string { return s.cfg.DataDir + "-apps" }

// appRunDir is the per-app checkout/run directory under appsRoot.
func (s *Server) appRunDir(slug string) string {
	return filepath.Join(s.appsRoot(), slug)
}

// --- view model ---

type gitDiffView struct {
	CommitsBehind int
	Truncated     bool
	Commits       []git.CommitInfo
	Files         []git.FileChange
}

type gitView struct {
	Configured          bool
	Protected           bool // a protected project: no previews are offered (handlePreviewToggle refuses them)
	Project             string
	RepoURL             string
	Ref                 string
	ComposePath         string
	DockerfilePath      string
	BuildPolicy         string
	AutoDeploy          bool
	CredKind            string
	HasWebhook          bool
	WebhookToken        string // shown ONCE, right after a rotate
	WebhookSecret       string // the signing secret; shown ONCE with the token, to the session that rotated
	WebhookBase         string // https://host the webhook URLs are shown under (Automation page)
	WebhookNoHost       bool   // the dashboard has no hostname, so WebhookBase is a placeholder
	DeployedCommit      string
	StagedCommit        string
	UpdateState         string
	CommitsBehind       int
	LastFetchAt         int64 // unix seconds; the "ts" template renders it localised; 0 ⇒ "never"
	LastFetchError      string
	Diff                *gitDiffView
	WriteDisabledReason string
	Versions            []definition.VersionMeta // deploy/edit history; rows with a Commit are rollback targets
	PreviewEnabled      bool                     // per-PR preview environments opt-in
	CanReinstallKey     bool                     // OAuth-connected github repo → offer "reinstall deploy key" (repairs a drifted key)
	Tab                 string                   // active git sub-page: overview | history | deploylogs | connection | automation (for the sub-nav)
	CSRFToken           string                   // carried on the view so shared partials (git_repo_form) can reach it (inside a partial, $ is the arg, not root)
	CanDeploy           bool                     // tmplData.CanDeploy, set by render, for the shared sub-nav (git_subnav) for the same reason
	// Deploy-history pagination (History sub-page only). Versions holds ONE page; the URLs are "" when
	// there is no newer/older page. FirstPage marks page 1 so the newest row shows "(current)".
	VersionsPrevURL string
	VersionsNextURL string
	FirstPage       bool
	ReleaseID       int64 // the deployed release's version: never offered for deletion
	// Deploy logs sub-page (deploylogs.go): the list, or one log's page.
	DeployLogs []deployLogRow
	DeployLog  *deployLogView
}

func shortSha(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func isFullSha40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// --- config form (GET/POST) ---

func (s *Server) handleGitNew(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	s.render(w, r, "git.html", tmplData{
		Title:         "Connect a repository",
		CSRFToken:     CSRFToken(r.Context()),
		Username:      sessionUser(r),
		GitHubEnabled: s.githubEnabled(),
		Git:           &gitView{Configured: false, BuildPolicy: "never", Ref: "refs/heads/main", ComposePath: "docker-compose.yml", CSRFToken: CSRFToken(r.Context())},
	})
}

// gitViewFor returns the repo status (with diff) for an app, or nil if no repo is
// connected. It surfaces "what changed / deploy" on the app detail page, reusing the
// same data the dedicated git page shows.
func (s *Server) gitViewFor(ctx context.Context, project string) *gitView {
	if s.gitStore == nil {
		return nil
	}
	cfg, ok, err := s.gitStore.Get(ctx, project)
	if err != nil || !ok {
		return nil
	}
	gv := &gitView{
		Configured: true, Project: project,
		RepoURL: cfg.RepoURL, Ref: cfg.Ref, ComposePath: cfg.ComposePath,
		BuildPolicy: cfg.BuildPolicy, AutoDeploy: cfg.AutoDeploy, CredKind: cfg.CredKind,
		HasWebhook: cfg.HasWebhook, DeployedCommit: cfg.DeployedCommit, StagedCommit: cfg.StagedCommit,
		UpdateState: cfg.UpdateState, CommitsBehind: cfg.CommitsBehind, LastFetchError: cfg.LastFetchError,
		WriteDisabledReason: s.writeDisabledReason(),
	}
	if cfg.LastFetchAt > 0 {
		gv.LastFetchAt = cfg.LastFetchAt
	}
	gv.Diff = s.buildDiff(ctx, project, cfg)
	return gv
}

// gitPageView builds the FULL git page view model — the base summary (gitViewFor) plus the fields
// only the git sub-pages need: deploy history, preview-envs state and the reinstall-key eligibility.
// The one-time webhook flash is consumed by the Automation page alone (handleGitAutomation). A project with no git config comes back Configured=false so the
// Overview can show the connect form.
func (s *Server) gitPageView(r *http.Request, project string) *gitView {
	gv := s.gitViewFor(r.Context(), project)
	if gv == nil { // not connected yet — a minimal view for the connect form
		return &gitView{
			Project: project, BuildPolicy: "never", Ref: "refs/heads/main",
			ComposePath: "docker-compose.yml", WriteDisabledReason: s.writeDisabledReason(),
		}
	}
	if cfg, ok, err := s.gitStore.Get(r.Context(), project); err == nil && ok {
		gv.DockerfilePath = cfg.DockerfilePath
		gv.PreviewEnabled = cfg.PreviewEnabled
		// Reinstall-key is offered only when the OAuth app is set up AND this app points at a
		// github.com repo (the reconnect handler re-checks the OAuth authorization).
		if s.githubEnabled() {
			if _, _, gok := parseGitHubRepo(cfg.RepoURL); gok {
				gv.CanReinstallKey = true
			}
		}
	}
	return gv
}

// renderGitPage renders one of the four git sub-pages with the shared view + active tab.
func (s *Server) renderGitPage(w http.ResponseWriter, r *http.Request, tmpl, title string, gv *gitView, tab string) {
	gv.Tab = tab
	gv.CSRFToken = CSRFToken(r.Context())
	s.render(w, r, tmpl, tmplData{
		Title:     title + " — " + gv.Project,
		CSRFToken: CSRFToken(r.Context()),
		Username:  sessionUser(r),
		Project:   gv.Project,
		Git:       gv,
	})
}

// handleGitGet is the git Overview: connection status + the pending-update/deploy flow (and, for a
// not-yet-connected app, the connect form). The deploy history, connection settings, and webhook/
// preview automation each live on their own sub-page (mirrors Alerts → Channels/Rules).
func (s *Server) handleGitGet(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	s.renderGitPage(w, r, "git.html", "Repository", s.gitPageView(r, project), "overview")
}

// handleGitHistory is the Deploy-history sub-page (rollback + trim).
func (s *Server) handleGitHistory(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	gv := s.gitPageView(r, project)
	if !gv.Configured { // nothing to show until a repo is connected
		http.Redirect(w, r, "/apps/"+url.PathEscape(project)+"/git", http.StatusSeeOther)
		return
	}
	// Paginate the deploy history (it grows unbounded — one row per deploy AND per dashboard tweak).
	const pageSize = 20
	page := 1
	if p, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && p > 1 {
		page = p
	}
	gv.FirstPage = page == 1
	if s.defStore != nil {
		gv.ReleaseID, _ = s.defStore.ReleaseVersionID(project)
		rows, hasMore, err := s.defStore.ListPage(project, pageSize, (page-1)*pageSize)
		if err == nil {
			gv.Versions = rows
			base := "/apps/" + url.PathEscape(project) + "/git/history"
			if page == 2 {
				gv.VersionsPrevURL = base
			} else if page > 2 {
				gv.VersionsPrevURL = base + "?page=" + strconv.Itoa(page-1)
			}
			if hasMore {
				gv.VersionsNextURL = base + "?page=" + strconv.Itoa(page+1)
			}
		}
	}
	s.renderGitPage(w, r, "git_history.html", "Deploy history", gv, "history")
}

// handleGitConnection is the Connection sub-page: repo URL / ref / credentials / build + reinstall key.
func (s *Server) handleGitConnection(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	gv := s.gitPageView(r, project)
	if !gv.Configured {
		http.Redirect(w, r, "/apps/"+url.PathEscape(project)+"/git", http.StatusSeeOther)
		return
	}
	s.renderGitPage(w, r, "git_connection.html", "Connection", gv, "connection")
}

// handleGitAutomation is the Automation sub-page: webhook + preview environments.
func (s *Server) handleGitAutomation(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	gv := s.gitPageView(r, project)
	if !gv.Configured {
		http.Redirect(w, r, "/apps/"+url.PathEscape(project)+"/git", http.StatusSeeOther)
		return
	}
	gv.Protected = s.cfg.IsProtectedProject(project)
	// Consume the one-time flash (opaque handle in the URL; the values only ever lived
	// server-side). The take runs for any presenter, so a handle is spent whoever shows it; the
	// values are rendered only to the session that rotated, and only while its role may rotate.
	if h := r.URL.Query().Get("wh"); h != "" {
		token, secret, ok := s.webhookFlash.take(h, project, s.flashOwner(r))
		if ok && s.canAdmin(sessionUser(r)) {
			gv.WebhookToken, gv.WebhookSecret = token, secret
		}
	}
	base, hasHost := s.webhookBaseURL()
	gv.WebhookBase, gv.WebhookNoHost = base, !hasHost
	s.renderGitPage(w, r, "git_automation.html", "Automation", gv, "automation")
}

// buildDiff renders the sanitized, capped pending-update preview between the
// deployed and staged commits (best-effort; nil on any read error).
func (s *Server) buildDiff(ctx context.Context, project string, cfg gitstore.Config) *gitDiffView {
	if cfg.StagedCommit == "" {
		return nil
	}
	repo, err := git.Open(s.gitObjectDir(project))
	if err != nil {
		return nil
	}
	deployed := repo.RefSha(ctx, git.DeployedRef)
	if deployed == "" {
		deployed = cfg.DeployedCommit
	}
	if deployed == cfg.StagedCommit {
		return nil
	}
	d, err := repo.Diff(ctx, deployed, cfg.StagedCommit)
	if err != nil {
		return nil
	}
	return &gitDiffView{CommitsBehind: d.CommitsBehind, Truncated: d.Truncated, Commits: d.Commits, Files: d.Files}
}

func (s *Server) handleGitSave(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	project := r.PathValue("project")
	if project == "" {
		project = strings.TrimSpace(r.PostFormValue("project"))
	}
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	// For a name with no repository yet this connects a new app: as every connect, it refuses a name that is an app
	// deployed without mooring.yaml, and one that can't be checked (appNameTaken).
	if _, err := s.appNameTaken(r.Context(), project); err != nil {
		http.Error(w, err.Error(), nameRefusalStatus(err))
		return
	}
	in := gitstore.SaveInput{
		Project:    project,
		RepoURL:    r.PostFormValue("repo_url"),
		Ref:        strings.TrimSpace(r.PostFormValue("git_ref")),
		AutoDeploy: r.PostFormValue("auto_deploy") == "on",
		KnownHosts: r.PostFormValue("known_hosts"),
	}
	// Credential tri-state (plan §7.6): "none" clears; a provided value replaces;
	// an empty value with a token/ssh kind keeps the stored credential untouched
	// (so config edits never force re-entry of the PAT/key).
	kind := r.PostFormValue("cred_kind")
	cred := r.PostFormValue("cred")
	switch kind {
	case "none":
		empty := ""
		in.NewCred = &empty
	case "token", "ssh":
		if strings.TrimSpace(cred) != "" {
			in.NewCred = &cred
			in.CredKind = kind
		} // else keep existing
	}
	if err := s.gitStore.Save(r.Context(), in); err != nil {
		http.Error(w, "repository config rejected: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "git_save", Target: project, Outcome: audit.OK, Level: audit.Security})
	http.Redirect(w, r, "/apps/"+project+"/git/connection", http.StatusSeeOther)
}

// webhookBaseURL is the https://host the webhook URLs are shown under, and whether the dashboard
// has a hostname at all. Without one it is a placeholder for the operator to fill in.
//
// Intentional: the host comes from the configuration only, never from the request. A dashboard
// reached through the SSH tunnel is asked for as http://127.0.0.1:9000, which no CI system or
// GitHub can reach, and a Host header is the client's to choose.
func (s *Server) webhookBaseURL() (base string, ok bool) {
	if h := s.cfg.AdminHostnameResolved(); h != "" {
		return "https://" + h, true
	}
	return "https://<dashboard hostname>", false
}

func (s *Server) handleGitWebhookRotate(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	project := r.PathValue("project")
	if _, ok, _ := s.gitStore.Get(r.Context(), project); !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	token, secret, err := s.gitStore.RotateWebhook(r.Context(), project)
	if err != nil {
		http.Error(w, "could not rotate webhook", http.StatusInternalServerError)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "git_webhook_rotate", Target: project, Outcome: audit.OK, Level: audit.Security})
	// Hand the token and the signing secret to the next render via a one-time server-side
	// flash bound to this session; the redirect carries only an opaque single-use handle
	// (never either value).
	handle := s.webhookFlash.put(project, s.flashOwner(r), token, secret)
	http.Redirect(w, r, "/apps/"+project+"/git/automation?wh="+handle, http.StatusSeeOther)
}

// --- fetch flow (read-plane) ---

func (s *Server) handleGitFetch(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	if s.cfg.IsProtectedProject(project) {
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	// Single-flight: serialize fetch with any in-progress deploy of any app.
	if !s.gitDeploy.TryAcquire() {
		http.Error(w, "a git operation is already in progress; try again shortly", http.StatusConflict)
		return
	}
	defer s.gitDeploy.Release()

	// Run the fetch + audit on a BACKGROUND context: a fetch is a slow network op, so if the operator
	// navigates away mid-fetch the request context cancels — which used to (a) mask the real fetch
	// error with "context canceled" and (b) drop the audit record ("audit write failed"). doFetch
	// keeps its own gitFetchTimeout bound, so background is still bounded; the audit entry is bounded
	// as a record (recordWrite). r stays the actor/IP source.
	bg := context.Background()
	actor, ip := sessionUser(r), ClientIP(r.Context()).String()
	_, _, err := s.doFetch(bg, project)
	outcome := audit.OK
	if err != nil {
		outcome = audit.Error
		// err is classified (never raw stderr or credentials), as pollOneRepo logs it. For a fetch stopped on a read
		// the database did not answer, only this line says why: Last fetch error is not written then.
		s.log.Warn("git fetch failed", "project", project, "via", "dashboard", "err", err.Error(), "git_stderr", git.RawStderr(err))
	}
	_ = recordWrite(bg, func(c context.Context) error {
		return s.audit.Log(c, audit.Event{Actor: actor, IP: ip, Action: "git_fetch", Target: project, Outcome: outcome, Level: audit.Security})
	})
	// Redirect either way; the page surfaces last_fetch_error / the new diff.
	http.Redirect(w, r, "/apps/"+project+"/git", http.StatusSeeOther)
}

// doFetch performs the read-plane fetch: fetch the configured ref into the staged
// ref, compute commits-behind, classify the FSM state, and record the result.
// Credentials never touch the URL argv and a failure records only a CLASSIFIED
// error (never raw git stderr). It mutates only refs/objects + the DB row.
func (s *Server) doFetch(ctx context.Context, project string) (gitstore.Config, string, error) {
	// The caller holds the gitDeploy gate: the repository's settings and credentials are read as its records are
	// written, each waiting for the database at most its bound (heldRepo, heldCreds).
	cfg, ok, err := s.heldRepo(ctx, project)
	if err != nil {
		return gitstore.Config{}, "", fmt.Errorf("could not read the repository settings: %w", lateRead(err))
	}
	if !ok {
		return gitstore.Config{}, "", errors.New("repository not configured")
	}
	// The fetch's records persist even if ctx is cancelled, and wait for the database at most their bound
	// (recordWrite).
	creds, err := s.heldCreds(ctx, project)
	if err = lateRead(err); dbLate(err) {
		// Intentional: no fetch-error record, as for a settings read that gave up. The database did not answer this
		// read within its bound, and the record would wait for it another bound with the gate held.
		return cfg, "", fmt.Errorf("could not read the credentials: %w", err)
	}
	if err != nil {
		_ = recordWrite(ctx, func(c context.Context) error {
			return s.gitStore.SetFetchError(c, project, "could not load credentials")
		})
		return cfg, "", errors.New("could not load credentials")
	}
	repo, err := git.Open(s.gitObjectDir(project))
	if err != nil {
		return cfg, "", err
	}
	// Bound the network fetch on its own short timeout (independent of any larger
	// deploy cap) so a hung/slow repo can't hold the shared single-flight gate.
	fctx, fcancel := context.WithTimeout(ctx, gitFetchTimeout)
	stagedSha, ferr := repo.Fetch(fctx, cfg.RepoURL, cfg.Ref, creds)
	fcancel()
	if ferr != nil {
		_ = recordWrite(ctx, func(c context.Context) error { return s.gitStore.SetFetchError(c, project, ferr.Error()) }) // already classified
		return cfg, "", ferr
	}
	deployed := repo.RefSha(ctx, git.DeployedRef)
	if deployed == "" {
		deployed = cfg.DeployedCommit
	}
	behind, _ := repo.CommitsBehind(ctx, deployed, stagedSha)
	state := "update_available"
	switch {
	case deployed == "":
		state = "update_available"
	case stagedSha == deployed:
		state = "up_to_date"
	default:
		if anc, _ := repo.IsAncestor(ctx, deployed, stagedSha); anc {
			state = "update_available"
		} else {
			// The deployed commit is not reachable from the fetched ref — history
			// was rewritten (e.g. a force-push). Surface it; never auto-deploy it.
			state = "history_rewritten"
		}
	}
	_ = recordWrite(ctx, func(c context.Context) error { return s.gitStore.SetFetchResult(c, project, stagedSha, behind, state) })
	cfg.StagedCommit = stagedSha
	cfg.UpdateState = state
	cfg.CommitsBehind = behind
	return cfg, stagedSha, nil
}

// --- deploy flow (write-plane, sha-pinned promote) ---

func (s *Server) handleGitDeploy(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil || s.runner == nil {
		http.Error(w, "write plane unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	actor := sessionUser(r)
	peer := ClientIP(r.Context()).String()
	if s.cfg.IsProtectedProject(project) {
		_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "git_deploy", Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "protected project"})
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	if ok, reason := s.runner.WriteAllowed(); !ok {
		http.Error(w, reason, http.StatusForbidden)
		return
	}
	cfg, ok, err := s.gitStore.Get(r.Context(), project)
	if err != nil || !ok {
		http.Error(w, "repository not configured", http.StatusNotFound)
		return
	}
	sha := strings.TrimSpace(r.FormValue("sha"))
	atOnce := r.URL.Query().Get("now") == "1" // "all at once": skip the paced one-service-at-a-time rollout

	if !s.gitDeploy.TryAcquire() {
		s.deployBusy(w, project)
		return
	}

	// Stream on a BACKGROUND context (not the request context) so navigating away can't
	// cancel a build mid-flight; the single-flight gate (held until the goroutine finishes)
	// blocks a duplicate restart. Progress is streamed best-effort.
	opening := fmt.Sprintf("$ deploy %s @ %s", project, shortSha(sha))
	if atOnce {
		opening += " (all at once)"
	}
	s.streamDeploy(w, project, opening, func(bg context.Context, emit func(string)) {
		defer s.resetDeployMasks(cfg.Project) // first, so it runs last: after the audit entry, and after a panic
		problems, err := s.deployRepoApp(bg, cfg, sha, "manual", actor, false, atOnce, escapeVerdictLookalikes(emit))
		mask := s.deployTextMasker(project)
		outcome, detail := deployVerdict(emit, atOnce, problems, err, mask)
		if err != nil {
			detail = mask(detail) // whole: audit.Log cuts it after
		}
		s.auditDeployEnd(bg, audit.Event{Actor: actor, IP: peer, Action: "git_deploy", Target: project + "@" + shortSha(sha), Outcome: outcome, Level: audit.Security, Detail: detail})
	})
}

// deployAuditWait is the longest the audit entry written at the end of a git deploy waits for the database.
var deployAuditWait = 5 * time.Second

// auditDeployEnd writes e, the audit entry of a git deploy that has ended, waiting at most deployAuditWait.
// Intentional: bounded, and detached from ctx (the deploy's deadline may have passed). The caller holds the
// gitDeploy gate, and a deploy panic may have left the single database connection busy: past the wait the entry is
// not written. A failed or timed-out write is not logged here: audit.Log logs it ("audit write failed").
func (s *Server) auditDeployEnd(ctx context.Context, e audit.Event) {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deployAuditWait)
	defer cancel()
	_ = s.audit.Log(actx, e)
}

// recordWrite runs write, one record write of a git fetch or deploy (the app's update state, the fetch result, its
// deploys row, its expected_down lease, the deployed commit, an audit entry), on a context of its own
// (afterAction): detached from ctx, as the client may leave and the deploy's deadline may pass, and bounded by
// lifecycleAfterWait. It returns nil when write did: the record was made. Otherwise its error says why, for a
// deploy's warning lines and audit entries: errRecordLate when the bound passed first, else the database's own error
// (its text never carries the record's values). A write whose store doesn't return its error (the deploys row, the
// expected_down lease) returns nil: nothing reads those results.
// Intentional: bounded per write. A fetch and a deploy hold the gitDeploy gate, and the database has one
// connection: a write that waited for it without end (a statement left open, a stuck reader) would keep every
// later deploy and fetch from running. Past the bound the write is not made.
func recordWrite(ctx context.Context, write func(context.Context) error) error {
	rctx, cancel := afterAction(ctx)
	defer cancel()
	err := write(rctx)
	if err != nil && rctx.Err() != nil {
		return errRecordLate
	}
	return err
}

// recordLate is why a record write did not end within its bound (recordWrite), for a deploy's warning lines.
const recordLate = "Mooring's database did not answer in time"

// errRecordLate is recordWrite's error for a write that did not end within its bound.
//
//lint:ignore ST1005 its text is recordLate, a whole sentence on a deploy's warning lines
var errRecordLate = errors.New(recordLate)

// lateRead is err, the error of a read made with the gitDeploy gate held (heldRepo, heldCreds), with errRecordLate
// added when the read gave up at its bound, so that dbLate tells it. The read's context is detached from the
// caller's, so its only deadline is the bound.
func lateRead(err error) error {
	if errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, errRecordLate) {
		return fmt.Errorf("%w (%w)", errRecordLate, err)
	}
	return err
}

// dbLate reports whether err says that Mooring's database did not answer in time: a record write (recordWrite) or a
// read made with the gate held (lateRead) gave up at its bound. A fetch's own error is never one: a git fetch that
// timed out wraps context.DeadlineExceeded, not errRecordLate.
func dbLate(err error) bool { return errors.Is(err, errRecordLate) }

// setRepoState sets slug's update state (recordWrite).
func (s *Server) setRepoState(ctx context.Context, slug, state string) {
	_ = recordWrite(ctx, func(c context.Context) error { return s.gitStore.SetState(c, slug, state) })
}

// heldRepo is gitStore.Get for a caller that holds the gitDeploy gate. The read runs on a context of its own
// (afterAction), as the gate's records are written (recordWrite): detached from ctx, as the client may leave, and
// bounded by lifecycleAfterWait, so a database that stays busy can't keep every later deploy and fetch from
// running. A read that runs out of time is an error, never "not configured".
func (s *Server) heldRepo(ctx context.Context, project string) (gitstore.Config, bool, error) {
	rctx, cancel := afterAction(ctx)
	defer cancel()
	return s.gitStore.Get(rctx, project)
}

// heldCreds is gitStore.Creds for a caller that holds the gitDeploy gate, read as heldRepo reads.
func (s *Server) heldCreds(ctx context.Context, project string) (git.Creds, error) {
	rctx, cancel := afterAction(ctx)
	defer cancel()
	return s.gitStore.Creds(rctx, project)
}

// errDeployPanic is what a deploy that panicked returns: the panic itself is in the Mooring log.
var errDeployPanic = errors.New("internal error: the deploy stopped (see the Mooring log); nothing further was changed")

// recoverDeploy is deferred by a goroutine that runs a fetch or a deploy. It turns a panic into a
// logged failure (and a line on the deploy output when there is one), so the goroutine's other
// deferred calls release the deploy gate and the process keeps running.
func (s *Server) recoverDeploy(where, project string, emit func(string)) {
	rec := recover()
	if rec == nil {
		return
	}
	s.logDeployPanic(where, project, rec)
	if emit != nil {
		emit("deploy failed: " + errDeployPanic.Error())
	}
}

// logDeployPanic logs a recovered deploy panic: where, project, then attrs (more slog key/value
// pairs, such as the API token or the pull request).
// Intentional: the panic's type (or the runtime's own message) and the stack, never the panic
// value: a value built from deploy input can hold an env value.
func (s *Server) logDeployPanic(where, project string, rec any, attrs ...any) {
	if s.log == nil {
		return
	}
	class := fmt.Sprintf("%T", rec)
	if re, ok := rec.(runtime.Error); ok {
		class = re.Error()
	}
	args := append([]any{"where", where, "project", project}, attrs...)
	s.log.Error("deploy panic recovered", append(args, "panic", class, "stack", string(debug.Stack()))...)
}

// deployLogIDWait is the longest streamDeploy waits for the deploy's log id before its first byte.
var deployLogIDWait = 5 * time.Second

// deployStreamItem is one emit of a streamed deploy.
type deployStreamItem struct {
	text    string
	skipped int // lines dropped before this one (the client was slow)
}

// deployOwnLineRe matches the lines streamDeploy writes itself; a deploy line that reads the same is written with a
// leading space.
var deployOwnLineRe = regexp.MustCompile(`^… (still working \(|[0-9]+ lines? not shown here)`)

// deployVerdictLikeRe matches a line the page takes for a deploy's result (app.js deployVerdictRe).
var deployVerdictLikeRe = regexp.MustCompile(`^\[(done|failed)`)

// escapeVerdictLookalikes is emit for the lines a dashboard deploy or rollback writes before its result
// (deployRepoApp's, repository output among them): a line that reads like the result ("[done…", "[failed…") is
// written with a leading space, so a page whose connection drops after it doesn't take the deploy for over. The
// saved log keeps the line as written (deployRepoApp's tee writes it before this), as for deployOwnLineRe: the page
// still counts it as one line. The result itself (deployVerdict) is written with emit.
func escapeVerdictLookalikes(emit func(string)) func(string) {
	return func(text string) {
		if !strings.Contains(text, "[done") && !strings.Contains(text, "[failed") {
			emit(text)
			return
		}
		lines := strings.Split(text, "\n")
		for i, l := range lines {
			if deployVerdictLikeRe.MatchString(l) {
				lines[i] = " " + l
			}
		}
		emit(strings.Join(lines, "\n"))
	}
}

// streamDeploy runs a write-plane deploy/rollback of project in a background goroutine and streams its
// output to the client best-effort. The CALLER must already hold the s.gitDeploy single-flight
// semaphore — streamDeploy releases it when the work finishes. The work runs on a background
// context (a client disconnect never cancels a build); auditing is the work function's job.
//
// The response carries the path of the deploy's saved log (deployLogHeader), so the page can follow the log
// from the line it reached when the connection drops: streamDeploy waits at most deployLogIDWait for the log
// before its first byte. Lines the client was too slow to take are dropped and counted (skippedLinesLine), so
// the page's count of lines stays the log's.
func (s *Server) streamDeploy(w http.ResponseWriter, project, opening string, run func(bg context.Context, emit func(string))) {
	lines := make(chan deployStreamItem, 512)
	notice := make(chan int64, 1)
	ended := make(chan struct{})
	var (
		emitMu   sync.Mutex
		pending  int  // lines dropped since the last item that went in; guarded by emitMu
		shut     bool // lines is closed; guarded by emitMu
		trailing atomic.Int64
	)
	emit := func(text string) {
		emitMu.Lock()
		defer emitMu.Unlock()
		if shut { // a line written after the work returned (a reader goroutine it left behind)
			return
		}
		select {
		case lines <- deployStreamItem{text: text, skipped: pending}:
			pending = 0
		default: // client gone / slow — drop rather than block the deploy
			pending += strings.Count(text, "\n") + 1
		}
	}
	go func() {
		defer s.gitDeploy.Release()
		defer func() {
			emitMu.Lock()
			defer emitMu.Unlock()
			shut = true
			trailing.Store(int64(pending))
			close(lines)
		}()
		defer close(ended)
		bg, cancel := context.WithTimeout(context.Background(), s.repoDeployTimeout())
		defer cancel()
		bg = withDeployLogNotice(bg, func(id int64) {
			select {
			case notice <- id:
			default: // the first one counts
			}
		})
		// Registered last so it runs first: the failure line is written before lines is closed.
		defer s.recoverDeploy("deploy stream", "", emit)
		if opening != "" {
			emit(opening)
		}
		run(bg, emit)
	}()

	// The header goes out with the first byte, so the log's id is waited for first (Begin is the deploy's first
	// step); the lines meanwhile wait in the channel.
	var id int64
	if s.deployLogs != nil {
		wait := time.NewTimer(deployLogIDWait)
		select {
		case id = <-notice:
		case <-ended:
			select {
			case id = <-notice: // the deploy began its log and ended before this ran
			default:
			}
		case <-wait.C:
		}
		wait.Stop()
	}
	saved := id > 0
	if saved {
		w.Header().Set(deployLogHeader, deployLogPath(project, id))
	}

	// Stream until the work finishes (lines closed) or the client disconnects (write error).
	// On disconnect we just stop reading — the goroutine above keeps running in the background.
	sw := newLineStream(w)
	defer sw.Close()
	for item := range lines {
		if item.skipped > 0 && !sw.Line(skippedLinesLine(item.skipped, saved)) {
			return
		}
		for _, line := range strings.Split(item.text, "\n") {
			if deployOwnLineRe.MatchString(line) {
				// Intentional: a deploy line that reads like a keepalive or a skipped-lines line is written with a
				// leading space, so the page counts it as the one line of the log it is.
				line = " " + line
			}
			if !sw.Line(line) {
				return
			}
		}
	}
	if n := trailing.Load(); n > 0 {
		sw.Line(skippedLinesLine(int(n), saved))
	}
}

// handleVersionRollback redeploys the git commit behind a chosen prior definition version — a
// one-click "roll back to this deploy". It re-runs the FULL deploy pipeline against that older
// commit (build services rebuild; pull-image services reuse their pinned image), so a rollback
// is the same sha-pinned promotion path as a forward deploy, just aimed backward. Only versions
// with a recorded commit (past git deploys) are rollback targets; a dashboard-config version has
// no commit and is rejected. Gated like a normal deploy (auth + CSRF); the version id is scoped
// to the app so a cross-app id can never resolve.
func (s *Server) handleVersionRollback(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil || s.runner == nil || s.defStore == nil {
		http.Error(w, "write plane unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	actor := sessionUser(r)
	peer := ClientIP(r.Context()).String()
	if s.cfg.IsProtectedProject(project) {
		_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "version_rollback", Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "protected project"})
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	if ok, reason := s.runner.WriteAllowed(); !ok {
		http.Error(w, reason, http.StatusForbidden)
		return
	}
	id, perr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if perr != nil || id <= 0 {
		http.Error(w, "invalid version id", http.StatusBadRequest)
		return
	}
	cfg, ok, err := s.gitStore.Get(r.Context(), project)
	if err != nil || !ok {
		http.Error(w, "repository not configured", http.StatusNotFound)
		return
	}
	commit, cerr := s.defStore.CommitForVersion(project, id)
	if cerr != nil || !isFullSha40(commit) {
		http.Error(w, "this version has no recorded commit — only past git deploys can be rolled back", http.StatusBadRequest)
		return
	}

	atOnce := r.URL.Query().Get("now") == "1" // "all at once": skip the paced one-service-at-a-time rollout

	if !s.gitDeploy.TryAcquire() {
		s.deployBusy(w, project)
		return
	}

	opening := fmt.Sprintf("$ rollback %s → %s", project, shortSha(commit))
	if atOnce {
		opening += " (all at once)"
	}
	s.streamDeploy(w, project, opening, func(bg context.Context, emit func(string)) {
		defer s.resetDeployMasks(cfg.Project) // first, so it runs last: after the audit entry, and after a panic
		problems, err := s.deployRepoApp(bg, cfg, commit, "rollback", actor, true, atOnce, escapeVerdictLookalikes(emit))
		mask := s.deployTextMasker(project)
		outcome, detail := deployVerdict(emit, atOnce, problems, err, mask)
		if err != nil {
			detail = mask(detail) // whole: audit.Log cuts it after
		}
		s.auditDeployEnd(bg, audit.Event{Actor: actor, IP: peer, Action: "version_rollback", Target: project + "@" + shortSha(commit), Outcome: outcome, Level: audit.Security, Detail: detail})
	})
}

// handleVersionDelete removes one past version from the deploy history (the operator trimming
// the rollback list). It refuses the live/latest version (see defStore.DeleteVersion). This
// only frees the tiny history row — disk from superseded build images is reclaimed by the
// image-prune path, not here. Gated auth + CSRF.
func (s *Server) handleVersionDelete(w http.ResponseWriter, r *http.Request) {
	if s.defStore == nil {
		http.Error(w, "definition store unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	actor := sessionUser(r)
	peer := ClientIP(r.Context()).String()
	if s.cfg.IsProtectedProject(project) { // consistency with every other git handler
		_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "version_delete", Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "protected project"})
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	id, perr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if perr != nil || id <= 0 {
		http.Error(w, "invalid version id", http.StatusBadRequest)
		return
	}
	if err := s.defStore.DeleteVersion(r.Context(), project, id); err != nil {
		if errors.Is(err, definition.ErrNotDeletable) {
			http.Error(w, err.Error(), http.StatusBadRequest) // safe sentinel message
			return
		}
		// A raw DB error is internal — don't echo the driver string; record the failed attempt.
		_ = s.audit.Log(r.Context(), audit.Event{Actor: actor, IP: peer, Action: "version_delete", Target: project + " v" + strconv.FormatInt(id, 10), Outcome: audit.Error, Level: audit.Security, Detail: err.Error()})
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: actor, IP: peer,
		Action: "version_delete", Target: project + " v" + strconv.FormatInt(id, 10), Outcome: audit.OK, Level: audit.Security,
	})
	http.Redirect(w, r, "/apps/"+project+"/git/history", http.StatusSeeOther)
}

// deployRepoApp promotes ONE reviewed commit sha. The CALLER must hold the
// gitDeploy single-flight semaphore. Sequence (plan §7.6):
//  1. sha-pin: the staged ref must STILL point at exactly the reviewed sha (a
//     concurrent fetch that moved it aborts the deploy — re-review required).
//  2. §5.6-validate the cat-file'd compose bytes (the EXACT pinned bytes, not an
//     on-disk file an in-container app could have raced).
//  3. archive-extract the pinned tree into the Mooring-owned run dir (symlinks
//     rejected, paths confined).
//  4. materialize managed config files + the 0600 env-file (M5/M5b).
//  5. build, then start the new version under the gate + one-docker-child semaphore (M4):
//     one service at a time while the start gate is enabled (deploy_rollout.go), else — or
//     with atOnce — one whole-project `docker compose up -d`.
//  6. pin deployed_commit (ref + DB) so gc never prunes it (rollback stays valid).
//
// It returns the services a paced rollout couldn't bring up cleanly; the deploy went ahead
// regardless ("deployed with problems"). A non-nil error means the deploy failed.
func (s *Server) deployRepoApp(ctx context.Context, cfg gitstore.Config, sha, source, actor string, rollback, atOnce bool, onLine func(string)) (retProblems []rolloutProblem, retErr error) {
	// The deploy's log (deploylogs.go), begun before anything else. onLine itself becomes the tee, so every line
	// the body and the deferred steps below write is in the log too. Its end is the first deferred call, so it
	// runs last and records the final outcome, a recovered panic included (retErr is then errDeployPanic).
	var dlog *deploylog.Log
	dlog, onLine = s.beginDeployLog(deploylog.Meta{App: cfg.Project, Source: source, Actor: actor, Commit: sha, Rollback: rollback, AtOnce: atOnce}, onLine)
	defer func() {
		defer func() {
			if rec := recover(); rec != nil {
				s.logDeployPanic("deploy log", cfg.Project, rec)
			}
		}()
		s.finishDeployLog(dlog, cfg.Project, retProblems, retErr)
	}()
	// A dashboard deploy's stream names the log in its response (streamDeploy): it waits for this.
	s.noticeDeployLog(ctx, dlog)
	// The deploy's records (its state, its deploys row, its lease, the deployed commit) persist even if the client
	// disconnects or the deploy's deadline passes, each waiting for the database at most its bound (recordWrite,
	// setRepoState). detached is the context of the docker and git calls that must run then too: the volume
	// ownership roll-back, the pin of the deployed ref, the build-cache prune (its own timeout). They are not
	// records: a chown of a large volume can take longer than a record's bound.
	detached := context.WithoutCancel(ctx)
	defer s.beginForeground()()
	// Whatever the outcome, the record of what keeps the app from running or deploying follows the deploy (a
	// failed deploy leaves the previous definition deployed). Registered before the recover below, so it runs
	// after it: skipped when the deploy panicked (the panic may have left the single DB connection busy, and the
	// gate must be released), and a panic of its own is logged without turning the deploy into a failure.
	defer func() {
		if retErr == errDeployPanic {
			return
		}
		defer func() {
			if rec := recover(); rec != nil {
				s.logDeployPanic("app rules record", cfg.Project, rec)
			}
		}()
		nctx, cancel := afterAction(ctx)
		defer cancel()
		// Intentional: noteAppRules reads the definition, env and provisioned-app stores without a context (its
		// repository read is bounded by nctx), so with the single database connection busy it would wait for it
		// without end, holding the gate. It runs only when the database answers within the bound; otherwise the
		// record stays as it was until the next deploy or start.
		if s.db != nil {
			if err := s.db.PingContext(nctx); err != nil {
				s.log.Warn(appRulesNotUpdated, "app", cfg.Project, "err", err)
				return
			}
		}
		s.noteAppRules(nctx, cfg.Project)
	}()
	// What the mount stop step (below) stops or finds dormant, and its end. Created and deferred before any of the
	// work, and before the recover below so it runs after it: a panic anywhere, in the stop step too, still ends
	// the deploy's holds and gives up the stop's lease, and counts as a failure for the lines about them. Running
	// after that recover, it has its own: a panic in it is logged, and the deploy's outcome stays as it was.
	mounts := &mountStops{slug: cfg.Project}
	defer func() {
		defer func() {
			if rec := recover(); rec != nil {
				s.logDeployPanic("mount stops", cfg.Project, rec)
			}
		}()
		s.finishMountStops(mounts, retErr != nil, onLine)
	}()
	// A deploy runs on repository content. A panic anywhere in it ends as a failed deploy, the way
	// an error return does (blocked state, the deploy record closed, the caller's own failure
	// handling and audit), instead of ending the process. The deferred cleanups below (env file,
	// expected-down lease, putting back the compose file) have run by the time this does.
	var depID int64
	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		s.logDeployPanic("deploy", cfg.Project, rec)
		// Bounded: if the panic left the single DB connection busy, give up instead of waiting on it.
		wctx, cancel := context.WithTimeout(detached, 5*time.Second)
		defer cancel()
		if s.gitStore != nil {
			_ = s.gitStore.SetState(wctx, cfg.Project, "update_blocked")
		}
		if depID != 0 && s.db != nil {
			_, _ = s.db.ExecContext(wctx, `UPDATE deploys SET finished_at=?, exit_code=-1, outcome='error' WHERE id=? AND finished_at=0`, time.Now().Unix(), depID)
		}
		retProblems, retErr = nil, errDeployPanic
	}()
	slug := cfg.Project
	rd := filepath.Clean(s.appRunDir(slug))
	if !filepath.IsAbs(rd) || rd == "/" || isSensitiveDir(rd) {
		return nil, fmt.Errorf("app run directory %q is unsafe; refusing to deploy", rd)
	}
	if !isFullSha40(sha) {
		return nil, errors.New("a full commit sha is required")
	}
	// The compose project every docker call of this deploy runs: the run dir and the app's compose file.
	target, terr := s.composeTarget(slug)
	if terr != nil {
		return nil, terr
	}

	repo, err := git.Open(s.gitObjectDir(slug))
	if err != nil {
		return nil, fmt.Errorf("open object store: %w", err)
	}

	// (1) sha-pin. A normal deploy promotes exactly the reviewed staged commit: the staged
	// ref + DB must STILL agree on `sha` (a concurrent fetch that moved it aborts — re-review
	// required). A ROLLBACK deliberately targets an OLDER commit that is (by definition) not
	// the staged one, so it skips that equality check — but STILL requires the commit object
	// to resolve, so a pruned/garbage sha can never deploy.
	if !rollback {
		stagedNow := repo.RefSha(ctx, git.StagedRef)
		if stagedNow != sha || cfg.StagedCommit != sha {
			s.setRepoState(ctx, slug, "update_blocked")
			return nil, errors.New("the staged commit moved since it was reviewed; fetch and re-review before deploying")
		}
	}
	if _, err := repo.ResolveRef(ctx, sha); err != nil {
		return nil, fmt.Errorf("commit not found: %w", err)
	}

	// (2) Mooring OWNS the compose: read the repo's mooring.yaml at the pinned
	// commit and GENERATE the compose (the repo never supplies one). With no
	// mooring.yaml, scaffold a default from the repo's detected stack. §5.6 then
	// validates the GENERATED bytes (cat-file already rejects symlinks/gitlinks).
	def, scaffolded, derr := s.loadRepoDefinition(ctx, repo, sha, slug, cfg.MooringFile)
	if derr == nil {
		derr = definition.ValidateForSubmit(def) // rules for new input only (e.g. a depends_on cycle)
	}
	if derr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		// The deploy output also gets the offending line with a caret and the hint (the returned
		// error stays one line).
		if detail := definitionDetail(derr); detail != "" {
			onLine(detail)
		}
		return nil, derr
	}
	if scaffolded {
		onLine("no mooring file in the repo — using a generated default")
	}
	// For a PREVIEW app, rewrite its edge routes to unique slug-derived subdomains BEFORE the
	// shorthand is expanded — so a preview lands on its own hostname (covered by the wildcard
	// cert) and can never collide with production, whatever the base app declared. Pin it to the
	// BASE app's edge namespace (read from the base's canonical def), never the fork PR's choice.
	if cfg.PreviewOf != "" {
		baseNamespace, nerr := s.basePreviewNamespace(cfg.PreviewOf)
		if nerr != nil {
			s.setRepoState(ctx, slug, "update_blocked")
			return nil, nerr
		}
		applyPreviewPrefix(def, slug, baseNamespace)
	}
	// Resolve every `subdomain:` shorthand to a full <subdomain>.<edge.base_domain> hostname
	// IN PLACE, ONCE, before anything reads it — so compose bind mounts, cert issue/wait/sync,
	// routes, and collision checks all see the final FQDN (there is a single expansion point).
	// The DNS advisory runs first, while the subdomains are still present.
	s.adviseSubdomainDNS(ctx, def, onLine)
	if err := s.expandSubdomains(def); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// A route on the dashboard hostname fails the deploy before anything is built (applyRoutes, which
	// runs after the rollout, re-checks on every ingest path).
	if err := s.dashboardRouteConflict(def); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// So does a route on a hostname another app has a cert binding for.
	if err := s.routesCertBindingConflict(ctx, slug, def); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// So does a cert binding on the dashboard hostname or on another app's (registerCertBindings and every
	// key copy check again). The app's own routes are the ones it deploys: they are stored after the rollout.
	if err := s.defCertBindingConflict(ctx, slug, def); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// A catch-all needs its namespace's DNS plugin for its wildcard certificate: refuse ADDING one while
	// the plugin is known missing, before anything is built (applyRoutes re-checks on every ingest path).
	catchAllWarns, cerr := s.catchAllWildcardCheck(slug, def)
	if cerr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, cerr
	}
	for _, w := range catchAllWarns {
		onLine(w)
	}
	// A listener another app's L4 route holds fails the deploy here, before anything starts (applyRoutes
	// stores the routes only after the rollout).
	if err := s.checkL4Collisions(ctx, slug, def); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// So does every other refusal applyDefinition (after the rollout) would make: a scaling or ops_interface
	// entry those stores refuse, and the rest of the route checks.
	if err := s.checkApply(ctx, slug, def); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	composeSrc, l4Dropped := s.composeDef(def)
	if l4Dropped {
		onLine("warning: edge.l4_routes are not served on this server: the L4 load balancer is off (it needs edge.mode: managed, edge.l4_enabled: true and nginx with the stream module)")
	}
	composeBytes, gerr := definition.ComposeBytesAt(composeSrc, sha)
	if gerr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, fmt.Errorf("generate compose: %w", gerr)
	}
	// Mint any `generate:` secrets that don't exist yet (idempotent — never
	// overwrites a live value), BEFORE the env is read so freshly-minted values
	// flow into validation and the deploy --env-file.
	if err := s.ensureGeneratedSecrets(ctx, slug, def, onLine); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, fmt.Errorf("secrets: %w", err)
	}
	env, envEntries := s.repoComposeEnvEntries(ctx, repo, sha, cfg)
	// The masks of this deploy's lines (its log, Mooring's log) take in the env just read, before any line can show
	// it: a secret minted above, or one changed since they were made.
	s.publishDeployMasks(cfg.Project, envEntries)
	// An env renderEnvFile would refuse fails here, before the stop step, the checkout and the cert waits:
	// .env values too large once filled in, as Mooring reads the file or as docker compose does, or too costly
	// for compose to fill in, alone or in this compose file. renderEnvFile checks again on the run dir's files.
	if err := s.envFileRefusal(cfg.Project, env, deployDotEnv(ctx, repo, sha, rd), composeBytes); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	res := compose.ValidateBytes(composeBytes, env, rd, s.composeOptions())
	if review := s.cfg.ComposeValidation.Mode == "review"; res.Refused(review) {
		res.SortViolations()
		refusing := res.Refusing(review)
		onLine("generated compose rejected by the compose validator:")
		for _, v := range refusing {
			onLine("  - " + v.String())
		}
		if review {
			onLine("compose_validation.mode: review doesn't waive these: they limit the work of filling in variables")
		}
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, fmt.Errorf("compose validation failed (%d finding(s))", len(refusing))
	} else if !res.OK() {
		onLine(fmt.Sprintf("WARNING (review mode): %d validator finding(s); proceeding.", len(res.Violations)))
	}

	s.setRepoState(ctx, slug, "deploying")

	// The deploy must be observable and must target the daemon Mooring watches: refuse while the
	// container view is down or stale, or while the read and write planes reach different daemons.
	if err := s.preDeployPlaneCheck(ctx, onLine); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// Before anything is written into the run dir, stop the running containers that could swap part of a bind
	// source of the new release for a symlink, or whose bind sources the new release could swap (mountguard.go).
	// This deploy replaces them; if it ends before it starts the new release, they are started again.
	if merr := s.stopMountConflicts(ctx, mounts, composeBytes, onLine); merr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, merr
	}

	// (3) archive-extract the pinned tree (Mooring-owned run dir).
	if err := os.MkdirAll(rd, 0o700); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// The run dir is REUSED across deploys, and `git archive | tar` only adds/overwrites —
	// it never removes a file the new commit deleted. Left alone, a file dropped in this
	// commit lingers from the previous deploy and `COPY . .` bakes it into the image
	// (breaking the build when it references now-removed code). Remove exactly the
	// git-tracked files this commit deleted vs the previously-deployed one. This touches
	// ONLY git-tracked paths, so it never disturbs Mooring-owned files (.mooring/),
	// relative-bind data dirs, or named volumes — none are git-tracked (data-safe).
	if prev := repo.RefSha(ctx, git.DeployedRef); prev != "" && prev != sha {
		n, derr := s.pruneDeletedTrackedFiles(ctx, repo, prev, sha, rd)
		if n > 0 {
			onLine(fmt.Sprintf("removed %d file(s) deleted since the last deploy", n))
		}
		if derr != nil {
			onLine("warning: a file deleted since the last deploy was not removed: " + derr.Error())
		}
	}
	onLine("extracting " + shortSha(sha) + " → run dir")
	if err := repo.ArchiveTo(ctx, sha, rd, mooringOwnedPath); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, fmt.Errorf("checkout: %w", err)
	}

	// (4) Mooring owns the compose: write the GENERATED, validated bytes to the app's compose file, which
	// lives under data_dir where no container can reach it — so the file the validator judged is the file
	// every compose call reads, however long the build and cert waits below take. Then render the
	// Dockerfile(s) for build services, and materialize config files + the 0600 env-file.
	// The file it replaces (or the fact that there was none) is kept for a failure to put back.
	// The app's expected_down lease is held from here until the deploy ends, whatever was stopped above: once the
	// new file is in place, self-heal's recreate and restore and the autoscaler's scale-up (they re-read the lease
	// inside the docker slot) would run a release this deploy hasn't started, and a failed deploy would then put
	// the old file back under containers of the new one. The Dockerfiles, cert waits, build and release job can
	// outlast one lease, so it is renewed meanwhile. Every return releases it (deferred); a put-back of the old
	// file (deferred later) runs before that.
	defer s.leaseExpectedDown(ctx, slug)()
	defer s.renewLeaseEvery(slug, deployLeaseEvery)()
	prevCompose, werr := s.replaceComposeFile(ctx, slug, composeBytes)
	if werr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, fmt.Errorf("write generated compose: %w", werr)
	}
	// A compose file an earlier version wrote into the run dir is never read again.
	switch out := s.retireLegacyCompose(slug); {
	case out == "removed":
		onLine("removed the old docker-compose.yml from the app directory (Mooring keeps the compose file outside it)")
	case out != "none":
		onLine("warning: the old docker-compose.yml in the app directory was " + out + "; nothing reads it")
	}
	// Until a service of the new version is started, a failure puts back the compose file this deploy replaced
	// (removes this deploy's when there was none): the new one names this deploy's commit (MOORING_COMMIT) and
	// config, which restarts and scale-ups would otherwise apply to the old images, and for an app that had no
	// compose file it is a release that never ran. A deploy with a release job does this on each of its
	// failure paths (restoreRelease).
	var rel *releaseRun
	startedNew := false
	defer func() {
		if !startedNew && rel == nil {
			s.putBackCompose(ctx, prevCompose, "", onLine)
		}
	}()
	nonrootSvcs, dfErr := s.writeGeneratedDockerfiles(ctx, repo, sha, rd, def, onLine)
	if dfErr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, fmt.Errorf("generate Dockerfile: %w", dfErr)
	}
	// Pre-create bind-mount source dirs (Mooring-owned, confined) so Docker doesn't
	// create a missing one as root.
	if err := materializeBindDirs(rd, defBindSources(def)); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// Render managed config files + secret files into the run dir (the read-only bind
	// mounts are already in the generated compose).
	// It hands the masks the store's values it fills the files in from (publishDeployMasks).
	if err := s.materializeManaged(ctx, repo, sha, rd, slug, def); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// The cert-binding rows before this deploy registers its own. The clean-up of a failure below keeps their
	// bindings (an earlier deploy that started its version and then failed leaves its bindings, which the stored
	// mooring.yaml doesn't name, and that version's containers mount their copies) and gives each row it keeps
	// these values back (this deploy may have rewritten it: a changed CA).
	prevRecords, herr := s.certBindingRecordsOf(slug)
	if herr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, certBindingsUnreadable(herr)
	}
	// Register cert_bindings so the managed edge issues each hostname's cert, then
	// sync the issued leaf into the run dir (blocks until issued). Replaces the
	// docker.sock cert-reloader: no container holds the socket.
	if err := s.registerCertBindings(ctx, slug, def, onLine); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	// newVersionRuns is set once a container of this deploy's version may run (or start from its compose file
	// left in place): its cert bindings are then that version's, and its containers mount their copies.
	newVersionRuns := false
	// From here a failure leaves this deploy's mooring.yaml unstored (applyDefinition stores it after the
	// rollout): until its version may run, the cert bindings it registered that the stored one doesn't have go
	// again, with their copies (those with a row before it keep theirs), and the rows that stay get their values
	// from before it back (dropFailedDeployCertBindings).
	// Intentional: skipped when the deploy panics (retErr is still nil while the panic unwinds through here,
	// the recover above sets it later): the panic may have left the single DB connection busy, as for the app
	// rules record. Its own panic is logged and leaves the deploy's outcome as it was.
	defer func() {
		if retErr == nil || newVersionRuns {
			return
		}
		defer func() {
			if rec := recover(); rec != nil {
				s.logDeployPanic("cert binding clean-up", slug, rec)
			}
		}()
		s.dropFailedDeployCertBindings(ctx, slug, prevRecords, onLine)
	}()
	// Wait for ACME to finish issuing each cert_binding (the edge was just told to),
	// then copy the leaf in. This makes one deploy self-complete instead of failing
	// closed and forcing a manual re-deploy.
	if err := s.waitForCertBindings(ctx, def, onLine); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	if err := s.syncCertBindings(rd, def); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, err
	}
	app, aerr := s.composeApp(slug, nil)
	if aerr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, aerr
	}
	if err := s.materializeConfigFiles(app, env); err != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		return nil, fmt.Errorf("config-file materialization: %w", err)
	}
	envFile, cleanup, ferr := s.renderEnvFile(app, env)
	defer cleanup()
	if ferr != nil {
		s.setRepoState(ctx, slug, "update_blocked")
		// The error names a key, never a value.
		return nil, fmt.Errorf("could not render env file: %w", ferr)
	}

	// Compose only diffs a service's CONFIG, not its bind-mounted file CONTENT — so a
	// changed config_file / secret / cert (same mount path) wouldn't recreate the
	// consumer. Digest each service's managed files now and compare to last deploy;
	// the changed ones get force-recreated (a cert renewal lands the same way). New
	// services need no force — the up creates them.
	newDigests := s.managedDigests(rd, def)
	prevDigests := readDigestState(rd)
	// Scheduled-only services are never force-recreated: naming one in `up … -- <svc>` would start it.
	changed := withoutScheduled(def, changedServices(prevDigests, newDigests))

	_ = recordWrite(ctx, func(c context.Context) error {
		depID = s.recordRepoDeployStart(c, slug, source, actor, "git_deploy")
		return nil
	})
	if depID == 0 {
		// Intentional: the deploy goes on without its deploys row (the database failed, or didn't answer within the
		// bound), as it always did on a failed write: the row is Mooring's own record (only the pause of API deploys
		// after a rollback reads it), and the deploy's result still says what happened to the app.
		s.log.Warn("git deploy: its deploy record could not be written; the deploy goes on", "project", slug)
	}
	// The self-healing supervisor stays off this app until the deploy ends (plan §8.5; the lease taken before the
	// compose file was written): the build can starve the running app of CPU and the up recreates it — neither
	// may read as a crash loop. The build gets a full lease.
	_ = recordWrite(ctx, func(c context.Context) error { s.renewExpectedDown(c, slug); return nil })
	declared := declaredServiceSet(def)
	upJob := target
	upJob.EnvFile = envFile
	paced := !atOnce && s.startGate != nil && s.startGateSettings().Enabled
	// spec.release: a failed build or job puts back the previous release's compose and images (release.go).
	if release := s.releaseToRun(cfg.PreviewOf, def, onLine); release != nil {
		rel = &releaseRun{slug: slug, dir: rd, def: def, rel: release, base: upJob, env: env, paced: paced, prev: &releasePrev{},
			mountStopped: mounts.names(), compose: prevCompose}
		// Keep each built ref's current image alive across the build, for a failed build or job to go back to.
		rel.prev.images = s.backupBuildImages(ctx, slug, def, onLine)
		defer s.dropBuildImageBackups(slug, rel.prev, onLine)
	}

	// (5a) Build every build service explicitly, scheduled ones included. `up --build` builds only the
	// services it starts and the scheduled compose profile keeps scheduled services out of `up`, so a
	// scheduled task would otherwise keep its first image forever. A build failure stops the deploy
	// before any running container is touched. The build has its own deadline (gitDeployTimeout); the
	// start of the new version runs on the rest of ctx (deployTimeout adds the rollout budget).
	if svcs := buildServiceNames(def); len(svcs) > 0 {
		bctx, bcancel := context.WithTimeout(ctx, gitDeployTimeout)
		buildStart := time.Now()
		// On a small host (server.build_concurrency), build one service at a time: several images
		// building at once starve the running apps of CPU.
		groups := [][]string{svcs}
		if ncpu := runtime.NumCPU(); len(svcs) > 1 && s.buildsOneAtATime(ncpu) {
			groups = make([][]string, len(svcs))
			for i, sv := range svcs {
				groups[i] = []string{sv}
			}
			onLine(fmt.Sprintf("building %d services one at a time (%d CPUs)", len(svcs), ncpu))
		}
		for _, g := range groups {
			onLine("$ docker compose build " + strings.Join(g, " "))
			bjob := upJob
			bjob.Action = buildAction(g)
			if berr := s.runner.Run(bctx, bjob, onLine); berr != nil {
				bcancel()
				if rel != nil {
					// A group built before this one moved its refs to new images (a scheduled service among them).
					s.restoreRelease(ctx, *rel, false, onLine)
				}
				code, outcome := classifyExit(berr)
				_ = recordWrite(ctx, func(c context.Context) error { s.recordDeployFinish(c, depID, code, outcome); return nil })
				s.setRepoState(ctx, slug, "update_blocked")
				return nil, fmt.Errorf("docker compose build failed: %w", berr)
			}
		}
		s.reportBuiltImages(bctx, slug, svcs, buildStart, onLine)
		bcancel()
	}
	// A long build can use up most of the expected_down lease; the start of the new version gets a full one.
	_ = recordWrite(ctx, func(c context.Context) error { s.renewExpectedDown(c, slug); return nil })

	// Heal data-volume ownership BEFORE `up`. A named volume left owned by a since-drifted build UID
	// (or the one-time UID-pin transition) would otherwise leave the app silently unable to write its
	// own data — Docker only copies ownership onto an EMPTY volume, so a non-empty one keeps its stale
	// owner. Reconciled only for build services that run as the pinned non-root UID; best-effort, never
	// blocks the deploy. See internal/builder.NonrootUID.
	reconciledVols := s.reconcileVolumeOwnership(ctx, slug, def, nonrootSvcs, onLine)

	// failed records the deploy's outcome for every failure after the build; a success is recorded only
	// once the edge is verified below.
	failed := func(err error) error {
		code, outcome := classifyExit(err)
		_ = recordWrite(ctx, func(c context.Context) error { s.recordDeployFinish(c, depID, code, outcome); return nil })
		s.setRepoState(ctx, slug, "update_blocked")
		return err
	}
	digests := newDigests
	var problems []rolloutProblem
	// (5a') spec.release runs here: after the build, before anything below replaces or removes a running service.
	var relProblems []rolloutProblem
	var relStarted []string // dependencies the job started: they run the new version whatever happens next
	if rel != nil {
		rel.vols = reconciledVols
		rr, rerr := s.runRelease(ctx, *rel, onLine)
		// The job's dependencies it started run the new version even if the deploy ends here (finishMountStops
		// judges what it stopped against them, and says so).
		mounts.releaseDepsStarted(rr.started)
		// Intentional: a job that ran keeps the new version's bindings even when nothing else starts below: no
		// failure after it puts the compose file back (rel != nil), so restarts, scale-ups and scheduled tasks
		// start containers of this version from it.
		if len(rr.started) > 0 || rerr == nil {
			newVersionRuns = true
		}
		if rerr != nil {
			return nil, failed(rerr)
		}
		// A dependency the job started already runs the new version with its current files.
		changed = withoutServices(changed, rr.started)
		relProblems, relStarted = rr.problems, rr.started
		_ = recordWrite(ctx, func(c context.Context) error { s.renewExpectedDown(c, slug); return nil })
	}
	// Intentional: L4 routes are normally stored after the rollout (applyDefinition), but a proxy route this
	// deploy turns into forward: kernel is still bound by nginx, and Docker can't publish a held port. So
	// those routes are stored here, right before the first container of the new version starts (both start
	// paths below), and the deploy waits until each port binds. If the start then fails, the port stays
	// unserved until a deploy succeeds (owner decision, 2026-11-24).
	if err := s.switchL4ToKernel(ctx, slug, def, onLine); err != nil {
		// Nothing of the new version started: undo as for a rollout where nothing started.
		s.rollbackVolumeOwnership(detached, volumesNotUsedBy(def, slug, reconciledVols, relStarted), onLine)
		return nil, failed(err)
	}
	startedNew = true // from here on containers of the new version may run
	// The new release's own services start here (paced rollout, or the up and the changed-services recreate):
	// from now on compose owns what the mount step stopped. A release job that failed above, its dependencies
	// started or not, left them to finishMountStops, which starts them again.
	mounts.newReleaseStarting()
	if paced {
		// Remove the containers of services no longer in the definition first, as the whole-project
		// `up --remove-orphans` did: a renamed service may need the host port its old name still holds.
		s.removeOrphanContainers(ctx, slug, declared, onLine)
		// (5b) Start the new version one service at a time, dependencies first (deploy_rollout.go). Build
		// services were built in (5a), so no `up` builds.
		rctx, stepsRun := countUpCalls(ctx)
		out, rerr := s.runDeployRollout(rctx, deployRollout{slug: slug, def: def, base: upJob, changed: changed}, onLine)
		// Cut off (rerr: the deadline) with every step that ran failed — none ran, say — started nothing either.
		// Every rollout step's `up` goes through runUpWithConflictReap, which counts it.
		noneStarted := rerr != nil && stepsRun() == len(out.failedToStart(out.steps))
		if out.allFailed() || noneStarted {
			// Every start that ran failed: undo as for a failed whole-project up (a volume a dependency the job
			// started uses keeps the new owner). Compose creates a service's new container before it starts it, so a
			// failed start may still have left one of the new release (failedStartsLeftContainers, which reads the
			// app's containers from the read plane). Then the deploy may run it, as after a failed whole-project up
			// that may have started containers (upMayHaveStarted): the new release's compose file and cert bindings
			// stay, and what the mount step stopped is compose's (finishMountStops removes it). Otherwise nothing of
			// the new release exists and the OLD containers still run: the compose file this deploy replaced is put
			// back, and what the mount step stopped is started again, as before the boundary.
			left, read := s.failedStartsLeftContainers(ctx, slug, out)
			// Intentional: when the app's containers can't be read (the socket proxy is down), the new compose file
			// and cert bindings stay, as if a container of the new release were left: keeping a compose file and a
			// binding nothing runs costs less than taking the key from a container that mounts it. What the mount
			// step stopped is still started again, as when none is left: the start goes through the start guard,
			// which reads the containers itself (it refuses while they can't be read), and one that can't start next
			// to what runs is removed instead (removeLeftStoppedHeld). Only a container the read lists makes it
			// compose's.
			mayRun := !read || len(left) > 0
			switch {
			case !read:
				onLine("kept the new compose file: this app's containers could not be read to tell whether a failed start left a container of the new release")
			case len(left) > 0:
				onLine("kept the new compose file: a container of the new release of " + strings.Join(left, ", ") + " exists although its start failed")
			}
			if mayRun {
				newVersionRuns = true
			}
			if len(left) == 0 {
				mounts.newReleaseNotStarted()
			}
			s.rollbackVolumeOwnership(detached, volumesNotUsedBy(def, slug, reconciledVols, relStarted), onLine)
			if rel == nil && !mayRun {
				s.putBackCompose(ctx, prevCompose, "", onLine)
			}
			s.streamOOMHint(ctx, slug, declared, onLine)
			// The error leaves the deploy (audit detail, warnings, the stream): its problems are masked whole, then cut.
			mask := s.deployTextMasker(slug)
			if out.allFailed() {
				return nil, failed(fmt.Errorf("docker compose up failed: %s", deployProblemsText(out.problems, mask)))
			}
			if len(out.problems) > 0 {
				return nil, failed(fmt.Errorf("the deploy stopped before any service was started (%s): %w", deployProblemsText(out.problems, mask), rerr))
			}
			return nil, failed(fmt.Errorf("the deploy stopped before any service was started: %w", rerr))
		}
		newVersionRuns = true // a copy of the new version started
		problems = withReleaseProblems(relProblems, out.problems, out.steps)
		if len(problems) > 0 {
			// Intentional: the deploy carries on past a service that failed to start or settle, so the rest of
			// the new version still ships (it may be the fix). The problems are streamed last and alerted.
			defer s.reportDeployProblems(slug, problems, onLine)
		}
		if rerr != nil {
			return nil, failed(fmt.Errorf("the deploy stopped before every service was started: %w", rerr))
		}
		// A service that failed to start still runs its old container: give back the old owner of a
		// volume only such services use (one a started service uses keeps the new owner).
		if stuck := out.failedToStart(out.steps); len(stuck) > 0 && len(reconciledVols) > 0 {
			s.rollbackVolumeOwnership(detached, volumesOnlyFor(def, slug, reconciledVols, stuck), onLine)
		}
		digests = keepDeployDigests(newDigests, prevDigests, out.failedToStart(changed))
	} else {
		if atOnce {
			onLine("all at once: every service starts together, without waiting for each to become healthy")
		}
		// (5b) docker compose up under the gate + one-docker-child semaphore. Build services were built in
		// (5a), so the up never builds; pull-image services are never built on-box either.
		action := []string{"up", "-d", "--remove-orphans", "--no-build"}
		onLine("$ docker compose " + strings.Join(action, " "))
		job := upJob
		job.Action = action
		upStart := time.Now()
		runErr := s.runUpWithConflictReap(ctx, slug, declared,
			func(c context.Context, ol func(string)) error { return s.runner.Run(c, job, ol) },
			s.runner.RemoveContainers, onLine)
		// The deploy never waits on the start gate (it may be the fix for the unhealthy service), but the
		// autoscaler and self-heal wait for what it started to settle before starting more.
		s.recordStart(slug, "", upStart, false)
		// Intentional: a failed up counts as started unless it was refused before compose ran. Compose may have
		// started some services before it failed, and they mount the new bindings' copies; keeping a binding no
		// container uses costs less than taking the key from one that does.
		if runErr == nil || upMayHaveStarted(runErr) {
			newVersionRuns = true
		}
		if refusal := (*StartRefusal)(nil); errors.As(runErr, &refusal) {
			// The start guard refused the first `up` before compose ran: nothing of the new release was created or
			// started (a refused retry after a name-conflict reap carries no *StartRefusal: the first up ran).
			// Undo as for a paced rollout where nothing started: the containers the mount step stopped
			// are started again (through the guard), and the compose file this deploy replaced is put back
			// (unless a release job ran: then the new one stays, as for a failed rollout).
			mounts.newReleaseNotStarted()
			if rel == nil {
				s.putBackCompose(ctx, prevCompose, "", onLine)
			}
		}
		if runErr != nil {
			// The `up` failed, so the OLD containers are still running. Roll any volume ownership we
			// changed back to its prior UID, or that still-running old container (a different UID) would
			// be left unable to write its own data until a deploy eventually succeeds. Detached context so
			// it runs even if the request was cancelled. A volume a dependency the job started uses keeps
			// the new owner: that dependency runs the new image.
			s.rollbackVolumeOwnership(detached, volumesNotUsedBy(def, slug, reconciledVols, relStarted), onLine)
			s.streamOOMHint(ctx, slug, declared, onLine)
			return nil, failed(fmt.Errorf("docker compose up failed: %w", runErr))
		}

		// Force-recreate ONLY the services whose managed file content changed, so the new
		// config/secret/cert takes effect (compose wouldn't otherwise restart them).
		if len(changed) > 0 {
			onLine("$ docker compose up -d --force-recreate " + strings.Join(changed, " ") + "  (changed config/secret/cert)")
			rjob := upJob
			rjob.Action = append([]string{"up", "-d", "--no-build", "--force-recreate", "--"}, changed...)
			recreateStart := time.Now()
			rerr := s.runUpWithConflictReap(ctx, slug, declared,
				func(c context.Context, ol func(string)) error { return s.runner.Run(c, rjob, ol) },
				s.runner.RemoveContainers, onLine)
			s.recordStart(slug, "", recreateStart, false)
			if rerr != nil {
				s.streamOOMHint(ctx, slug, declared, onLine)
				return nil, failed(fmt.Errorf("recreate of changed services failed: %w", rerr))
			}
		}
		// The whole-project `up` started every service, held ones included: release their holds, as a
		// paced deploy does, so self-heal and the autoscaler look after them again.
		for svc := range declared {
			if !isScheduledService(def, svc) {
				s.releaseDeployHold(slug, svc)
			}
		}
	}
	if err := s.writeDigestState(rd, digests); err != nil {
		onLine("warning: could not record managed-file digests: " + err.Error())
	}

	// Apply this app's mooring.yaml routes (L7 + L4) as the source of truth and
	// reconcile the live edge / L4 LB. A persist failure (bad route or a cross-app
	// hostname/listener collision) blocks — the operator must resolve it.
	// The repo's mooring.yaml is the source of truth: record it as the canonical and
	// reconcile every projection (edge/L4 routes, scaling) from it. This also clears
	// any prior dashboard drift, since the canonical is now the freshly-deployed file.
	note := noteGitDeploy + shortSha(sha)
	if rollback {
		note = noteRollback + shortSha(sha)
	}
	if err := s.applyDefinition(ctx, slug, def, note, sha); err != nil {
		return nil, failed(fmt.Errorf("apply definition: %w", err))
	}

	// (6) pin the deployed commit (ref keeps gc from pruning it; DB drives the FSM). The new containers
	// are running this commit from here on, so it is recorded even if the edge check below fails (cert
	// renewal and the next deploy work from the deployed commit).
	if err := repo.SetDeployedRef(detached, sha); err != nil {
		onLine("warning: could not pin deployed ref: " + err.Error())
	}
	// A record the database didn't take (recordWrite: it refused the write, or didn't answer within the bound) gets
	// a warning line that says why: the deploy's result must not stand for it.
	var deployedErr error
	if rollback {
		// A rollback moves the deployed commit BACKWARD while the branch tip is still ahead.
		// Record the true "behind" state (not a false up_to_date), and PAUSE auto-deploy so the
		// next webhook can't silently re-promote the commit the operator just rolled away from.
		behind, _ := repo.CommitsBehind(ctx, sha, cfg.StagedCommit)
		deployedErr = recordWrite(ctx, func(c context.Context) error { return s.gitStore.SetDeployedBehind(c, slug, sha, behind) })
		if cfg.AutoDeploy {
			pauseErr := recordWrite(ctx, func(c context.Context) error { return s.gitStore.SetAutoDeploy(c, slug, false) })
			ev := audit.Event{Actor: actor, IP: "", Action: "auto_deploy_paused", Target: slug, Outcome: audit.OK, Level: audit.Security, Detail: "rollback to " + shortSha(sha)}
			if pauseErr == nil {
				onLine("auto-deploy paused (rolled back below the branch tip) — re-enable it on the repo page once resolved")
			} else {
				onLine("warning: could not pause auto-deploy: " + pauseErr.Error() + " — turn it off on the repo page")
				ev.Outcome, ev.Detail = audit.Error, ev.Detail+"; not recorded: "+pauseErr.Error()
			}
			_ = recordWrite(ctx, func(c context.Context) error { return s.audit.Log(c, ev) })
		}
	} else {
		deployedErr = recordWrite(ctx, func(c context.Context) error { return s.gitStore.SetDeployed(c, slug, sha) })
	}
	if deployedErr != nil {
		onLine("warning: could not record the deployed commit: " + deployedErr.Error() + "; the repository page shows the previous one until the next deploy")
	}

	// Confirm the edge serves exactly what was just deployed: every route dials only this app's running
	// containers of its service, and the docker CLI (the write plane) lists those containers too.
	psIDs := func(c context.Context, svc string) ([]string, error) {
		var ids []string
		pjob := upJob
		pjob.Action, pjob.Service = []string{"ps", "-q"}, svc
		err := s.runner.Run(c, pjob, func(l string) {
			if l = strings.TrimSpace(l); hexIDRe.MatchString(l) {
				ids = append(ids, l)
			}
		})
		return ids, err
	}
	// A service already reported as a problem (it didn't start or settle) leaves its routes unserved: they
	// are listed with ✗ but don't fail the deploy — it carries on past the problem, as the rollout did.
	excused := map[string]bool{}
	for _, p := range problems {
		excused[p.Service] = true
	}
	if verr := s.verifyEdgeTargetsExcept(ctx, slug, s.applyProbeWindow(), psIDs, onLine, excused); verr != nil {
		return nil, failed(verr)
	}
	outcome := "ok"
	if len(problems) > 0 {
		outcome = "problems"
	}
	_ = recordWrite(ctx, func(c context.Context) error { s.recordDeployFinish(c, depID, 0, outcome); return nil })
	onLine("deployed " + shortSha(sha))
	if len(problems) == 0 {
		s.resolveDeployProblems(slug) // any clean deploy clears an open "deployed with problems" alert
	}

	// Reclaim build cache so the generated multi-stage builds' single-use runtime layers
	// (a unique `COPY --chown=<uid> --from=build /app /app` per deploy) don't accumulate on the host.
	// Only when we actually built; best-effort (never fails the deploy); LRU-keeps recent
	// cache warm. The app is already up, so this only extends the deploy log briefly.
	if gcOn, keep := s.buildCacheKeep(); defHasBuild(def) && gcOn {
		onLine("$ docker builder prune (reclaiming build cache, keeping " + keep + " of recent)")
		pctx, pcancel := context.WithTimeout(detached, 15*time.Minute)
		if perr := s.runner.PruneBuildCache(pctx, keep, onLine); perr != nil {
			onLine("build-cache prune skipped: " + perr.Error())
		}
		pcancel()
	}
	return problems, nil
}

// upMayHaveStarted reports whether a whole-project `up` that failed with err may have started a container:
// always, unless it was refused before compose ran (the start guard's *StartRefusal on the first up, or the
// write plane being off).
func upMayHaveStarted(err error) bool {
	var refusal *StartRefusal
	return !errors.As(err, &refusal) && !errors.Is(err, dockerexec.ErrWritePlaneDisabled)
}

// pruneDeletedTrackedFiles removes from the run dir the git-tracked files present in
// oldSha but absent from newSha — so a file deleted in a commit actually propagates (git
// archive|tar only adds/overwrites, never deletes). It removes ONLY regular files reached
// without passing a link (git.RemoveDeleted), so it never deletes a bind-mounted data
// directory, a Mooring-owned file (mooringOwnedPath), or anything a container redirected
// with a link. Returns the number of files removed and the first refusal.
func (s *Server) pruneDeletedTrackedFiles(ctx context.Context, repo *git.Repo, oldSha, newSha, rd string) (int, error) {
	return repo.PruneDeleted(ctx, oldSha, newSha, rd, mooringOwnedPath)
}

// mooringOwnedPath reports whether a repo-relative path is one Mooring keeps for itself in the run dir:
// everything under .mooring/; .dockerignore at the top, which Mooring writes at each deploy from the
// deployed commit's own .dockerignore (read from git) with its own lines last; and docker-compose.yml at the
// top, where earlier versions wrote the generated compose (it now lives under data_dir; a leftover is
// removed, never read). Each name owns everything under it too: a commit with a .dockerignore DIRECTORY would
// otherwise put one in the run dir, which the prune empties but never removes, and Mooring's own root
// .dockerignore could never be written again (every later deploy of a build app would fail). The checkout
// never writes these and the deleted-file prune never removes them, so a repo's own files never land where
// Mooring's are (a failed checkout can't leave the repo's raw .dockerignore for a build), and nothing of the
// repo can pass for Mooring's own files. Setup captures refuse the same paths (setup.go checks this function;
// sandbox.reservedCapture refuses the same names and everything under them when the setup is submitted).
func mooringOwnedPath(rel string) bool {
	rel = strings.TrimPrefix(path.Clean("/"+rel), "/")
	for _, own := range []string{".mooring", ".dockerignore", "docker-compose.yml"} {
		if rel == own || strings.HasPrefix(rel, own+"/") {
			return true
		}
	}
	return false
}

// repoComposeEnv builds the env used for BOTH §5.6 validation and the deploy
// --env-file from the repo's pinned .env (cat-file, not on-disk) overlaid by the
// env store, so validate == deploy. Stored values stay literal (see mergeEnv).
func (s *Server) repoComposeEnv(ctx context.Context, repo *git.Repo, sha string, cfg gitstore.Config) compose.Env {
	env, _ := s.repoComposeEnvEntries(ctx, repo, sha, cfg)
	return env
}

// repoComposeEnvEntries is repoComposeEnv and the stored entries it was built from (storeEnvEntries: one read of
// the store).
func (s *Server) repoComposeEnvEntries(ctx context.Context, repo *git.Repo, sha string, cfg gitstore.Config) (compose.Env, []envstore.Entry) {
	file := compose.Env{}
	if b, err := repo.CatFile(ctx, sha, ".env"); err == nil {
		file = compose.ParseEnvFile(b)
	}
	store, entries := s.storeEnvEntries(cfg.Project)
	return mergeEnv(file, store), entries
}

func (s *Server) recordRepoDeployStart(ctx context.Context, project, source, actor, action string) int64 {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO deploys(project, service, action, source, actor, started_at) VALUES(?, '', ?, ?, ?, ?)`,
		project, action, source, actor, time.Now().Unix())
	if err != nil {
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}

// Definition-version notes for git deploys; pausedAfterRollback reads them back.
const (
	noteGitDeploy = definition.NoteGitDeploy
	noteRollback  = definition.NoteRollback
)

// --- webhook (trigger-only, plan §5.7) ---

// handleWebhook is allowlist-exempt + auth-exempt but HMAC-gated, replay-protected,
// per-token rate-limited, and single-flight. It NEVER reads a ref/sha (or anything
// else) from the request body — the body is capped and ignored. A valid call
// triggers a read-plane fetch and, only when auto_deploy is on AND the fetch
// produced a clean fast-forward update, the same gated promote a human would run.
func (s *Server) handleWebhook(w http.ResponseWriter, r *http.Request) {
	// The order is: token form → lookup → signature → replay → per-token budget (webhookApp says
	// why the lookup is before the budget).
	// Intentional: the signature is verified BEFORE the per-token budget is charged. Were the
	// budget first, anyone who knows only the URL could spend it with unsigned calls and the real
	// sender would get 429. An unsigned call costs one HMAC and is bounded by the caller's
	// per-address budget (rateLimitMiddleware).
	project, hmacSecret, ok := s.webhookApp(w, r)
	if !ok {
		return
	}
	ts := r.Header.Get("X-Mooring-Timestamp")
	nonce := r.Header.Get("X-Mooring-Nonce")
	sig := r.Header.Get("X-Mooring-Signature")
	if !verifyWebhookSig(hmacSecret, ts, nonce, sig) {
		s.auditWebhookDeny(r, project, "bad signature or stale timestamp")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// The used-nonce cache is in memory, so it is empty after a start: a call signed before this
	// process started could be a replay of one the previous process already accepted. It is
	// refused as stale (same answer as a timestamp outside the window); the sender signs a new
	// call. Calls signed since the start are covered by the nonce cache as before.
	if webhookSignedBefore(ts, processStart) {
		s.auditWebhookDeny(r, project, "stale timestamp: signed before this Mooring process started")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Replay: each (token,nonce) is single-use within the window.
	// Intentional: a replay is refused before the budget is charged (a captured call must not
	// spend the sender's budget), and the nonce is recorded only after it (so a call refused by
	// the budget adds nothing to the replay cache, which therefore grows by at most the budget).
	// The second check catches two concurrent calls with one nonce.
	nonceKey := r.PathValue("token") + ":" + nonce
	if s.webhookSeen.has(nonceKey) {
		s.auditWebhookDeny(r, project, "replayed nonce")
		http.Error(w, "replay rejected", http.StatusConflict)
		return
	}
	if !s.webhookBudget(w, r, "wh:") {
		return
	}
	if s.webhookSeen.seenOrAdd(nonceKey) {
		s.auditWebhookDeny(r, project, "replayed nonce")
		http.Error(w, "replay rejected", http.StatusConflict)
		return
	}
	// A protected project is never fetched or deployed from Mooring (the poller and the API refuse it too). Checked
	// after the signature, so only a caller that holds the signing secret learns that the project is protected.
	if s.cfg.IsProtectedProject(project) {
		s.log.Warn("webhook: not fetched: protected project", "project", project)
		s.auditWebhookDeny(r, project, "protected project")
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	// Single-flight: acquire BEFORE spawning so a webhook flood can't pile up
	// goroutines (queuing children is the OOM vector, plan §4). When another git
	// operation holds the gate, the webhook is QUEUED (one entry per app — the
	// fetch that eventually runs picks up the newest commit) and runs once the
	// gate frees, instead of being dropped.
	if !s.gitDeploy.TryAcquire() {
		if _, ok, err := s.gitStore.Get(r.Context(), project); err != nil || !ok {
			if err != nil {
				s.log.Warn("webhook: the repository settings could not be read", "project", project, "err", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			notFound(w)
			return
		}
		s.deployQueue.add(pendingDeploy{key: appQueueKey(project), project: project, queued: time.Now()})
		s.auditWebhook(r, project, audit.OK, "queued; another git op in progress")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("queued\n"))
		return
	}
	// The gate is held from here on: the read waits for the database at most its bound (heldRepo).
	if _, ok, err := s.heldRepo(r.Context(), project); err != nil || !ok {
		s.gitDeploy.Release()
		if err != nil {
			s.log.Warn("webhook: the repository settings could not be read", "project", project, "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		notFound(w)
		return
	}
	s.auditWebhook(r, project, audit.OK, "accepted")
	go func() { // #nosec G118 -- the fetch and deploy outlive the request (the caller has its 202), bounded by repoDeployTimeout
		defer s.gitDeploy.Release()
		defer s.recoverDeploy("webhook deploy", project, nil) // a webhook deploy runs on untrusted repo content
		ctx, cancel := context.WithTimeout(context.Background(), s.repoDeployTimeout())
		defer cancel()
		s.fetchAndMaybeDeploy(ctx, project, "webhook")
	}()
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("accepted\n"))
}

// fetchAndMaybeDeploy runs the read-plane fetch and, ONLY for a repo that opted into
// auto_deploy with a clean fast-forward update, the same gated promote the manual
// deploy uses. The CALLER must already hold s.gitDeploy (the webhook handler and the
// poller both do). It is the shared core of the webhook trigger and the background
// poller, so both honor the auto_deploy flag identically.
func (s *Server) fetchAndMaybeDeploy(ctx context.Context, project, actor string) {
	// Also here, in the core of every webhook run (a queued one included), so no caller fetches a protected project.
	if s.cfg.IsProtectedProject(project) {
		s.log.Warn("webhook: not fetched: protected project", "project", project, "via", actor)
		return
	}
	_, staged, err := s.doFetch(ctx, project)
	if err != nil {
		s.log.Warn("git fetch failed", "project", project, "via", actor, "err", err.Error(), "git_stderr", git.RawStderr(err)) // classified, as in pollOneRepo
		return
	}
	// Re-read the config AFTER the fetch so a mid-fetch toggle of auto_deploy (or any
	// edit) is honored — never auto-deploy against a flag captured before the
	// (possibly slow) network fetch.
	fresh, ok, err := s.heldRepo(ctx, project)
	if err != nil {
		s.log.Warn("git auto-deploy not started: the repository settings could not be read after the fetch", "project", project, "via", actor, "err", err)
		return
	}
	if !ok || !fresh.AutoDeploy {
		return // fetch-only; the operator deploys manually
	}
	// Only auto-deploy a clean fast-forward update. A history rewrite or an
	// up-to-date state never auto-deploys.
	if fresh.UpdateState != "update_available" || staged == "" || fresh.StagedCommit != staged {
		return
	}
	if s.runner == nil {
		return
	}
	if ok, _ := s.runner.WriteAllowed(); !ok {
		return
	}
	s.autoDeploy(ctx, fresh, staged, actor)
}

// autoDeploy deploys staged, the fetched head of cfg's branch, for fetchAndMaybeDeploy: progress goes to
// Mooring's log. The caller holds s.gitDeploy.
func (s *Server) autoDeploy(ctx context.Context, cfg gitstore.Config, staged, actor string) {
	project := cfg.Project
	defer s.resetDeployMasks(project) // first, so it runs last: after the warning, and after a panic
	// An automatic deploy is always paced (never "all at once").
	problems, err := s.deployRepoApp(ctx, cfg, staged, actor, actor, false, false,
		s.deployJournal("git auto-deploy", []string{project}, "project", project, "via", actor))
	mask := s.deployTextMasker(project)
	switch {
	case err != nil:
		s.log.Warn("git auto-deploy failed", "project", project, "via", actor)
	case len(problems) > 0:
		s.log.Warn("git auto-deploy finished with problems", "project", project, "via", actor, "problems", deployProblemsText(problems, mask))
	}
}

// processStart is when this process started; see its use in handleWebhook.
var processStart = time.Now()

// webhookSignedBefore reports whether the (already verified) timestamp of a signed call is
// earlier than start, to the second. A call signed in the second of the start is accepted.
func webhookSignedBefore(tsStr string, start time.Time) bool {
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	return err != nil || ts < start.Unix()
}

// verifyWebhookSig verifies HMAC-SHA256(secret, "<ts>.<nonce>") in constant time
// and that ts is within the replay window. The signed message is JUST the
// timestamp + nonce — the body is never part of the signature, reinforcing that
// the payload is irrelevant (trigger-only).
func verifyWebhookSig(secret []byte, tsStr, nonce, sigHex string) bool {
	if tsStr == "" || nonce == "" || sigHex == "" || len(nonce) > maxWebhookNonceLen {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	now := time.Now().Unix()
	win := int64(webhookReplayWindow / time.Second)
	if ts < now-win || ts > now+int64(webhookForwardSkew/time.Second) {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(tsStr + "." + nonce))
	expected := mac.Sum(nil)
	got, err := hex.DecodeString(sigHex)
	if err != nil || len(got) != len(expected) {
		return false
	}
	return hmac.Equal(got, expected)
}

// webhookApp resolves the {token} of a webhook request to its app and signing secret. When it
// returns ok=false it has written the answer.
//
// The order matters, because the caller is anyone on the internet:
//  1. A value that does not have the form of a token is refused with the 404 an unknown token
//     gets, before any lookup — it can be megabytes long.
//  2. The lookup runs before the per-token limiter (webhookBudget), so only a token that exists
//     gets a limiter entry. Intentional: were the limiter first, made-up tokens would fill its
//     table and an app's real token would be refused as a new key. Unknown tokens are bounded by
//     the caller's own per-address budget (rateLimitMiddleware) instead.
func (s *Server) webhookApp(w http.ResponseWriter, r *http.Request) (project string, secret []byte, ok bool) {
	token := r.PathValue("token")
	if s.gitStore == nil {
		notFound(w) // never reveal whether the feature/token exists
		return "", nil, false
	}
	if gitstore.WebhookTokenShaped(token) {
		project, secret, ok = s.gitStore.WebhookLookup(token)
	}
	if !ok {
		s.auditWebhookUnknown(r)
		notFound(w)
		return "", nil, false
	}
	return project, secret, true
}

// webhookBudget charges one call to the per-token budget (30 a minute) of the request's {token}
// and reports whether the call is within it; when it is not, the 429 has been written. The caller
// has verified the call's signature: only correctly signed calls are counted. kind ("wh:" or
// "pr:") separates the two webhooks' budgets. The limiter key is the token's SHA-256, never the
// token: a fixed size, and no credential kept in memory.
func (s *Server) webhookBudget(w http.ResponseWriter, r *http.Request, kind string) bool {
	sum := sha256.Sum256([]byte(r.PathValue("token")))
	if !s.webhookRL.allow(kind + hex.EncodeToString(sum[:])) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return false
	}
	return true
}

// auditWebhookUnknown records a webhook call with a token no app has. Anyone can send these, so
// the row is written only within the address's outside-audit budget.
func (s *Server) auditWebhookUnknown(r *http.Request) {
	ok, note := s.outsideAudit.admit(ClientIP(r.Context()))
	if !ok {
		return
	}
	s.auditWebhook(r, "", audit.Deny, "unknown token"+note)
}

// auditWebhookDeny records a refused webhook call to a known token: a bad signature, a replay, a
// PR call to an app without previews. A caller outside ip_allowlist needs only the URL to cause
// these, so its rows are written within the address's outside-audit budget; a caller inside
// ip_allowlist gets a row for every refusal.
func (s *Server) auditWebhookDeny(r *http.Request, project, detail string) {
	if fromOutside(r.Context()) {
		ok, note := s.outsideAudit.admit(ClientIP(r.Context()))
		if !ok {
			return
		}
		detail += note
	}
	s.auditWebhook(r, project, audit.Deny, detail)
}

func (s *Server) auditWebhook(r *http.Request, project string, outcome audit.Outcome, detail string) {
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: "webhook", IP: ClientIP(r.Context()).String(),
		Action: "git_webhook", Target: project, Outcome: outcome, Level: audit.Security, Detail: detail,
	})
}
