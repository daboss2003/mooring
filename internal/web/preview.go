package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/git"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/secretgen"
)

// preview.go implements per-PR ephemeral environments: a GitHub `pull_request` webhook spins up
// a throwaway app instance for a pull request (its own subdomain + HTTPS via the base_domain
// wildcard), and tears it down when the PR closes. Everything here is OPT-IN per base app and
// deliberately scoped: an unattended webhook can only create/destroy PREVIEW apps derived from
// its own base app (never a real app).

// previewSlugRe matches a generated preview slug (same shape as a connect slug).
var previewSlugRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

// verifyGitHubSig verifies GitHub's `X-Hub-Signature-256: sha256=<hex>` HMAC over the RAW
// request body with the shared webhook secret. Constant-time; fail-closed on any malformed
// header. This is the whole trust boundary for the PR webhook — get it exactly right.
func verifyGitHubSig(secret, body []byte, header string) bool {
	const prefix = "sha256="
	if len(secret) == 0 || !strings.HasPrefix(header, prefix) {
		return false
	}
	want, err := hex.DecodeString(strings.TrimPrefix(header, prefix))
	if err != nil || len(want) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), want)
}

// prEvent is the slice of a GitHub pull_request webhook payload we act on.
type prEvent struct {
	Action string // "opened" | "reopened" | "synchronize" | "closed" | …
	Number int    // the PR number
	Ref    string // head branch name (informational)
	// UpdatedAt is pull_request.updated_at: when the pull request last changed, the freshness the
	// signature covers. Zero when missing or not a time.
	UpdatedAt time.Time
	Repo      string // repository.full_name: the repository the webhook belongs to
	BaseRepo  string // pull_request.base.repo.full_name: the repository the PR merges into
}

// parsePREvent extracts the fields we need from a pull_request webhook body. ok=false if it's
// not a well-formed pull_request event with a positive number; the other fields are filled in
// either way, as far as the body has them (none when it isn't JSON).
func parsePREvent(body []byte) (prEvent, bool) {
	var p struct {
		Action      string `json:"action"`
		Number      int    `json:"number"`
		PullRequest struct {
			UpdatedAt string `json:"updated_at"`
			Head      struct {
				Ref string `json:"ref"`
			} `json:"head"`
			Base struct {
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"base"`
		} `json:"pull_request"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return prEvent{}, false
	}
	ev := prEvent{
		Action: p.Action, Number: p.Number, Ref: p.PullRequest.Head.Ref,
		Repo: p.Repository.FullName, BaseRepo: p.PullRequest.Base.Repo.FullName,
	}
	if t, err := time.Parse(time.RFC3339, p.PullRequest.UpdatedAt); err == nil {
		ev.UpdatedAt = t
	}
	if p.Action == "" || p.Number <= 0 {
		return ev, false
	}
	return ev, true
}

// prEventStale says why a pull_request event is refused as stale, "" when it is fresh. The
// window is the push webhook's (verifyWebhookSig, webhookSignedBefore), applied to
// pull_request.updated_at: at most webhookReplayWindow old, at most webhookForwardSkew ahead, and
// not before this process started (the replay cache is in memory, so a delivery the previous
// process accepted could otherwise be accepted again).
func prEventStale(updated, now time.Time) string {
	if updated.IsZero() {
		return "stale: the event has no readable pull_request.updated_at"
	}
	u, n := updated.Unix(), now.Unix()
	switch {
	case u < n-int64(webhookReplayWindow/time.Second):
		return "stale: the pull request was last updated more than 5 minutes ago (a redelivery of an old event)"
	case u > n+int64(webhookForwardSkew/time.Second):
		return "stale: the pull request's updated_at is more than 60 seconds ahead of this server's clock"
	case webhookSignedBefore(strconv.FormatInt(u, 10), processStart):
		return "stale: the pull request was last updated before this Mooring process started"
	}
	return ""
}

// prRepoRefusal says why a pull_request event is refused for its repository, "" when it is the
// app's: repository.full_name and pull_request.base.repo.full_name must both be the owner/name of
// the app's stored repo URL (case-insensitive; repoFullName drops a trailing .git in any case). The
// head repository is not compared, so a pull request from a fork is accepted. A repo URL with no
// owner/name in it refuses every event. mismatch: the event names another repository (the text ends
// with prRepoMovedHint).
func prRepoRefusal(repoURL string, ev prEvent) (why string, mismatch bool) {
	owner, name, ok := repoFullName(repoURL)
	if !ok {
		return "the app's repo URL has no owner/name to compare the event's repository with", false
	}
	want := owner + "/" + name
	if !strings.EqualFold(ev.Repo, want) || !strings.EqualFold(ev.BaseRepo, want) {
		return fmt.Sprintf("event for repository %s (base %s), not the app's repository %s", auditName(ev.Repo), auditName(ev.BaseRepo), want) + prRepoMovedHint, true
	}
	return "", false
}

// prRepoMovedHint ends the refusal of a pull_request event for another repository: a renamed or
// transferred repository sends its new owner/name, which the stored repo URL doesn't match until it is
// edited.
const prRepoMovedHint = " — if the repository was renamed or transferred, update the app's repo URL in Mooring"

// auditName is a repository name from a payload as an audit detail shows it: quoted, cut to 100 bytes.
func auditName(s string) string {
	if len(s) > 100 {
		n := 100
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		return strconv.Quote(s[:n]) + "…"
	}
	return strconv.Quote(s)
}

// prIsOpen reports whether an action means the PR is open/updated (deploy) vs closed (teardown).
func prIsOpen(action string) bool {
	switch action {
	case "opened", "reopened", "synchronize", "ready_for_review":
		return true
	default:
		return false
	}
}

// previewSlug derives the deterministic slug for a base app's PR preview: "<base>-pr<n>". It
// fails (ok=false) if the result isn't a valid slug (e.g. the base is too long) or the number
// is out of range — so a preview is never created under a malformed/oversized name.
func previewSlug(base string, number int) (string, bool) {
	if number <= 0 || number > 9_999_999 {
		return "", false
	}
	slug := fmt.Sprintf("%s-pr%d", base, number)
	if !previewSlugRe.MatchString(slug) {
		return "", false
	}
	return slug, true
}

// previewRef is the git ref a PR preview deploys — GitHub exposes the PR head under
// refs/pull/<n>/head, which is fetchable without the fork's write access.
func previewRef(number int) string {
	return fmt.Sprintf("refs/pull/%d/head", number)
}

// applyPreviewPrefix rewrites a preview app's EDGE ROUTES to unique subdomains derived from its
// slug, so a preview can NEVER collide with production regardless of how the base app exposed
// itself (subdomain OR fixed hostname). One exposed route → "<slug>"; multiple → "<slug>-<i>"
// (index-based, so the label is always valid). The namespace wildcard cert covers them, so
// HTTPS is automatic. Cert-bindings (an app terminating its own TLS on a fixed hostname) are
// left untouched — such an app can't have a preview and fails closed on the route-collision
// check rather than ever affecting production.
//
// baseNamespace PINS the preview to the BASE app's edge namespace (config.yaml
// edge.base_domains name, or "" for the default base_domain). The whole def comes from the
// untrusted PR head, so we OVERWRITE its app-level base_domain and CLEAR every per-item
// base_domain — a fork PR must not be able to aim its preview at a different namespace's
// wildcard than the base app uses.
func applyPreviewPrefix(def *definition.Definition, slug, baseNamespace string) {
	routes := def.Spec.Edge.Routes
	multi := len(routes) > 1
	for i := range routes {
		sub := slug
		if multi {
			sub = fmt.Sprintf("%s-%d", slug, i)
		}
		routes[i].Subdomain = sub
		routes[i].Hostname = ""   // drop any fixed hostname so it can't collide with prod
		routes[i].BaseDomain = "" // drop any per-route namespace the fork chose
	}
	// Pin the whole preview to the base app's namespace (never the fork's choice).
	def.Spec.Edge.BaseDomain = baseNamespace
	// The whole mooring.yaml comes from the (untrusted) PR head, so STRIP anything a fork could
	// aim at production: cert_bindings (which would copy an already-issued TLS private key — for
	// ANY hostname the edge has a cert for — into the fork's container) and L4 routes (which
	// claim a real host listener). A preview is reachable ONLY via its wildcard subdomain, so it
	// needs neither.
	for name := range def.Spec.Compose.Services {
		svc := def.Spec.Compose.Services[name] // map value: mutate a copy, write it back
		svc.CertBindings = nil
		// Also drop host-port publishing: a fork PR could otherwise bind a raw 0.0.0.0 host port
		// (bypassing the edge/TLS) or squat a fixed host port a production app needs. A preview is
		// reachable ONLY via its wildcard subdomain, so no service publishes to the host.
		for i := range svc.Ports {
			svc.Ports[i].Publish = false
			svc.Ports[i].Public = false
			svc.Ports[i].Published = 0
		}
		// A preview runs one copy of each service with the server's default log retention, so a
		// fork can't claim host capacity or log storage.
		if svc.Replicas > 1 {
			svc.Replicas = 1
		}
		svc.Logs = nil
		def.Spec.Compose.Services[name] = svc
	}
	def.Spec.Edge.L4Routes = nil
}

// basePreviewNamespace resolves which edge namespace a preview of `base` must be PINNED to — the
// base app's own namespace, never the fork PR's choice. It is fail-CLOSED: if the base app's
// canonical can't be loaded (not deployed yet, or a store error) it returns an error so the
// preview is REFUSED, rather than silently homing fork code on the production default apex. When
// the base has no app-level default it recovers the namespace from the base's (already-expanded,
// literal) route/cert hostnames; a base spanning multiple namespaces is an error (ambiguous).
func (s *Server) basePreviewNamespace(base string) (string, error) {
	if s.defStore == nil {
		return "", fmt.Errorf("preview: definition store unavailable")
	}
	bdef, err := s.defStore.Current(base)
	if err != nil {
		return "", fmt.Errorf("preview: cannot read base app %q definition: %w", base, err)
	}
	if bdef == nil {
		return "", fmt.Errorf("preview: base app %q has not been deployed yet — deploy it before previews can pin a namespace", base)
	}
	if ns := strings.TrimSpace(bdef.Spec.Edge.BaseDomain); ns != "" {
		return ns, nil // the app-level default namespace
	}
	// No app-level default: recover the namespace from the base's expanded hostnames.
	seen := map[string]bool{}
	var names []string
	consider := func(host string) {
		if host == "" {
			return
		}
		if name, ok := s.cfg.NamespaceForHost(host); ok && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for _, r := range bdef.Spec.Edge.Routes {
		consider(r.Hostname)
	}
	for _, svc := range bdef.Spec.Compose.Services {
		for _, cb := range svc.CertBindings {
			consider(cb.Hostname)
		}
	}
	switch len(names) {
	case 0:
		return "", nil // base uses no namespaced subdomain → the default namespace
	case 1:
		return names[0], nil
	default:
		return "", fmt.Errorf("preview: base app %q spans multiple namespaces — set spec.edge.base_domain on it to pin previews", base)
	}
}

// prWebhookBodyLimit caps the PR webhook body (GitHub payloads are tens of KB; this is slack).
const prWebhookBodyLimit = 1 << 20

// previewTTL reaps a preview whose PR activity (last deploy/register) is older than this — a
// backstop for a "closed" event that never arrived.
const previewTTL = 14 * 24 * time.Hour

// maxPreviewsPerBase caps how many live previews one base app can accrue (a flood of PRs can't
// exhaust the host); refreshing an existing preview is always allowed.
const maxPreviewsPerBase = 10

// handlePreviewToggle turns per-PR preview environments on/off for a base app. Admin-gated:
// enabling it grants the app's webhook unattended authority to create + destroy preview apps.
func (s *Server) handlePreviewToggle(w http.ResponseWriter, r *http.Request) {
	if s.gitStore == nil {
		http.Error(w, "gitops unavailable", http.StatusServiceUnavailable)
		return
	}
	project := r.PathValue("project")
	enabled := r.PostFormValue("enabled") == "on" || r.PostFormValue("enabled") == "1"
	// A protected project gets no previews (handlePRWebhook, createOrUpdatePreview), so they can't be turned on for
	// it. Turning them off stays allowed.
	if enabled && s.cfg.IsProtectedProject(project) {
		_ = s.audit.Log(r.Context(), audit.Event{
			Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "preview_toggle",
			Target: project, Outcome: audit.Deny, Level: audit.Security, Detail: "protected project",
		})
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	if _, ok, _ := s.gitStore.Get(r.Context(), project); !ok {
		notFound(w)
		return
	}
	if err := s.gitStore.SetPreviewEnabled(r.Context(), project, enabled); err != nil {
		http.Error(w, "could not update", http.StatusInternalServerError)
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{
		Actor: sessionUser(r), IP: ClientIP(r.Context()).String(), Action: "preview_toggle",
		Target: project, Outcome: audit.OK, Level: audit.Security, Detail: fmt.Sprintf("enabled=%v", enabled),
	})
	http.Redirect(w, r, "/apps/"+project+"/git/automation", http.StatusSeeOther)
}

// handlePRWebhook is the GitHub `pull_request` webhook: allowlist- and auth-EXEMPT but gated by
// the app's HMAC secret over the raw body (GitHub's X-Hub-Signature-256), and only for a base
// app that opted into previews. On open/synchronize it (re)deploys a `pr-<n>` app; on close it
// tears that preview down. The teardown is SCOPED — it only ever touches an app that is a
// preview of THIS base — so a webhook can never destroy a real app.
func (s *Server) handlePRWebhook(w http.ResponseWriter, r *http.Request) {
	// The order is: token form → lookup → previews enabled → body read → signature → (a
	// pull_request event: freshness, except for "closed" → repository → replay) → per-token budget → (an opened or
	// updated pull request) the base is not a protected project. The body (capped at
	// prWebhookBodyLimit by capBody and again below) is read only for a token that exists on an
	// app with previews on.
	// Intentional: the signature is verified BEFORE the per-token budget is charged (see
	// handleWebhook). A caller who knows the URL but not the secret can therefore make this
	// handler read and hash up to prWebhookBodyLimit per call, at its per-address rate
	// (rateLimitMiddleware) — accepted because the URL token is itself a credential.
	base, secret, ok := s.webhookApp(w, r)
	if !ok {
		return
	}
	cfg, exists, _ := s.gitStore.Get(r.Context(), base)
	if !exists || !cfg.PreviewEnabled {
		s.auditWebhookDeny(r, base, "previews not enabled")
		notFound(w)
		return
	}
	// GitHub signs the RAW body — read it capped, then verify BEFORE trusting anything in it.
	body, err := io.ReadAll(io.LimitReader(r.Body, prWebhookBodyLimit))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !verifyGitHubSig(secret, body, r.Header.Get("X-Hub-Signature-256")) {
		s.auditWebhookDeny(r, base, "bad signature")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Only act on pull_request events (ignore ping/others with a 204 so GitHub shows success).
	if r.Header.Get("X-GitHub-Event") != "pull_request" {
		if s.webhookBudget(w, r, "pr:") {
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	// GitHub signs the body but sends no timestamp or nonce of its own, so the body is all there is
	// to tell a new delivery from an old one sent again (a captured "closed" tears the preview down;
	// a captured "opened" brings a closed pull request's preview back).
	ev, ok := parsePREvent(body)
	// Intentional: a "closed" event is accepted whatever its age, a delivery across a restart too (owner's
	// decision, 2026-12-22): removing a preview is the safe direction, and a reopened pull request builds it
	// again. Refused, a late one would leave the preview up until previewTTL. The repository, replay and budget
	// checks below still apply to it; with no window, the replay cache refuses the same body only for
	// webhookNonceTTL after it was accepted, and a later copy tears that pull request's preview down again.
	if ev.Action != "closed" {
		if why := prEventStale(ev.UpdatedAt, time.Now()); why != "" {
			s.auditWebhookDeny(r, base, why)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	if why, mismatch := prRepoRefusal(cfg.RepoURL, ev); why != "" {
		s.auditWebhookDeny(r, base, why)
		msg := "the app's repo URL has no GitHub owner/name — update it in Mooring"
		if mismatch {
			msg = "the pull request is not for this app's repository" + prRepoMovedHint
		}
		http.Error(w, msg, http.StatusUnprocessableEntity)
		return
	}
	// Replay: each signed body is accepted once while its updated_at is inside the window (the
	// cache keeps it for webhookNonceTTL, the window plus the forward skew).
	// Intentional: refused before the budget is charged and recorded only after it, as in
	// handleWebhook; the second check catches two concurrent deliveries of one body.
	sum := sha256.Sum256(body)
	replayKey := "pr:" + r.PathValue("token") + ":" + hex.EncodeToString(sum[:])
	if s.webhookSeen.has(replayKey) {
		s.auditWebhookDeny(r, base, "replayed delivery (the same signed body again)")
		http.Error(w, "replay rejected", http.StatusConflict)
		return
	}
	if !s.webhookBudget(w, r, "pr:") {
		return
	}
	if s.webhookSeen.seenOrAdd(replayKey) {
		s.auditWebhookDeny(r, base, "replayed delivery (the same signed body again)")
		http.Error(w, "replay rejected", http.StatusConflict)
		return
	}
	if !ok || (!prIsOpen(ev.Action) && ev.Action != "closed") {
		w.WriteHeader(http.StatusAccepted) // well-formed but nothing to do for this action
		return
	}
	// Only the DEPLOY path holds the single-flight gate (deployRepoApp is caller-holds-the-gate,
	// and it prevents a flood piling up). The TEARDOWN path must NOT hold it here: teardownApp
	// acquires the same non-reentrant docker semaphore ITSELF, so holding it across teardown
	// would self-deadlock (45s timeout, nothing deleted).
	open := prIsOpen(ev.Action)
	// A protected base gets no new preview (owner's decision, 2026-12-24): a preview copies the base's repository
	// settings and credentials and its env values, and runs the pull request's code, a fork's included. Checked
	// after the signature, freshness, repository, replay and budget checks, so only a caller that holds the secret
	// learns that the base is protected, and the delivery is charged and recorded as an accepted one.
	// Intentional: a "closed" event of a protected base goes on as for any base (it cancels a queued deploy and
	// removes the preview): removing a preview is the safe direction.
	if open && s.cfg.IsProtectedProject(base) {
		s.log.Warn("preview webhook: not deployed: protected project", "base", base, "pr", ev.Number)
		s.auditWebhookDeny(r, base, "protected project")
		http.Error(w, "protected project", http.StatusForbidden)
		return
	}
	if open && !s.gitDeploy.TryAcquire() {
		// Another git operation holds the gate: queue the preview deploy (one entry per PR) so it runs
		// once the gate frees, instead of dropping the push.
		s.deployQueue.add(pendingDeploy{key: prQueueKey(base, ev.Number), project: base, pr: ev.Number, queued: time.Now()})
		s.auditWebhook(r, base, audit.OK, "pr #"+fmt.Sprint(ev.Number)+" queued; another git op in progress")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("queued\n"))
		return
	}
	if !open {
		// A closed PR cancels a still-queued deploy of it, or that deploy would recreate the preview
		// right after this teardown.
		s.deployQueue.remove(prQueueKey(base, ev.Number))
	}
	s.auditWebhook(r, base, audit.OK, "pr #"+fmt.Sprint(ev.Number)+" "+ev.Action)
	go func() { // #nosec G118 -- the preview's deploy or teardown outlives the request (the caller has its 202), bounded by repoDeployTimeout
		if open {
			defer s.gitDeploy.Release()
		}
		defer func() {
			if rec := recover(); rec != nil { // a webhook processes untrusted input — never crash on it
				// Its type and stack: the value may quote the pull request's content.
				s.logDeployPanic("preview webhook", base, rec, "pr", ev.Number)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), s.repoDeployTimeout())
		defer cancel()
		if open {
			s.previewDeploy(ctx, base, ev.Number)
		} else { // closed — teardownApp takes the docker gate itself
			if err := s.teardownPreview(ctx, base, ev.Number); err != nil {
				s.log.Warn("preview teardown failed", "base", base, "pr", ev.Number, "err", err)
			}
		}
	}()
	w.WriteHeader(http.StatusAccepted)
}

// createOrUpdatePreview registers (or refreshes) the ephemeral pr-<n> app, inherits the base
// app's env/secrets, fetches the PR head, and deploys it. The caller holds the gitDeploy gate.
func (s *Server) createOrUpdatePreview(ctx context.Context, base string, number int, onLine func(string)) error {
	// Also here, in the core of every preview deploy (a queued one included): nothing of a protected base is
	// registered, copied or fetched, whoever calls.
	if s.cfg.IsProtectedProject(base) {
		return fmt.Errorf("preview: %q is a protected project", base)
	}
	// Write-plane guards, mirroring every other deploy path — a nil runner would otherwise panic
	// (crashing the process on one webhook), and a write lockout must be honoured.
	if s.runner == nil {
		return fmt.Errorf("preview: write plane unavailable")
	}
	if ok, reason := s.runner.WriteAllowed(); !ok {
		return fmt.Errorf("preview: %s", reason)
	}
	slug, ok := previewSlug(base, number)
	if !ok {
		return fmt.Errorf("preview: cannot form a valid slug for %q PR %d", base, number)
	}
	// A provisioned app of that name would become the preview (RegisterPreview knows only git apps): its env would
	// keep previewKeepVersions versions and lose the secrets the pull request doesn't name.
	if s.provStore != nil {
		if _, taken, err := s.provStore.Get(slug); err != nil {
			return fmt.Errorf("preview: can't check whether %q is a provisioned app: %w", slug, err)
		} else if taken {
			return fmt.Errorf("preview: %q is already a provisioned app, so pull request #%d gets no preview", slug, number)
		}
	}
	// Cap live previews per base (accretion guard); refreshing an EXISTING preview is always fine. The gate is
	// held: each read waits for the database at most its bound (heldRepo), and one that fails stops the preview.
	_, exists, err := s.heldRepo(ctx, slug)
	if err != nil {
		return fmt.Errorf("preview: can't read %q's repository settings: %w", slug, err)
	}
	if !exists {
		cctx, cancel := afterAction(ctx)
		n, err := s.gitStore.CountPreviews(cctx, base)
		cancel()
		if err != nil {
			return fmt.Errorf("preview: can't count %q's live previews: %w", base, err)
		}
		if n >= maxPreviewsPerBase {
			return fmt.Errorf("preview: %q is at its limit of %d live previews", base, maxPreviewsPerBase)
		}
	}
	if err := s.gitStore.RegisterPreview(ctx, base, slug, previewRef(number)); err != nil {
		return err
	}
	cfg, sha, err := s.doFetch(ctx, slug)
	if err != nil {
		return err
	}
	// After the fetch: which of the preview's secrets stay depends on the pull request's head (previewEnv).
	if err := s.inheritPreviewEnv(ctx, base, slug, s.previewHeadSecrets(ctx, cfg, sha), onLine); err != nil {
		return err
	}
	_, err = s.deployRepoApp(ctx, cfg, sha, "preview", "webhook", false, false, onLine) // previews are always paced
	return err
}

// previewKeepVersions is how many versions of a pull request preview's environment the env store keeps
// (owner's decision, 2026-12-21): a fork's pushes can save a version of up to envstore.MaxBytes each, and a
// base app can have maxPreviewsPerBase previews.
const previewKeepVersions = 3

// EnvKeepVersions is, for envstore.Store.SetKeepVersions, how many versions of an app's environment are kept:
// previewKeepVersions for a pull request preview (gs knows which apps are), envstore.KeepVersions for any
// other app, or when gs is nil or can't be read. It reads gs on the save's context, so the store asks it before a
// save's transaction begins, never inside one, and a save bounded by its context waits at most that long here too.
func EnvKeepVersions(gs *gitstore.Store) func(ctx context.Context, project string) int {
	return func(ctx context.Context, project string) int {
		if gs != nil {
			if cfg, ok, err := gs.Get(ctx, project); err == nil && ok && cfg.PreviewOf != "" {
				return previewKeepVersions
			}
		}
		return envstore.KeepVersions
	}
}

// definitionSecretNames is every secret name def declares or uses: each spec.secrets name (generate: or not,
// and a keypair's <NAME>_PUB half), each service's env {secret: NAME}, secret_files, config-file
// {secret: NAME} bindings, and the ops_interface secret (app and service). Never nil.
// Intentional: a `${NAME}` written in a command is not a use. Docker compose fills it in from the env file,
// but it is text, not a reference Mooring reads, and counting it would let a fork keep any old value alive by
// mentioning its name; a secret used that way is kept by declaring it under spec.secrets.
func definitionSecretNames(def *definition.Definition) map[string]bool {
	names := map[string]bool{}
	add := func(n string) {
		if n != "" {
			names[n] = true
		}
	}
	for _, sec := range def.Spec.Secrets {
		add(sec.Name)
		if secretgen.IsKeypair(sec.Generate) {
			add(sec.Name + secretgen.PubSuffix)
		}
	}
	if oi := def.Spec.OpsInterface; oi != nil {
		add(oi.Secret)
	}
	for _, svc := range def.Spec.Compose.Services {
		for _, ev := range svc.Env {
			add(ev.Secret)
		}
		for _, sf := range svc.SecretFiles {
			add(sf)
		}
		for _, cf := range svc.ConfigFiles {
			for _, b := range cf.Bindings {
				add(b.Secret)
			}
		}
		if oi := svc.OpsInterface; oi != nil {
			add(oi.Secret)
		}
	}
	return names
}

// previewHeadSecrets is the secret names the pull request head sha's mooring file declares or uses
// (definitionSecretNames), read as the deploy reads it (loadRepoDefinition: the scaffolded default, which
// names none, when the repo has no mooring.yaml); nil when it can't be read: the deploy then fails on it and
// says why.
func (s *Server) previewHeadSecrets(ctx context.Context, cfg gitstore.Config, sha string) map[string]bool {
	repo, err := git.Open(s.gitObjectDir(cfg.Project))
	if err != nil {
		return nil
	}
	def, _, err := s.loadRepoDefinition(ctx, repo, sha, cfg.Project, cfg.MooringFile)
	if err != nil {
		return nil
	}
	return definitionSecretNames(def)
}

// inheritPreviewEnv copies the base app's NON-secret env (literals/config) into the preview's store —
// NEVER the operator's pasted secrets, which would otherwise be readable by arbitrary fork PR code.
// `generate:` secrets are minted for the preview at its first deploy and kept across pushes while the pull
// request's mooring.yaml names them (named, from previewHeadSecrets; nil: not known, every secret stays), so a
// preview's own internal DB keeps its own password (previewEnv); the deploy log says how many secrets were
// removed. A base or preview store that can't be read, or a copy the store refuses, fails the preview: it would
// otherwise deploy with an env it didn't get. A push that changes nothing writes no version.
func (s *Server) inheritPreviewEnv(ctx context.Context, base, slug string, named map[string]bool, onLine func(string)) error {
	if s.envStore == nil {
		return nil
	}
	entries, _, err := s.envStore.Current(base)
	if err != nil {
		return fmt.Errorf("preview: read the env of %q: %w", base, err)
	}
	var literals []envstore.Entry
	for _, e := range entries {
		if !e.Secret {
			literals = append(literals, e)
		}
	}
	removed := 0
	_, err = s.envStore.Update(ctx, slug, "preview:"+base, func(cur []envstore.Entry) ([]envstore.Entry, bool) {
		next, n, changed := previewEnv(cur, literals, named)
		removed = n
		return next, changed
	})
	var re *envstore.ReadError
	switch {
	case errors.As(err, &re):
		return fmt.Errorf("preview: read the env of %q: %w", slug, err)
	case err != nil:
		return fmt.Errorf("preview: copy the env of %q: %w", base, err)
	}
	if removed > 0 {
		// A count only: neither names nor values.
		onLine(fmt.Sprintf("removed %d secret(s) from the preview's environment that the pull request's mooring.yaml neither declares nor uses", removed))
	}
	return nil
}

// previewEnv is a preview's env after a push: the secrets it holds that the pull request's mooring.yaml
// declares or uses (named; nil: every secret it holds), then the base's literals, which replace the preview's
// literals. removed is how many secrets were left out; changed is false when the result is what the preview
// already holds.
// Intentional: a secret the pull request doesn't name is removed, even one set by hand on the preview's Env
// page (owner's decision, 2026-12-21): a fork could otherwise rename its generate: secrets on every push and
// keep every value minted for the old names, growing the preview's store to the size limit and saving a full
// copy of it per push.
// Intentional: a base literal named like one of the preview's kept secrets is left out and the secret stays: a
// preview's secrets are kept across pushes (owner's decision, 2026-11-26). Replacing them on every push
// broke a preview database initialised with the first password, and let a fork PR force a fresh round of
// key minting per push while the deploy gate is held.
func previewEnv(cur, literals []envstore.Entry, named map[string]bool) (next []envstore.Entry, removed int, changed bool) {
	secrets := make(map[string]bool, len(cur))
	for _, e := range cur {
		if !e.Secret {
			continue
		}
		if named != nil && !named[e.Key] {
			removed++
			continue
		}
		next = append(next, e)
		secrets[e.Key] = true
	}
	for _, e := range literals {
		if !secrets[e.Key] {
			next = append(next, e)
		}
	}
	sort.Slice(next, func(i, j int) bool { return next[i].Key < next[j].Key })
	if len(next) != len(cur) {
		return next, removed, true
	}
	for i := range next {
		a, b := next[i], cur[i]
		if a.Key != b.Key || a.Secret != b.Secret || a.Enc != b.Enc || a.Value.Reveal() != b.Value.Reveal() {
			return next, removed, true
		}
	}
	return next, removed, false
}

// teardownPreview removes the pr-<n> preview app — but ONLY if it is actually a preview of THIS
// base (the preview_of scope check). A real app, or a preview of a different base, is never
// touched: an unattended webhook can't delete production.
func (s *Server) teardownPreview(ctx context.Context, base string, number int) error {
	slug, ok := previewSlug(base, number)
	if !ok {
		return nil
	}
	cfg, exists, err := s.gitStore.Get(ctx, slug)
	if err != nil {
		return err
	}
	if !exists {
		return nil // already gone
	}
	if cfg.PreviewOf != base {
		return fmt.Errorf("preview: %q is not a preview of %q — refusing teardown", slug, base)
	}
	if gateErr, errs := s.teardownApp(ctx, slug); gateErr != nil {
		return gateErr
	} else if len(errs) > 0 {
		return fmt.Errorf("preview teardown: %d store(s) failed", len(errs))
	}
	return nil
}

// RunPreviewReaper is a daily backstop that tears down previews whose PR activity is older than
// previewTTL — so an abandoned PR (a "closed" event that never arrived) can't linger forever.
func (s *Server) RunPreviewReaper(ctx context.Context) {
	if s.gitStore == nil {
		return
	}
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.reapStalePreviews(ctx)
		}
	}
}

func (s *Server) reapStalePreviews(ctx context.Context) {
	before := time.Now().Add(-previewTTL).Unix()
	stale, err := s.gitStore.StalePreviews(before)
	if err != nil {
		return
	}
	for _, slug := range stale {
		if ctx.Err() != nil {
			return
		}
		cfg, exists, err := s.gitStore.Get(ctx, slug)
		if err != nil || !exists || cfg.PreviewOf == "" {
			continue // scope guard: only reap genuine previews
		}
		// teardownApp acquires the docker gate ITSELF — pre-acquiring here would self-deadlock on
		// the non-reentrant semaphore. Surface the gate error instead of logging a false success.
		if gateErr, _ := s.teardownApp(ctx, slug); gateErr != nil {
			s.log.Warn("preview reap: could not tear down", "slug", slug, "err", gateErr)
			continue
		}
		s.log.Info("preview reaped (stale)", "slug", slug, "preview_of", cfg.PreviewOf)
	}
}
