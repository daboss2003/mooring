// Package web implements the HTTP control plane: the fail-closed request
// pipeline (plan §5), the auth/session handlers, and the admin UI shell. It
// binds loopback only (plan §3); the managed edge fronts the public ports.
package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/backupstore"
	"github.com/daboss2003/mooring/internal/blocklist"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/cronstore"
	"github.com/daboss2003/mooring/internal/crypto"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/docker"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/edgeerr"
	"github.com/daboss2003/mooring/internal/edgemetrics"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/eventlog"
	"github.com/daboss2003/mooring/internal/github"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/imagescan"
	"github.com/daboss2003/mooring/internal/imageupdate"
	"github.com/daboss2003/mooring/internal/l4"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/selfheal"
	"github.com/daboss2003/mooring/internal/servicelog"
	"github.com/daboss2003/mooring/internal/session"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/setupstore"
	"github.com/daboss2003/mooring/internal/siem"
	"github.com/daboss2003/mooring/internal/siem/query"
	"github.com/daboss2003/mooring/internal/startgate"
	"github.com/daboss2003/mooring/internal/store"
	"github.com/daboss2003/mooring/internal/updatecheck"
	"github.com/daboss2003/mooring/internal/webhookpath"
)

// maxConcurrentLogStreams caps simultaneous live log streams (each holds a
// socket-proxy connection); excess returns 503.
const maxConcurrentLogStreams = 8

// secState is the slice of config that SIGHUP can hot-reload (plan §5.1:
// allowlist + auth, never keys/bind). It is swapped atomically so the request
// hot path never races a reload.
type userSec struct {
	passwordHash string
	totpSecret   string
	role         config.Role
}

type secState struct {
	trustProxy     bool
	allowlist      []netip.Prefix
	trustedProxies []netip.Prefix
	users          map[string]userSec // username → credentials + role (the auth owner + `users:`)
	dummyHash      string             // equal-cost argon2 hash for a username miss (timing parity)
	// tokenCIDRUnion is the precomputed union of every ACTIVE API token's CIDR set.
	// The IP gate checks the unspoofable peer against this BEFORE any bearer is
	// parsed (so a token id is never an enumeration oracle and an unknown bearer
	// never triggers a DB lookup before the peer is admitted). It admits ONLY the
	// /api/v1 routes (planeAPI: a mux of their own, no session) and the presented token is
	// still re-bound to its OWN CIDR at auth time (the union is a coarse gate, not
	// the grant). Recomputed on construction, on SIGHUP, when a token is revoked on the
	// dashboard, and every tokenUnionRefreshEvery (refreshTokenUnion): a token minted or
	// revoked from the CLI is in or out of the gate at the next reload or refresh.
	tokenCIDRUnion []netip.Prefix
	// apiDeployRanges is the part of it that may deploy: the ranges of the active tokens holding a
	// deploy:write scope (apitoken.DeployCIDRUnion), which the edge forwards the API deploy endpoint
	// from (APIDeployRanges). Computed with tokenCIDRUnion, from the same read.
	apiDeployRanges []netip.Prefix
}

// loginVerifyConcurrency caps simultaneous argon2id verifications so a burst of
// concurrent logins can't OOM a tiny box (plan §5.1; review #10).
const loginVerifyConcurrency = 2

// apiVerifyConcurrency caps simultaneous API-token argon2id verifications. It is a
// SEPARATE pool from login so that a flood of junk-bearer API requests (each of which
// now pays a decoy verify for timing parity) can never starve operator logins.
const apiVerifyConcurrency = 2

// loginBodyLimit bounds the POST /login + logout request body — username +
// password + totp + csrf_token never approach this (review #11).
const loginBodyLimit = 64 << 10

// Deps are the (mostly optional) collaborators a Server uses. Anything nil
// degrades gracefully (e.g. nil mon → "collecting…"; nil runner → write plane
// shown disabled).
type Deps struct {
	DB           *store.DB
	ConfigPath   string               // for SIGHUP allowlist+auth reload
	Version      string               // the running Mooring build version (for the Server tab's .deb cleanup)
	UpdateCheck  *updatecheck.Checker // self-update / security-advisory posture (nil when disabled)
	ImageScans   *imagescan.Store     // per-app Trivy scan results (surface on the Server tab)
	HostScans    *imagescan.HostStore // the host's own Trivy scan (Server tab; may be nil)
	ImageUpdates *imageupdate.Store   // per-service pull-image update state (surface on the Server tab; may be nil)
	ServiceLogs  *servicelog.Store    // retained per-service container logs for search (on by default; nil when off)
	EventLog     *eventlog.Store      // deduped operational events for the Activity tab (may be nil)
	EdgeErrors   *edgeerr.Store       // per-route edge 4xx/5xx error log (may be nil)
	Log          *slog.Logger
	Monitor      *monitor.Monitor
	OpsStore     *ops.ConfigStore
	Prober       *ops.Prober
	Runner       *dockerexec.Runner
	Docker       *docker.Client
	EnvStore     *envstore.Store
	CfgStore     *cfgstore.Store
	GitStore     *gitstore.Store
	ProvStore    *provstore.Store
	SetupStore   *setupstore.Store
	AlertStore   *alertstore.Store
	EdgeRoutes   *edge.RouteStore
	EdgeRecon    *edge.Reconciler            // nil when the edge isn't owned (external/unavailable)
	EdgeReason   string                      // why the edge isn't owned (banner), "" when owned
	L4Routes     *l4.RouteStore              // managed L4 (TCP/UDP) routes (nil when L4 LB disabled)
	L4Reconcile  func(context.Context) error // push the L4 route set to the nginx-stream LB (nil when disabled)
	DefStore     *definition.Store           // canonical mooring.yaml store (source of truth; may be nil)
	SelfHeal     *selfheal.Store             // supervisor FSM + expected_down leases (may be nil)
	Scaling      *scale.Store                // auto-scaling policies + state (may be nil)
	DockerSem    *dockerexec.Semaphore       // global one-docker-child semaphore (shared with Runner)
	APITokens    *apitoken.Store             // scoped read/deploy API tokens (M19; may be nil → /api/v1 disabled)
	Backups      *backupstore.Store          // encrypted Mooring-state backups (may be nil)
	BackupS3     func() BackupS3Status       // the backups.s3 destination's state for the Backups page (nil: not set)
	CronStore    *cronstore.Store            // scheduled-task last-run bookkeeping (may be nil → cron disabled)

	// DeployLogs keeps the last deploy logs of each app (<data_dir>/deploy-logs; nil: deploys keep none).
	DeployLogs *deploylog.Store
	// DeployLogText masks credential patterns in deploy-log lines and in the deploy lines Mooring's log gets
	// (the security-log redactor's Text; nil: only the app's stored secrets are masked).
	DeployLogText func(string) string

	// EdgeHistory is the per-minute edge request history the service page charts (never nil from serve).
	EdgeHistory *edgemetrics.HistoryStore
	// EdgeAccessLogOn reports whether the reconciler asks Caddy for its access log (nil when the edge isn't owned).
	EdgeAccessLogOn func() bool

	// EdgeDNSPlugins is the per-provider Caddy DNS plugin state (nil when no namespace uses dns01 or the
	// edge isn't owned). The catch-all deploy gate, the catch-all watch and the Edge page read it.
	EdgeDNSPlugins *edge.DNSPlugins

	// SecurityLogs is the security-log pipeline the owner-only Security logs page searches and exports
	// (nil when security logs are off; leave the interface nil, not a typed nil pointer).
	SecurityLogs SecurityLogs
	// Detections serves the owner-only Detections and Rules pages (nil when detection is off).
	Detections siem.DetectionService
	// DetectionReporter takes the app /ops alerts' detections (nil when detection is off).
	DetectionReporter siem.Reporter
	// Incidents serves the owner-only Incidents and entity pages (nil when detection is off).
	Incidents siem.IncidentService
	// Feeds reports the enrichment feeds' state (nil when security logs are off).
	Feeds siem.FeedStatusSource
	// Patterns serves the owner-only Patterns pages (nil when log patterns are off).
	Patterns siem.PatternService
	// Responses serves the owner-only Responses page (nil when automated response isn't running).
	Responses siem.ResponseService
	// Blocks is the edge block list of the owner-only Blocks page (nil when Mooring doesn't run the
	// edge; leave the interface nil, not a typed nil pointer).
	Blocks blocklist.Service
	// AuditSink, when set, also receives every audit event this server records (security logs).
	AuditSink func(time.Time, audit.Event)
	// Settings are the dashboard settings (v0.37.0). Settings.Store nil: the Settings page says they
	// aren't available.
	Settings SettingsDeps
}

// SettingsDeps is what serve gives the Settings page (v0.37.0). CONTRACT (frozen by the main thread).
type SettingsDeps struct {
	Store *settingsstore.Store
	// Sources is where each running Movable value came from when the service started.
	Sources config.Sources
	// Tampered: the newest stored version failed its integrity check at start, so the service runs on
	// config.yaml and the defaults alone (banner; saves refused until it is resolved with the CLI).
	Tampered bool
	// SignedByLeaked reports whether stored version id, which fails its check on Store, is signed with
	// encryption_key_previous declared leaked (key change after a leak): the banner and the history say
	// so and how to accept it. unfinished (with leaked): the key change is not complete, so every
	// settings restore is refused until it is, and the words say to set the keys in config.yaml first.
	// nil: the integrity failure's words.
	SignedByLeaked func(ctx context.Context, id int64) (leaked, unfinished bool, err error)
	// Restart stops the service so that systemd starts it again (exit status settingsstore.ExitRestart).
	// It first checks the effective config (config.yaml + the newest stored settings) and returns an
	// error, doing nothing, if the service would not start with it. notes are what the check found that
	// the start goes ahead with (stored settings it won't use, a Caddy build it will refuse): the
	// Restarting page shows them. nil: no Restart button.
	Restart func(ctx context.Context, actor string) (notes []string, err error)
	// ApplyLive receives the new effective config after a save or restore that changed a key whose
	// Apply is SettingLive or SettingRevokeLive, for the parts outside web (the retention runner, the
	// catch-all closure). nil: nothing outside web is told.
	ApplyLive func(cfg *config.Config)
}

// Server holds everything the request pipeline needs. Construct with New.
type Server struct {
	cfg        *config.Config // immutable parts (bind, cookie, edge, session)
	configPath string
	version    string // running Mooring build version (Server tab .deb cleanup)
	db         *store.DB
	sessions   *session.Manager
	audit      *audit.Logger
	limiter    *rateLimiter
	// outsideLimiter is the general limiter for clients outside ip_allowlist (webhook callers, and
	// API callers admitted by a token's CIDR set), keyed by outsideLimiterKey.
	// Intentional: a table of its own — were it shared, addresses nobody vetted could fill it and
	// an allowlisted operator, as a new key, would be refused.
	outsideLimiter *rateLimiter
	outsideAudit   *outsideAudit // bounds audit rows caused from outside ip_allowlist
	templates      *template.Template
	log            *slog.Logger
	verifySem      chan struct{}
	apiVerifySem   chan struct{}                          // separate argon2 pool for /api/v1 (never starves login)
	apiDummyHash   string                                 // decoy argon2id hash (token params) for timing parity
	mon            *monitor.Monitor                       // read-plane snapshots (may be nil)
	opsStore       *ops.ConfigStore                       // ops config (may be nil)
	prober         *ops.Prober                            // ops queue actions (may be nil)
	runner         *dockerexec.Runner                     // write-plane exec (may be nil)
	docker         *docker.Client                         // read-plane log streaming (may be nil)
	envStore       *envstore.Store                        // encrypted env store (may be nil)
	cfgStore       *cfgstore.Store                        // managed config files + cert bindings (may be nil)
	gitStore       *gitstore.Store                        // repo-path GitOps (may be nil)
	provStore      *provstore.Store                       // provisioned apps (modes 1/2; may be nil)
	setupStore     *setupstore.Store                      // setup scripts (Mode 3; may be nil)
	alertStore     *alertstore.Store                      // alerting channels/rules/state (may be nil)
	cronStore      *cronstore.Store                       // scheduled-task last-run bookkeeping (may be nil)
	edgeRoutes     *edge.RouteStore                       // managed-edge routes (may be nil)
	edgeRecon      *edge.Reconciler                       // edge config reconciler (nil when edge unowned)
	edgeDNSPlugins *edge.DNSPlugins                       // per-provider Caddy DNS plugin state (may be nil)
	catchAllProbe  func(context.Context, string) error    // test seam: replaces the local-edge wildcard probe (catchall_watch.go)
	apiDeployKick  func()                                 // test seam: replaces the edge reconcile a change of the API deploy ranges asks for (apideploy.go)
	catchAllMu     sync.Mutex                             // guards catchAllFails/catchAllDark
	catchAllFails  map[string]int                         // apex → consecutive failed wildcard probes
	catchAllDark   map[string]string                      // apex → why its catch-all serves no certificate
	edgeAlertMu    sync.Mutex                             // guards edgeAlerted
	edgeAlerted    map[string]bool                        // route key → an "unroutable" alert is open (edge_status.go)
	daemonMu       sync.Mutex                             // guards daemonMismatch/daemonDetail (daemon_check.go)
	daemonMismatch bool                                   // the read and write planes reach different Docker daemons
	daemonDetail   string                                 // what differs, for messages
	daemonAlerted  bool                                   // a mismatch alert is open (re-adopted from the outbox at boot)
	daemonSeeded   bool                                   // daemonAlerted has been seeded from the outbox
	foreground     atomic.Int32                           // multi-step write operations running now (beginForeground)
	deployQueue    *deployQueue                           // webhooks that arrived while the git gate was busy (pending_deploys.go)
	leaseMu        sync.Mutex                             // guards leaseHolders
	leaseHolders   map[string]int                         // app → holders of its expected_down lease (selfheal.go)
	heldDownMu     sync.Mutex                             // guards heldDown
	heldDown       map[string]map[string]int              // app → container id → holders: what a running deploy's stop step holds down (mountguard.go)
	queuedRun      queuedDeployFn                         // test seam: replaces the real queued-deploy run
	startGate      *startgate.Gate                        // host-wide container start pacing (nil = none; set post-construction)
	shInfoMu       sync.Mutex                             // guards shInfo
	shInfo         map[string]shInfoEntry                 // app → per-service self-healing facts from its definition (startgate.go)
	cronHeld       map[string]time.Time                   // app/task → when the start gate first held a due task back (cron loop only)
	snapFn         func() *monitor.Snapshot               // test seam: replaces the monitor as snapshot()'s source
	containersFn   containerLister                        // test seam: replaces the read plane's list of every container (appServiceContainers)
	edgeReason     string                                 // why the edge isn't owned (banner)
	edgeHistory    *edgemetrics.HistoryStore              // per-minute edge request history (nil-safe)
	accessLogOn    func() bool                            // the reconciler's access-log rule (nil: edge not owned)
	svcMetrics     *serviceMetricsCache                   // service-page metrics responses, per (app, service, range)
	l4Routes       *l4.RouteStore                         // managed L4 (TCP/UDP) routes (nil when L4 LB disabled)
	l4Reconcile    func(context.Context) error            // push the L4 route set to the LB (nil when disabled)
	defStore       *definition.Store                      // canonical mooring.yaml (source of truth; may be nil)
	selfHeal       *selfheal.Store                        // supervisor FSM + expected_down leases (may be nil)
	scaling        *scale.Store                           // auto-scaling policies + state (may be nil)
	circuitClearer func(project, service string)          // supervisor clear-circuit (set post-construction)
	replicaNudger  func(app, service string, delta int)   // scaler manual ±replica (set post-construction)
	replicaStopper func(app, service, containerID string) // scaler targeted per-replica stop (set post-construction)
	apiTokens      *apitoken.Store                        // scoped API tokens (M19; nil → /api/v1 disabled)
	backups        *backupstore.Store                     // encrypted Mooring-state backups (may be nil)
	backupS3       func() BackupS3Status                  // the backups.s3 destination's state (nil: not set)
	githubClient   *github.Client                         // GitHub connect (M20; nil → feature off)
	dockerSem      *dockerexec.Semaphore                  // global one-docker-child semaphore (may be nil)
	setupConfirm   *confirmStore                          // single-use setup confirm tokens
	caddyCertRoot  string                                 // edge cert store root (cert_bindings sync); default below
	lastActive     atomic.Int64                           // unix-nano of the last focused-dashboard heartbeat (git-poll gate)
	webhookRL      *rateLimiter                           // per-token webhook rate limit
	webhookSeen    *nonceCache                            // webhook replay (timestamp+nonce) defense
	webhookFlash   *tokenFlash                            // one-time rotated-token hand-off (never in URL)
	discoFlash     *discoveryFlash                        // short-lived multi-file connect stash (creds never round-trip the browser)
	gitDeploy      *dockerexec.Semaphore                  // single-flight repo deploy (1 at a time)
	logStreams     chan struct{}                          // concurrency cap on live log streams
	sec            atomic.Pointer[secState]
	footprintOnce  sync.Once                    // lazily builds the Server-tab disk-footprint cache
	footprintC     *footprintCache              // cached on-disk footprint (off-request refresh)
	updateCheck    *updatecheck.Checker         // self-update / security-advisory posture (may be nil)
	imageScans     *imagescan.Store             // per-app Trivy scan results (may be nil)
	hostScans      *imagescan.HostStore         // the host's own Trivy scan (may be nil)
	imageUpdates   *imageupdate.Store           // per-service pull-image update state (may be nil)
	serviceLogs    *servicelog.Store            // retained per-service logs for search (on by default; nil when off)
	eventLog       *eventlog.Store              // deduped operational events for the Activity tab (may be nil)
	edgeErrors     *edgeerr.Store               // per-route edge 4xx/5xx error log (may be nil)
	pendingApps    atomic.Pointer[[]pendingApp] // undeployed mooring.*.yaml siblings found in connected repos

	deployLogs    *deploylog.Store        // per-app deploy logs (nil: deploys keep none)
	deployLogText func(string) string     // credential-pattern masking of deploy lines (nil: stored secrets only)
	deployLogSeam func(step, line string) // test seam: called at every deployMasker build ("build"; the log's, the journal's and the text maskers'), at the steps of saving a deploy line ("cut", "line"), in finishDeployLog before Finish ("finish") and in publishDeployMasks between the values and the epoch ("publish"); a test makes one panic or holds the database there
	// deployMaskEpoch moves each time a deploy publishes the values of the env it has read (publishDeployMasks):
	// every deploy masker then takes them in on its next line.
	deployMaskEpoch atomic.Uint64
	// deployMaskMu guards deployMaskPub: per app, the secret values (deploySecretValues) of the env its running
	// deploy has read (publishDeployMasks), since that deploy began (resetDeployMasks).
	// Intentional: an app's entry lives only while its deploy runs. Each deploy entry point (the dashboard's deploy
	// and rollback, runAPIDeploy, autoDeploy, previewDeploy) drops it with a resetDeployMasks deferred before the
	// deploy, so it runs last, after a panic too: once the deploy's audit entry, warnings and alert are written,
	// masked with it. beginDeployLog drops a leftover when a deploy begins.
	deployMaskMu  sync.Mutex
	deployMaskPub map[string][]string
	// deployLiveMu guards deployLive: per app, the id of the deploy log its running deploy writes
	// (setDeployLogLive, endDeployLogLive).
	deployLiveMu  sync.Mutex
	deployLive    map[string]int64
	deployFollows chan struct{} // concurrency cap on deploy-log follows (maxDeployFollows)

	// removalNoter is the scaler's record of copies removed by id outside it (SetRemovalNoter).
	// Intentional: atomic, unlike the post-construction setters above: serve sets it after the self-heal loop,
	// which calls it, has started.
	removalNoter atomic.Pointer[func(app, service string)]

	securityLogs    SecurityLogs                      // security-log search/export/status (nil when off)
	detections      siem.DetectionService             // Detections/Rules pages (nil when detection is off)
	detectReporter  siem.Reporter                     // where the app /ops alerts report (nil when detection is off)
	incidentSvc     siem.IncidentService              // Incidents/entity pages (nil when detection is off)
	feeds           siem.FeedStatusSource             // enrichment feed state (nil when security logs are off)
	patterns        siem.PatternService               // Patterns pages (nil when log patterns are off)
	responses       siem.ResponseService              // Responses page (nil when automated response isn't running)
	blocks          blocklist.Service                 // edge block list (nil when the edge isn't Mooring's)
	securityExports chan struct{}                     // concurrency cap on security-log exports
	secParse        func(string) (query.Query, error) // test seam: replaces query.Parse on the Security logs page

	live     atomic.Pointer[config.Config] // the effective config's live keys (v0.37.0); see Live
	settings SettingsDeps                  // the dashboard settings (v0.37.0)

	settingsMu         sync.Mutex                                                   // one settings save or restore at a time (settings_save.go)
	settingsRestart    settingsRestartState                                         // the Restart Mooring button (settings_restart.go)
	settingsResolve    func(ctx context.Context, host string) ([]netip.Addr, error) // test seam: the base_domain move's DNS lookup
	settingsLocalAddrs func() ([]netip.Addr, error)                                 // test seam: this server's interface addresses
}

// New builds a Server from a validated config and its dependencies.
func New(cfg *config.Config, d Deps) (*Server, error) {
	tmpl, err := parseTemplates()
	if err != nil {
		return nil, err
	}
	log := d.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{
		cfg:            cfg,
		configPath:     d.ConfigPath,
		version:        d.Version,
		updateCheck:    d.UpdateCheck,
		imageScans:     d.ImageScans,
		hostScans:      d.HostScans,
		imageUpdates:   d.ImageUpdates,
		serviceLogs:    d.ServiceLogs,
		eventLog:       d.EventLog,
		edgeErrors:     d.EdgeErrors,
		db:             d.DB,
		sessions:       session.New(d.DB, cfg.Session.IdleTimeout.D(), cfg.Session.AbsoluteTimeout.D()),
		audit:          audit.New(d.DB, log),
		limiter:        newRateLimiter(300, time.Minute),
		outsideLimiter: newRateLimiter(300, time.Minute),
		outsideAudit:   newOutsideAudit(),
		templates:      tmpl,
		log:            log,
		verifySem:      make(chan struct{}, loginVerifyConcurrency),
		apiVerifySem:   make(chan struct{}, apiVerifyConcurrency),
		mon:            d.Monitor,
		opsStore:       d.OpsStore,
		prober:         d.Prober,
		runner:         d.Runner,
		docker:         d.Docker,
		envStore:       d.EnvStore,
		cfgStore:       d.CfgStore,
		gitStore:       d.GitStore,
		provStore:      d.ProvStore,
		setupStore:     d.SetupStore,
		alertStore:     d.AlertStore,
		cronStore:      d.CronStore,
		edgeRoutes:     d.EdgeRoutes,
		edgeRecon:      d.EdgeRecon,
		l4Routes:       d.L4Routes,
		l4Reconcile:    d.L4Reconcile,
		defStore:       d.DefStore,
		edgeReason:     d.EdgeReason,
		edgeHistory:    d.EdgeHistory,
		accessLogOn:    d.EdgeAccessLogOn,
		svcMetrics:     newServiceMetricsCache(),
		selfHeal:       d.SelfHeal,
		scaling:        d.Scaling,
		apiTokens:      d.APITokens,
		backups:        d.Backups,
		backupS3:       d.BackupS3,
		dockerSem:      d.DockerSem,
		setupConfirm:   newConfirmStore(5 * time.Minute),
		caddyCertRoot:  defaultCaddyCertRoot,
		webhookRL:      newRateLimiter(30, time.Minute),
		webhookSeen:    newNonceCache(webhookNonceTTL),
		webhookFlash:   newTokenFlash(2 * time.Minute),
		discoFlash:     newDiscoveryFlash(5 * time.Minute),
		gitDeploy:      dockerexec.NewSemaphore(),
		deployQueue:    newDeployQueue(),
		logStreams:     make(chan struct{}, maxConcurrentLogStreams),
		deployLive:     map[string]int64{},
		deployFollows:  make(chan struct{}, maxDeployFollows),
	}
	s.edgeDNSPlugins = d.EdgeDNSPlugins
	s.deployLogs, s.deployLogText = d.DeployLogs, d.DeployLogText
	if s.envStore != nil {
		s.envStore.SetKeepVersions(EnvKeepVersions(s.gitStore)) // a preview keeps fewer env versions
	}
	s.securityLogs = d.SecurityLogs
	s.detections, s.detectReporter, s.feeds = d.Detections, d.DetectionReporter, d.Feeds
	s.incidentSvc = d.Incidents
	s.patterns, s.responses, s.blocks = d.Patterns, d.Responses, d.Blocks
	s.audit.SetSink(d.AuditSink)
	s.securityExports = make(chan struct{}, securityExportConcurrency)
	s.sweepDiscoveryScratch() // clear any orphaned multi-file-connect scratch dirs from a prior run
	sec, err := buildSecState(cfg)
	if err != nil {
		return nil, err
	}
	sec.tokenCIDRUnion, sec.apiDeployRanges = s.activeTokenUnions(context.Background())
	s.sec.Store(sec)
	// A decoy argon2id hash with the SAME params a real token uses, so the not-found
	// path can pay an equal-cost verify (timing parity — an unknown/expired/revoked id
	// must be latency-indistinguishable from a live one; M19 review).
	apiDummy, err := crypto.HashPassword([]byte("\x00mooring-api-decoy"), crypto.DefaultArgon2Params)
	if err != nil {
		return nil, fmt.Errorf("web: build api decoy hash: %w", err)
	}
	s.apiDummyHash = apiDummy
	// "Connect with GitHub" is on only when the operator configured an OAuth App. The
	// HTTP client has a bounded timeout; outbound egress to GitHub is the operator's
	// systemd egress-allowlist concern.
	if cfg.GitHub.Enabled() {
		s.githubClient = github.New(&http.Client{Timeout: 30 * time.Second}, "", "")
	}
	// Revoke any session that predates the current auth config (password/TOTP) — at
	// STARTUP, so enabling TOTP (or changing the password) forces re-auth even when
	// applied via `systemctl restart`, not only via reload. Closes the gap where a
	// pre-TOTP session kept full access after TOTP was turned on.
	s.reconcileAuthEpoch(context.Background())
	// Operator changes applied by a restart (config.yaml edited while Mooring was stopped).
	auditUsersSinceLastRun(context.Background(), s.audit,
		func(k string) string { return s.getSetting(context.Background(), k) },
		func(k, v string) error { return s.setSetting(context.Background(), k, v) }, s.security())
	s.live.Store(cfg)
	s.settings = d.Settings
	return s, nil
}

// authEpochKey stores a fingerprint of the auth config (authFingerprint: every user's name,
// password hash, TOTP secret and role). When it changes, every existing session is revoked.
const authEpochKey = "auth_epoch"

// user / role / totpEnabled resolve one operator from the request-time snapshot.
func (sec *secState) user(username string) (userSec, bool) {
	u, ok := sec.users[username]
	return u, ok
}
func (sec *secState) role(username string) (config.Role, bool) {
	u, ok := sec.users[username]
	if !ok {
		return "", false
	}
	return u.role, true
}
func (sec *secState) totpEnabled(username string) bool {
	u, ok := sec.users[username]
	return ok && u.totpSecret != ""
}

// authFingerprint is a one-way hash of the auth-relevant config across ALL users. It never
// exposes secrets (sha256, and passwords are already hashes); it only needs to CHANGE when any
// user is added, removed, or has their password/TOTP/role changed — so adding/removing a user
// or rotating a credential revokes existing sessions (fail-closed).
func authFingerprint(sec *secState) string {
	h := sha256.New()
	names := make([]string, 0, len(sec.users))
	for n := range sec.users {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		u := sec.users[n]
		for _, part := range []string{n, u.passwordHash, u.totpSecret, string(u.role)} {
			h.Write([]byte(part))
			h.Write([]byte{0})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// reconcileAuthEpoch revokes ALL sessions whenever the auth config has changed since
// the sessions were issued (detected via a persisted fingerprint), via ANY path —
// reload OR restart. First boot just records the fingerprint (nothing to revoke).
//
// It fails closed: RevokeAll refuses every older session in this process even when their rows
// can't be deleted, and the fingerprint is stored only once the delete succeeded, so the next
// start or reload tries again. It never fails the start or the reload.
func (s *Server) reconcileAuthEpoch(ctx context.Context) {
	fp := authFingerprint(s.security())
	if s.getSetting(ctx, authEpochKey) == fp {
		return
	}
	// Fingerprint differs (auth config changed) OR no epoch is stored yet (first boot
	// on this version — we can't prove existing sessions satisfied the current factors,
	// so revoke once). A fresh install simply has 0 sessions, so this is a harmless
	// no-op there. On a normal restart with unchanged config the fingerprint matches
	// and we return above, so sessions are NOT dropped every restart.
	n, err := s.sessions.RevokeAll(ctx)
	if err != nil {
		s.log.Error("auth config changed, but the sessions from before it could not be deleted from the database; this process refuses them, and the next start or reload (sudo systemctl reload mooring) deletes them", "err", err)
		_ = s.audit.Log(ctx, audit.Event{
			Action: "sessions_revoke", Outcome: audit.Error, Level: audit.Security,
			Detail: "auth config changed; the sessions from before it could not be deleted (refused until the next start or reload deletes them)",
		})
		return
	}
	if n > 0 {
		s.log.Warn("auth config changed or first boot on this version — revoked all sessions; re-login required", "revoked", n)
	}
	if err := s.setSetting(ctx, authEpochKey, fp); err != nil {
		// Not stored: the next start or reload revokes the sessions again, signing everyone out once more.
		s.log.Warn("auth epoch: could not store the new auth fingerprint; the next start or reload revokes all sessions again", "err", err)
	}
}

// tokenUnionRefreshEvery is how often the running server recomputes the token CIDR union on its
// own. It picks up what no handler of this process saw: a token that expired, and a token minted
// or revoked from the CLI (which also takes effect at once on a reload).
var tokenUnionRefreshEvery = 2 * time.Minute

// refreshTokenUnion recomputes the union of the active API tokens' CIDR sets and swaps it into
// the live security state. One short read of the token table; nothing else of the state changes.
func (s *Server) refreshTokenUnion(ctx context.Context) {
	if s.apiTokens == nil {
		return
	}
	// Detached from the caller's cancellation and bounded: the swap must not be lost because a
	// browser went away, nor wait for long on the single DB connection.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	union, deploy, err := s.tokenUnions(rctx)
	if err != nil {
		// Intentional: keep the union in place instead of emptying it. The union only decides
		// which addresses may reach /api/v1 at all; every request there still verifies its own
		// token (revoked and expired ones fail), so a stale union grants nothing, while emptying
		// it on a slow read would shut every API client out until the next refresh. The same holds
		// for the deploy ranges at the edge.
		if s.log != nil {
			s.log.Warn("apitoken: CIDR-union refresh failed; keeping the current union", "err", err)
		}
		return
	}
	for {
		cur := s.sec.Load()
		if cur == nil || slices.Equal(cur.tokenCIDRUnion, union) && slices.Equal(cur.apiDeployRanges, deploy) {
			return
		}
		next := *cur
		next.tokenCIDRUnion, next.apiDeployRanges = union, deploy
		// Compare-and-swap: a config reload that stored a new state in between is not undone.
		if s.sec.CompareAndSwap(cur, &next) {
			if !slices.Equal(cur.apiDeployRanges, deploy) {
				s.apiDeployRangesChanged()
			}
			return
		}
	}
}

// runTokenUnionRefresh calls refreshTokenUnion every tokenUnionRefreshEvery until ctx ends.
func (s *Server) runTokenUnionRefresh(ctx context.Context) {
	t := time.NewTicker(tokenUnionRefreshEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.refreshTokenUnion(ctx)
		}
	}
}

// activeTokenUnion is the token CIDR union of activeTokenUnions alone (nil on a store error).
func (s *Server) activeTokenUnion(ctx context.Context) []netip.Prefix {
	union, _ := s.activeTokenUnions(ctx)
	return union
}

// activeTokenUnions is the union of every active API token's CIDR set and the API deploy ranges
// (secState), from one read of the token table. On any store error both are nil: a read failure
// never widens the IP gate or the edge, only narrows them (fail-closed).
func (s *Server) activeTokenUnions(ctx context.Context) (union, deploy []netip.Prefix) {
	if s.apiTokens == nil {
		return nil, nil
	}
	union, deploy, err := s.tokenUnions(ctx)
	if err != nil {
		s.log.Warn("apitoken: CIDR-union recompute failed; admitting no token CIDRs (fail-closed)", "err", err)
		return nil, nil
	}
	return union, deploy
}

// tokenUnions reads the token table once and returns the union of the active tokens' CIDR sets
// (apitoken.CIDRUnion) and the API deploy ranges (apitoken.DeployCIDRUnion).
func (s *Server) tokenUnions(ctx context.Context) (union, deploy []netip.Prefix, err error) {
	recs, err := s.apiTokens.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Unix()
	return apitoken.CIDRUnion(recs, now), apitoken.DeployCIDRUnion(recs, now), nil
}

func buildSecState(cfg *config.Config) (*secState, error) {
	users := map[string]userSec{}
	var dummy string
	for _, u := range cfg.Users() {
		params, _, _, err := crypto.ParseArgon2(u.PasswordHash)
		if err != nil {
			return nil, fmt.Errorf("web: parse password hash for %q: %w", u.Username, err)
		}
		if dummy == "" {
			// One dummy argon2id hash (owner's params) so a username miss runs an equal-cost
			// verify — timing never reveals which usernames exist.
			d, derr := crypto.HashPassword([]byte("\x00mooring-dummy"), params)
			if derr != nil {
				return nil, fmt.Errorf("web: build dummy hash: %w", derr)
			}
			dummy = d
		}
		users[u.Username] = userSec{passwordHash: u.PasswordHash, totpSecret: u.TOTPSecret, role: u.Role}
	}
	return &secState{
		trustProxy:     cfg.TrustProxy,
		allowlist:      cfg.Allowlist(),
		trustedProxies: cfg.TrustedProxyPrefixes(),
		users:          users,
		dummyHash:      dummy,
	}, nil
}

func (s *Server) security() *secState { return s.sec.Load() }

// Reload re-reads the config file and hot-swaps the allowlist + auth (plan §5.1).
// On any validation error the current state is kept (fail-closed: a bad edit
// never widens or breaks the running policy).
func (s *Server) Reload(ctx context.Context) error {
	cfg, err := config.Load(s.configPath)
	if err != nil {
		s.ReloadRejected(ctx)
		return err
	}
	return s.ReloadWith(ctx, cfg)
}

// ReloadRejected records a reload whose config file did not load; nothing is changed.
func (s *Server) ReloadRejected(ctx context.Context) {
	_ = s.audit.Log(ctx, audit.Event{
		Action: "config_reload", Outcome: audit.Error, Level: audit.Security,
		Detail: "rejected invalid config; keeping previous",
	})
}

// ReloadWith hot-swaps the allowlist + auth from cfg, a config the caller loaded; the file is not
// read here, so the caller can give the same config to everything else a reload sets. On an error
// the current state is kept.
func (s *Server) ReloadWith(ctx context.Context, cfg *config.Config) error {
	sec, err := buildSecState(cfg)
	if err != nil {
		return err
	}
	sec.tokenCIDRUnion, sec.apiDeployRanges = s.activeTokenUnions(ctx)
	prev := s.security()
	auditUserChanges(ctx, s.audit, prev, sec, "system")
	_ = s.setSetting(ctx, usersSnapshotKey, usersSnapshot(sec)) // so the next start doesn't report it again
	s.sec.Store(sec)
	if prev == nil || !slices.Equal(prev.apiDeployRanges, sec.apiDeployRanges) {
		s.apiDeployRangesChanged()
	}
	// Revoke all sessions if the auth config (any user's name, password, TOTP or role, or the
	// user list) changed, so a session minted under the OLD config can't bypass the new one — the "I enabled 2FA
	// but I'm still in" trap. Same fingerprint mechanism as startup, so it holds via
	// reload OR restart.
	s.reconcileAuthEpoch(ctx)
	s.log.Info("config reloaded", "users", len(sec.users), "owner_2fa", sec.totpEnabled(cfg.Auth.Username))
	_ = s.audit.Log(ctx, audit.Event{
		Action: "config_reload", Outcome: audit.OK, Level: audit.Security,
		Detail: "allowlist + auth + token CIDR-union reloaded",
	})
	return nil
}

// Handler assembles the full middleware chain in pipeline order.
func (s *Server) Handler() http.Handler { return s.handler(nil) }

// handler is Handler; extra (tests only) registers more routes on the full mux.
func (s *Server) handler(extra func(mux *http.ServeMux)) http.Handler {
	// Pipeline order: allowlist → headers → rate limit → plane router (→ session loader → full
	// mux for a client inside ip_allowlist). Auth + CSRF are applied per-route inside the mux.
	h := s.planeRouter(extra)
	h = s.rateLimitMiddleware(h)
	h = s.securityHeadersMiddleware(h)
	h = s.allowlistMiddleware(h)
	return h
}

// planeRouter serves a request from the mux of the plane the allowlist middleware gave it.
//
// Intentional: a request from outside ip_allowlist is not sent through the full mux with a check
// in front of each route. Its plane has a mux of its own that holds only that plane's routes, so
// no route added to the full mux later, and no mistake in a path predicate, can make any other
// handler reachable from outside ip_allowlist. A request with no plane is served nothing.
func (s *Server) planeRouter(extra func(mux *http.ServeMux)) http.Handler {
	full := s.fullMux()
	if extra != nil {
		extra(full)
	}
	withSession := s.sessionMiddleware(full)
	webhooks, api, health := http.NewServeMux(), http.NewServeMux(), http.NewServeMux()
	s.registerWebhookRoutes(webhooks)
	s.registerAPIRoutes(api)
	s.registerHealthRoute(health)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch planeOf(r.Context()) {
		case planeFull:
			withSession.ServeHTTP(w, r)
		case planeWebhook:
			webhooks.ServeHTTP(w, r)
		case planeAPI:
			api.ServeHTTP(w, r)
		case planeHealth:
			health.ServeHTTP(w, r)
		default:
			notFound(w)
		}
	})
}

// registerHealthRoute registers the liveness probe. It is served on planeHealth only: the
// allowlist middleware gives every request whose path is /healthz that plane.
func (s *Server) registerHealthRoute(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", s.handleHealthz)
}

// registerWebhookRoutes registers the two webhook routes: on the full mux for a caller inside
// ip_allowlist, and alone on planeWebhook's mux for every other caller.
// Webhook: allowlist-exempt (CI egress) + auth-exempt, but HMAC-gated,
// replay-protected, per-token rate-limited, and FETCH-ONLY (plan §5.7).
func (s *Server) registerWebhookRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /webhook/{token}", capBody(1<<20, s.handleWebhook))
	mux.HandleFunc("POST /webhook/pr/{token}", capBody(prWebhookBodyLimit, s.handlePRWebhook))
}

// fullMux is every route but /healthz: what a client inside ip_allowlist may reach.
func (s *Server) fullMux() *http.ServeMux {
	mux := http.NewServeMux()

	// Public (auth-exempt) routes.
	s.registerWebhookRoutes(mux)
	mux.HandleFunc("GET /login", s.withCSRFToken(s.handleLoginGet))
	// capBody is OUTERMOST so the body is bounded before requireCSRF parses it.
	mux.HandleFunc("POST /login", capBody(loginBodyLimit, s.requireCSRF(s.handleLoginPost)))
	mux.HandleFunc("POST /logout", capBody(loginBodyLimit, s.requireCSRF(s.handleLogout)))

	// Static assets (behind the allowlist, but no auth — the login page needs CSS).
	// The operator theme overlay (M7) is a more-specific route that takes
	// precedence over the embedded FileServer; it reads a fixed data-dir file.
	mux.HandleFunc("GET /static/theme.css", s.handleThemeCSS)
	staticFS, _ := fs.Sub(embeddedAssets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheControl(http.FileServer(http.FS(staticFS)))))

	// Protected routes.
	mux.HandleFunc("GET /{$}", s.requireAuth(s.withCSRFToken(s.handleHome)))
	mux.HandleFunc("GET /partials/overview", s.requireAuth(s.handleOverviewPartial))
	mux.HandleFunc("GET /incidents", s.requireAuth(s.withCSRFToken(s.handleIncidents)))
	// Server tab: read-only host inspection (monitor/processes/disk) + gated .deb cleanup.
	mux.HandleFunc("GET /activity", s.requireAuth(s.withCSRFToken(s.handleActivity)))
	mux.HandleFunc("GET /errors", s.requireAuth(s.withCSRFToken(s.handleErrors)))
	mux.HandleFunc("GET /partials/errors", s.requireAuth(s.handleErrorsPartial))
	mux.HandleFunc("GET /cron", s.requireAuth(s.withCSRFToken(s.handleCron)))
	mux.HandleFunc("GET /cron/runs/{id}", s.requireAuth(s.withCSRFToken(s.handleCronRunLog)))
	mux.HandleFunc("GET /partials/cron/running", s.requireAuth(s.handleCronRunning))
	mux.HandleFunc("GET /server", s.requireAuth(s.withCSRFToken(s.handleServer)))
	mux.HandleFunc("GET /partials/server", s.requireAuth(s.handleServerPartial))
	mux.HandleFunc("GET /server/files", s.requireAuth(s.withCSRFToken(s.handleServerFiles)))
	mux.HandleFunc("POST /server/debs/delete", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleDebDelete))))
	mux.HandleFunc("POST /server/reclaim-disk", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleReclaimDisk))))
	mux.HandleFunc("GET /apps", s.requireAuth(s.withCSRFToken(s.handleAppsList)))
	// Host metric series for the live dashboard charts (read plane; cookie-authed).
	mux.HandleFunc("GET /partials/metrics.json", s.requireAuth(s.handleMetricsHistory))
	// Focused-dashboard heartbeat — gates the git poller (only fetch while someone's looking).
	mux.HandleFunc("GET /dash/ping", s.requireAuth(s.handleDashPing))
	// Non-refreshing session liveness probe (auth-exempt: returns 204/401 itself, never
	// 302). The focus-loss watchdog polls it to surface an idle-out as a redirect to /login.
	// Literal pattern (not sessionStatusPath) so the authz-posture AST check can see it;
	// the path string must stay equal to sessionStatusPath (asserted in a test).
	mux.HandleFunc("GET /session/status", s.handleSessionStatus)
	// Export the app's deployed definition as mooring.yaml (to commit into your repo;
	// Mooring never pushes — git access is fetch-only).
	mux.HandleFunc("GET /apps/{project}/definition.yaml", s.requireAuth(s.handleDefinitionYAML))
	mux.HandleFunc("GET /apps/{project}", s.requireAuth(s.withCSRFToken(s.handleApp)))
	// Permanent app delete: full teardown (stop+remove containers/volumes, run dir, repo,
	// and all per-app state). Re-authenticates with the operator password in the handler.
	mux.HandleFunc("POST /apps/{project}/delete", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleAppDelete))))
	mux.HandleFunc("GET /partials/app/{project}", s.requireAuth(s.withCSRFToken(s.handleAppPartial)))
	// App Ops Interface (M3): config form + server-side-proxied queue actions.
	mux.HandleFunc("GET /apps/{project}/ops-config", s.requireAuth(s.withCSRFToken(s.handleOpsConfigGet)))
	mux.HandleFunc("POST /apps/{project}/ops-config", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleOpsConfigPost))))
	mux.HandleFunc("POST /apps/{project}/queues/{queue}/{action}", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleQueueAction))))
	// Lifecycle (M4 write plane): whole-project + per-service. Literal sub-routes
	// (ops-config, queues) are more specific and take precedence over {action}.
	mux.HandleFunc("POST /apps/{project}/{action}", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleAppAction))))
	mux.HandleFunc("POST /apps/{project}/services/{service}/{action}", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleServiceAction))))
	mux.HandleFunc("POST /apps/{project}/supervisor/clear", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleSupervisorClear))))
	mux.HandleFunc("POST /apps/{project}/scaling", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleScalingSave))))
	mux.HandleFunc("POST /apps/{project}/services/{service}/replicas/{dir}", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleReplicaNudge))))
	mux.HandleFunc("GET /apps/{project}/services/{service}/logs", s.requireAuth(s.handleServiceLogs))
	// Retained log SEARCH (on by default): the service's captured stdout/stderr history, filterable.
	mux.HandleFunc("GET /apps/{project}/services/{service}/logs/history", s.requireAuth(s.handleServiceLogHistory))
	mux.HandleFunc("GET /apps/{project}/services/{service}/logs/history/rows", s.requireAuth(s.handleServiceLogRows))
	// withCSRFToken so the live-polled ops fragment carries a CSRF token for its
	// per-service queue-action forms (re-injected on every poll, never stale).
	mux.HandleFunc("GET /partials/service/{project}/{service}/ops", s.requireAuth(s.withCSRFToken(s.handleServiceOpsPartial)))
	// Per-service metric history (CPU/memory + error-rate) for the trend charts on the service page.
	mux.HandleFunc("GET /partials/service/{project}/{service}/metrics.json", s.requireAuth(s.handleServiceMetricsHistory))
	// Per-service queue actions: routed to THIS service's own ops endpoint (not the
	// project-level target). More specific than /services/{service}/{action}.
	mux.HandleFunc("POST /apps/{project}/services/{service}/queues/{queue}/{action}", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleServiceQueueAction))))
	mux.HandleFunc("GET /apps/{project}/services/{service}", s.requireAuth(s.withCSRFToken(s.handleServiceGet)))
	// Env settings (M5): literals + write-only secrets, masked reveal, history.
	mux.HandleFunc("GET /apps/{project}/env", s.requireAuth(s.withCSRFToken(s.handleEnvGet)))
	mux.HandleFunc("POST /apps/{project}/env", capBody(64<<10, s.requirePerm("deploy", s.requireCSRF(s.handleEnvSaveLiterals))))
	mux.HandleFunc("POST /apps/{project}/env/literal", capBody(64<<10, s.requirePerm("deploy", s.requireCSRF(s.handleEnvAddLiteral))))
	mux.HandleFunc("POST /apps/{project}/env/literal/remove", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleEnvRemoveLiteral))))
	mux.HandleFunc("POST /apps/{project}/env/import", capBody(512<<10, s.requirePerm("deploy", s.requireCSRF(s.handleEnvImport))))
	mux.HandleFunc("POST /apps/{project}/env/secret", capBody(64<<10, s.requirePerm("deploy", s.requireCSRF(s.handleEnvSetSecret))))
	mux.HandleFunc("POST /apps/{project}/env/secret/remove", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleEnvRemoveSecret))))
	mux.HandleFunc("POST /apps/{project}/env/reveal", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleEnvReveal))))
	mux.HandleFunc("POST /apps/{project}/env/rollback", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleEnvRollback))))
	// Managed config files + cert bindings (M5b).
	mux.HandleFunc("GET /apps/{project}/config-files", s.requireAuth(s.withCSRFToken(s.handleConfigFilesGet)))
	mux.HandleFunc("POST /apps/{project}/config-files", capBody(256<<10, s.requirePerm("deploy", s.requireCSRF(s.handleConfigFileSave))))
	mux.HandleFunc("POST /apps/{project}/config-files/preview", capBody(256<<10, s.requirePerm("deploy", s.requireCSRF(s.handleConfigFilePreview))))
	mux.HandleFunc("POST /apps/{project}/config-files/delete", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleConfigFileDelete))))
	mux.HandleFunc("POST /apps/{project}/config-files/migrate", capBody(64<<10, s.requirePerm("deploy", s.requireCSRF(s.handleConfigFileMigrate))))
	mux.HandleFunc("POST /apps/{project}/cert-bindings", capBody(64<<10, s.requirePerm("admin", s.requireCSRF(s.handleCertBindingSave))))
	mux.HandleFunc("POST /apps/{project}/cert-bindings/delete", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleCertBindingDelete))))
	// App provisioning wizard (M8, modes 1 & 2). validate is a dry preview;
	// commit/deploy are §0-gated write-plane actions.
	// "New app" is now the repo-connect flow: GET /apps/new redirects to /git/new (the
	// single-service provision FORM was retired — a repo's mooring.yaml is the source of
	// truth). The deploy/delete lifecycle routes stay for any legacy provisioned apps.
	mux.HandleFunc("GET /apps/new", s.requireAuth(s.handleProvisionNew))
	mux.HandleFunc("POST /apps/{project}/provision-deploy", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleProvisionDeploy))))
	mux.HandleFunc("POST /apps/{project}/provision-delete", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleProvisionDelete))))
	// Setup-script sandbox (M9, Mode 3 — OFF by default, hard-gated). The run is
	// confirm-token-gated and fail-closed; it never runs from an auto path.
	mux.HandleFunc("GET /apps/{project}/setup", s.requireAuth(s.withCSRFToken(s.handleSetupGet)))
	mux.HandleFunc("POST /apps/{project}/setup/sync", capBody(1<<20, s.requirePerm("admin", s.requireCSRF(s.handleSetupSync))))
	mux.HandleFunc("POST /apps/{project}/setup/run", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSetupRun))))
	mux.HandleFunc("POST /apps/{project}/setup/delete", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSetupDelete))))
	// Repo-path GitOps (M6).
	mux.HandleFunc("GET /git/new", s.requireAuth(s.withCSRFToken(s.handleGitNew)))
	// Connect-new runs repo discovery (mooring.yaml + variants → one app each); the
	// chooser posts the picked file back to /git/choose. Editing an EXISTING app's repo
	// config stays on /apps/{project}/git (handleGitSave) — no discovery, slug fixed.
	mux.HandleFunc("POST /git", capBody(64<<10, s.requirePerm("admin", s.requireCSRF(s.handleGitConnect))))
	mux.HandleFunc("POST /git/choose", capBody(64<<10, s.requirePerm("admin", s.requireCSRF(s.handleGitChoose))))
	// Add a mooring.*.yaml found in a connected repo (but not yet deployed) as its own app.
	mux.HandleFunc("POST /git/add-definition", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleAddDefinition))))
	mux.HandleFunc("GET /apps/{project}/git", s.requireAuth(s.withCSRFToken(s.handleGitGet)))
	mux.HandleFunc("GET /apps/{project}/git/history", s.requireAuth(s.withCSRFToken(s.handleGitHistory)))
	// A deploy's output, masked (deploylogs.go): for the roles that may deploy, as the live output is.
	mux.HandleFunc("GET /apps/{project}/git/deploy-logs", s.requirePerm("deploy", s.withCSRFToken(s.handleDeployLogs)))
	mux.HandleFunc("GET /apps/{project}/git/deploy-logs/{id}", s.requirePerm("deploy", s.withCSRFToken(s.handleDeployLog)))
	mux.HandleFunc("GET /apps/{project}/git/deploy-logs/{id}/download", s.requirePerm("deploy", s.handleDeployLogDownload))
	mux.HandleFunc("GET /apps/{project}/git/deploy-logs/{id}/follow", s.requirePerm("deploy", s.handleDeployLogFollow))
	mux.HandleFunc("GET /apps/{project}/git/connection", s.requireAuth(s.withCSRFToken(s.handleGitConnection)))
	mux.HandleFunc("GET /apps/{project}/git/automation", s.requireAuth(s.withCSRFToken(s.handleGitAutomation)))
	mux.HandleFunc("POST /apps/{project}/git", capBody(64<<10, s.requirePerm("admin", s.requireCSRF(s.handleGitSave))))
	mux.HandleFunc("POST /apps/{project}/git/fetch", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleGitFetch))))
	mux.HandleFunc("POST /apps/{project}/git/reconnect", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleGitHubReconnect))))
	mux.HandleFunc("POST /apps/{project}/git/deploy", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleGitDeploy))))
	mux.HandleFunc("POST /apps/{project}/versions/{id}/rollback", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleVersionRollback))))
	mux.HandleFunc("POST /apps/{project}/versions/{id}/delete", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleVersionDelete))))
	mux.HandleFunc("POST /apps/{project}/git/webhook-rotate", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleGitWebhookRotate))))
	mux.HandleFunc("POST /apps/{project}/preview", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handlePreviewToggle))))
	// Connect with GitHub (M20): OAuth web flow → repo picker → auto deploy-key.
	// The callback is a cross-site navigation back from github.com, so the Strict
	// session cookie isn't sent — it is authenticated by the single-use Lax OAuth
	// state cookie instead (set only by the authenticated+CSRF'd connect action).
	mux.HandleFunc("POST /github/connect", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleGitHubConnect))))
	mux.HandleFunc("GET /github/callback", s.handleGitHubCallback)
	mux.HandleFunc("GET /github/repos", s.requireAuth(s.withCSRFToken(s.handleGitHubRepos)))
	mux.HandleFunc("POST /github/choose-branch", capBody(64<<10, s.requirePerm("admin", s.requireCSRF(s.handleGitHubChooseBranch))))
	mux.HandleFunc("POST /github/connect-repo", capBody(64<<10, s.requirePerm("admin", s.requireCSRF(s.handleGitHubConnectRepo))))
	mux.HandleFunc("POST /github/disconnect", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleGitHubDisconnect))))
	// Managed edge (M11): per-app public routes (Caddy/ACME). The whole config is
	// re-rendered + pushed on every change; the operator never edits Caddy.
	mux.HandleFunc("GET /edge", s.requireAuth(s.withCSRFToken(s.handleEdge)))
	// Edge routes are READ-ONLY in the dashboard — declared in the app's mooring.yaml
	// (source of truth) and reconciled on deploy. No POST /edge/routes write-back.
	// Alerting (M10): channels + rules + open alerts. Read-and-notify only.
	mux.HandleFunc("GET /alerts", s.requireAuth(s.withCSRFToken(s.handleAlerts)))
	mux.HandleFunc("GET /alerts/channels", s.requireAuth(s.withCSRFToken(s.handleChannelsPage)))
	mux.HandleFunc("GET /alerts/rules", s.requireAuth(s.withCSRFToken(s.handleRulesPage)))
	mux.HandleFunc("POST /alerts/channels", capBody(64<<10, s.requirePerm("deploy", s.requireCSRF(s.handleAlertChannelSave))))
	mux.HandleFunc("POST /alerts/channels/delete", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleAlertChannelDelete))))
	mux.HandleFunc("POST /alerts/channels/test", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleAlertChannelTest))))
	mux.HandleFunc("POST /alerts/rules", capBody(64<<10, s.requirePerm("deploy", s.requireCSRF(s.handleAlertRuleSave))))
	mux.HandleFunc("POST /alerts/rules/delete", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleAlertRuleDelete))))
	mux.HandleFunc("POST /alerts/ack", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleAlertAck))))
	mux.HandleFunc("POST /alerts/silence", capBody(loginBodyLimit, s.requirePerm("deploy", s.requireCSRF(s.handleAlertSilence))))
	mux.HandleFunc("GET /events", s.requireAuth(s.withCSRFToken(s.handleEvents)))
	// Security logs: search, live pipeline status, NDJSON export. Owner only, GETs included
	// (requirePerm("admin"); pinned by ownerOnly in authz_posture_test.go).
	mux.HandleFunc("GET /security", s.requirePerm("admin", s.withCSRFToken(s.handleSecurity)))
	mux.HandleFunc("GET /security/status", s.requirePerm("admin", s.handleSecurityStatus))
	mux.HandleFunc("GET /security/export", s.requirePerm("admin", s.handleSecurityExport))
	mux.HandleFunc("GET /security/detections", s.requirePerm("admin", s.withCSRFToken(s.handleDetections)))
	mux.HandleFunc("GET /security/detections/rows", s.requirePerm("admin", s.handleDetectionRows))
	mux.HandleFunc("GET /security/detections/{id}", s.requirePerm("admin", s.withCSRFToken(s.handleDetection)))
	mux.HandleFunc("GET /security/rules", s.requirePerm("admin", s.withCSRFToken(s.handleSecurityRules)))
	mux.HandleFunc("GET /security/rules/edit", s.requirePerm("admin", s.withCSRFToken(s.handleSecurityRuleEdit)))
	mux.HandleFunc("GET /security/rules/new", s.requirePerm("admin", s.withCSRFToken(s.handleSecurityRuleEdit)))
	mux.HandleFunc("POST /security/rules/save", capBody(64<<10, s.requirePerm("admin", s.requireCSRF(s.handleSecurityRuleSave))))
	mux.HandleFunc("POST /security/rules/delete", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecurityRuleDelete))))
	mux.HandleFunc("POST /security/rules/reset", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecurityRuleReset))))
	mux.HandleFunc("POST /security/rules/snooze", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecurityRuleSnooze))))
	mux.HandleFunc("GET /security/incidents", s.requirePerm("admin", s.withCSRFToken(s.handleSecIncidents)))
	mux.HandleFunc("GET /security/incidents/rows", s.requirePerm("admin", s.handleSecIncidentRows))
	mux.HandleFunc("GET /security/incidents/{id}", s.requirePerm("admin", s.withCSRFToken(s.handleSecIncident)))
	mux.HandleFunc("POST /security/incidents/{id}/state", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecIncidentState))))
	mux.HandleFunc("POST /security/incidents/{id}/assign", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecIncidentAssign))))
	mux.HandleFunc("POST /security/incidents/{id}/note", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecIncidentNote))))
	mux.HandleFunc("POST /security/incidents/{id}/false-positive", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecIncidentFalsePositive))))
	mux.HandleFunc("GET /security/entities", s.requirePerm("admin", s.withCSRFToken(s.handleSecEntity)))
	mux.HandleFunc("POST /security/mutes/remove", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecMuteRemove))))
	mux.HandleFunc("GET /security/patterns", s.requirePerm("admin", s.withCSRFToken(s.handleSecPatterns)))
	mux.HandleFunc("GET /security/patterns/rows", s.requirePerm("admin", s.handleSecPatternRows))
	mux.HandleFunc("GET /security/patterns/{id}", s.requirePerm("admin", s.withCSRFToken(s.handleSecPattern)))
	mux.HandleFunc("POST /security/patterns/{id}/state", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecPatternState))))
	mux.HandleFunc("GET /security/responses", s.requirePerm("admin", s.withCSRFToken(s.handleSecResponses)))
	mux.HandleFunc("POST /security/responses/pause", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecResponsePause))))
	mux.HandleFunc("POST /security/responses/{id}/apply", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecResponseApply))))
	mux.HandleFunc("POST /security/responses/{id}/dismiss", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecResponseDismiss))))
	mux.HandleFunc("GET /security/blocks", s.requirePerm("admin", s.withCSRFToken(s.handleSecBlocks)))
	mux.HandleFunc("POST /security/blocks/add", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecBlockAdd))))
	mux.HandleFunc("POST /security/blocks/remove", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSecBlockRemove))))
	// Operator UI prefs (M7): persisted tile order. UI-only, never Tier-1.
	mux.HandleFunc("POST /settings/tile-order", capBody(64<<10, s.requirePerm("deploy", s.requireCSRF(s.handleTileOrder))))
	// API tokens (M19): read-only view + revoke. Minting stays CLI-only by design.
	mux.HandleFunc("GET /settings/api-tokens", s.requireAuth(s.withCSRFToken(s.handleAPITokens)))
	mux.HandleFunc("POST /settings/api-tokens/revoke", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleAPITokenRevoke))))
	// Backups: encrypted Mooring-state snapshots — view, create, download, delete.
	mux.HandleFunc("GET /settings/backups", s.requireAuth(s.withCSRFToken(s.handleBackups)))
	mux.HandleFunc("GET /settings/backups/download", s.requirePerm("admin", s.handleBackupDownload))
	mux.HandleFunc("POST /settings/backups/create", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleBackupCreate))))
	mux.HandleFunc("POST /settings/backups/delete", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleBackupDelete))))

	// Dashboard settings (v0.37.0): owner only. A section's save may carry edge.base_domains, so its
	// body may be as large as a settings document.
	mux.HandleFunc("GET /settings", s.requirePerm("admin", s.withCSRFToken(s.handleSettings)))
	mux.HandleFunc("GET /settings/history", s.requirePerm("admin", s.withCSRFToken(s.handleSettingsHistory)))
	mux.HandleFunc("GET /settings/export.yaml", s.requirePerm("admin", s.handleSettingsExport))
	mux.HandleFunc("POST /settings/restore", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSettingsRestore))))
	mux.HandleFunc("POST /settings/restart", capBody(loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSettingsRestart))))
	mux.HandleFunc("POST /settings/{section}", capBody(config.MaxDocumentBytes+loginBodyLimit, s.requirePerm("admin", s.requireCSRF(s.handleSettingsSave))))

	s.registerAPIRoutes(mux)
	return mux
}

// registerAPIRoutes registers the /api/v1 routes: on the full mux for a caller inside
// ip_allowlist, and alone on planeAPI's mux for a caller admitted by an API token's CIDR set.
func (s *Server) registerAPIRoutes(mux *http.ServeMux) {
	// Scoped machine API (M19, plan §17.1): bearer-ONLY, cookie-REJECTING,
	// CSRF-EXEMPT (no ambient credential to abuse). requireToken is the sole gate —
	// these routes are deliberately NOT wrapped in requireAuth/requireCSRF. A token
	// can carry only the read scopes + deploy:write:<slug>; nothing here can express
	// a Tier-1 / reveal / setup / mint capability.
	mux.HandleFunc("GET /api/v1/status", s.requireToken(fixedScope("status:read"), s.handleAPIStatus))
	mux.HandleFunc("GET /api/v1/metrics", s.requireToken(fixedScope("metrics:read"), s.handleAPIMetrics))
	mux.HandleFunc("GET /api/v1/events", s.requireToken(fixedScope("events:read"), s.handleAPIEvents))
	mux.HandleFunc("GET /api/v1/audit", s.requireToken(fixedScope("audit:read"), s.handleAPIAudit))
	mux.HandleFunc("POST /api/v1/apps/{project}/deploy", capBody(1<<20, s.requireToken(deployScope, s.handleAPIDeploy)))
}

// Run starts the loopback admin HTTP server (the SSH-tunnel path) and blocks until ctx is
// cancelled. When the admin is exposed through the managed edge, it ALSO starts a second
// dedicated loopback listener (admin.edge_listen) that the edge proxies to: requests on it
// are marked fromEdge, so the allowlist middleware requires an X-Forwarded-For and gates the
// REAL client — the two paths thus carry different trust without a config contradiction.
func (s *Server) Run(ctx context.Context) error {
	handler := s.Handler()
	go s.runTokenUnionRefresh(ctx)
	newSrv := func(addr string, h http.Handler) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
	}
	srvs := []*http.Server{newSrv(s.cfg.BindAddr, handler)}
	if s.cfg.AdminExposed() {
		// The edge listener wraps the SAME pipeline but stamps fromEdge FIRST (before the
		// allowlist middleware runs), forcing the XFF-required branch for this path only.
		edgeHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handler.ServeHTTP(w, r.WithContext(withFromEdge(r.Context())))
		})
		srvs = append(srvs, newSrv(s.cfg.AdminEdgeListen(), edgeHandler))
		s.log.Warn("admin dashboard is EXPOSED through the managed edge — internet-reachable, gated by ip_allowlist + password + TOTP",
			"hostname", s.cfg.AdminHostnameResolved(), "edge_listen", s.cfg.AdminEdgeListen())
	}
	errCh := make(chan error, len(srvs))
	for _, srv := range srvs {
		srv := srv
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}
	select {
	case <-ctx.Done():
	case err := <-errCh:
		// One listener failed (e.g. address in use) — tear the other(s) down too, then
		// return the error so boot fails cleanly instead of leaving a half-up server.
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		for _, srv := range srvs {
			_ = srv.Shutdown(shutCtx)
		}
		cancel()
		return err
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range srvs {
		_ = srv.Shutdown(shutCtx)
	}
	return nil
}

// --- cookie helpers (plan §5.3) ---

func (s *Server) cookieName() string { return s.cfg.Cookie.Prefix + "session" }

func (s *Server) cookiePath() string {
	if s.cfg.Cookie.Prefix == "__Secure-" && s.cfg.Cookie.BasePath != "" {
		return s.cfg.Cookie.BasePath
	}
	return "/"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, rawID string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(),
		Value:    rawID,
		Path:     s.cookiePath(),
		HttpOnly: true,
		Secure:   true, // __Host-/__Secure- prefixes require it; localhost is a secure context
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(),
		Value:    "",
		Path:     s.cookiePath(),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func cacheControl(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

// clearWriteDeadline removes the server's WriteTimeout (server.go: 60s) for THIS
// response. A deploy/log/setup stream legitimately runs for minutes (e.g. the deploy
// now waits up to 150s for ACME), and the absolute write deadline would otherwise cut
// the connection mid-stream — the client sees "network error" and, since the deploy
// runs on the request context, the deploy aborts. Per-response only; other handlers
// keep the 60s slow-client protection.
func clearWriteDeadline(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
}

// auditDeny records an allowlist denial (called from the allowlist middleware). The caller is
// not authenticated and not yet rate-limited, so the row is written only within the outside-audit
// budget of the client address; the request is refused either way.
// why ("" for an address outside ip_allowlist) names another reason for the refusal.
func (s *Server) auditDeny(r *http.Request, peer, client netip.Addr, why string) {
	ok, note := s.outsideAudit.admit(client)
	if !ok {
		return
	}
	_ = s.audit.Log(r.Context(), audit.Event{
		IP: peer.String(), Action: "allowlist_deny", Outcome: audit.Deny, Level: audit.Security,
		Target: denyTarget(r.URL.Path), Detail: "resolved client " + client.String() + why + note, UA: r.UserAgent(),
	})
}

// denyTarget is the target an allowlist denial of a request for path records: path, except for a path whose first
// non-empty segment is "webhook" in any letter case, which is "/webhook/…", or "/webhook/pr/…" when its next
// non-empty segment is "pr" in any letter case (webhookpath.Redact).
// Intentional: what follows is dropped, not kept: it may be a webhook's URL token, which the database stores only as
// a hash. The rule is wider than webhookPath on purpose: some denials (the edge listener's, a trusted proxy's) come
// before the path is checked, and a delivery's path may arrive in another case or with an extra slash.
func denyTarget(path string) string {
	r, _ := webhookpath.Redact(path)
	return r
}
