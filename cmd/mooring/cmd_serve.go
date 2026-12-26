package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/alertengine"
	"github.com/daboss2003/mooring/internal/alertstore"
	"github.com/daboss2003/mooring/internal/apitoken"
	"github.com/daboss2003/mooring/internal/audit"
	"github.com/daboss2003/mooring/internal/backupsched"
	"github.com/daboss2003/mooring/internal/backupstore"
	"github.com/daboss2003/mooring/internal/cfgstore"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/cronstore"
	"github.com/daboss2003/mooring/internal/definition"
	"github.com/daboss2003/mooring/internal/deploylog"
	"github.com/daboss2003/mooring/internal/diskgc"
	"github.com/daboss2003/mooring/internal/docker"
	"github.com/daboss2003/mooring/internal/dockerexec"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/edgeerr"
	"github.com/daboss2003/mooring/internal/edgemetrics"
	"github.com/daboss2003/mooring/internal/envstore"
	"github.com/daboss2003/mooring/internal/eventlog"
	"github.com/daboss2003/mooring/internal/github"
	"github.com/daboss2003/mooring/internal/gitstore"
	"github.com/daboss2003/mooring/internal/hostmon"
	"github.com/daboss2003/mooring/internal/hostproc"
	"github.com/daboss2003/mooring/internal/imagescan"
	"github.com/daboss2003/mooring/internal/imageupdate"
	"github.com/daboss2003/mooring/internal/l4"
	"github.com/daboss2003/mooring/internal/monitor"
	"github.com/daboss2003/mooring/internal/ntfy"
	"github.com/daboss2003/mooring/internal/ops"
	"github.com/daboss2003/mooring/internal/opsclient"
	"github.com/daboss2003/mooring/internal/provision"
	"github.com/daboss2003/mooring/internal/provstore"
	"github.com/daboss2003/mooring/internal/retention"
	"github.com/daboss2003/mooring/internal/sandbox"
	"github.com/daboss2003/mooring/internal/scale"
	"github.com/daboss2003/mooring/internal/selfheal"
	"github.com/daboss2003/mooring/internal/servicelog"
	"github.com/daboss2003/mooring/internal/settingsstore"
	"github.com/daboss2003/mooring/internal/setupstore"
	"github.com/daboss2003/mooring/internal/siem"
	"github.com/daboss2003/mooring/internal/siem/redact"
	"github.com/daboss2003/mooring/internal/socketproxy"
	"github.com/daboss2003/mooring/internal/startgate"
	"github.com/daboss2003/mooring/internal/store"
	"github.com/daboss2003/mooring/internal/updatecheck"
	"github.com/daboss2003/mooring/internal/web"
)

func cmdServe(args []string) error {
	// Intentional: the first statement, before the flags and the config are read. Go's default
	// for SIGHUP is to end the process, and systemd counts a death by SIGHUP as a clean exit
	// (Restart=on-failure leaves the unit down), so a `systemctl reload` during start-up, even
	// while config.yaml was still being read, stopped the service. A HUP taken during start-up
	// waits in the channel and is handled as one reload once the server exists.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", config.DefaultPath, "path to config.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	baseLogHandler := slog.NewTextHandler(serveLogOut, &slog.HandlerOptions{Level: slog.LevelInfo})
	log := slog.New(baseLogHandler)

	// The file phase: config.yaml alone. Until the database is open only keys that config.yaml alone
	// sets are read (data_dir, the keys, edge.mode, admin.listen, setup): every other key may come from
	// the dashboard settings, which the effective config below merges in.
	fileCfg, fileRaw, err := loadFileAndRaw(*configPath)
	if err != nil {
		// fail-closed: refuse to boot, with one line. A file that is refused, or that the service
		// may not read, exits with the status the unit doesn't restart on
		// (RestartPreventExitStatus): restarting can't fix a file. Only that and the start-up
		// refusals below (refuseStart) use it. A file that isn't there exits 1 and is retried
		// (configStartExit), like a Docker or database failure.
		logConfigRefused(log, *configPath, err)
		return &exitError{code: configStartExit(err), err: err, printed: true}
	}

	// Capture Mooring's own WARN/ERROR operational events (deploys, builds, scans, backups, git
	// fetches, scale decisions) for the dashboard Activity tab — deduped, ~24h retention, backed by a
	// JSONL file separate from the SQLite DB (never holds raw log volume in memory). Rewrap the logger
	// so everything from here on is teed into the store as well as journald.
	eventStore := eventlog.New(filepath.Join(fileCfg.DataDir, "events.jsonl"))
	log = slog.New(eventlog.NewHandler(baseLogHandler, eventStore))
	// Per-route edge error log (4xx/5xx), fed by the edge access-log stream when the edge is managed.
	edgeErrStore := edgeerr.New(filepath.Join(fileCfg.DataDir, "edge-errors.jsonl"))

	// Fail-closed: probe that the sandbox actually lets us write the dirs we need,
	// BEFORE the first deploy/edge-start EROFS's lazily. A missing ReadWritePaths
	// entry (e.g. a changed data_dir, or no RuntimeDirectory) becomes a clear boot
	// error naming the path, not a mysterious "deploy hangs / edge crash-loops".
	// Intentional (owner decision): exit 1, which the unit restarts on, not 78. The directory may
	// be on a volume that attaches after the service starts; the retry every 2s picks it up.
	if err := checkWritablePaths(fileCfg, log); err != nil {
		return failStart(log, "a required directory is missing or not writable; not starting", err,
			"make it writable by the service user and list it in the unit's ReadWritePaths (a non-default data_dir must be added there); "+unitRetryNote)
	}

	db, err := store.Open(filepath.Join(fileCfg.DataDir, "mooring.db"))
	if err != nil {
		return err
	}
	defer db.Close()

	// Fail-closed key/DB sentinel check (plan §5.1; review #21): if a key-check
	// sentinel exists, a configured key MUST open it, else refuse to boot rather
	// than seal future writes under a key that can't read existing rows. With
	// encryption_key_previous set, the key-change pass runs here, before anything
	// else uses the database. The cipher is the master cipher for secrets at rest.
	// Intentional: context.Background(), not the signal context made below: a stop
	// during the pass ends the process, and the next start does the pass again.
	cipher, err := serveKeyStart(context.Background(), fileCfg, db, log)
	if err != nil {
		return err
	}
	// The key besides encryption_key that signed rows (the Caddy build record) may verify under: nil when
	// encryption_key_previous is not set or is declared leaked.
	sigPrev, err := serveSignaturePrevious(fileCfg, db)
	if err != nil {
		return err
	}
	alertStore := alertstore.New(db, cipher)
	serveKeyGap(context.Background(), fileCfg, db, infraAlertsOf(alertStore), log)

	// The effective config: config.yaml with the newest stored dashboard settings for every key the file
	// doesn't set (config.yaml wins per key). Read after the key-change pass, which signed the stored
	// versions again. From here on everything reads cfg.
	settings, err := startServeSettings(context.Background(), *configPath, fileRaw, fileCfg, db, infraAlertsOf(alertStore), log)
	if err != nil {
		return err
	}
	cfg := settings.cfg
	for _, w := range cfg.LoadWarnings {
		log.Warn("config: " + w)
	}

	// Setup sandbox (M9, Mode 3 — OFF by default, hard-gated). Fail-closed boot precondition: if
	// setup is enabled the host MUST provide a working sandbox (plan §5.1) or we refuse to boot.
	// Checked here, before anything is started.
	if cfg.Setup.Enabled {
		if ok, why := sandboxAvailable(); !ok {
			return refuseStart(log, "setup.enabled is set but this host has no working sandbox; not starting", errors.New(why),
				"install what the sandbox needs, or set setup.enabled: false in config.yaml, then: "+restartCommand)
		}
	}

	// Retained per-service log capture (ON by default): per-service segment files under
	// <data_dir>/service-logs, since it persists the app's own stdout/stderr to disk. nil (feature off)
	// makes the Logs page show how to turn it on. The pre-segment single file is imported once.
	var serviceLogStore *servicelog.Store
	serviceLogDir := filepath.Join(cfg.DataDir, "service-logs")
	legacyServiceLogPath := filepath.Join(cfg.DataDir, "service-logs.jsonl")
	if cfg.Server.ServiceLogOn() {
		lim := cfg.Server.ServiceLogLimits()
		logDiskSampler := hostmon.New(cfg.DataDir)
		serviceLogStore = servicelog.New(servicelog.Options{
			Dir: serviceLogDir, LegacyFile: legacyServiceLogPath,
			Ceiling:      servicelog.Policy{Retain: lim.MaxRetain, MaxLines: lim.MaxLines},
			MaxDiskBytes: lim.MaxDiskBytes,
			// The data dir shares its filesystem with mooring.db: at the disk-pressure threshold capture
			// pauses and history is cut to the default, so logs can't fill the disk under SQLite.
			DiskUsage: func() (uint64, uint64, bool) {
				hs, herr := logDiskSampler.Sample()
				if herr != nil {
					return 0, 0, false
				}
				return hs.DiskUsed, hs.DiskTotal, true
			},
			DiskThresholdPct: float64(cfg.Server.DiskGCThresholdPct()),
			Log:              log,
		})
	} else {
		// Opt-out must PURGE previously-captured app output, not freeze it on disk. With the store never
		// constructed, nothing else prunes or deletes these files, so their (possibly secret-bearing)
		// contents would outlive their retention indefinitely — the opposite of what turning the feature
		// off intends. Remove them (best-effort) on boot when the feature is off.
		servicelog.Purge(serviceLogDir, legacyServiceLogPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The dashboard's Restart Mooring button ends serve through this, the way SIGTERM does, while the
	// signals stay watched.
	ctx, cancelServe := context.WithCancel(sigCtx)
	defer cancelServe()
	clampMemoryLimit(log, os.ReadFile) // GOMEMLIMIT never above the service's memory cap

	// Read plane (M2/M3): poll Docker via the loopback socket-proxy, sample host,
	// and probe the App Ops Interface (M3). The poller is joined before the
	// deferred db.Close() so no DB write can race the close (review #8).
	dockerCli := docker.New(cfg.Docker.ProxyAddr)
	// The monitor's own Sampler: every Sample() starts a new CPU window, so no other caller may
	// share it (the boot gate and disk-GC create their own).
	hostSampler := hostmon.New(cfg.DataDir)
	opsStore := ops.NewConfigStore(db, cipher)
	// The ops prober dials a service-name base_url (http://api:3000), but the control
	// plane is a host process that can't resolve compose names — so resolve the name to a
	// running replica's bridge IP via the read-only socket-proxy before dialing.
	prober := ops.NewProber(opsStore, opsclient.New(), db, func(c context.Context, project, service string) (string, bool) {
		return web.ServiceIP(c, dockerCli, project, service)
	})
	envStore := envstore.New(db, cipher)
	cfgStore := cfgstore.New(db, cipher)
	gitStore := gitstore.New(db, cipher)
	provStore := provstore.New(db)
	// Canonical definition store (the single source of truth: mooring.yaml). Both
	// the deploy (file edit) and the dashboard editors write to it; the runtime
	// stores (scale, edge routes) are reconciled FROM it. HMAC-keyed off the master key.
	var defStore *definition.Store
	if dk, derr := config.DecodeKey(cfg.EncryptionKey); derr == nil {
		defStore = definition.NewStore(db, dk)
	}
	// Clear any stale staging/aside dirs from an interrupted provision commit
	// (plan §7 boot-time sweep). The apps root is a sibling of DataDir.
	provision.SweepStaging(cfg.DataDir + "-apps")
	mon := monitor.New(db, dockerCli, hostSampler, cfg.Monitor.PollInterval.D(),
		cfg.Monitor.MetricsRetention.D(), log, prober)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); mon.Run(ctx) }()

	// Write plane (M4): the §0 resource gate (RAM + swap) + the global one-docker-child
	// semaphore + static-argv exec wrapper.
	var memTotal, swapTotal uint64
	if hs, herr := hostmon.New(cfg.DataDir).Sample(); herr == nil {
		memTotal, swapTotal = hs.MemTotal, hs.SwapTotal
	}
	writeAllowed, writeReason := dockerexec.WritePlaneGate(memTotal, swapTotal, cfg.Docker.WritePlaneFloorBytes())
	if !writeAllowed {
		log.Warn("write plane disabled", "reason", writeReason)
	} else if writeReason != "" {
		log.Info("write plane armed", "note", writeReason)
	}
	// The global one-docker-child semaphore is SHARED by the write-plane runner and
	// the setup sandbox (plan §4: one docker child across poller+deploy+sandbox).
	dockerSem := dockerexec.NewSemaphore()
	// Background upkeep (backups, disk GC) sees the docker slot as taken while a deploy or paced operator
	// action runs, so it never grabs the slot between a rollout's steps. Set once the web server exists.
	var foregroundBusy atomic.Pointer[func() bool]
	upkeepSem := yieldingSem{sem: dockerSem, busy: &foregroundBusy}
	runner := dockerexec.NewRunner(dockerSem, writeAllowed, writeReason)
	// The start guard is installed here, before anything below can run docker (the socket-proxy, the
	// background loops, the dashboard): every call that creates or starts a container of an app is checked
	// against the app's other live containers, inside the runner while it holds the docker slot. Until the web
	// server exists (guardSrv is set right after web.New), only Mooring's own projects get through.
	var guardSrv atomic.Pointer[web.Server]
	runner.SetStartGuard(func(c context.Context, req dockerexec.StartRequest) error {
		if s := guardSrv.Load(); s != nil {
			return s.StartGuard(c, req)
		}
		return web.StartGuardUntilReady(cfg, req)
	})

	// Mooring MANAGES its own read-only socket-proxy (plan §3) so the operator never
	// runs a docker command — they only ever write mooring.yaml. Bring it up in the
	// background (the first run may pull the image) and ungated (the read plane must
	// work even on a sub-1 GB box). Best-effort: a failure just leaves the read plane
	// "unavailable" until it is up. Set docker.external_proxy to opt out (you run your
	// own proxy/endpoint at docker.proxy_addr).
	// The managed proxy is the read-plane SECURITY BOUNDARY, and because Mooring now
	// runs it as a compose project it shows up as a normal app in the snapshot. Protect
	// it from EVERY write path (lifecycle stop/redeploy, self-heal restart, auto-scale)
	// exactly like the edge — it must never be a target. This must not depend on the
	// operator remembering to list it, so seed it BEFORE the web server and the
	// self-heal watcher read cfg.ProtectedProjects (review finding).
	protectServeProjects(cfg)

	if !cfg.Docker.ExternalProxy {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ec, cancel := context.WithTimeout(ctx, 90*time.Second) // allow a first-run image pull
			defer cancel()
			log.Info("ensuring the managed read-only docker socket-proxy is running")
			// Capture the compose output so a FAILURE surfaces the REAL reason (e.g. an
			// image-pull DNS error), not a bare "exit status 125". It was previously
			// Debug-only, which is why the failure looked like a mystery.
			var out []string
			err := socketproxy.EnsureRunning(ec, runner, cfg.DataDir, func(line string) {
				log.Debug("socket-proxy", "out", line)
				if l := strings.TrimSpace(line); l != "" {
					out = append(out, l)
				}
			})
			if err != nil {
				tail := out
				if len(tail) > 8 {
					tail = tail[len(tail)-8:]
				}
				log.Warn("could not start the managed socket-proxy; the read plane (container view) stays unavailable",
					"err", err, "output", strings.Join(tail, " | "),
					"hint", "usually the daemon can't PULL the proxy image — check host DNS (getent hosts ghcr.io) then `docker pull` it; it retries on a mooring restart")
			} else {
				log.Info("managed read-only docker socket-proxy is up", "addr", cfg.Docker.ProxyAddr)
			}
		}()
	} else {
		log.Info("docker.external_proxy set; Mooring will NOT manage the socket-proxy", "addr", cfg.Docker.ProxyAddr)
	}

	// Setup sandbox (M9, Mode 3 — OFF by default, hard-gated); its boot precondition was checked above.
	setupStore := setupstore.New(db, cipher)

	// Audit/events retention (M7, plan §16.1): bounds the events table so it can
	// never wedge the disk, while NEVER silently dropping a security row. Joined
	// before the deferred db.Close() (review #8).
	retentionRunner := retention.New(db, log, cfg.DataDir, toRetentionConfig(cfg))
	settings.pauseRetention(retentionRunner, log) // while the stored settings fail their check
	wg.Add(1)
	go func() { defer wg.Done(); retentionRunner.Run(ctx) }()
	// The live keys after start-up (SIGHUP, a dashboard save) reach the retention runner and the
	// dashboard's live config through live, one change at a time; a dashboard save that applies them
	// closes an open settings_tampered alert, as a reload does. live.web is set once the dashboard
	// exists.
	live := newServeLive(retentionRunner.SetConfig, infraAlertsOf(alertStore), settings.tampered, log)

	// Alert engine (M10, plan §8): read-and-notify only. Runs only when enabled (or while the stored
	// settings fail their check and config.yaml doesn't set alerting.enabled: settings.alertEngineOn);
	// the evaluator + notifier + heartbeat are joined before the deferred db.Close.
	// (alertStore is opened right after the key start: the settings step raises its alert there.)

	// Security logs (docs/security-logs.md; on by default): app output, the edge access log, Mooring's
	// audit events and the host's auth logs, redacted, kept on this host and archived to S3. Started
	// before the edge and the web server, which feed it. Its deferred close runs at return, after the
	// body's stop() + wg.Wait(), so it drains after every source has stopped (and before db.Close).
	// The edge block list and automated response (docs/security-responses.md) are opened first: the
	// detection engine gets the responder, and their closes run after the security logs' (defers run
	// last-in first-out), so the engine's last requests are still taken at shutdown. What they need
	// from things created later (the pipeline, the dashboard, the edge's 0-RTT refusal) is late-bound.
	late := &lateBound{}
	// The guard of the Mooring-owned Caddy build (the record of builds Mooring installed): every Caddy
	// the edge resolves, checks, installs or relaunches goes through it. Built before the block list,
	// which asks whether there is a Caddy to run.
	caddyPin := serveCaddyPinWith(ctx, cfg, sigPrev, caddyNextKey(*configPath, db), edge.NewSettingsAdoptionMarker(db), infraAlertsOf(alertStore), log)
	blocker := openBlocker(ctx, cfg, db, alertStore, late, caddyPin, log)
	if blocker != nil {
		defer blocker.Close()
	}
	respondAudit := audit.New(db, log)
	responder := openResponder(ctx, cfg, db, alertStore, blockService(blocker), respondAudit, late, log)
	if responder != nil {
		defer responder.Close()
	}
	// While the stored settings fail their check nothing is removed for its age (settings.keepSecurityLogs).
	secLogs := openSecurityLogsKeeping(ctx, cfg, alertStore, db, log, settings.keepSecurityLogs(log), withResponder(cfg, responder)...)
	defer secLogs.close()
	late.secLogs.Store(secLogs)
	respondAudit.SetSink(secLogs.auditSink())
	secLogs.followCLIAudit(db, log)
	// Mutes and sign-in baselines of apps deleted while detection was off are removed once the app
	// list reads (the container list waits for the socket-proxy); with an unreadable list nothing is
	// removed (a partial list would delete live apps' state).
	secLogs.pruneDeletedAppsAtStart(func(c context.Context) ([]string, bool) {
		return existingApps(c, appSources{
			repos: gitStore.List,
			defs: func(c context.Context) (map[string]*definition.Definition, map[string]error, error) {
				if defStore == nil {
					return nil, nil, nil // no definition store: no definitions
				}
				return defStore.CurrentEach(c)
			},
			provisioned: provStore.List,
			containers:  func(c context.Context) ([]docker.Container, error) { return dockerCli.ListContainers(c, true) },
		})
	})

	// If a Mooring-hosted ntfy alert channel is configured, reconcile its protected
	// container to running at boot (best-effort, ungated). restart:unless-stopped covers
	// reboots; this also recovers from a manual `docker rm`. It ups the EXISTING on-disk
	// compose (no re-materialize), so it needs no tokens.
	if _, ok, err := alertStore.ManagedNtfy(); ok && err == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ec, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			if err := ntfy.Up(ec, runner, cfg.DataDir, func(string) {}); err != nil {
				log.Warn("could not reconcile the managed ntfy container at boot", "err", err)
			} else {
				log.Info("managed ntfy container reconciled")
			}
		}()
	}
	// Self-update + security-advisory check (OPT-IN). Polls the GitHub API for a newer
	// release + published advisories affecting THIS version → a dashboard banner, and a
	// CRITICAL alert (pages regardless of quiet hours) when the running version is
	// itself vulnerable. Runs unconditionally (not gated on a watching operator) so a
	// Mooring compromise surfaces even on an unattended box. Contacts only api.github.com.
	var updateChecker *updatecheck.Checker
	if cfg.Server.VersionCheckOn() {
		// A hardened, non-redirect-following client for unauthenticated public GETs —
		// NOT the OAuth client (which follows redirects for the connect flow).
		ucHTTP := &http.Client{
			Timeout:       20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second},
		}
		iv := cfg.Server.VersionCheckInterval.D()
		if iv <= 0 {
			iv = 6 * time.Hour
		}
		updateChecker = updatecheck.New(github.New(ucHTTP, github.DefaultAPIBase, ""), "daboss2003", "mooring", Version, iv, alertStore, log)
		wg.Add(1)
		go func() { defer wg.Done(); updateChecker.Run(ctx) }()
		log.Info("self-update check enabled", "interval", iv)
	}

	// App-image / dependency vulnerability scanning (OPT-IN, HEAVY). Trivy scans each
	// deployed app's upstream images (from the registry) + build checkouts (as a
	// filesystem) — NEVER via the docker socket — and alerts on High/Critical. Results
	// surface on the Server tab.
	scanStore := imagescan.NewStore(db)
	// Host scan (on by default): the OS package database + the Go binaries Mooring runs, in the same
	// runner (one Trivy at a time). Results on the Server tab; fixable High/Critical page.
	hostScanStore := imagescan.NewHostStore(db)
	// Set by the edge block below once it knows whether a Mooring-owned Caddy build is in use: the host
	// scan's hook calls it when that build has a vulnerability with a fix.
	var refreshOwnedCaddy atomic.Pointer[func(context.Context)]
	if cfg.Server.ImageScanOn() || cfg.Server.HostScanOn() {
		iv := cfg.Server.ImageScanInterval.D()
		if iv <= 0 {
			iv = 24 * time.Hour
		}
		appsRoot := cfg.DataDir + "-apps"
		var targetsFn func(context.Context) []imagescan.Target // nil: app scanning off, host only
		if cfg.Server.ImageScanOn() {
			targetsFn = func(context.Context) []imagescan.Target {
				var out []imagescan.Target
				apps, _ := gitStore.List()
				for _, app := range apps {
					def, err := defStore.Current(app.Project)
					if err != nil || def == nil {
						continue
					}
					hasBuild := false
					for _, svc := range def.Spec.Compose.Services {
						if svc.Build != nil {
							hasBuild = true
							continue
						}
						if svc.Image != "" {
							out = append(out, imagescan.Target{Project: app.Project, Kind: imagescan.KindImage, Ref: svc.Image, Label: svc.Image})
						}
					}
					if hasBuild {
						out = append(out, imagescan.Target{Project: app.Project, Kind: imagescan.KindFS, Ref: filepath.Join(appsRoot, app.Project), Label: app.Project + " dependencies"})
					}
				}
				return out
			}
		}
		scanRunner := imagescan.NewRunner(imagescan.New("docker", imagescan.TrivyImage, 5*time.Minute), scanStore, alertStore, targetsFn, iv, log)
		if cfg.Server.HostScanOn() {
			// Same rule as the edge: running as root, the Mooring-owned build is never used, so it isn't
			// scanned as the edge's Caddy either.
			ownedCaddy := edge.OwnedCaddyPath(cfg.DataDir)
			if os.Geteuid() == 0 || cfg.Edge.Mode != config.EdgeManaged {
				ownedCaddy = "" // not run (root) or no Mooring edge at all (external): not the edge's Caddy
			}
			scanRunner.WithHost(func(context.Context) imagescan.HostPlan { return imagescan.DefaultHostPlan(ownedCaddy) },
				hostScanStore, func(c context.Context) {
					if f := refreshOwnedCaddy.Load(); f != nil {
						(*f)(c)
					}
				})
		}
		wg.Add(1)
		go func() { defer wg.Done(); scanRunner.Run(ctx) }()
		log.Info("vulnerability scanning enabled", "interval", iv, "apps", cfg.Server.ImageScanOn(), "host", cfg.Server.HostScanOn())
	}

	// Image-update detection (ON by default) for PULL-IMAGE services: compare each service's
	// locally-pulled digest with the registry's current digest for its tag and surface "update
	// available" on the Server tab (+ one alert). It runs on the write-plane `docker` CLI with
	// metadata-only commands (the registry digest is unreachable over the read-plane socket-proxy on
	// purpose) and rides the one-docker-child slot via TryAcquire, so it never delays a deploy.
	imageUpdateStore := imageupdate.NewStore(db)
	if cfg.Server.ImageUpdateCheckOn() {
		iv := cfg.Server.ImageUpdateInterval.D()
		if iv <= 0 {
			iv = 24 * time.Hour
		}
		updTargetsFn := func(context.Context) []imageupdate.Target {
			var out []imageupdate.Target
			apps, _ := gitStore.List()
			for _, app := range apps {
				def, err := defStore.Current(app.Project)
				if err != nil || def == nil {
					continue
				}
				for name, svc := range def.Spec.Compose.Services {
					if svc.Build == nil && svc.Image != "" {
						out = append(out, imageupdate.Target{Project: app.Project, Service: name, Ref: svc.Image})
					}
				}
			}
			return out
		}
		updRunner := imageupdate.NewRunner(runner, imageUpdateStore, alertStore, updTargetsFn, iv, log)
		wg.Add(1)
		go func() { defer wg.Done(); updRunner.Run(ctx) }()
		log.Info("image-update detection enabled", "interval", iv)
	}

	// Disk-pressure auto-reclaim (ON by default). When disk usage crosses the threshold,
	// reclaim DANGLING docker images + build cache — the superseded builds that pile up as apps
	// redeploy — and alert. Only garbage is removed (never a tagged/in-use image, a rollback
	// which rebuilds, or app data). Rides the one-docker-child slot via TryAcquire, so it never
	// delays a deploy/self-heal.
	if cfg.Server.DiskGCOn() {
		gcSampler := hostmon.New(cfg.DataDir)
		gc := diskgc.New(
			func() (uint64, uint64, bool) {
				hs, herr := gcSampler.Sample()
				if herr != nil {
					return 0, 0, false
				}
				return hs.DiskUsed, hs.DiskTotal, true
			},
			runner, upkeepSem, cfg.Server.DiskGCThresholdPct(), 15*time.Minute, cfg.Server.BuildCacheKeepSize(),
			cfg.Server.BuildCacheGCOn(),
			func(level, title, detail string) {
				_ = alertStore.EnqueueInfra(context.Background(), alert.Outbox{
					Target: "disk", Kind: "disk_pressure", Level: level, Transition: "firing",
					Summary: title + ": " + detail, DedupeKey: "diskgc",
				})
			},
			log,
		)
		live.onLive(func(c *config.Config) { gc.SetBuildCache(c.Server.BuildCacheGCOn(), c.Server.BuildCacheKeepSize()) })
		wg.Add(1)
		go func() { defer wg.Done(); gc.Run(ctx) }()
		log.Info("disk-pressure auto-reclaim enabled", "threshold_pct", cfg.Server.DiskGCThresholdPct())
	}

	if settings.alertEngineOn(log) {
		// The "open in dashboard" link in notifications is derived from admin.hostname
		// (we already know where the dashboard lives) — no separate admin_url.
		adminURL := ""
		if h := cfg.AdminHostnameResolved(); h != "" {
			adminURL = "https://" + h
		}
		eng := alertengine.New(alertStore, mon.Snapshot, alertengine.Config{
			EvalInterval:      cfg.Alerting.EvalInterval.D(),
			NotifyMinInterval: cfg.Alerting.NotifyMinInterval.D(),
			QuietStartHour:    cfg.Alerting.QuietStartHour,
			QuietEndHour:      cfg.Alerting.QuietEndHour,
			DeadMansURL:       cfg.Alerting.DeadMansURL,
			DeadMansInterval:  cfg.Alerting.DeadMansInterval.D(),
			AdminURL:          adminURL,
		}, log)
		wg.Add(3)
		go func() { defer wg.Done(); eng.RunEvaluator(ctx) }()
		go func() { defer wg.Done(); eng.RunNotifier(ctx) }()
		go func() { defer wg.Done(); eng.RunHeartbeat(ctx) }()
		log.Info("alert engine started", "eval_interval", cfg.Alerting.EvalInterval.D())
	}

	// Managed edge (M11, plan §6): Mooring owns a child Caddy. The route set is
	// declarative; the whole Caddy config is rendered from typed structs + pushed
	// via the admin API. Fail-closed: in external mode, or on a host that can't own
	// the edge (non-Linux / no caddy), the edge isn't started — routes still save
	// and apply once the edge is up. The supervisor is joined before db.Close.
	edgeRoutes := edge.NewRouteStore(db)
	// A stored path_guard_allow that doesn't validate is read as none, with a WARN.
	edgeRoutes.SetLogger(log)
	secLogs.followEdgeHosts(edgeRoutes.List) // the traffic baseline learns the hosts the edge serves
	// Once per host: the paths apps served in the last 14 days that the path guard now answers 404 for.
	// The hosts the edge claims besides the routes' are the ones its renderer claims.
	serveGuardScanFor(cfg, secLogs, db, guardScanEdge{
		routes: edgeRoutes.List,
		certHosts: func() []string {
			var hs []string
			for _, h := range cfgStore.AllCertHosts() {
				hs = append(hs, h.Hostname)
			}
			return hs
		},
		dashboard: cfg.AdminHostnameResolved(),
	}, infraAlertsOf(alertStore), log)
	selfHealStore := selfheal.NewStore(db)
	scalingStore := scale.NewStore(db)
	scalingStore.SetLogger(log)
	apiTokenStore := apitoken.NewStore(db)
	cronStore := cronstore.New(db)
	// Encrypted Mooring-state backups (master key reused as the AES-256 key; restore
	// needs the same key, which the operator already backs up out-of-band).
	var backupStore *backupstore.Store
	var backupS3Status func() web.BackupS3Status // the Backups page's S3 line (nil: backups.s3 not set)
	backupKey, kerr := config.DecodeKey(cfg.EncryptionKey)
	if kerr == nil {
		backupStore = backupstore.New(db, filepath.Join(cfg.DataDir, "backups"), backupKey)
	}
	// The backups.s3 bucket: one client for the app-data backups and the daily state backup, and a
	// check of it shortly after start (in the background: S3 being down never delays the start). Its
	// state is the Backups page's status line. A block that is set but can't be used gets no check:
	// its alert and the page then say why (setupBackupS3).
	backupS3Set := setupBackupS3(cfg.Backups.S3, backupStore.Available(), infraAlertsOf(alertStore), log)
	backupS3Status = backupS3Set.status
	if key := backupKey; kerr == nil {
		backupS3, backupS3Err := backupS3Set.client, backupS3Set.err
		// The runners' alerts: one per outage, under the alert's own key (which volume, which kind of
		// failure), never the error's text, so a repeat is the same alert and its "resolved" finds it.
		// A failed S3 request is not theirs: its outcome goes to the bucket's follower, which raises
		// the one alert of the bucket (backup:s3).
		backupAlerts := newOutageSink(infraAlertsOf(alertStore), log)
		endStaleBackupAlerts(backupAlerts, backupS3 != nil, cfg.BackupsOn() && backupStore.Available())
		backupHooks := backupsched.S3Hooks{}
		if h := backupS3Set.health; h != nil {
			h.start(ctx, &wg)
			backupHooks = backupS3Hooks(h, backupAlerts)
		}

		// Scheduled, encrypted app-data backups (opt-in). Snapshots every app's data volumes
		// on a fixed interval, keeps N per target, and — when an S3 destination is configured —
		// uploads each snapshot off-box. Rides the one-docker-child semaphore via TryAcquire
		// (never queues a docker child, so it can't delay a deploy/self-heal).
		if cfg.BackupsOn() && backupStore.Available() {
			var uploader backupsched.Uploader
			s3prefix := ""
			if sc := cfg.Backups.S3; sc != nil {
				if backupS3 == nil {
					log.Warn("backups: S3 destination misconfigured; backing up locally only", "err", backupS3Err)
				} else {
					uploader = backupS3
					s3prefix = sc.Prefix
				}
			}
			appsFn := func() []string {
				apps, err := gitStore.List()
				if err != nil {
					// Intentional: nil, not an empty list. The runner ends the alerts of volumes it no
					// longer finds, and must not take a failed read for "no apps".
					return nil
				}
				out := make([]string, 0, len(apps))
				for _, a := range apps {
					out = append(out, a.Project)
				}
				return out
			}
			alertCb := backupAlertFn(backupAlerts)
			bsCfg := backupsched.Config{
				Interval: cfg.BackupSchedule(), Retention: cfg.BackupRetention(), KeepAll: settings.keepAllBackups(log),
				HelperImage: cfg.BackupHelperImage(), Key: key,
				EnvFileDir: filepath.Join(cfg.DataDir, "backups", ".creds"), S3Prefix: s3prefix,
			}
			backupRunner := backupsched.New(runner, upkeepSem, backupStore, appsFn, uploader, bsCfg, alertCb, log)
			backupRunner.SetS3Hooks(backupHooks)
			backupRunner.SetCycleHook(func(live map[string]bool) { endGoneVolumeAlerts(backupAlerts, live) })
			wg.Add(1)
			go func() { defer wg.Done(); backupRunner.Run(ctx) }()
			log.Info("scheduled app-data backups enabled", "interval", cfg.BackupSchedule(), "retention", cfg.BackupRetention(), "off_box", uploader != nil)
		}

		// The daily Mooring-state backup (the archive `mooring restore` takes), whenever backups.s3 is
		// set, app-data backups on or off: uploaded once a day, 10 kept on the server and in S3. Only
		// the encrypted archive is uploaded; the encryption key stays on this server.
		if sc := cfg.Backups.S3; sc != nil && backupStore.Available() && len(sc.Problems("backups.s3")) == 0 {
			if backupS3 == nil {
				log.Warn("backups.s3 misconfigured; the daily Mooring-state backup is off", "err", backupS3Err)
			} else {
				stateRunner := backupsched.NewState(backupStore, backupS3, sc.Prefix, backupAlertFn(backupAlerts), log)
				stateRunner.SetS3Hooks(backupHooks)
				wg.Add(1)
				go func() { defer wg.Done(); stateRunner.Run(ctx) }()
				log.Info("daily Mooring-state backup to S3 enabled", "bucket", sc.Bucket, "keep", backupsched.StateKeep)
			}
		}
	}
	var edgeRecon *edge.Reconciler
	var dnsPlugins *edge.DNSPlugins     // per-provider Caddy DNS plugin state (nil without dns01 or an owned edge)
	var edgeAgg *edgemetrics.Aggregator // edge-measured latency/req-rate for source:edge autoscaling (nil unless the edge is owned)
	var edgeHist *edgemetrics.History   // the per-minute request history the edge feeds (nil unless the edge is owned)
	var edgeAccessLogOn func() bool     // the reconciler's access-log rule (nil unless the edge is owned)
	var refreshEdgeIdx func()           // rebuilds the access-log attribution (nil unless the edge is owned)
	// Supervised children (the edge's Caddy, the L4 nginx) that are restarted when a package upgrade
	// replaces the files they run; the watcher starts after the L4 block.
	var staleChildren []hostproc.Child
	edgeReason := ""
	if cfg.Edge.Mode == config.EdgeManaged {
		base := edgeBaseConfig(cfg)
		// Per-namespace DNS-01 wildcards. A namespace's wildcard is rendered ONLY while its provider's
		// Caddy module is in the RUNNING binary: a wildcard whose module is missing makes Caddy reject
		// the whole /load, which would deny routes to every OTHER namespace (and to pure HTTP-01 apps)
		// too. A missing plugin is installed in the background as the Mooring-owned Caddy build
		// (<data_dir>/bin/caddy — a packaged caddy is read-only under the unit's ProtectSystem=strict):
		// the edge starts now on the binary it has, and restarts on the new one once the install lands,
		// with failures retried on a backoff (edge.DNSPluginInstaller). Until then that namespace's
		// subdomains fall back to per-name HTTP-01 and a catch-all on it has no certificate.
		wildcards := edgeWildcards(cfg)
		var dnsInstaller *edge.DNSPluginInstaller
		var providers []string
		seenProvider := map[string]bool{}
		for _, w := range wildcards {
			if p := strings.ToLower(strings.TrimSpace(w.DNS01Provider)); p != "" && !seenProvider[p] {
				seenProvider[p] = true
				providers = append(providers, p)
			}
		}
		// Intentional: when Mooring itself runs as root (unsupported — the shipped unit runs it as
		// `mooring`), the Mooring-owned Caddy build is OFF everywhere (resolve, check, install): it lives
		// in data_dir, which a non-root account may control, so launching it as root would hand root to
		// that account. The edge runs only the system caddy, and a plugin it lacks is reported as
		// unavailable (deploy gate, catch-all alert, Edge page) instead of being installed.
		asRoot := os.Geteuid() == 0
		ownedDir := ownedCaddyDir(cfg) // "" as root: the owned build is never resolved, checked or installed
		if caddyPin == nil {
			// No guard (as root, or encryption_key can't be decoded): no owned build either, as when root.
			ownedDir = ""
		}
		// Builds installed before the host scan existed are 0700; the scanner (root with no capabilities)
		// can only read a world-readable file. data_dir/bin stay 0700, so no other account reaches it.
		if err := edge.EnsureOwnedCaddyReadable(ownedDir); err != nil {
			log.Warn("edge: could not make the Mooring-owned Caddy build readable by the host scan", "err", err)
		}
		var missing []string
		if len(providers) > 0 {
			dnsPlugins = edge.NewDNSPlugins(providers)
			// The installer always exists when a namespace uses dns01: even when it can't install (as root),
			// its Sync sets the plugin state from each launched binary.
			dnsInstaller = ownedCaddyInstaller(ownedDir, caddyPin, cfg.Edge.CaddySHA256, dnsPlugins, log)
			dnsInstaller.Providers = providers
			missing = dnsInstaller.Check(ctx)
			if len(missing) > 0 && asRoot {
				for _, p := range missing {
					dnsPlugins.MarkUnavailable(p, "Mooring is running as root, so it installs no Caddy DNS plugin — run it as the mooring user (the shipped systemd unit), or use a caddy that has this provider's module")
				}
				log.Warn("edge: Caddy DNS plugin missing and Mooring runs as root — not installing; those wildcards stay off",
					"providers", strings.Join(missing, ","))
				missing = nil
			}
		}
		activeWildcards := func() []edge.WildcardCert {
			var out []edge.WildcardCert
			for _, w := range wildcards {
				if dnsPlugins.Active(w.DNS01Provider, w.Domain) {
					out = append(out, w)
				}
			}
			return out
		}
		base.Wildcards = activeWildcards()
		// The Mooring-owned build when it is a recorded build, else the previous recorded build, else the
		// system caddy (edge.BinPin.Resolve; a nil pin: the system caddy).
		caddyBin := caddyPin.Resolve
		ok, why := edge.Available(caddyBin())
		if !ok {
			// No edge here: nothing will install or serve these plugins. Say so instead of "installing".
			for _, p := range missing {
				dnsPlugins.MarkUnavailable(p, "the managed edge isn't running on this host: "+why)
			}
		} else if len(missing) > 0 {
			log.Warn("edge: Caddy DNS plugin missing — installing a Mooring-owned Caddy build in the background; its wildcards stay off until it lands",
				"providers", strings.Join(missing, ","), "path", edge.OwnedCaddyPath(cfg.DataDir))
		}
		if ok {
			// Automated response refuses QUIC 0-RTT at the edge, so an address can't be spoofed in early
			// data to get someone else blocked. Asked for here, so the boot floor serves no HTTP/3 (Caddy
			// applies the setting only when it opens the QUIC listener); rendered only while the running
			// Caddy takes it (≥ 2.11: an older one refuses the whole config), which capsGate reads at boot
			// and at every launch, deciding the caddyOK automatic blocks need with it (trusted proxies
			// refuse 0-RTT too; the edge needs Caddy ≥ 2.11 for them anyway).
			base.Refuse0RTT = cfg.SecurityResponseMode() != siem.ResponseModeOff
			admin := edge.NewAdmin(base.AdminListen)
			edgeRecon = edge.NewReconciler(edgeRoutes, admin, base, log)
			// The path guard's access-log marker is rendered only while the running Caddy takes log_append.
			capsGate := serveCaddyCaps(ctx, cfg, caddyBin(), late, log)
			edgeRecon.SetCaddyCaps(capsGate.caps)
			if blocker != nil {
				edgeRecon.SetBlocklist(blocker.Snapshot)
				edgeRecon.SetBlockDrop(func(p netip.Prefix, why string) {
					log.Warn("edge: a blocked address isn't rendered (it is protected)", "prefix", p.String(), "why", why)
				})
			}
			// cert_bindings: the edge issues a cert-only ACME subject per hostname, from
			// the binding's chosen CA (default issuer when unset).
			edgeRecon.SetCertHosts(func() []edge.CertHost {
				hosts := cfgStore.AllCertHosts()
				out := make([]edge.CertHost, len(hosts))
				for i, h := range hosts {
					out[i] = edge.CertHost{Hostname: h.Hostname, CA: h.CA, AppID: h.Project}
				}
				return out
			})
			// Re-read each cycle: a wildcard joins the render once its plugin is in the running binary.
			edgeRecon.SetWildcards(activeWildcards)
			// A wildcard Caddy refuses (e.g. a provider whose module takes credentials other than
			// `api_token`, or a malformed token) is dropped for its namespace only, so it isn't offered
			// again; every other route and namespace keeps working. err has the tokens redacted.
			edgeRecon.SetWildcardReject(func(w edge.WildcardCert, err error) {
				dnsPlugins.RejectNamespace(w.Domain, err.Error())
			})
			// BinFn re-resolves at every launch, so the Mooring-owned build takes over on the restart
			// that follows a plugin install.
			sup := &edge.Supervisor{CaddyBin: "caddy", BinFn: caddyBin, AdminListen: base.AdminListen, Log: log}
			// Boot floor WITHOUT the DNS-01 wildcard policy: if the operator's caddy lacks the
			// DNS provider module, it must fail the first (transactional) reconcile — not the
			// boot — so a missing module never bricks the whole edge (:80/:443 + all HTTP-01
			// apps + the admin vhost). The wildcard is then introduced by the first Reconcile.
			// Likewise without the trusted-proxy fields (Caddy ≥ 2.11), and then without HTTP/3 so
			// the first reconcile opens QUIC with 0-RTT refused (see edge.BootFloor). Rendered here, before
			// the install loop starts, because checkBuild reads it.
			// bootCfg is serve's own copy of what the child boots on, for checkBuild (the Supervisor's
			// field is its own to guard once the list can change).
			var bootCfg atomic.Pointer[[]byte]
			if initCfg, rerr := edge.Render(edge.BootFloor(base), nil, nil); rerr == nil {
				sup.InitialCfg = initCfg
				bootCfg.Store(&initCfg)
			}
			// A reloaded ip_allowlist Caddy accepted (at the reload, or later when the reload's own
			// reconcile failed and the list stayed pending) is logged, and becomes part of the boot
			// config: a relaunched Caddy must start on the list in force, not on the one of serve's start.
			edgeRecon.SetAdminAllowlistAccepted(adminAllowlistAccepted(base, func(cfg []byte) {
				sup.SetInitialCfg(cfg)
				bootCfg.Store(&cfg)
			}, log))
			// Caddy logs the error of a refused /load, which can carry a dns01 token (a provider module
			// echoes one it finds malformed): keep the tokens out of the journal, every named credential's
			// too. The writer also rewrites webhook paths (the URL token) in the requests Caddy's lines quote.
			tokens := edgeRedactTokens(cfg, wildcards)
			sup.Stderr = caddyStderr(os.Stderr, tokens)
			// A Caddy that would replace the running one — a downloaded build (install loop, refresh) or a
			// package-replaced binary (stale watcher) — must pass caddyBuildCheck. tokens: redacted from the
			// error, which reaches an alert.
			validate := func(c context.Context, bin string, render []byte) error {
				return edge.ValidateConfig(c, bin, render, tokens)
			}
			checkBuild := func(c context.Context, bin string) error {
				refused, why, render := edgeRecon.LoadRefused()
				var initial []byte
				if p := bootCfg.Load(); p != nil {
					initial = *p
				}
				return caddyBuildCheck(c, bin, procExe(sup.PID()), edgeRenders{Initial: initial,
					LastApplied: edgeRecon.LastApplied(), Refused: refused, RefusedWhy: why, RefusedCfg: render}, validate)
			}
			// A build checkBuild holds back because of the config Caddy refuses (edge.ErrHeldByConfig) isn't
			// downloaded again while Caddy refuses that same render.
			refusedRender := func() []byte {
				_, _, render := edgeRecon.LoadRefused()
				return render
			}
			// A (re)launched Caddy boots on the route-less base config: push the full config again at once
			// (an unchanged render would otherwise be skipped as already applied → 404 everywhere). On a
			// binary whose version isn't read yet, the routes go first and again once it is read
			// (edgeLaunchPush). On the same binary as before, that push already carries the wildcards. On
			// a new one they wait until Sync has read which DNS plugins IT has — reading them runs the
			// binary, which mustn't hold the routes back on a busy host — and a further push adds them.
			sup.OnLaunch = func() {
				var gen uint64
				if dnsInstaller != nil {
					gen = dnsInstaller.Launched()
				}
				edgeLaunchPush(ctx, capsGate, caddyRunning(sup.PID(), caddyBin()), edgeRecon.ReloadAfterRestart)
				if dnsInstaller == nil {
					return
				}
				if read, enabled := dnsInstaller.Sync(ctx, gen); read {
					for _, w := range activeWildcards() {
						log.Info("edge: issuing a *."+w.Domain+" wildcard cert via ACME DNS-01", "provider", w.DNS01Provider)
					}
					if enabled {
						edgeRecon.ReloadAfterRestart(ctx)
					}
				}
			}
			if dnsInstaller != nil {
				// Set even when nothing is missing now: Sync restarts the install loop if a module later
				// disappears from the binary (e.g. a package upgrade replaced the system caddy).
				dnsInstaller.OnSwap = sup.Restart
				dnsInstaller.CheckBuild = checkBuild
				dnsInstaller.RefusedRender = refusedRender
				// An install loop waiting for Caddy to accept the edge config tries again as soon as it does.
				edgeRecon.SetRefusalCleared(dnsInstaller.ConfigAccepted)
				if len(missing) > 0 {
					dnsInstaller.Start(ctx)
				}
				wg.Add(1)
				go func() { defer wg.Done(); <-ctx.Done(); dnsInstaller.Wait() }()
			}
			// The host scan found a vulnerability with a fix in the Mooring-owned Caddy build (apt never
			// updates it): download a current build. Refresh limits itself to one download a day and swaps
			// (→ sup.Restart) only a build that differs from the installed one. The owned build can exist
			// without dns01 (setup installs one for the version minimum), hence the plugin-less installer.
			refresher := dnsInstaller
			if refresher == nil && ownedDir != "" {
				if fi, serr := os.Lstat(edge.OwnedCaddyPath(ownedDir)); serr == nil && fi.Mode().IsRegular() {
					refresher = ownedCaddyInstaller(ownedDir, caddyPin, cfg.Edge.CaddySHA256, edge.NewDNSPlugins(nil), log)
					refresher.OnSwap, refresher.CheckBuild, refresher.RefusedRender = sup.Restart, checkBuild, refusedRender
				}
			}
			if refresher != nil {
				owned := edge.OwnedCaddyPath(ownedDir)
				refresh := func(context.Context) {
					wg.Add(1) // the scan runner calling this is itself counted in wg, so this never races Wait
					go func() {
						defer wg.Done()
						swapped, rerr := refresher.Refresh(ctx)
						day := strconv.FormatInt(time.Now().Unix()/86400, 10)
						var o alert.Outbox
						switch {
						case rerr == nil && !swapped, errors.Is(rerr, edge.ErrRefreshTooSoon), ctx.Err() != nil:
							return
						case rerr != nil:
							log.Warn("edge: refreshing the Mooring-owned Caddy build failed", "path", owned, "err", rerr.Error())
							o = alert.Outbox{Kind: "caddy_build_refresh_failed", DedupeKey: "caddyrefresh:fail:" + day,
								Summary: caddyRefreshFailedSummary(owned, rerr)}
						default:
							log.Info("edge: installed a current Mooring-owned Caddy build after the host scan found a fixed vulnerability", "path", owned)
							o = alert.Outbox{Kind: "caddy_build_refreshed", DedupeKey: "caddyrefresh:ok:" + day,
								Summary: "The Mooring-owned Caddy build (" + owned + ") had a vulnerability with a fix available. Mooring installed a current build, kept the previous one as caddy.bak and restarted the edge."}
						}
						o.Target, o.Level, o.Transition = "caddy", alert.LevelWarning, "firing"
						if aerr := alertStore.EnqueueInfra(ctx, o); aerr != nil {
							log.Warn("edge: could not enqueue the Caddy refresh alert", "err", aerr)
						}
					}()
				}
				refreshOwnedCaddy.Store(&refresh)
			}
			staleChildren = append(staleChildren, hostproc.Child{
				Name: "Caddy", Target: "caddy", PID: sup.PID, Restart: sup.Restart,
				// The binary the relaunch picks must run and accept the rendered config: a half-unpacked
				// package, or an apt upgrade to a Caddy major the config isn't written for, must not take the
				// edge down — the old process keeps serving and edge_child_stale says why. Nor is the edge
				// restarted while the file at the owned build's path is one Mooring refuses to run.
				Validate: func(c context.Context) error {
					return pinnedRelaunchCheck(c, caddyPin, procExe(sup.PID()), cfg, checkBuild)
				},
			})

			// Edge-measured signals and request history. The edge emits a per-request access log to STDOUT
			// while edgeAccessLogOn holds (below), the supervisor captures it in-process, and each request
			// attributed to a service feeds a rolling per-service window (p95 latency / req-rate for
			// source:edge scaling) and the per-minute request history the service page charts. Access logs
			// never touch journald; Caddy's own logs + errors stay on STDERR. A request with a bogus Host
			// header can't be attributed to any service (the index only knows real routes), so it's dropped.
			meas := newEdgeMeasurement()
			edgeAgg, edgeHist = meas.agg, meas.hist
			// Catch-all consent, re-checked against the live config (a dashboard save or a SIGHUP): if the
			// operator revokes `catch_all` or drops dns01 on a namespace, its stored catch-all is dropped at
			// the next reconcile instead of serving until the app redeploys, and its names are no longer
			// attributed to it. Until the dashboard exists the live config is the one serve started with.
			catchAllOK := catchAllConsent(cfg, func() *config.Config {
				if s := guardSrv.Load(); s != nil {
					return s.Live()
				}
				return cfg
			})
			edgeRecon.SetCatchAllConsent(catchAllOK)
			// The attribution follows what the render reads: the routes, the cert bindings, the dashboard
			// host and catch-all consent. It is rebuilt at every reconcile (edgeIdxOnReconcile, wired with
			// the pool discoverer below), so it changes when the edge's config does. idxMu: the last rebuild
			// to start reads the newest state.
			var idxMu sync.Mutex
			refreshEdgeIdx = func() {
				idxMu.Lock()
				defer idxMu.Unlock()
				if routes, lerr := edgeRoutes.List(); lerr == nil {
					setEdgeAccessIndex(meas.idx, routes, cfgStore.AllCertHosts(), base, catchAllOK)
				}
			}
			refreshEdgeIdx() // seed before the child starts logging
			// Each access-log line feeds BOTH the measurement collector and the per-route error log
			// (4xx/5xx). The line is json-parsed ONCE here and the parsed record handed to both — this runs
			// on the single access-log drain goroutine, so it stays cheap.
			var errAlerts edgeerr.Alerter
			if cfg.Alerting.Enabled {
				errAlerts = alertStore
			}
			errColl := edgeerr.NewCollector(edgeErrStore, meas.idx, errAlerts)
			var blocked func(netip.Addr) bool
			if blocker != nil {
				blocked = blocker.Blocked
			}
			sup.AccessLine = edgeAccessLine(secLogs.edgeLine, meas.coll, errColl, cfg.Server.RouteErrorLogOn(), blocked)
			// Turn Caddy's access log on/off per reconcile: on when any enabled policy uses a source:edge
			// metric, the route error log is enabled (default) or security logs are collecting. Enabling
			// either of the first two takes effect on the next cycle without a restart. The service page and
			// the request history read the same rule.
			edgeAccessLogOn = func() bool {
				return secLogs.running() || scalingStore.HasEdgeMetric() || cfg.Server.RouteErrorLogOn()
			}
			edgeRecon.SetAccessLog(edgeAccessLogOn)

			wg.Add(1)
			go func() { defer wg.Done(); sup.Run(ctx) }()
			log.Info("managed edge started", "admin", base.AdminListen)
		} else {
			edgeReason = why
			log.Warn("managed edge not owned on this host", "reason", why)
		}
	} else {
		edgeReason = "external edge mode — Mooring does not own the edge"
	}
	if edgeReason != "" {
		late.noEdge(edgeReason) // why automatic blocks are refused
	}
	// The per-minute edge request history (edge_metrics): written once a minute and at shutdown, pruned by
	// monitor.metrics_retention. Outside the edge block: without an owned edge it records nothing but still
	// prunes. Joined before the deferred db.Close.
	edgeHistory := edgemetrics.NewHistoryStore(db, edgeHist, cfg.Monitor.MetricsRetention.D(), edgeAccessLogOn, log)
	wg.Add(1)
	go func() { defer wg.Done(); edgeHistory.Run(ctx) }()

	// Managed L4 (TCP/UDP) load balancer (opt-in via edge.l4_enabled): a supervised
	// child nginx-stream fronting fixed public ports (DNS/DoT/MQTTS) for internal
	// replica pools. Off by default; fail-closed if the host can't own it.
	var l4Routes *l4.RouteStore
	var l4Reconcile func(context.Context) error
	var l4DenyErr func() string
	l4Unavailable := ""
	if cfg.Edge.Mode == config.EdgeManaged && cfg.Edge.L4Enabled {
		if ok, why := l4.Available(); ok {
			l4Routes = l4.NewRouteStore(db)
			l4dir := filepath.Join(cfg.DataDir, "l4")
			sup := &l4.Supervisor{
				ConfigPath: filepath.Join(l4dir, "nginx.conf"),
				Prefix:     l4dir,
				Digest:     cfg.Edge.L4NginxDigest,
				Log:        log,
			}
			// Last-known pools per route, used only while discovery itself is unavailable (a socket-proxy
			// blip must not unbind every listener). Bounded like the edge's: past 5m a route is skipped.
			var l4mu sync.Mutex
			type l4Known struct {
				pool []string
				at   time.Time
			}
			l4LKG := map[string]l4Known{}
			l4Reconcile = func(c context.Context) error {
				rs, lerr := l4Routes.List()
				if lerr != nil {
					return lerr
				}
				// Dial discovered bridge IPs, not the compose service name: the host nginx
				// can't resolve it, and one unresolvable upstream makes `nginx -t` reject the
				// WHOLE config (every listener down). A route with no live replica is left
				// pool-less → the renderer skips it (its listener binds once a replica is up).
				pools, discovered := web.DiscoverL4Pools(c, dockerCli, log, rs, mon.Snapshot())
				now := time.Now()
				l4mu.Lock()
				live := map[string]bool{}
				for i := range rs {
					// Last-known pools are keyed by the owning app + service + port (not just the
					// listener), so a listener re-claimed by another app never inherits this one's pool.
					lkgKey := rs[i].AppID + "|" + rs[i].Service + "|" + strconv.Itoa(rs[i].Port)
					live[lkgKey] = true
					switch p := pools[l4.PoolKey(rs[i])]; {
					case discovered && len(p) > 0:
						rs[i].Pool = p
						l4LKG[lkgKey] = l4Known{pool: p, at: now}
					case discovered:
						delete(l4LKG, lkgKey)
						log.Debug("l4: route has no live replica yet; listener not bound until one is up",
							"listen", rs[i].Listen, "protocol", rs[i].Protocol, "service", rs[i].Service)
					default:
						if k, ok := l4LKG[lkgKey]; ok && now.Sub(k.at) < 5*time.Minute {
							rs[i].Pool = k.pool // discovery unavailable: keep the last-known replicas for now
						}
					}
				}
				for k := range l4LKG {
					if !live[k] {
						delete(l4LKG, k) // the route is gone
					}
				}
				l4mu.Unlock()
				return sup.Reconcile(c, rs)
			}
			if blocker != nil {
				sup.SetDeny(blocker.L4Snapshot) // empty unless security_logs.blocking.l4
				l4DenyErr = sup.DenyErr
			}
			if rerr := l4Reconcile(ctx); rerr != nil { // write the initial config from the store
				log.Warn("l4: initial reconcile failed", "err", rerr)
			}
			wg.Add(1)
			go func() { defer wg.Done(); sup.Run(ctx) }()
			// Periodic re-discovery (mirrors the edge): a container recreate changes a
			// replica's IP with no scale/deploy event; this rebinds the listener within ~15s.
			wg.Add(1)
			go func() { defer wg.Done(); runReconcileLoop(ctx, "l4", l4Reconcile, log) }()
			staleChildren = append(staleChildren, hostproc.Child{
				Name: "L4 nginx", Target: "nginx-l4", PID: sup.PID, Restart: sup.Restart,
				// `nginx -t` on the live config: the upgraded binary loads it with the upgraded stream module.
				Validate: sup.Validate,
			})
			log.Info("managed L4 LB started")
		} else {
			l4Unavailable = why
			log.Warn("managed L4 LB not owned on this host", "reason", why)
		}
	}
	if blocker != nil {
		// The Blocks page says L4 listeners are filtered only when an L4 load balancer takes the list.
		on, why := l4BlockState(cfg, l4Reconcile != nil, l4Unavailable)
		blocker.SetL4(on, why)
		if cfg.SecurityLogs.Blocking.L4 && !on {
			log.Warn("edge block list: security_logs.blocking.l4 is on, but no L4 load balancer takes the list", "why", why)
		}
	}

	// apt / unattended-upgrades restart caddy.service and nginx.service, which Mooring keeps off; its own
	// children would keep running the replaced (possibly vulnerable) code until Mooring restarts.
	if len(staleChildren) > 0 {
		staleWatch := &hostproc.Watcher{Children: staleChildren, Alerts: alertStore, Log: log}
		wg.Add(1)
		go func() { defer wg.Done(); staleWatch.Run(ctx) }()
	}

	// The Restart Mooring button: checks what the start checks, on config.yaml as it is now and this
	// database, then ends serve with exit status settingsstore.ExitRestart, which the unit restarts on.
	restarter := &serveRestart{path: *configPath, db: db, cancel: cancelServe, log: log}
	deployLogStore, deployLogText := serveDeployLogs(cfg, log)
	srv, err := web.New(cfg, web.Deps{
		DB:           db,
		ConfigPath:   *configPath,
		Version:      Version,
		UpdateCheck:  updateChecker,
		ImageScans:   scanStore,
		HostScans:    hostScanStore,
		ImageUpdates: imageUpdateStore,
		ServiceLogs:  serviceLogStore,
		EventLog:     eventStore,
		EdgeErrors:   edgeErrStore,
		Log:          log,
		Monitor:      mon,
		OpsStore:     opsStore,
		Prober:       prober,
		Runner:       runner,
		Docker:       dockerCli,
		EnvStore:     envStore,
		CfgStore:     cfgStore,
		GitStore:     gitStore,
		ProvStore:    provStore,
		SetupStore:   setupStore,
		AlertStore:   alertStore,
		EdgeRoutes:   edgeRoutes,
		EdgeRecon:    edgeRecon,
		EdgeReason:   edgeReason,
		EdgeHistory:  edgeHistory,
		L4Routes:     l4Routes,
		L4Reconcile:  l4Reconcile,
		DefStore:     defStore,
		SelfHeal:     selfHealStore,
		Scaling:      scalingStore,
		DockerSem:    dockerSem,
		CronStore:    cronStore,
		APITokens:    apiTokenStore,
		Backups:      backupStore,
		BackupS3:     backupS3Status,

		// Every git deploy's output, masked: the last 5 per app.
		DeployLogs:    deployLogStore,
		DeployLogText: deployLogText,

		// The catch-all deploy gate, catch-all watch and Edge page read the DNS plugin state.
		EdgeDNSPlugins: dnsPlugins,

		// The service page's request charts say why they are empty when the access log is off.
		EdgeAccessLogOn: edgeAccessLogOn,

		// The owner-only Security logs page, and every audit event copied into security logs.
		SecurityLogs:      secLogs.webSource(),
		Detections:        secLogs.detections(),
		DetectionReporter: secLogs.detectionReporter(),
		Incidents:         secLogs.incidents(),
		Patterns:          secLogs.patterns(),
		Responses:         responseService(responder),
		Blocks:            blockService(blocker),
		Feeds:             secLogs.feedStatus(),
		AuditSink:         secLogs.auditSink(),

		// The dashboard settings: what the service started on, the Restart Mooring button and the live
		// keys' way to the rest of serve.
		Settings: web.SettingsDeps{
			Store:          settings.store,
			Sources:        settings.sources,
			Tampered:       settings.tampered,
			SignedByLeaked: settings.signedByLeaked,
			Restart:        restarter.Restart,
			ApplyLive:      live.ApplyLive,
		},
	})
	if err != nil {
		return err
	}
	// Before the dashboard serves anything (srv.Run below): live changes reach its live config.
	live.web = srv
	// Env files a previous run left (a crash, an OOM kill) hold apps' variables. Nothing can run compose
	// through srv before it is handed out just below, so none of these files is in use.
	srv.SweepEnvFiles()
	// From here on the runner's start guard (installed with the runner) is web.Server.StartGuard.
	guardSrv.Store(srv)
	// Each app's compose file lives under data_dir; the snapshot's compose target comes from the app's name,
	// never from container labels. The first start of this version moves every compose file out of its run
	// dir, before anything below can run compose.
	mon.SetComposeLayout(srv.ComposeLayout)
	srv.MigrateComposeFiles(ctx)
	// The block list and the responder start once the dashboard is up: the never-block set reads its
	// live allowlist, API tokens' CIDRs and sessions, and revokes go through its sessions.
	late.web.Store(srv)
	if blocker != nil {
		blocker.SetApply(blockApply(edgeRecon, l4Reconcile, l4DenyErr))
		wg.Add(1)
		go func() { defer wg.Done(); blocker.Run(ctx) }()
	}
	if responder != nil {
		responder.SetRevoker(srv.AccountRevoker())
		// Intentional: not stopped by ctx but by its deferred Close, after the security logs closed, so
		// the requests of the detection engine's last flush are still handled.
		go responder.Run(context.WithoutCancel(ctx))
	}
	busy := srv.ForegroundBusy
	foregroundBusy.Store(&busy)

	// Each service's log retention comes from its deployed definition's `logs:`. Wired before the
	// flusher below starts, since a flush prunes to the policy it knows.
	if serviceLogStore != nil {
		serviceLogStore.SetPolicySource(srv.ServiceLogPolicySource())
	}

	// Persist the Activity event store on a cadence + at shutdown (the store dedups in bounded memory;
	// the flush is a cheap atomic rewrite of the small deduped set). Joined before the deferred close.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = eventStore.Flush() // final flush so a restart keeps recent activity
				edgeErrStore.Flush()
				if serviceLogStore != nil {
					serviceLogStore.Flush()
				}
				return
			case <-t.C:
				_ = eventStore.Flush()
				edgeErrStore.Flush()
				if serviceLogStore != nil {
					serviceLogStore.Flush()
				}
			}
		}
	}()

	// Retained per-service log capture (on by default). A manager tails every running, non-protected
	// service container's stdout/stderr through the read-only socket-proxy — the SAME stream the live
	// tail uses — teeing it into the bounded servicelog store. It reconciles off the monitor snapshot
	// (attach new containers, drop vanished ones) on a 15s cadence, like the edge-pool discovery
	// refresher. Security logs use the same stream (the sink sees every line, before the store's
	// per-service rate cap); with service logs off the manager runs for them alone (nil store).
	removeStaleLogCursors(cfg.DataDir, serviceLogStore != nil || secLogs.running())
	if serviceLogStore != nil || secLogs.running() {
		logTargets := func() []servicelog.Target {
			snap := mon.Snapshot()
			if snap == nil {
				return nil
			}
			var out []servicelog.Target
			for _, app := range snap.Apps {
				if cfg.IsProtectedProject(app.Project) {
					continue // never retain Mooring's own infra (proxy/edge) output
				}
				for _, svc := range app.Services {
					if svc.Running() && svc.ContainerID != "" {
						out = append(out, servicelog.Target{ContainerID: svc.ContainerID, App: app.Project, Service: svc.Service})
					}
				}
			}
			return out
		}
		logMgr := servicelog.NewManager(serviceLogStore, dockerCli, log)
		// Each container's last captured line survives a restart of Mooring, so output written while
		// Mooring was stopped is captured on the next start (up to 1000 lines per container).
		logMgr.SetCursorFile(logCursorsFile(cfg.DataDir))
		if secLogs.running() {
			logMgr.SetLineSink(secLogs.appLine)
		}
		wg.Add(1)
		go func() { defer wg.Done(); logMgr.Run(ctx, 15*time.Second, logTargets) }()
		if serviceLogStore != nil {
			log.Info("service log capture enabled")
		}
	}

	// Wire container discovery into the edge (plan §8A): each edge reconcile discovers every
	// route's running container endpoints via the read-only socket-proxy and dials only those
	// (a pool of >1 gets least-conn + passive health) — never the service name, which the host
	// can't resolve. No container → the route answers 503; discovery unavailable → last-known
	// addresses for a bounded time. Only when the edge is owned (edgeRecon != nil); leaving
	// scale.Config.Edge nil otherwise (a typed nil would defeat the watcher's nil check and
	// panic on a method call).
	var edgePool scale.EdgeReconciler
	if edgeRecon != nil {
		// Every reconcile also rebuilds the access-log attribution first (edgeIdxOnReconcile).
		edgeRecon.SetPoolDiscoverer(edgeIdxOnReconcile(refreshEdgeIdx, srv.DiscoverEdgePools))
		// POST /api/v1/apps/<app>/deploy on the dashboard hostname is open at the edge to the address
		// ranges of active deploy tokens (the dashboard still checks the token).
		edgeRecon.SetAPIDeployRanges(srv.APIDeployRanges)
		edgeRecon.SetStatusHook(srv.OnEdgeRouteStatus)
		edgePool = edgeRecon
		// Alerts (and flags on the Edge page) while a stored catch-all serves no certificate.
		wg.Add(1)
		go func() { defer wg.Done(); srv.RunCatchAllWatch(ctx) }()
	}
	// Once per database, the cert-binding records older releases left out are written (renewal copies a
	// binding's key only while it has its record), and at each later start those of the apps whose stored
	// mooring.yaml couldn't be read then, once they read (a deploy ends it for its app): before the first
	// renewal and before anything can deploy, and after the edge hooks above, so the reconcile it asks for
	// renders the routes with their containers.
	srv.RegisterCertBindingRecords(ctx)

	// Self-healing supervisor (M13, plan §8.5): a bounded watcher at the poll cadence
	// that acts ONLY through the gated write path (srv.Remediate via RunHeld) behind
	// the four safety gates — it can only reduce pressure or page. Joined before the
	// deferred db.Close(). Infra alerts route through the engine only when alerting is
	// enabled; otherwise a give-up is logged.
	shPolicy := selfheal.DefaultPolicy()
	protected := map[string]bool{}
	for _, p := range cfg.ProtectedProjects {
		protected[p] = true
	}
	// Infra alerts (self-heal circuit-open, scale-refused) are ALWAYS recorded: EnqueueInfra just writes
	// a deduped outbox row, which the dashboard surfaces and the alert engine delivers when alerting is
	// enabled with a channel. Gating this on cfg.Alerting.Enabled (and capturing it at boot) meant a
	// service that gave up self-healing raised NO alert when alerting was off — and enabling alerting via
	// reload didn't help until a full restart. imagescan already wires the store unconditionally; match it.
	shAlerts := alertStore

	// The host-wide start gate (server.start_gate): the scaler, self-heal and scheduled tasks start a
	// container only when no other recent start is still settling and the host has CPU headroom; deploys
	// and lifecycle actions are never held back but record what they start. Fed every monitor snapshot.
	gs := cfg.Server.StartGateSettings()
	startGate := startgate.New(startgate.Config{
		Enabled: gs.Enabled, CPUBusyPct: gs.CPUBusyPct, SettleGrace: gs.SettleGrace, CPUSettlePct: gs.CPUSettlePct,
		MaxSettle: gs.MaxSettle, MaxWait: gs.MaxWait, NumCPU: runtime.NumCPU(),
	})
	live.onLive(func(c *config.Config) {
		ls := c.Server.StartGateSettings()
		startGate.SetLive(ls.Enabled, ls.MaxSettle)
	})
	observeStarts := func(snap *monitor.Snapshot) { startGate.Observe(web.StartObservation(snap, protected)) }
	srv.SetStartGate(startGate)
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(cfg.Monitor.PollInterval.D())
		defer t.Stop()
		for {
			if snap := mon.Snapshot(); snap != nil && snap.DockerOK && !snap.ListFailed {
				observeStarts(snap)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	watcher := selfheal.New(selfheal.Config{
		Store:  selfHealStore,
		Alerts: shAlerts,
		Snap:   mon.Snapshot,
		Sem:    dockerSem,
		Act:    srv,
		Policy: shPolicy,
		// Per-app override from mooring.yaml spec.self_healing (falls back to the
		// built-in default for an app with no tuned policy / on a read error).
		PolicyFor: func(app string) selfheal.Policy {
			if p, ok, err := selfHealStore.PolicyFor(app); err == nil && ok {
				return p
			}
			return shPolicy
		},
		Log:          log,
		Interval:     cfg.Monitor.PollInterval.D(),
		FloorBytes:   256 << 20, // memory-headroom floor for a momentary old+new during a restart
		WritePlaneOK: writeAllowed,
		Paused:       srv.DaemonMismatch, // read/write planes on different Docker daemons → hold all remediation
		Protected:    protected,
		Gate:         startGate,
		Observe:      observeStarts,
		// depends_on / on_unhealthy / healthcheck interval from each app's verified definition.
		Services: srv.SelfHealServices,
	})
	srv.SetCircuitClearer(func(p, svc string) { watcher.ClearCircuit(selfheal.Key{App: p, Service: svc}) })
	wg.Add(1)
	go func() { defer wg.Done(); watcher.Run(ctx) }()

	// Opt-in auto-scaler (M14, plan §8A): one controller goroutine. OFF unless a
	// per-service policy is enabled; the host-capacity guard caps every decision and
	// collapses to effective_max=1 on a near-OOM box. Scaler = the gated web write
	// path (srv via RunHeld); Edge re-renders the edge config after a scale change so
	// the new/removed replica is added to / dropped from the route's live dial pool.
	// Joined before the deferred db.Close.
	var edgeStats func(app, service string) (float64, float64, bool)
	var edgeLive func() bool
	if edgeAgg != nil { // managed edge owned → source:edge metrics can be measured
		edgeStats = func(app, service string) (float64, float64, bool) {
			return edgeAgg.Stats(edgemetrics.Key{App: app, Service: service})
		}
		edgeLive = edgeAgg.Live
	}
	scaler := scale.New(scale.Config{
		Store:            scalingStore,
		Alerts:           shAlerts,
		Snap:             mon.Snapshot,
		Sem:              dockerSem,
		Scaler:           srv,
		RemoveContainers: srv.RemoveReplica,
		Edge:             edgePool,
		Log:              log,
		Interval:         cfg.Monitor.PollInterval.D(),
		WritePlaneOK:     writeAllowed,
		Paused:           srv.DaemonMismatch, // read/write planes on different Docker daemons → hold all scaling
		// #nosec G115 -- NumCPU is at least 1
		HostCPUMilli: uint64(runtime.NumCPU() * 1000),
		// Edge-measured latency/req-rate for source:edge metrics, wired ONLY when the managed edge is
		// owned (edgeAgg != nil). When it isn't, both are nil → the scaler OMITS source:edge signals
		// entirely (inert — never pins scaling), rather than reading them as phantom zero-load.
		EdgeStats: edgeStats,
		EdgeLive:  edgeLive,
		// The skip sets, read once per tick from the self-heal store. A read error skips the whole tick
		// (nothing scaled) rather than reading as "nothing held / given up on / busy".
		// Operator-held services (a manual per-service stop / app stop) are skipped by the scaler
		// so a deliberately-stopped replica is not relaunched (the service_held table the self-heal
		// supervisor consults).
		Held: scale.HeldFrom(selfHealStore),
		// A self-heal circuit-open service has been given up on (a crash loop the breaker stopped);
		// the scaler must not relaunch it and re-arm the loop.
		CircuitOpen: scale.CircuitOpenFrom(selfHealStore),
		// Services self-heal is working on (or waiting on a dependency for, or reporting unhealthy):
		// the scaler adds no copy to them meanwhile.
		SelfHealBusy: scale.SelfHealBusyFrom(selfHealStore),
		Gate:         startGate,
		Observe:      observeStarts,
		StopGrace: func(app, service string) time.Duration {
			if info, ok := srv.SelfHealServices(app); ok {
				return info[service].StopGrace
			}
			return 0
		},
		// A service with a policy but no containers is restored only when the deployed definition still
		// declares it as a long-running (not scheduled) autoscaled service.
		Restorable: func(app, service string) bool {
			info, ok := srv.SelfHealServices(app)
			si, declared := info[service]
			return ok && declared && !si.Scheduled && si.Scaled
		},
		// Apps with an active expected_down lease have an operator lifecycle/deploy action in flight;
		// the scaler defers to the write plane (and this closes the stop→hold-write gap).
		BusyApps: scale.BusyAppsFrom(selfHealStore),
		// Runtime candidacy re-check (C3/C4) from docker inspect, every tick: a
		// service that gains a shared RW volume or now runs a stateful image loses
		// candidacy and is scaled back to the floor (closes a post-enable compose
		// change). C1/C2/C6 stay operator-attested at enable time (full compose-
		// derived candidacy lands with the typed model in M15).
		IsCandidate: func(app, service string) (scale.ServiceSpec, bool) {
			spec := scale.ServiceSpec{EdgeUpstream: true, StatelessContract: true}
			if snap := mon.Snapshot(); snap != nil {
				if a := snap.AppByProject(app); a != nil {
					for _, svc := range a.Services {
						if svc.Service == service {
							spec.RWVolume = svc.HasRWVolume
							spec.Stateful = scale.StatefulImage(svc.Image)
						}
					}
				}
			}
			return spec, true
		},
		Reserves: scale.Reserves{
			MemReserveBytes:    384 << 20, // control plane + edge slice + headroom
			MemFreeFloor:       256 << 20,
			NearOOMFreeBytes:   256 << 20,
			PerReplicaMemFloor: 16 << 20,
			CPUReserveMilli:    500,
		},
	})
	srv.SetReplicaNudger(func(app, service string, delta int) { scaler.Nudge(app, service, delta) })
	srv.SetReplicaStopper(func(app, service, containerID string) { scaler.StopReplica(app, service, containerID) })
	srv.SetRemovalNoter(scaler.NoteRemoval) // self-healing's removals by id hold the scaler's own back until a newer view
	wg.Add(1)
	go func() { defer wg.Done(); scaler.Run(ctx) }()

	// Edge reconcile/refresh loop (managed edge only). Two jobs:
	//   1. Boot: the edge child starts on a base-only floor (routes live in SQLite but
	//      aren't pushed at startup, unlike L4), so without an initial pass the edge 404s
	//      every app hostname after a Mooring restart until the next deploy/route-edit.
	//   2. Steady: re-discover each route's live replica pool on a cadence, so a container
	//      RECREATE that changes a replica's IP (self-heal restart, manual `docker compose
	//      up`) — neither of which fires a scale or deploy event — is still picked up.
	// Reconcile is idempotent (it reloads Caddy only when the rendered config changed), so
	// a stable replica set costs one read-plane container list per tick and no reload.
	if edgeRecon != nil {
		wg.Add(1)
		edgeRefresh := func(c context.Context) error {
			err := edgeRecon.Reconcile(c)
			if err == nil {
				srv.CheckEdgeRouteAlerts(c) // alert on routes left with nothing to dial; resolve recovered ones
			}
			return err
		}
		go func() { defer wg.Done(); runReconcileLoop(ctx, "edge", edgeRefresh, log) }()
	}

	// Connected-repo auto-fetch poller (Netlify-style): a repo connected in the
	// dashboard "just works" with no webhook — Mooring FETCHES every connected repo on
	// a cadence (read-plane only; it never deploys, it surfaces an "update available"
	// the operator deploys with a click). Joined before db.Close.
	wg.Add(1)
	go func() { defer wg.Done(); srv.RunGitPoller(ctx, cfg.Git.PollIntervalD()) }()

	// Webhook queue: a verified webhook that arrived while another git operation held the gate runs
	// here as soon as the gate frees (one entry per app / preview PR).
	wg.Add(1)
	go func() { defer wg.Done(); srv.RunPendingDeploys(ctx) }()

	// Scheduled-task (cron) loop: runs each app's scheduled_tasks on their intervals as
	// one-shot `compose run --rm` containers. No-op for apps with no scheduled_tasks.
	wg.Add(1)
	go func() { defer wg.Done(); srv.RunCron(ctx) }()
	// The app /ops alerts (docs/app-ops-interface.md "Alerts"); returns at once when detection is off.
	wg.Add(1)
	go func() { defer wg.Done(); srv.RunOpsAlerts(ctx) }()

	// Preview-environment reaper: a TTL backstop that tears down abandoned per-PR previews.
	wg.Add(1)
	go func() { defer wg.Done(); srv.RunPreviewReaper(ctx) }()

	// Docker daemon identity: the read plane (socket-proxy) and the write plane (docker CLI) must reach
	// the same daemon. Checked every 30s after boot until the first comparison succeeds (the socket-proxy
	// may still be starting), then every 5 minutes; a mismatch raises a CRITICAL alert, refuses deploys
	// and pauses self-heal + scaler writes until fixed.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTimer(30 * time.Second)
		defer t.Stop()
		compared := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if srv.CheckDaemonIdentity(ctx) {
					compared = true
				}
				if compared {
					t.Reset(5 * time.Minute)
				} else {
					t.Reset(30 * time.Second)
				}
			}
		}
	}()

	// Cert-renewal watcher: when the managed edge renews a leaf, re-sync each app's
	// cert_bindings + recreate the affected TLS services so they pick it up WITHOUT a
	// manual redeploy. Write-plane + managed-edge only (the edge is the renewer).
	if writeAllowed && cfg.Edge.Mode == config.EdgeManaged {
		wg.Add(1)
		go func() { defer wg.Done(); srv.RunCertRenewWatcher(ctx, time.Hour) }()
	}

	// SIGHUP hot-reloads the allowlist (the dashboard's and the edge's) + auth (plan §5.1) and the live
	// keys of the effective config (config.yaml + the stored dashboard settings, so a `mooring settings`
	// change applies on `systemctl reload`), never keys/bind. The channel is watched since serve began
	// (above).
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				reloadConfig(ctx, configReload{
					path: *configPath, reload: srv.ReloadWith, rejected: srv.ReloadRejected, live: live, log: log,
					load: func(c context.Context, path string) (*config.Config, settingsState, error) {
						newCfg, _, st, _, lerr := loadEffectiveWith(c, path, settings.store)
						if newCfg != nil {
							protectServeProjects(newCfg) // as at start
						}
						return newCfg, st, lerr
					},
					tampered: func(v *settingsstore.Version) { raiseSettingsTampered(infraAlertsOf(alertStore), v, log) },
					leaked: func(v *settingsstore.Version, unfinished bool) {
						raiseSettingsLeakedFor(infraAlertsOf(alertStore), v, unfinished, log)
					},
					verified: live.verified,
					apply: func(newCfg *config.Config) {
						// Tier-1 retention policy (plan §16.1 SIGHUP-reloadable), set with the live config.
						log.Info("retention policy reloaded")
						// The edge gates the dashboard's hostname with the same list: without this a
						// reloaded ip_allowlist admitted an address at the dashboard and not at the edge.
						if edgeRecon != nil {
							pushAdminAllowlist(ctx, edgeRecon, newCfg.AllowlistStrings(), log)
						}
						for _, w := range newCfg.LoadWarnings {
							log.Warn("config (on reload; alerting and security_logs settings apply at the next restart): " + w)
						}
					},
				})
			}
		}
	}()

	log.Info("mooring serving",
		"bind", cfg.BindAddr, "edge_mode", string(cfg.Edge.Mode), "db", db.Path)
	// Authoritative, visible signal of the login posture — so "I enabled 2FA but it
	// isn't enforced" can't go unnoticed (set auth.totp_secret + reload to enable).
	if cfg.Auth.TOTPSecret != "" {
		log.Info("login: two-factor auth (TOTP) is ENABLED")
	} else {
		log.Warn("login: two-factor auth (TOTP) is DISABLED — password only; set auth.totp_secret to enable")
	}
	runErr := srv.Run(ctx)
	// Cancel ctx (idempotent if a signal already did) so the poller exits, then
	// join it before the deferred db.Close() runs (review #8).
	stop()
	cancelServe()
	wg.Wait()
	return serveExit(log, runErr, restarter.requested.Load())
}

// protectServeProjects protects the compose projects Mooring runs itself: the managed socket-proxy
// (protectManagedProxy) and the managed-ntfy project name, reserved so it can never become an operator
// app or a lifecycle/self-heal target (the container is only run when the operator configures a
// Mooring-hosted ntfy alert channel).
func protectServeProjects(cfg *config.Config) {
	protectManagedProxy(cfg)
	protectProject(cfg, ntfy.Project)
}

// protectManagedProxy seeds the managed socket-proxy's compose project into the
// protected set so it can never be a lifecycle/self-heal/scale target. It is a no-op
// when the operator runs their own proxy (external_proxy) or when the project is
// already listed (idempotent). The proxy is the read-plane security boundary;
// protection must not depend on the operator remembering to list it.
func protectManagedProxy(cfg *config.Config) {
	if cfg.Docker.ExternalProxy {
		return
	}
	protectProject(cfg, socketproxy.Project)
}

// edgeBaseConfig is the managed edge's base config from config.yaml (`mooring setup` checks a Caddy
// build against it too): the admin listener and vhost, ACME, the CAs, the trusted proxies and the lb:
// cookie secret. The DNS-01 wildcards (edgeWildcards) are not in it: serve renders a namespace's only
// while its plugin is in the running Caddy.
func edgeBaseConfig(cfg *config.Config) edge.BaseConfig {
	base := edge.BaseConfig{
		AdminListen:    edgeAdminListen(cfg),
		ACMEEmail:      cfg.Edge.ACMEEmail,
		ACMECA:         cfg.Edge.ACMECA,
		CAs:            edgeCAs(cfg),
		AdminHostname:  cfg.AdminHostnameResolved(), // "" unless admin is exposed; admin.subdomain expanded
		AdminAllowlist: cfg.AllowlistStrings(),      // canonical prefixes: the edge's remote_ip gate for the admin vhost
		AdminUpstream:  cfg.AdminEdgeListen(),       // the dedicated edge listener (not the SSH-tunnel bind)
		TrustedProxies: cfg.Edge.TrustedProxies,     // CDN/LB in front of the edge; app routes only, never the admin gate
		ClientIPHeader: cfg.Edge.ClientIPHeader,
	}
	// Keys the cookie of routes with lb: cookie. Never logged (it is part of the /load payload only).
	if dk, derr := config.DecodeKey(cfg.EncryptionKey); derr == nil {
		base.LBCookieSecret = edge.DeriveLBCookieSecret(dk)
	}
	return base
}

// adminAllowlistEdge is the part of the edge reconciler a reload pushes the allowlist through.
type adminAllowlistEdge interface {
	SetAdminAllowlist(list []string)
	Reconcile(ctx context.Context) error
	// AdminAllowlistState is the list the edge serves for the dashboard hostname, and whether a
	// list that was set is still waiting for a reconcile Caddy accepts.
	AdminAllowlistState() (inForce []string, pending bool)
}

// edgeAllowlistPushTimeout bounds the reconcile a reload triggers.
const edgeAllowlistPushTimeout = 30 * time.Second

// edgeAllowlistRefusedLine is the edge's own log line for a list it gave up (internal/edge,
// settleAdminAllowlist); the reload's warning points at it.
const edgeAllowlistRefusedLine = "edge: the new ip_allowlist was refused"

// pushAdminAllowlist gives the edge the reloaded ip_allowlist and reconciles once, on a bounded
// context. The dashboard's own list is already swapped by then.
// Intentional: what is logged comes from the edge's state after the reconcile, not from the
// reconcile's error. A reconcile that returns nil may not have applied the list (another reconcile
// took it and gave it up, or left it pending), and one that fails may have left it pending or
// given it up; only the state says which:
//   - the edge serves the pushed list: applied;
//   - a list is still pending: the next reconcile Caddy accepts applies it, which
//     adminAllowlistAccepted logs;
//   - neither: the edge gave the list up and keeps the previous one; its own line says why.
func pushAdminAllowlist(ctx context.Context, e adminAllowlistEdge, list []string, log *slog.Logger) {
	e.SetAdminAllowlist(list)
	rctx, cancel := context.WithTimeout(ctx, edgeAllowlistPushTimeout)
	defer cancel()
	err := e.Reconcile(rctx)
	inForce, pending := e.AdminAllowlistState()
	attrs := []any{"entries", len(list)}
	if err != nil {
		attrs = append(attrs, "err", err)
	}
	switch {
	case slices.Equal(inForce, list):
		if err != nil {
			log.Warn("config reload: the edge serves the reloaded ip_allowlist for the dashboard hostname, but its reconcile reported an error", attrs...)
			return
		}
		log.Info("config reload: the edge serves the reloaded ip_allowlist for the dashboard hostname", attrs...)
	case pending:
		log.Warn("config reload: the edge has not applied the new ip_allowlist yet; it keeps the previous list for the dashboard hostname, and the new one stays pending until the next reconcile that Caddy accepts (logged then as \"ip_allowlist applied at the edge\")", attrs...)
	default:
		log.Warn("config reload: the edge refused the new ip_allowlist and keeps the previous list for the dashboard hostname; its own line (\""+edgeAllowlistRefusedLine+"\") says why", append(attrs, "hint", "fix ip_allowlist in config.yaml, then: "+reloadCommand)...)
	}
}

// adminAllowlistAccepted is the edge's callback for a dashboard allowlist Caddy accepted: it logs
// the list as applied and renders the boot config again with it (base's other fields as at start),
// handing the render to setInitial.
func adminAllowlistAccepted(base edge.BaseConfig, setInitial func(cfg []byte), log *slog.Logger) func(list []string) {
	return func(list []string) {
		log.Info("ip_allowlist applied at the edge", "entries", len(list))
		b := base
		b.AdminAllowlist = append([]string{}, list...)
		cfg, err := edge.Render(edge.BootFloor(b), nil, nil)
		if err != nil {
			log.Warn("edge: could not render the boot config with the new ip_allowlist; a relaunched Caddy starts on the previous list until its first reconcile", "err", err)
			return
		}
		setInitial(cfg)
	}
}

// serveLogOut is where serve logs (tests capture it).
var serveLogOut io.Writer = os.Stderr

// sandboxAvailable is sandbox.Available (tests replace it).
var sandboxAvailable = sandbox.Available

// refuseStart is serve's exit for a start-up failure that restarting can't fix: one ERROR line
// naming the cause and what to do, and config.ExitInvalid, which the unit doesn't restart on
// (RestartPreventExitStatus). Without it the unit restarted every 2s for ever.
func refuseStart(log *slog.Logger, msg string, cause error, hint string) error {
	log.Error(msg, "detail", cause.Error(), "hint", hint)
	return &exitError{code: config.ExitInvalid, err: cause, printed: true}
}

// failStart is serve's exit for a start-up failure that can end by itself (a volume that attaches
// late): the same single ERROR line, and exit 1, which the unit restarts on.
func failStart(log *slog.Logger, msg string, cause error, hint string) error {
	log.Error(msg, "detail", cause.Error(), "hint", hint)
	return &exitError{code: 1, err: cause, printed: true}
}

// logCursorsFile is where the log capture keeps each container's last captured line.
func logCursorsFile(dataDir string) string { return filepath.Join(dataDir, "log-cursors.json") }

// removeStaleLogCursors deletes the log capture's cursor file when nothing captures app output (both
// service logs and security logs off), so it doesn't linger; it holds container ids and times only.
func removeStaleLogCursors(dataDir string, capturing bool) {
	if !capturing {
		_ = os.Remove(logCursorsFile(dataDir))
	}
}

// serveDeployLogs is the dashboard's deploy-log store (<data_dir>/deploy-logs) and the credential-pattern
// masking of deploy lines: the security-log redactor's Text, keyed off the master key, whether security logs
// are on or not. A redactor that can't be built (a key that can't be decoded) leaves the masking to each app's
// stored secrets, with a warning.
func serveDeployLogs(cfg *config.Config, log *slog.Logger) (*deploylog.Store, func(string) string) {
	st := deploylog.NewStore(filepath.Join(cfg.DataDir, "deploy-logs"))
	red, err := deployLogRedactor(cfg)
	if err != nil {
		log.Warn("deploy logs: credential patterns are not masked, only each app's stored secrets", "err", err)
		return st, nil
	}
	return st, red.Text
}

// deployLogRedactor is the redactor whose Text masks deploy lines.
func deployLogRedactor(cfg *config.Config) (*redact.Redactor, error) {
	master, err := config.DecodeKey(cfg.EncryptionKey)
	if err != nil {
		return nil, err
	}
	key, err := siem.DeriveKey(master, siem.KeyPII)
	if err != nil {
		return nil, err
	}
	return redact.New(key, redact.Options{})
}

// edgeAccessLine is the edge's access-log drain: every raw line goes to security logs first (a copy;
// it never blocks), then the parsed record to the autoscaling metrics and, when routeErrors, the
// route error log. The access log can be on for security logs alone, so route_error_log_enabled:
// false must still mean no route error log.
func edgeAccessLine(security func([]byte), metrics *edgemetrics.Collector, errs *edgeerr.Collector, routeErrors bool, blocked func(netip.Addr) bool) func([]byte) {
	return func(line []byte) {
		security(line)
		rec, ok := edgemetrics.ParseAccessFull(line)
		if !ok {
			return
		}
		// A blocked address's requests (answered 403 by the edge's block route) are no traffic of the
		// app's: they must not scale it up or fill its route error log. The security logs keep them.
		if blocked != nil && rec.Status == 403 {
			if a, perr := netip.ParseAddr(rec.ClientIP); perr == nil && blocked(a.Unmap()) {
				return
			}
		}
		metrics.IngestRecord(rec)
		if routeErrors {
			errs.IngestRecord(rec)
		}
	}
}

// edgeMeasurement is what the edge's access log feeds: the rolling window the scaler reads (source: edge),
// the per-minute request history, and the host index both attribute requests with.
type edgeMeasurement struct {
	agg  *edgemetrics.Aggregator
	hist *edgemetrics.History
	idx  *edgemetrics.HostIndex
	coll *edgemetrics.Collector
}

func newEdgeMeasurement() edgeMeasurement {
	agg, hist, idx := edgemetrics.New(30*time.Second), edgemetrics.NewHistory(), edgemetrics.NewHostIndex()
	return edgeMeasurement{agg: agg, hist: hist, idx: idx, coll: edgemetrics.NewCollector(agg, idx).WithHistory(hist)}
}

// edgeAccessRoutes maps the edge routes it serves to the access-log attribution table (host + path
// prefix → service). A route's Upstream is a "service:port" selector, so its host part is the compose
// service name — the same (App=AppID, Service) key the scaler uses. Disabled routes, any with an empty
// service, and a catch-all whose namespace has no consent (catchAllOK false; the reconciler drops it, as
// keepCatchAlls does) are skipped. A nil catchAllOK keeps every catch-all, as the reconciler does.
func edgeAccessRoutes(routes []edge.Route, catchAllOK func(apex string) bool) []edgemetrics.Route {
	out := make([]edgemetrics.Route, 0, len(routes))
	for _, rt := range routes {
		if !rt.Enabled {
			continue
		}
		if rt.CatchAll && catchAllOK != nil && !catchAllOK(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rt.Hostname)), "*.")) {
			continue
		}
		svc := rt.Upstream
		if h, _, err := net.SplitHostPort(rt.Upstream); err == nil {
			svc = h
		}
		if svc == "" {
			continue
		}
		out = append(out, edgemetrics.Route{
			Host:       rt.Hostname,
			PathPrefix: rt.PathPrefix,
			Key:        edgemetrics.Key{App: rt.AppID, Service: svc},
		})
	}
	return out
}

// setEdgeAccessIndex sets idx from the edge's state: the routes requests are attributed to
// (edgeAccessRoutes) less those on a host the edge refuses (edge.RefusedHosts: the dashboard hostname, a
// CA not in edge.cas), and the hosts a catch-all never serves — the dashboard host, every exact route in
// any state, every cert-binding host — which is edge.Render's claimed-host rule. base is the edge's
// render base; only its AdminHostname and CAs are read.
func setEdgeAccessIndex(idx *edgemetrics.HostIndex, routes []edge.Route, certHosts []cfgstore.CertHost, base edge.BaseConfig, catchAllOK func(apex string) bool) {
	claimed := make([]string, 0, 1+len(routes)+len(certHosts))
	claimed = append(claimed, base.AdminHostname)
	for _, rt := range routes {
		claimed = append(claimed, rt.Hostname) // a catch-all's own *.apex name claims nothing (SetClaimed)
	}
	certOnly := make([]edge.CertHost, len(certHosts))
	for i, ch := range certHosts {
		claimed = append(claimed, ch.Hostname)
		certOnly[i] = edge.CertHost{Hostname: ch.Hostname, CA: ch.CA, AppID: ch.Project}
	}
	// A refused host is served for no app, so none is credited with its requests; it stays claimed, as
	// Render keeps it out of a catch-all.
	refused := edge.RefusedHosts(base, routes, certOnly)
	served := edgeAccessRoutes(routes, catchAllOK)
	kept := served[:0]
	for _, r := range served {
		if _, no := refused[strings.ToLower(strings.TrimSpace(r.Host))]; !no {
			kept = append(kept, r)
		}
	}
	idx.SetClaimed(kept, claimed)
}

// edgeIdxOnReconcile wraps the edge's pool discoverer, which every reconcile calls first, so the
// access-log attribution is rebuilt at each one: a deploy's or route edit's, a cert binding change's, the
// periodic one that drops a catch-all whose consent was revoked. The attribution then changes when the
// edge's config does.
func edgeIdxOnReconcile(refresh func(), discover func(context.Context, []edge.Route, map[string]bool) edge.Discovery) func(context.Context, []edge.Route, map[string]bool) edge.Discovery {
	return func(ctx context.Context, routes []edge.Route, exclude map[string]bool) edge.Discovery {
		if refresh != nil {
			refresh()
		}
		return discover(ctx, routes, exclude)
	}
}

// edgeCAs maps the configured private CAs to the edge render's CA type (the trusted-root
// PEM is passed by FILE PATH — Caddy reads it for the CA's own https).
func edgeCAs(cfg *config.Config) []edge.CA {
	if len(cfg.Edge.CAs) == 0 {
		return nil
	}
	out := make([]edge.CA, 0, len(cfg.Edge.CAs))
	for _, c := range cfg.Edge.CAs {
		var roots []string
		if c.TrustedRoot != "" {
			roots = []string{c.TrustedRoot}
		}
		out = append(out, edge.CA{Name: c.Name, DirectoryURL: c.DirectoryURL, Email: c.Email, TrustedRoots: roots})
	}
	return out
}

// edgeWildcards collects the *.<domain> DNS-01 wildcard certs to issue: the default base_domain
// (when it sets edge.dns01) plus each named edge.base_domains entry that sets dns01. A namespace
// without dns01 keeps per-name HTTP-01 for its subdomains.
func edgeWildcards(cfg *config.Config) []edge.WildcardCert {
	var out []edge.WildcardCert
	if bd := strings.TrimSpace(cfg.Edge.BaseDomain); bd != "" && cfg.Edge.DNS01 != nil {
		out = append(out, edge.WildcardCert{Domain: bd, DNS01Provider: cfg.Edge.DNS01.Provider, DNS01Token: cfg.Edge.DNS01.APIToken})
	}
	for _, b := range cfg.Edge.BaseDomains {
		if b.DNS01 != nil {
			out = append(out, edge.WildcardCert{Domain: b.Domain, DNS01Provider: b.DNS01.Provider, DNS01Token: b.DNS01.APIToken})
		}
	}
	return out
}

// protectProject idempotently adds a Mooring-managed project name to the protected set
// (so it can never be a lifecycle/self-heal/scale target or collide with an operator app).
func protectProject(cfg *config.Config, project string) {
	for _, p := range cfg.ProtectedProjects {
		if p == project {
			return
		}
	}
	cfg.ProtectedProjects = append(cfg.ProtectedProjects, project)
}

// checkWritablePaths fail-closes the boot if a required writable dir is missing or
// read-only under the hardened sandbox — turning a lazy EROFS on the first deploy /
// edge start into a clear startup error that names the path. The data dirs are fatal
// (DB, deploys, certs depend on them); a missing/unwritable admin-socket dir is a loud
// warning only (the dashboard still runs without the edge).
func checkWritablePaths(cfg *config.Config, log *slog.Logger) error {
	dirs := []string{cfg.DataDir, cfg.DataDir + "-apps"}
	managed := cfg.Edge.Mode == config.EdgeManaged
	if managed {
		dirs = append(dirs, "/var/lib/caddy")
	}
	for _, d := range dirs {
		if err := probeWritable(d); err != nil {
			return fmt.Errorf("required directory %q is not writable — check the unit's ReadWritePaths and that it is provisioned mooring-owned (a non-default data_dir must be added to ReadWritePaths): %w", d, err)
		}
	}
	if managed {
		if listen := edgeAdminListen(cfg); strings.HasPrefix(listen, "unix/") {
			dir := filepath.Dir(strings.TrimPrefix(listen, "unix/"))
			if err := probeWritable(dir); err != nil {
				log.Warn("edge admin socket dir is not writable — the managed edge will fail to start",
					"dir", dir, "err", err,
					"hint", "add RuntimeDirectory=mooring to the unit (daemon-reload + restart), or point admin.listen at a writable dir")
			}
		}
	}
	return nil
}

// probeWritable confirms dir exists and is writable by creating + removing a temp file
// (which surfaces both "missing" and "read-only under ProtectSystem=strict").
func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".hm-probe-")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close() // best effort: the create already proved the directory writable, and the file is removed next
	return os.Remove(name)
}

// kindCaddyBuildRefused is the alert for a file at the Mooring-owned Caddy build's path that is not a
// build in the record of builds Mooring installed. One alert per refused file (dedupe key
// caddybin:<digest>, or caddybin:<reason> for a file that was not hashed).
const kindCaddyBuildRefused = "caddy_build_refused"

const caddyBuildClearedText = "The Mooring-owned Caddy build is a recorded build again (or was removed)."

// caddyBuildRefusedAlert is the alert for r. Its text has the path, the reason (a fixed text), the
// file's SHA-256 and what the edge runs instead: never key material or the record's contents.
func caddyBuildRefusedAlert(r edge.BinRefusal) alert.Outbox {
	key, what := r.Reason, r.Reason
	if r.Digest != "" {
		key, what = r.Digest, r.Reason+" (sha256 "+r.Digest+")"
	}
	using := "The edge uses " + r.Using + " instead"
	switch r.Using {
	case "":
		using = "There is no other Caddy on this server for the edge to start"
	case r.Path + ".bak":
		using = "The edge uses the previous build (" + r.Using + ") instead"
	}
	fix := caddyBuildCompromised + " To install a fresh build: sudo mooring setup --yes"
	if r.Reason == edge.RefusedRecordLeakedKey {
		fix = caddyBuildLeakedFix
	}
	return alert.Outbox{Target: "caddy", Kind: kindCaddyBuildRefused, Level: alert.LevelCritical, Transition: "firing",
		DedupeKey: "caddybin:" + key,
		Summary:   "Mooring refuses to run the file at " + r.Path + ": " + what + ". " + using + "; a running Caddy is not stopped. " + fix}
}

// resolveCaddyBuildAlerts ends every caddy_build_refused alert that is open, this process's or an
// earlier one's.
func resolveCaddyBuildAlerts(alerts infraAlerts, summary string, log *slog.Logger) {
	if alerts == nil {
		return
	}
	open, err := alerts.OpenInfraAlerts(context.Background(), kindCaddyBuildRefused)
	if err != nil {
		log.Warn("edge: could not read the open Caddy build alerts", "err", err)
		return
	}
	for key, target := range open {
		if aerr := alerts.EnqueueInfra(context.Background(), alert.Outbox{Target: target, Kind: kindCaddyBuildRefused,
			Level: alert.LevelCritical, Transition: "resolved", Summary: summary, DedupeKey: key}); aerr != nil {
			log.Warn("edge: could not enqueue the Caddy build alert's resolve", "err", aerr)
		}
	}
}

// serveCaddyPin is serveCaddyPinWith without a next key.
func serveCaddyPin(ctx context.Context, cfg *config.Config, sigPrev []byte, marker edge.AdoptionMarker, alerts infraAlerts, log *slog.Logger) *edge.BinPin {
	return serveCaddyPinWith(ctx, cfg, sigPrev, nil, marker, alerts, log)
}

// serveCaddyPinWith builds the guard of the Mooring-owned Caddy build for the service and prepares its
// record (edge.BinPin.Init with marker: the builds of an installation that never had a record are
// recorded once). A refused file raises caddy_build_refused, once per file: an alert already open from
// an earlier start is not raised again. It is resolved when the file is a recorded build again or is
// gone, and at start when nothing is refused. nextKey (caddyNextKey; nil: none) is the guard's NextKey: a
// record made with it is refused without an alert.
//
// nil — the edge then runs only the system caddy — when edge.mode isn't managed, when Mooring runs as
// root (ownedCaddyDir), or when encryption_key can't be decoded.
//
// Intentional: an Init error (the database can't say whether this installation had a record) is logged
// and the guard is KEPT: it still refuses what the record does not cover. Falling back to an unchecked
// resolve would run the very file the record exists to refuse.
func serveCaddyPinWith(ctx context.Context, cfg *config.Config, sigPrev []byte, nextKey func() []byte, marker edge.AdoptionMarker, alerts infraAlerts, log *slog.Logger) *edge.BinPin {
	dir := ownedCaddyDir(cfg)
	if cfg.Edge.Mode != config.EdgeManaged || dir == "" {
		resolveCaddyBuildAlerts(alerts, "Mooring no longer runs a Mooring-owned Caddy build on this server.", log)
		return nil
	}
	opt, ok := caddyPinOptions(cfg, dir, sigPrev)
	if !ok {
		log.Error("edge: encryption_key can't be decoded, so the Mooring-owned Caddy build can't be checked against the record of builds Mooring installed; the edge runs only the system caddy")
		return nil
	}
	opt.Log, opt.NextKey = log, nextKey
	opt.OnRefused = func(r edge.BinRefusal) {
		// Intentional: no alert for a record made with the key the next restart uses (owner decision
		// 2026-12-25): `mooring setup` recorded that build under the encryption_key config.yaml holds now.
		// The guard still refuses it until the restart, and logs one info line.
		if alerts == nil || r.Reason == edge.RefusedRecordNextKey {
			return
		}
		o := caddyBuildRefusedAlert(r)
		// One alert, not one per restart: nothing is recorded when an earlier start raised it for this
		// same file (fireInfraOnce).
		if _, err := fireInfraOnce(alerts, o); err != nil {
			// Intentional: when the store can't say what is open, the alert is recorded anyway. This
			// one is critical: sent twice is better than not sent.
			if err := alerts.EnqueueInfra(context.Background(), o); err != nil {
				log.Warn("edge: could not enqueue the Caddy build alert", "err", err)
			}
		}
	}
	opt.OnCleared = func() { resolveCaddyBuildAlerts(alerts, caddyBuildClearedText, log) }
	pin, err := edge.NewBinPin(opt)
	if err != nil {
		log.Error("edge: the Mooring-owned Caddy build can't be checked against the record of builds Mooring installed; the edge runs only the system caddy", "err", err)
		return nil
	}
	if err := pin.Init(ctx, marker); err != nil {
		log.Error("edge: the record of Caddy builds Mooring installed could not be prepared; a Mooring-owned build that is not already in it is not run", "err", err)
	}
	if st := pin.Status(); st.State != edge.BinRefused {
		resolveCaddyBuildAlerts(alerts, caddyBuildClearedText, log)
	}
	return pin
}

// ownedCaddyInstaller is the installer of Mooring-owned Caddy builds (the DNS plugin install loop, the
// refresh after a host scan), always with the guard: it resolves the Caddy it inspects through pin and
// records every build it installs. expectSHA256 is config.yaml's edge.caddy_sha256 ("" = no pin): a
// download with another SHA-256 is refused before anything runs it.
func ownedCaddyInstaller(ownedDir string, pin *edge.BinPin, expectSHA256 string, state *edge.DNSPlugins, log *slog.Logger) *edge.DNSPluginInstaller {
	return &edge.DNSPluginInstaller{DataDir: ownedDir, State: state, Log: log, Pin: pin, ExpectSHA256: expectSHA256}
}

// caddyRefreshFailedSummary is the caddy_build_refresh_failed text for err, the failed refresh of the
// owned build at owned: what happened and what to do.
func caddyRefreshFailedSummary(owned string, err error) string {
	retry := ". Mooring tries again after the next scan (at most once a day); to retry now: sudo rm " + owned + " && sudo mooring setup --yes"
	switch {
	case errors.Is(err, edge.ErrDigestMismatch):
		// The download is not the build edge.caddy_sha256 names; every download is, until the key changes
		// (the build server serves its latest build). The key is read at start, hence the restart.
		retry = ". The current build keeps running. To install a newer build, check it, set edge.caddy_sha256 to its SHA-256 and run `sudo systemctl restart mooring`; Mooring tries again after the next scan (at most once a day)"
	case errors.Is(err, edge.ErrHeldByConfig):
		retry = ". The current build keeps running; Mooring tries again after a scan once Caddy accepts the edge config"
	case errors.Is(err, edge.ErrBuildCheckFailed):
		// Intentional: no rm + setup hint — setup checks a build only against config.yaml's edge
		// settings, not the routes the edge serves, so it could install the refused build and the
		// edge would restart onto a binary that rejects its config.
		retry = ". The current build keeps running; Mooring tries again after the next scan (at most once a day)"
	case errors.Is(err, edge.ErrRecordNextKey):
		// Between `sudo mooring setup --yes` and the restart after a change of encryption_key: no install
		// works until the restart, and removing the build and running setup again changes nothing.
		retry = ". Restart Mooring so it runs with the encryption_key config.yaml holds now: " + restartCommand +
			". Mooring tries again after the next scan (at most once a day)"
	}
	return "The Mooring-owned Caddy build (" + owned + ") has a vulnerability with a fix available, but installing a current build failed: " +
		err.Error() + retry
}

// caddyBuildRefusedError is pinnedRelaunchCheck's refusal: the restart is held back because of the file
// at the owned build's path, not because of the Caddy the edge would start.
type caddyBuildRefusedError struct{ st edge.BinStatus }

func (e *caddyBuildRefusedError) Error() string {
	return "Mooring refuses to run the file at " + e.st.Path + ": " + e.st.Reason
}

// StaleAdvice is what edge_child_stale tells the operator to do (hostproc reads it from the error).
//
// Intentional: no advice of its own for edge.RefusedRecordNextKey. That hold is StaleExpected, for which
// hostproc's watcher raises no edge_child_stale and never asks for this advice.
func (e *caddyBuildRefusedError) StaleAdvice() string {
	const restarts = "; Mooring restarts Caddy once the file at that path is a recorded build or is removed."
	if e.st.Reason == edge.RefusedRecordLeakedKey {
		return "Install a fresh build recorded under encryption_key with `sudo mooring setup --yes`" + restarts
	}
	return caddyBuildCompromised + " Install a fresh build with `sudo mooring setup --yes`" + restarts
}

// StaleExpected reports that the restart is held back only until Mooring restarts with the key the build
// at the path was recorded under (a build that record lists; any other file there is not recorded):
// nothing to fix, so hostproc's watcher logs the hold and raises no edge_child_stale.
func (e *caddyBuildRefusedError) StaleExpected() bool {
	return e.st.Reason == edge.RefusedRecordNextKey
}

// pinnedRelaunchCheck is the stale-child watcher's check: caddyRelaunchCheck on the Caddy the guard
// resolves, and no restart at all while the file at the owned build's path is refused.
//
// Intentional: the restart is held back even though it would start another Caddy (the previous build or
// the system caddy), not the refused file: the running Caddy is a build Mooring checked, the fallback
// may lack the DNS plugins or the version the routes need, and a file replaced behind Mooring's back is
// for the operator to look at first. The caddy_build_refused alert says what to do.
func pinnedRelaunchCheck(ctx context.Context, pin *edge.BinPin, running string, cfg *config.Config, validate func(ctx context.Context, bin string) error) error {
	st := pin.Status()
	if st.State == edge.BinRefused {
		return &caddyBuildRefusedError{st}
	}
	return caddyRelaunchCheck(ctx, st.Using, running, cfg, validate)
}

// caddyRelaunchCheck is the stale-child watcher's check before it restarts the edge onto the Caddy now
// at bin: it must run and be the major version the rendered config is written for. Below
// edge.MinCaddyVersion while a configured setting needs it (caddyMinNeeds), it is refused only when it
// is also older than the running Caddy (running: the child's executable, e.g. /proc/<pid>/exe; "" =
// unknown, refused): a patched build of the same old version is a security update, not a regression.
// Last, validate (when set) must accept the config the edge serves now (`caddy validate`: a missing DNS
// module, a config the new release rejects). A failure keeps the old process serving (edge_child_stale
// says why).
func caddyRelaunchCheck(ctx context.Context, bin, running string, cfg *config.Config, validate func(ctx context.Context, bin string) error) error {
	v, err := edge.CaddyVersion(ctx, bin)
	if err != nil {
		return err
	}
	if v.Major != edge.SupportedCaddyMajor {
		return fmt.Errorf("%s is Caddy v%s; the edge config is written for Caddy %d", bin, v, edge.SupportedCaddyMajor)
	}
	if needs := caddyMinNeeds(cfg); len(needs) > 0 && !v.AtLeast(edge.MinCaddyVersion) {
		rv, rerr := edge.CaddyVersion(ctx, running)
		if running == "" || rerr != nil || !v.AtLeast(rv) {
			return fmt.Errorf("%s is Caddy v%s, older than %s (needed by %s) and older than the running Caddy", bin, v, edge.MinCaddyVersion, strings.Join(needs, ", "))
		}
	}
	if validate != nil {
		return validate(ctx, bin)
	}
	return nil
}

// edgeRenders is what caddyBuildCheck checks a new Caddy against: the edge configs a restart onto it
// would boot on and be fed.
type edgeRenders struct {
	Initial     []byte // the startup config every launch boots on (Supervisor.InitialCfg)
	LastApplied []byte // the config Caddy accepted last (Reconciler.LastApplied); nil = none yet
	// Refused: Caddy refuses the current render (Reconciler.LoadRefused), with its error (tokens
	// redacted) and the render itself.
	Refused    bool
	RefusedWhy string
	RefusedCfg []byte
}

// caddyBuildCheck reports whether the edge may restart onto the Caddy at bin, a downloaded build (the
// DNS plugin install loop, the refresh) or a package-replaced binary (the stale-child watcher). bin
// must accept r.Initial and r.LastApplied (validate: `caddy validate`). While Caddy refuses the current
// render, a restarted Caddy is fed that render again; if it refuses it too, the edge serves only the
// startup config (every app 404) instead of the config it accepted before. So, while refused:
//   - bin refuses the refused render too: no restart;
//   - bin accepts it and the running Caddy (running: its executable, /proc/<pid>/exe) refuses it: the
//     refusal is the running binary's and bin fixes it, so the restart goes ahead (Ubuntu's 2.6.2
//     refusing edge.trusted_proxies, upgraded to 2.11 by `mooring setup --yes`);
//   - the running Caddy accepts it too (a refusal `caddy validate` doesn't reproduce), or it can't be
//     checked: no restart.
//
// With nothing accepted yet (r.LastApplied nil) the edge already serves only the startup config, which
// a restart can't make worse: the refusal doesn't hold it back. An error caused by the refusal rather
// than by bin is an *edgeRestartHeld.
func caddyBuildCheck(ctx context.Context, bin, running string, r edgeRenders, validate func(ctx context.Context, bin string, cfg []byte) error) error {
	if r.Initial != nil {
		if err := validate(ctx, bin, r.Initial); err != nil {
			return err
		}
	}
	// Intentional: a refusal with nothing accepted yet doesn't hold the restart back (owner decision): the
	// edge already serves only the startup config, and blocking kept Ubuntu's 2.6.2 (which refuses
	// edge.trusted_proxies) running after setup had upgraded it to a 2.11 that accepts the config.
	if r.Refused && r.LastApplied != nil {
		if err := refusedRenderCheck(ctx, bin, running, r, validate); err != nil {
			return err
		}
	}
	if r.LastApplied != nil {
		return validate(ctx, bin, r.LastApplied)
	}
	return nil
}

// refusedRenderCheck is caddyBuildCheck's decision while Caddy refuses the current render.
func refusedRenderCheck(ctx context.Context, bin, running string, r edgeRenders, validate func(ctx context.Context, bin string, cfg []byte) error) error {
	const floor = "a restart would serve only the startup config, and every app would answer 404"
	const unclear = "Mooring restarts the edge once Caddy accepts its config and the check passes. `sudo systemctl restart mooring` restarts the edge now, but if Caddy refuses the config again every app answers 404 until it is fixed."
	if len(r.RefusedCfg) == 0 {
		return &edgeRestartHeld{msg: "Caddy refuses the current edge config and Mooring has no copy of it to check the new Caddy with; " + floor + ": " + r.RefusedWhy, advice: unclear}
	}
	if err := validate(ctx, bin, r.RefusedCfg); err != nil {
		return &edgeRestartHeld{msg: "Caddy refuses the current edge config and so does the Caddy at " + bin + "; " + floor + ": " + err.Error(), err: err,
			advice:   "Fix what Caddy reports in the edge config (the route or setting its error names); Mooring restarts the edge once the check passes. Restarting Mooring now would leave every app answering 404 until the config is fixed.",
			byConfig: errors.Is(err, edge.ErrValidateRefused)} // a check that couldn't run says nothing about the config
	}
	if running == "" {
		return &edgeRestartHeld{msg: "Caddy refuses the current edge config and no running Caddy can be checked to tell whether its binary is the cause; " + floor + " if Caddy refuses it again: " + r.RefusedWhy, advice: unclear}
	}
	err := validate(ctx, running, r.RefusedCfg)
	switch {
	case err == nil:
		return &edgeRestartHeld{msg: "Caddy refuses the current edge config for a reason the new Caddy doesn't change (the running Caddy accepts it in `caddy validate` too); " + floor + " if Caddy refuses it again: " + r.RefusedWhy, advice: unclear,
			byConfig: true}
	case !errors.Is(err, edge.ErrValidateRefused):
		return &edgeRestartHeld{msg: "Caddy refuses the current edge config and the running Caddy can't be checked to tell whether its binary is the cause (" + err.Error() + "); " + floor + " if Caddy refuses it again: " + r.RefusedWhy, err: err, advice: unclear}
	}
	return nil // the running binary refuses what bin accepts: the restart fixes the refusal
}

// edgeRestartHeld is caddyBuildCheck's error when a restart is held back because Caddy refuses the
// edge's current config, not because of the new binary. StaleAdvice is what the edge_child_stale alert
// advises in place of its advice for broken upgraded files.
type edgeRestartHeld struct {
	msg, advice string
	err         error // the validate error behind it, if any
	// byConfig: no Caddy build would pass while Caddy refuses this config (the new Caddy refuses it too,
	// or the running one accepts it too), so it matches edge.ErrHeldByConfig and the DNS plugin installer
	// downloads no further build until the refusal ends or changes.
	byConfig bool
}

func (e *edgeRestartHeld) Error() string        { return e.msg }
func (e *edgeRestartHeld) Unwrap() error        { return e.err }
func (e *edgeRestartHeld) StaleAdvice() string  { return e.advice }
func (e *edgeRestartHeld) Is(target error) bool { return e.byConfig && target == edge.ErrHeldByConfig }

// procExe is the executable of the running process pid (/proc/<pid>/exe, which runs even once the file
// is deleted); "" when no process runs (pid 0).
func procExe(pid int) string {
	if pid <= 0 {
		return ""
	}
	return "/proc/" + strconv.Itoa(pid) + "/exe"
}

// edgeAdminListen returns the Caddy admin listen address — the operator's
// admin.listen if set (must be a unix socket / loopback, validated at boot), else
// the preferred unix socket (SBD-2).
func edgeAdminListen(cfg *config.Config) string {
	if cfg.Admin.Listen != "" {
		return cfg.Admin.Listen
	}
	return "unix//run/mooring/caddy-admin.sock"
}

// runReconcileLoop drives a managed plane's (edge or L4) reconcile lifecycle until ctx
// is done. It reconciles shortly after boot — retrying on a fast cadence until it first
// succeeds (the child proxy's control surface may not be up yet) — then settles to a
// steady cadence that re-discovers each route's live replica pool, so a container-recreate
// IP change is picked up with no scale/deploy event. Reconcile is expected to be cheap
// when nothing changed (the edge skips an unchanged /load; nginx -t + reload is fast), and
// a failure drops back to the fast cadence until it recovers. name labels the debug log.
func runReconcileLoop(ctx context.Context, name string, reconcile func(context.Context) error, log *slog.Logger) {
	const fast, steady = 3 * time.Second, 15 * time.Second
	interval := fast
	t := time.NewTimer(interval)
	defer t.Stop()
	succeeded, failing := false, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := reconcile(rctx)
			cancel()
			if err != nil {
				// Before the first success the child's control surface may simply not be up yet (Debug).
				// After that, a failure means the live config can no longer be updated: surface it once
				// (Warn → Activity) and keep retrying quietly until it recovers.
				if succeeded && !failing {
					log.Warn(name+" reconcile failing; the live config is not being updated", "err", err)
				} else {
					log.Debug(name+" reconcile/pool refresh failed", "err", err)
				}
				failing = true
				interval = fast // control surface not ready (or a blip) — retry soon
				if errors.Is(err, l4.ErrPinRefused) {
					// Intentional: steady, not fast — an nginx that fails edge.l4_nginx_digest stays refused until
					// the pinned binary is back (or a new pin + restart); a 3s retry would re-run discovery, render
					// and hash nginx forever.
					interval = steady
				}
			} else {
				if failing && succeeded {
					log.Info(name + " reconcile recovered")
				}
				succeeded, failing = true, false
				interval = steady
			}
			t.Reset(interval)
		}
	}
}

// toRetentionConfig maps the validated Tier-1 config block to the runner's policy
// (durations unwrapped, archive cap converted MB→bytes).
func toRetentionConfig(cfg *config.Config) retention.Config {
	return retention.Config{
		Interval:        cfg.Retention.Interval.D(),
		EventsMaxAge:    cfg.Retention.EventsMaxAge.D(),
		EventsMaxRows:   cfg.Retention.EventsMaxRows,
		ArchiveMaxBytes: int64(cfg.Retention.ArchiveMaxMB) << 20,
	}
}

// yieldingSem is the one-docker-child semaphore as background upkeep sees it: not available while a
// deploy or paced operator action runs (busy), otherwise the real one.
type yieldingSem struct {
	sem  *dockerexec.Semaphore
	busy *atomic.Pointer[func() bool]
}

func (y yieldingSem) TryAcquire() bool {
	if f := y.busy.Load(); f != nil && (*f)() {
		return false
	}
	return y.sem.TryAcquire()
}

func (y yieldingSem) Release() { y.sem.Release() }
