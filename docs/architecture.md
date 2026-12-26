# Architecture

This page describes how a running Mooring install is put together: the processes, the paths on the server, how a deploy runs, the background loops and the code layout. It is not needed to use Mooring.

Every protection and its mechanism is on [Security and threat model](./security.md). This page links there instead of repeating it.

## Runtime shape

Mooring is one static Go binary, `mooring`. The service is `mooring serve`, run by the systemd unit `mooring.service` as user `mooring`. It is not a container.

### Processes

| Process | Started by | Role |
|---|---|---|
| `mooring serve` | systemd | Dashboard, API, deploys, every background loop. |
| Caddy | `mooring serve`, as a child | The edge: ports 80 and 443, TLS, certificates, the block list and the path guard, reverse proxy to app containers. Only with `edge.mode: managed`. |
| `nginx` (stream module) | `mooring serve`, as a child | The L4 load balancer for TCP and UDP routes. Only with `edge.l4_enabled: true`. |
| `docker`, `docker compose`, `git` | `mooring serve`, per command | Short-lived children for deploys, lifecycle actions, fetches and scans. |
| `mooring-socket-proxy` | Docker (compose project started by Mooring at boot) | Read-only Docker API for the monitor. Not started with `docker.external_proxy: true`. |
| `mooring-ntfy` | Docker (compose project) | Only when a Mooring-hosted ntfy alert channel exists. |
| App containers | Docker | One compose project per app, named after the app's slug. |

Caddy and `nginx` restart with backoff when they exit. If `mooring serve` stops, systemd stops them with the unit; app containers keep running.

The same binary is the CLI (`mooring doctor`, `setup`, `config`, `validate`, `token`, `restore` and others). See [CLI](./cli.md). Deploys are started from the dashboard, a webhook or the API, never from the CLI.

### Ports and sockets

| Address | Listener | Config key |
|---|---|---|
| `127.0.0.1:9000` | Dashboard and API | `bind_addr` |
| `127.0.0.1:9001` | Dashboard, for requests the edge forwards. Only with a dashboard hostname. | `admin.edge_listen` |
| `:80`, `:443` (TCP and UDP 443) | Caddy | none |
| `/run/mooring/caddy-admin.sock` | Caddy admin API | `admin.listen` |
| `127.0.0.1:2375` | Socket proxy | `docker.proxy_addr` |
| L4 listen ports | `nginx`, or Docker for `forward: kernel` routes | `edge.l4_routes` in `mooring.yaml` |

### Paths

| Path | Contents |
|---|---|
| `/usr/local/bin/mooring` | The binary. |
| `/usr/lib/systemd/system/mooring.service` | The unit (packages). |
| `/usr/lib/systemd/system/mooring-loopback-guard.service` | The [loopback guard](./security.md#loopback-guard) unit (packages; `/usr/local/lib/systemd/system/` with the raw binary). The package enables and starts it at install and upgrade when `nft` is installed; `mooring setup` does too. |
| `/etc/mooring/config.yaml` | Server configuration. `config.yaml.last-good` is the file `mooring config edit` last replaced. |
| `/var/lib/mooring` | State dir (`data_dir`). See [Data stores](#data-stores). |
| `/var/lib/mooring/bin/caddy` | Caddy build with DNS provider plugins, downloaded when a base domain uses `dns01`. Used instead of the system `caddy` when present. |
| `/var/lib/mooring/deploy-logs/<slug>/` | The app's last 5 [deploy logs](./gitops.md#deploy-logs): `<id>.log` and `<id>.json`. Files `0600`, folders `0700`. |
| `/var/lib/mooring/compose/<slug>/docker-compose.yml` | The app's generated compose file. File `0600`, folders `0700`. Every `docker compose` command for the app uses this file and the app's run dir as project directory, both found from the app's name, never from container labels. |
| `/var/lib/mooring-apps/<slug>` | One run dir per app: the files of the deployed commit, `.dockerignore` and `.mooring/`. The compose project directory. The apps dir is always `<data_dir>-apps`. |
| `/var/lib/mooring-apps/<slug>/.mooring` | Generated Dockerfiles (`Dockerfile.<service>`) and their ignore files (`Dockerfile.<service>.dockerignore`), rendered config files, secret files, certificate copies, file digests. |
| `/var/lib/caddy` | Caddy's data: ACME account and certificates with their private keys. |
| `/run/mooring` | Runtime dir created by systemd, removed when the unit stops. |
| `/usr/share/mooring` | `config.example.yaml`, the JSON Schemas, a reference socket proxy compose file, a reference systemd drop-in, and `loopback-guard.nft`, the loopback guard's rule. |

`data_dir` can be changed in `config.yaml`. The unit's `ReadWritePaths` must then list the new state dir and apps dir.

## Configuration sources

| Source | Holds | Changed by |
|---|---|---|
| `/etc/mooring/config.yaml` | Master key, operators, allowlist, bind address, edge mode and base domains, backups, alerting engine, security logs, server tuning. | Root, with an editor or `mooring config edit`. Applied on restart; some keys on reload. See [config.yaml reference](./host-file.md). |
| `mooring.yaml` in the app's repository | The app: services, builds, routes, scaling, self-healing, scheduled tasks, ops interface. | A commit, then a deploy. See [Definition file reference](./definition-file.md). |
| Dashboard | Secret values, env, git connection and `auto_deploy`, alert channels and rules, and edits to an app's stored definition. | Operators, by role. Stored in `mooring.db`. |
| Dashboard settings | Values of the `config.yaml` keys listed in [Dashboard settings](./settings.md#keys). A key set in `config.yaml` wins. | The owner on the Settings page, or root with `mooring settings`. Stored in `mooring.db` as signed versions. |

The last deployed `mooring.yaml` of each app is stored in `mooring.db` (`definition_versions`). A deploy replaces it with the file from the repository.

A file with `kind: Host` is parsed and checked by `mooring validate` only. `mooring serve` does not read it and it has no effect on a running server.

`spec.git` in `mooring.yaml` is parsed but not applied. The repository, branch and `auto_deploy` come from the dashboard's git settings.

## Read plane and write plane

Mooring separates code that observes from code that changes containers.

| | Read plane | Write plane |
|---|---|---|
| Does | Polls container state and stats, samples the server, probes app ops interfaces, streams logs, fetches git commits. | Runs `docker` and `docker compose`: deploys, builds, start, stop, restart, scaling, self-healing actions, scheduled tasks, volume backups, disk reclaim. |
| Docker access | Socket proxy on `127.0.0.1:2375` | `docker` CLI through `internal/dockerexec` |
| Runs when | Always | Only when the memory gate passes |

### The memory gate

At start Mooring adds the server's RAM and swap. Below 900 MiB the write plane is disabled: every write action returns an error and the dashboard shows the reason. The read plane, the edge and the dashboard still run.

`docker.write_plane_min_mb` sets a different floor. The check runs once at start, so adding swap needs a restart of the service.

Two things are exempt from the gate: starting Mooring's own socket proxy and ntfy projects, and the vulnerability scans.

### One Docker command at a time

All write-plane commands share one slot. A deploy or a dashboard action waits for it. Background loops (self-healing, scaling, scheduled tasks, backups, disk reclaim, image-update check) try to take it and skip their turn when it is busy.

A second, separate lock covers git: one fetch or deploy runs at a time across all apps. A webhook or API deploy that arrives while it is held is queued, one entry per app.

### The start check

Every write-plane command that can create or start a container of an app first reads the app's containers through the read plane, while it holds the slot. It refuses the start when a live container of the app can write a parent folder of a bind source the start mounts (or the reverse), when a bind source path has a symbolic link on it, or when the read plane can't list the app's containers. A live container is one that runs, or a stopped one with a restart policy other than `no`. The check is installed before any background loop starts; until the dashboard server is ready, every start of an app container is refused. See [The start check](./security.md#the-start-check).

### Start pacing

The scaler and self-healing start one container at a time through a shared start gate (`server.start_gate`). A start waits until the previous one is healthy, or past its start-up CPU burst when it has no healthcheck, and until the server's CPU is below `cpu_busy_pct` (default 85). Deploys start services one at a time, dependencies first, unless the operator chooses "all at once".

## Deploy pipeline

Every deploy runs the same function, whatever started it.

| Trigger | Condition |
|---|---|
| Deploy button | Role `deployer` or `owner`. The commit must be the one last fetched. |
| Rollback | Deploys the commit of an earlier stored version and turns `auto_deploy` off for the app. |
| Push webhook | Deploys only with `auto_deploy` on and a fast-forward fetch. |
| API `POST /api/v1/apps/<app>/deploy` | Token with `deploy:write:<app>`. Deploys the branch head. |
| Pull request webhook | Creates or updates a preview app. Only with previews turned on. |

The git poller (`git.poll_interval`, default 2m, only while a dashboard tab is focused) fetches and never deploys.

Each line the deploy writes is saved, masked, to its [deploy log](./gitops.md#deploy-logs) from the start, a failure before step 1 included. When the log can't be started, the deploy goes on without it.

Steps:

1. Check that the run dir path is safe and the commit is a full sha. For a normal deploy, check that the fetched commit has not moved since it was reviewed.
2. Read `mooring.yaml` (or the connected `mooring.<variant>.yaml`) from the commit in the git object store and validate it. A repository with no `mooring.yaml` gets a generated one-service default.
3. For a preview, rewrite routes onto the base app's base domain. Expand `subdomain:` into full hostnames and refuse a route that is then declared twice. Check catch-all, cert binding and L4 listener conflicts with other apps; a cert binding's "routes it itself" exemption is judged from the routes in this `mooring.yaml`. Then make every refusal step 16 would make, writing nothing: the routes, each `spec.scaling` entry and the `ops_interface` block.
4. Generate the compose file. Create any missing `generate:` secrets, after checking that they fit in the app's 16 MiB of stored values.
5. Check the `.env` the deploy will pass to compose (the commit's, or the run dir's when the commit has none) against the [value](./config-files-and-secrets.md#value-limits) and [work limits](./config-files-and-secrets.md#work-limits), as Mooring and as Docker Compose read it. Run the compose validator on the generated file with the app's env. A finding stops the deploy; with `compose_validation.mode: review`, only one that [review mode](./security.md#review-mode) does not waive.
6. Check that the read plane is up to date and that both planes reach the same Docker daemon.
7. Mark the app as being deployed: from here until the deploy ends, an operator's start, restart and redeploy of the app are refused (`409`); a stop is not. Stop each live container of the app whose binds conflict with the new release: it can write a parent folder of a bind source of the new release, or the new release can write a parent folder of one of its bind sources. A conflicting container that is stopped but has a restart policy other than `no` is recorded, not stopped. When one is found, self-healing and the scaler leave the app alone until the deploy ends.
8. Remove files the commit deleted, then extract the commit into the run dir. A repository's `docker-compose.yml`, `.dockerignore` and `.mooring` at the top, and anything under them, are not extracted. `export-ignore` and `export-subst` in the commit's `.gitattributes` have no effect. No file is written, created or removed through a symbolic link.
9. Take the app's lease, which keeps self-healing, the scaler and scheduled tasks off the app until the deploy ends (renewed every 5 minutes; taken in step 7 already when step 7 stopped a container). Write the generated compose file to `<data_dir>/compose/<slug>/docker-compose.yml`, keeping the file it replaces (or the fact that there was none) for a failure to put back. Write the Dockerfiles, an ignore file per Dockerfile and the root `.dockerignore` (the commit's `.dockerignore`, read from git, with Mooring's lines last), remove other `.mooring/Dockerfile.*` files, and render config files and secret files into `.mooring/`.
10. Read the app's certificate binding rows; for every app, a read error fails the deploy (`could not read the app's cert binding records: …`). Register certificate bindings with the edge. When a row can't be written, put back the rows this step wrote as they were (on its own 1-minute context) and fail the deploy (`cert_binding "…" (service "…") could not be registered: …`); nothing is removed and nothing is copied. Then record, also for an app without bindings, that this deploy registered the app's rows: the [one-time registration of v0.38.0](./installation.md#keep-mooring-up-to-date) never looks at the app again (before its first run has finished, the app joins the list of apps it skips; after, it leaves the list of apps still to register). When that can't be written, put back the rows the same way and fail the deploy (`could not record that this deploy registered the app's cert bindings: …`). Then remove the rows of bindings no longer in `mooring.yaml` with the `tls.crt` and `tls.key` copied for them. Wait for the certificates, copy them into the run dir. From here, while no container of the new version may run, a failed deploy removes the row and copy of each binding that the stored definition does not have (all of them on a first deploy) and that had no row before this step, gives each row it keeps that had one before this step those values back (a changed CA, say; also when the stored definition can't be read, which removes nothing), on its own 1-minute context, and reconciles the edge when a row was removed or put back. A container of the new version may run once the release job (step 14) succeeded or started a dependency (a dependency whose start failed counts when it has a container afterwards whose state is `running`, `restarting` or `paused` and that was not in one of those states just before the start, any such container when they couldn't be read then, or when the app's containers can't be read; a dependency start the start check refused did not run), once step 15 started a service in a paced start, once a paced start whose every start failed left a container of the new release (compose creates it before it starts it) or can't read the app's containers to tell (a start the start check refused did not run and is not counted), or once an all-at-once `docker compose up` ran, also when it failed; an `up` the start check refused, or one refused because the write plane is disabled, did not run. These checks list the app's containers (one-off containers left out) through the read plane at that moment, not from the monitor's snapshot. From then on the deploy's rows and copies stay.
11. Write the env file (`0600`, removed when the deploy ends): the app's stored env values, or, when it has none, a byte-for-byte copy of the run dir's `.env` (`/dev/null` with no `.env`). Record the deploy in the `deploys` table.
12. Build every build service with `docker compose build`. On a server with 2 CPUs or fewer, one service at a time (`server.build_concurrency`).
13. Fix ownership of named volumes used by services that run as uid 10001.
14. Run the release job, when `spec.release` is set.
15. Start the new version: remove containers of services no longer defined, then `docker compose up` per service in dependency order. Recreate services whose mounted config, secret or certificate files changed. When the deploy ends, remove each container from step 7 that still exists and is not running.
16. Store the definition and apply it: edge routes, L4 routes, scaling policy, self-healing policy, ops interface.
17. Record the deployed commit.
18. Verify that every route of the app is served by this app's running containers (`edge.apply_probe_window`, default 20s).
19. Prune the Docker build cache down to `server.build_cache_keep` (default 5GB), when something was built.

Every container start in these steps goes through [the start check](#the-start-check).

### Deadlines

| Limit | Value |
|---|---|
| Git fetch | 90s |
| Build | 45 minutes |
| Whole deploy | 45 minutes for the build, plus `server.start_gate.rollout_budget` (default 45m), plus 10 minutes, plus up to 1 hour for a release job |

When a deadline passes, the running `docker` command and its child processes are killed. The deploy log then shows `signal: killed`.

A deploy started from the dashboard keeps running when the browser tab is closed.

### When a deploy fails

There is no automatic rollback to the previous commit. What happens depends on how far the deploy got.

| Failure | Result |
|---|---|
| Steps 1 to 11 | Nothing running is touched, except the containers stopped in step 7, which are started again or removed (below). The app's update state becomes `update_blocked`. |
| Build (step 12) | The deploy stops before any running container is replaced. The containers stopped in step 7 are started again. With a release job, images tagged by earlier builds of this deploy are restored. |
| Release job (step 14) | The images are restored, and the containers stopped in step 7 are started again. Services the job started as dependencies stay on the new version. |
| A service does not start or become healthy (step 15) | The deploy continues with the remaining services. Services that failed keep their old container. The deploy ends as "deployed with problems" and raises an alert. |
| Nothing could be started in a paced start, the start check refused the `up`, or the deadline cut the paced start off before any service started (step 15) | Old containers keep running. Volume ownership changes are reverted. The containers stopped in step 7 are started again. When a failed start of the paced start left a container of the new release, it is handled like a failed all-at-once `up` instead: the new compose file and the new release's cert binding rows stay, and the containers stopped in step 7 are removed (`kept the new compose file: a container of the new release of …`). When the app's containers can't be read, before or after the paced start, and the start check did not refuse every start, the new compose file and the rows stay too, and the containers stopped in step 7 are still started again through the start check (`kept the new compose file: this app's containers could not be read …`). |
| `docker compose up` fails (all at once, step 15) | Old containers that were not replaced keep running. Volume ownership changes are reverted. |
| Route apply or route verification (steps 16 and 18) | The new containers keep running. The deploy is recorded as failed. |

The compose file: until step 15 starts a service of the new version, a failure puts back the file the deploy replaced, byte for byte, or removes the deploy's file when the app had none. A failed first deploy leaves no compose file. When the old file can't be written back (a full disk, or another `docker` command of Mooring does not end in time), the deploy's file is removed instead, and every compose call for the app but a stop fails until a deploy writes one. After a release job ran, a step 15 that started nothing keeps the new file. Once a service of the new version started, or a paced start that started nothing left a container of the new release or can't read the app's containers, the new file stays.

The containers stopped in step 7: each start again goes through the start check, and a stopped container with a restart policy is not started. Each one still stopped after that is removed when its start would be refused next to the app's running containers (a conflict with one of them, its own bind sources inside one another, or a bind source through a symbolic link); containers the deploy stopped are not counted against each other. Once step 15 has started the new version's services, whatever the outcome (a paced start whose failed start left a container of the new release included, not one that can't read the app's containers), each container from step 7 that still exists and is not running is removed instead. For these starts and removals the deploy waits up to 15 minutes for the docker slot, then holds it to the last one; each `docker start` or `docker rm` has 3 minutes. When the slot stays busy for 15 minutes, the containers are left stopped and unchecked. The deploy log has one line for each. See [When a deploy fails](./gitops.md#when-a-deploy-fails).

To return to an earlier version, use Rollback on the app's Versions page. See [Git deploys](./gitops.md).

## Background loops

All loops run inside `mooring serve`. Intervals are defaults.

| Loop | Interval | Does | On by default |
|---|---|---|---|
| Monitor | `monitor.poll_interval`, 10s | Reads containers and stats through the socket proxy, samples the server, probes ops interfaces. Produces the snapshot the dashboard, alerts, self-healing and scaler read. | yes |
| Self-healing | every monitor poll | Restarts, then recreates, a service that stays down or unhealthy. Stops after 3 attempts in 30 minutes and raises an alert. | yes |
| Scaler | every monitor poll | Adds or removes one copy of a service with a scaling policy. | idle without policies |
| Start gate observer | every monitor poll | Tracks which recent starts have settled. | yes |
| Edge reconcile | 15s | Renders the edge config with current container addresses and loads it when it changed. Rebuilds the table that attributes access-log requests to services. | with a managed edge |
| Edge request history | 1m | Writes the previous minute's per-service request counts and latency histograms to `edge_metrics`, prunes by `monitor.metrics_retention`, writes the current minute at shutdown. | yes; records with a managed edge |
| L4 reconcile | 15s | Same for the L4 load balancer. | with `edge.l4_enabled` |
| Git poller | `git.poll_interval`, 2m | Fetches connected repositories while a dashboard tab is focused. | yes |
| Queued deploys | 5s | Runs webhook and API deploys that waited for the git lock. | yes |
| Scheduled tasks | 1m | Runs due `scheduled_tasks` with `docker compose run --rm`. | yes |
| App ops alerts | 30s | Evaluates `ops_interface.alerts`. | yes |
| Alert engine | `alerting.eval_interval`, 30s | Evaluates rules, sends notifications, sends the heartbeat (`alerting.dead_mans_interval`, 5m). | `alerting.enabled`, or a start on dashboard settings that fail their integrity check while `config.yaml` does not set `alerting.enabled` |
| Certificate watcher | 1h | Copies renewed certificates into run dirs and recreates the services that mount them. Copies a binding of the stored definition only while it has its row, and removes the copy of one without; takes the git lock without waiting for each app's copy, and copies nothing more in that tick once the lock is busy. | with a managed edge |
| Catch-all watch | periodic | Alerts while a catch-all route has no wildcard certificate. | with a managed edge |
| Stale process watch | 1m | Restarts Caddy or `nginx` when a package upgrade replaced the files they run. | yes |
| Docker daemon check | 5m | Compares the daemon seen by the socket proxy and by the `docker` CLI. A mismatch blocks deploys. | yes |
| Volume backups | `backups.schedule`, 24h | Snapshots app volumes, encrypts them, uploads to S3 when set. Keeps every backup after a start on dashboard settings that fail their integrity check. | `backups.enabled` |
| State backup | daily | Encrypted copy of `mooring.db`, uploaded to S3. | with `backups.s3` |
| Image and host scan | `server.image_scan_interval`, 24h | Trivy scans of app images, build checkouts and the server. | yes |
| Image update check | `server.image_update_interval`, 24h | Compares pulled image digests with the registry. | yes |
| Update check | `server.version_check_interval`, 6h | Looks for new Mooring releases and advisories. | yes |
| Disk reclaim | 15m | Above `server.disk_gc_threshold` (75%), prunes dangling images and build cache. | yes |
| Audit retention | `retention.interval`, 6h | Prunes the `events` table. Paused after a start on dashboard settings that fail their integrity check. Also removes sign-in lockout records whose window and lock have ended, paused or not. | yes |
| Service log capture | 15s re-attach | Follows each container's output and keeps it for search. | `server.service_log_enabled` |
| Security logs | continuous; prune every 5m | Collects, redacts and stores security events, runs detection, archives to S3 when set. After a start on dashboard settings that fail their integrity check, removes nothing for its age; the disk cap still applies. | `security_logs.enabled` |
| Block list | on change and expiry | Publishes blocked addresses to the edge. | with a managed edge |
| File flush | 30s | Writes the Activity and Errors stores to disk. | yes |
| Preview cleanup | 6h | Removes previews older than 14 days. | yes |

See [Scaling and self-healing](./scaling-and-self-healing.md), [Alerting](./alerting.md), [Backup and recovery](./backup-and-recovery.md) and [Security monitoring overview](./security-overview.md).

Reload (`systemctl reload mooring`) re-reads `config.yaml` and the newest stored dashboard settings and applies the allowlist, operators, retention settings and the other keys listed under [Reload or restart](./host-file.md#reload-or-restart). Loops are not restarted.

## Data stores

Everything is under the state dir (`/var/lib/mooring`), owned by `mooring`, mode `0700`.

| Path | Format | Contents |
|---|---|---|
| `mooring.db` | SQLite (WAL) | Apps, git settings, stored definitions, deploys, routes, scaling and self-healing state, sessions, audit events, API tokens, alert channels and rules, backup catalog, metrics history, edge request history, block list, dashboard settings versions. Secret columns are encrypted. |
| `security-logs/security.db` | SQLite | Index of security events. |
| `security-logs/detect.db` | SQLite | Detection state: baselines and incidents. |
| `security-logs/` segments | gzip NDJSON, one file per hour | Security events. `feeds/` holds GeoIP and threat lists. |
| `events.jsonl` | JSONL | Activity tab: Mooring's own warnings and errors. |
| `edge-errors.jsonl` | JSONL | Errors tab: 4xx and 5xx responses per route. |
| `events-archive.ndjson` | NDJSON | Security-level audit rows removed from `mooring.db` by retention. |
| `service-logs/` | Segment files | Captured container output. |
| `git/<slug>.git` | Bare git repository | Fetched commits of each app. |
| `backups/` | `.mbk` and snapshot archives | Encrypted backups. |
| `envfiles/` | Text, `0600` | Env file of a running `docker compose` command (`<slug>-<digits>.env`): the app's stored env values, or a copy of its `.env`. Removed afterwards, and at start the files a killed Mooring left. |
| `compose/<slug>/docker-compose.yml` | YAML, `0600` | Each app's generated compose file. Removed when the app is deleted. |
| `compose/<slug>/problems.json` | JSON, `0600` | The rules a deploy checks that the app's deployed `mooring.yaml` breaks, and whether the app is blocked by them, or why the app can't be started (no usable compose file, a refused `.env`). Written at start and after each deploy; absent when there is no problem. Read by the app's page and `mooring doctor`. |
| `deploy-logs/<slug>/` | Text and JSON, `0600` | The last 5 deploy logs of each app: `<id>.log`, the masked output, and `<id>.json`, its record. Removed when the app is deleted. |
| `socket-proxy/`, `ntfy/`, `l4/` | Generated config | Compose files of Mooring's own projects and the `nginx` config. |
| `bin/caddy` | Binary | See [Paths](#paths). |

`mooring.db` is opened with one connection. Schema changes are numbered SQL migrations embedded in the binary and applied at start. A database written by a newer Mooring version is refused.

What is encrypted and with which key is listed under [Secrets and encryption](./security.md#secrets-and-encryption).

## Package map

Code is under `internal/`. `cmd/mooring` holds the CLI and `serve`.

### Control plane

| Package | Purpose |
|---|---|
| `web` | HTTP server: middleware, dashboard pages, API, git connect, fetch and deploy, lifecycle actions, scheduled tasks, previews, app delete. |
| `config` | Loads and validates `config.yaml`, and merges it with the dashboard settings. |
| `yamldiag` | Explains why a YAML file was refused: line, column, hint. |
| `session` | Server-side sessions. |
| `crypto` | argon2id, TOTP, random tokens, constant-time comparison. |
| `secret` | The redacted secret type and the AES-256-GCM cipher. |
| `apitoken` | API tokens: scopes, CIDRs, expiry. |
| `audit` | Writes audit events. |
| `retention` | Prunes and archives audit events. |
| `clockskew` | Detects wall-clock jumps. |
| `security` | Tests only: static checks on the rest of the code. |

### Definition and build

| Package | Purpose |
|---|---|
| `definition` | `mooring.yaml` schema, parsing, validation and the stored versions. |
| `provision` | Generates the compose file from the definition. |
| `compose` | Validator for the generated compose file. |
| `builder` | Generates Dockerfiles per language. |
| `cfgfile` | Renders managed config files (`{{hm.KEY}}` tokens). |
| `secretgen` | Creates `generate:` secrets. |
| `envimport` | `.env` import. |
| `sandbox` | Setup script container. |

### Stores

| Package | Purpose |
|---|---|
| `store` | Opens SQLite and runs migrations. |
| `envstore` | App env, versioned and encrypted. |
| `cfgstore` | Config file templates and certificate bindings. |
| `gitstore` | Repository settings, fetch and deploy state, credentials, webhook tokens. |
| `provstore` | Registry of apps created before git deploys existed. |
| `setupstore` | Setup scripts and their run history. |
| `alertstore` | Alert channels, rules, state and outbox. |
| `cronstore` | Last run of each scheduled task. |
| `backupstore` | State backups and the backup catalog. |
| `settingsstore` | The dashboard settings: signed, append-only versions. |

### Docker and git

| Package | Purpose |
|---|---|
| `docker` | Read-only Docker API client for the socket proxy. |
| `dockerexec` | Runs `docker` and `docker compose` commands; the memory gate and the one-command slot. |
| `socketproxy` | Compose file of the socket proxy and its start. |
| `git` | Hardened `git` commands: fetch, read file, diff, archive. |
| `github` | GitHub OAuth for connecting repositories. |

### Traffic

| Package | Purpose |
|---|---|
| `edge` | Caddy: route store, config renderer, admin API client, process supervisor, DNS plugin install. |
| `l4` | L4 load balancer: route store, `nginx` config renderer, supervisor. |
| `blocklist` | Addresses the edge refuses. |
| `edgemetrics` | Latency and request rate per service from the edge access log, and the per-minute request history. |
| `edgeerr` | 4xx and 5xx log per route. |

### Health, scaling and alerts

| Package | Purpose |
|---|---|
| `monitor` | The poller and its snapshot. |
| `hostmon` | CPU, memory, swap and disk of the server. |
| `hostproc` | Finds supervised processes running replaced files. |
| `ops`, `opsclient` | App ops interface: parsing, adapters, the outbound client. |
| `opsalert` | Conditions on values an app's ops interface reports. |
| `selfheal` | Self-healing state machine and store. |
| `scale` | Scaling controller, capacity guard and store. |
| `startgate` | Paces container starts. |
| `alert`, `alertengine` | Alert rules, channels, evaluator and notifier. |
| `ntfy` | Mooring-hosted ntfy server. |

### Observability and maintenance

| Package | Purpose |
|---|---|
| `eventlog` | Activity tab store. |
| `servicelog` | Captured container output. |
| `deploylog` | Deploy logs on disk: masking, the size cap, the last 5 per app. |
| `siem` | Security logs: parse, redact, enrich, store, query, detect, respond, archive. |
| `imagescan` | Trivy scans of images, checkouts and the server. |
| `imageupdate` | Image update check. |
| `updatecheck` | Mooring release and advisory check. |
| `diskgc` | Disk reclaim. |
| `serverinfo` | Server tab: disk footprint, file viewer, `.deb` cleanup. |
| `backup`, `appbackup`, `backupsched` | Encrypted stream format, volume snapshots, backup schedule. |
| `s3` | S3 client. |
