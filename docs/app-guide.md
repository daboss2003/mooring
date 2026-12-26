# App guide

How to write a `mooring.yaml`, one task at a time. Each task has a complete file you can copy, a
way to check it, and the refusal you are most likely to see. Every key is listed in the
[`mooring.yaml` reference](./definition-file.md).

See also: [`mooring.yaml` reference](./definition-file.md) · [Deploy from Git](./gitops.md) · [Config files and secrets](./config-files-and-secrets.md) · [Deploy your first app](./first-steps.md)

---

## Before you start

- Put `mooring.yaml` at the root of the app's repository. Mooring generates the compose file and
  the Dockerfiles from it; it does not use a `docker-compose.yml` or `Dockerfile` in the repository.
- `metadata.slug` is the app's name on the server. It is read when you connect the repository and
  can't be changed afterwards.
- Check the file before you commit it. `mooring validate` needs no server:

  ```console
  $ mooring validate
  OK: hello (kind=App, compose.source=) is valid
  ```

- To deploy, connect the repository in the dashboard, then press **Fetch now** and
  **Deploy `<commit>`** on the app's repository page. See [deploy from Git](./gitops.md).

## A web service from an image

1. Write `mooring.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: hello
   spec:
     compose:
       services:
         web:
           image: nginx:1.27
           ports:
             - internal: 80
           restart: unless-stopped
     edge:
       routes:
         - hostname: hello.example.com
           service: web
           port: 80
   ```

2. Point the DNS record of `hello.example.com` at the server.
3. Run `mooring validate`, commit, push and deploy.

`ports` lists the ports the container listens on. A port is reachable only from the app's other
services and from the edge, unless it sets `publish: true`. The route sends
`https://hello.example.com` to port 80 of `web`.

Check: the deploy log ends with a line per route and the commit:

```text
✓ hello.example.com → 172.18.0.2:80 (container 3f2a9c1d4b7e)
deployed 4c1e9a7b2d10
```

Common refusal: an image without a tag.

```text
mooring validate: compose: service "web": image "nginx" must pin an explicit tag (no silent :latest)
```

## Build from source

Replace `image` with `build`. Mooring detects the runtime, generates a Dockerfile, and builds the
image on the server at each deploy.

1. Write `mooring.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: shop-api
   spec:
     compose:
       services:
         api:
           build:
             language: node
             version: "22"
             build: npm run build
             start: [node, dist/main.js]
           ports:
             - internal: 3000
           env:
             NODE_ENV: production
           restart: unless-stopped
     edge:
       routes:
         - hostname: api.example.com
           service: api
           port: 3000
   ```

2. Run `mooring validate`, commit, push and deploy.

What the keys do:

- `language` is `node`, `python`, `go`, `ruby`, `php`, `static` or `generic`. Leave it out, or set
  `auto`, to detect the runtime from the files in the build folder (`go.mod`, `package.json`,
  `requirements.txt`, `Gemfile`, `composer.json`, `index.html`).
- `install` defaults to the command for the lockfile in the repository (`npm install`,
  `pnpm install --frozen-lockfile`, `pip install -r requirements.txt`, …). Set it to override.
- `build` runs after the install. `start` is the command the container runs.
- `node`, `python`, `ruby` and `generic` have no default `start`: set it.
- `dir` builds from a subfolder of the repository. Use it for a monorepo.
- `install` and `build` are one line each.

The defaults for each runtime are in the [build reference](./definition-file.md#build).

What Mooring generates:

- A Dockerfile per `build` service, written to `.mooring/Dockerfile.<service>` in the app's
  directory `/var/lib/mooring-apps/<slug>/`.
- The image runs as user `app` (UID 10001). `php` images run Apache and `static` images run nginx
  as those images do.
- An ignore file per Dockerfile (`.mooring/Dockerfile.<service>.dockerignore`) and the root
  `.dockerignore`: the deployed commit's `.dockerignore` with Mooring's `.mooring` lines last, so
  rendered config and secret files are never copied into an image. See
  [files and modes](./config-files-and-secrets.md#files-and-modes).
- Every `build` service gets the variable `MOORING_COMMIT`, the full SHA of the deployed commit.

For a runtime Mooring does not know, use `generic` with a base image:

```yaml
        build:
          language: generic
          base: debian:12-slim
          packages: [ca-certificates]
          install: ./scripts/install.sh
          start: [./bin/server]
```

A static site built by a Node toolchain:

```yaml
        build:
          language: static
          dir: frontend
          build: npm run build
          output: dist
```

Check: the deploy log shows the generated Dockerfile, the build, and one line per image saying
whether this deploy built it or it was unchanged.

```text
generated Dockerfile for api
$ docker compose build api
```

Common refusals:

```text
mooring.yaml:9:9: service "app" build.language generic requires build.base (the base image)
```

At deploy, when `language` is `auto` and no known file is found:

```text
could not detect the app's stack from the repo — set build.language (node|python|go|ruby|php|static|generic) or use build.language: generic with a base image
```

### Static files served as committed

A `static` service without `install` and `build` (set as `language: static`, or detected from
`index.html`) serves its `dir` as it is in the repository. When that folder holds files that are
not meant to be public, the deploy log has one warning per service:

```text
warning: service "site" (static, no build step) serves these repository files as they are: public/.env, public/backup.sql. Remove them from the repository, list them in .dockerignore, or set build.dir to the folder to publish.
```

- The files counted are the commit's files under `dir` that the repository's root
  `.dockerignore` does not exclude, read as Docker's builder reads it. A file that a wildcard `dir`
  names itself counts too: with `dir: "*"`, a `.env` at the root of the repository.
- `.env` and `.env.*` count, except names ending in `.example`, `.sample` or `.template`. So do
  names ending in `.sql`, `.sql.gz`, `.sql.bz2`, `.sql.xz`, `.sql.zst`, `.sql.zip` or `.sql.7z`, and
  key stores ending in `.p12`, `.pfx`, `.jks` or `.ppk`.
- Files ending in `.pem`, `.key` or `.p8`, and `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` and other
  `id_*` files except `*.pub`, count when they hold a private key: PEM
  (`-----BEGIN … PRIVATE KEY-----`), PGP (`-----BEGIN PGP PRIVATE KEY BLOCK-----`) or SSH2
  (`---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`). At most 20 of them are read; a file over 1 MiB or
  a symbolic link is not. With more than 20, the check is incomplete (see below).
- The warning names at most 10 paths, then `and <n> more`.
- It is in the deploy's log and its saved [deploy log](./gitops.md#deploy-logs), and in the journal
  for webhook, API and preview deploys. It never fails the deploy. A `.dockerignore` that Docker
  refuses too gives no warning (the build fails on it), and so does a deploy that is cancelled or
  passes its own deadline.
- The check lists the commit's files under `dir`, or the repository's files when `dir` is not
  set: at most 5000, and at most 8 MiB of file names. When `dir` has a wildcard (`*`, `?`, `[`),
  it lists the folder above the first segment with a wildcard; a wildcard in the first segment
  lists the whole repository. When `dir` names a file, the check looks at that file. When the
  list is cut, every deploy of the service has the incomplete-check warning below.
- With `install` or `build` set, the image serves only `output`, and there is no warning.
- The edge's [path guard](./edge-and-tls.md#path-guard) answers `404` for `.env` and `.sql` paths
  on every route, not for names such as `server.pem`, `tls.key` or `store.p12`.

Limits of the check (Docker itself has none of them):

| Limit | Value |
|---|---|
| `.dockerignore` patterns, Mooring's two lines included | 1000 |
| Bytes in one pattern | 1024 |
| Bytes of all the patterns | 65536 |
| Unicode classes (`\p`, `\P`) in a pattern | None |
| Matching the patterns against the files | 6 seconds, and 8 MiB of folder results |
| Files listed under `dir` | 5000, and 8 MiB of file names |
| Files read for a private key | 20 |
| The whole check | 10 seconds |

Past a `.dockerignore` limit, the warning lists every file that would count, without the
`.dockerignore`:

```text
warning: service "site" (static, no build step) may serve these repository files as they are: public/.env, public/backup.sql. Mooring could not check them against the .dockerignore: it has more than 1000 patterns. Remove them from the repository, make the .dockerignore smaller, or set build.dir to the folder to publish.
```

The reason is one of `it has more than 1000 patterns`, `a pattern is longer than 1024 bytes`,
`its patterns come to more than 65536 bytes`, `a pattern uses a Unicode class (\p or \P)` and
`applying it to the repository's files takes too much work` (6 seconds or 8 MiB of folder results
passed).

When the check did not cover every file, the warning says it is incomplete and names the files
found:

```text
warning: service "site" (static, no build step) may serve these repository files as they are: .env. Mooring's check is incomplete (it ran out of time), so there may be others. Remove them and any other secrets from the repository, or set build.dir to the folder to publish.
```

With nothing found:

```text
warning: service "site" (static, no build step) serves repository files as they are, and Mooring's check of which of them should not be public is incomplete (it looks at the first 5000 of the repository's files only). Remove secrets from the repository, or set build.dir to the folder to publish.
```

The reasons in the parentheses, joined with `; ` in this order:

| Reason | When |
|---|---|
| `it looks at the first <n> of the repository's files only` | `dir` is not set, or lists the whole repository, and the repository has more than 5000 files or more than 8 MiB of file names. |
| `it looks at the first <n> of the files in "<dir>" only` | The folder the check lists for `dir` has more than 5000 files or more than 8 MiB of file names. `<dir>` is that folder from the repository root, without `./` or a trailing `/`: `dir: ./public/` gives `"public"`. With a wildcard it is the folder above the first segment with a wildcard: `dir: assets/x*` gives `"assets"`. |
| `it reads at most 20 of the <n> files that may hold a private key` | More than 20 files under `dir` are named like key files (`.pem`, `.key`, `.p8`, `id_*`) and not excluded by `.dockerignore`. |
| `it ran out of time` | The check, listing the files included, did not finish in 10 seconds. When the listing did not finish, the warning has the form with nothing found. |

In the first two reasons `<n>` is the number of files the check looked at: 5000, or fewer when the
file names passed 8 MiB first (`it looks at the first 4174 of the files in "site" only`). A folder
of exactly 5000 files is checked in full.

When a `.dockerignore` limit was passed too, `Mooring could not check them against the
.dockerignore: <reason>. ` comes before `Mooring's check is incomplete …`.

To clear it: remove the files from the repository, list them in `.dockerignore`, or set `dir` to
the folder that holds only the files to publish. With `dir` set to a folder of 5000 files or
fewer, the 5000-file reason does not appear, whatever the size of the repository. A `dir` with a
wildcard in its first segment (`p*`, `*/static`) is checked against the whole repository, so the
repository's 5000-file reason stays. A service with
`install` or `build` set is not checked.

## A web app with a database

1. Write `mooring.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: notes
   spec:
     compose:
       services:
         web:
           build:
             language: python
             start: [gunicorn, --bind, "0.0.0.0:8000", app:app]
           ports:
             - internal: 8000
           env:
             DB_HOST: db
             DB_NAME: notes
             DB_USER: notes
             DB_PASSWORD: { secret: DB_PASSWORD }
           depends_on: [db]
           restart: unless-stopped
         db:
           image: postgres:16
           env:
             POSTGRES_DB: notes
             POSTGRES_USER: notes
             POSTGRES_PASSWORD: { secret: DB_PASSWORD }
           volumes:
             - name: db_data
               target: /var/lib/postgresql/data
           healthcheck: [pg_isready, -U, notes]
           restart: unless-stopped
     secrets:
       - name: DB_PASSWORD
         generate: password:32
     edge:
       routes:
         - hostname: notes.example.com
           service: web
           port: 8000
   ```

2. Run `mooring validate`, commit, push and deploy.

What the keys do:

- Services reach each other by service name: `web` connects to the host `db`.
- `depends_on: [db]` starts `db` before `web`.
- `volumes` with `name` is a named Docker volume. It keeps its data across deploys. Deleting the
  app deletes it.
- `generate: password:32` creates the password on the first deploy and stores it encrypted. Later
  deploys keep the same value. Both services read it through `{ secret: DB_PASSWORD }`.
- The database has no route and no published port, so it is reachable only from this app.

A volume with `source` instead of `name` is a folder under the app's directory:

```yaml
          - source: data/cache
            target: /app/cache
            read_only: true
```

Write `source` and `target` out in full: a variable (`$`) in either is refused. A `source` can't be
the app's directory itself (`.`) or `.mooring`, and can't be inside another `source` of the app:
`data` and `data/cache` in one app are refused.

Check: the first deploy's log has `minted secret DB_PASSWORD`. The app page shows both services
running.

Common refusals:

```text
mooring.yaml:10:9: service "web" env "DB" references undeclared secret "DB_URL"
```

```text
mooring validate: service "db" replicas 2: "postgres:16" is a stateful image (database, broker or store) — run one copy
```

## Routes and domains

A route sends HTTPS requests for a hostname to a service. The edge gets and renews the certificate.

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: shop
spec:
  compose:
    services:
      web:
        image: ghcr.io/example/shop-web:1.4.0
        ports:
          - internal: 8080
      api:
        image: ghcr.io/example/shop-api:1.4.0
        ports:
          - internal: 3000
  edge:
    routes:
      - hostname: shop.example.com
        service: web
        port: 8080
        hsts: true
      - hostname: shop.example.com
        path_prefix: /api
        service: api
        port: 3000
      - subdomain: admin
        service: web
        port: 8080
        security_headers: true
```

- `hostname` is a full hostname. Its DNS record must point at the server.
- `path_prefix: /api` routes `/api` and everything under it to another service on the same
  hostname.
- `subdomain: admin` becomes `admin.<base domain>`. The base domain is `edge.base_domain` in
  `config.yaml`. Use exactly one of `hostname` and `subdomain` per route.
- `hsts` and `security_headers` add response headers. Both default to `false`.
- An `http://` request for a route is redirected to `https://`. `redirect_http: false` on a route
  serves it over `http://` too ([HTTP and HTTPS](./edge-and-tls.md#http-and-https)).
- The edge answers `404` for hidden files, dumps, backups and key files on every route, before the
  app. `path_guard_allow: [/.nojekyll]` lets a path through; `path_guard: false` turns this off
  for the route ([Path guard](./edge-and-tls.md#path-guard)).
- A deploy replaces the app's routes with the list in the file. Removing a route from the file
  removes it from the edge.

Certificates, wildcard certificates, private CAs and catch-all routes are in
[edge certificates](./edge-certificates.md). Running behind a CDN, load-balancing policies and
TCP/UDP routes are in [proxies and load balancing](./edge-proxies-and-load-balancing.md). The edge
itself is described in [the edge](./edge-and-tls.md).

Check: the deploy log lists each route with `✓`. A route whose service has no running container is
listed with `✗`.

Common refusals:

```text
mooring.yaml:15:18: edge route "shop.example.com" targets unknown service "wbe"
```

At deploy:

```text
hostname "shop.example.com" is already in use by app "other" — pick a different one
subdomain "admin" needs edge.base_domain set in config.yaml or the dashboard settings (e.g. base_domain: mooring.example.com)
```

## Env vars and secrets

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: shop-api
spec:
  compose:
    services:
      api:
        image: ghcr.io/example/shop-api:1.4.0
        ports:
          - internal: 3000
        env:
          LOG_LEVEL: info
          PRICE_LABEL: "from $5"
          DATABASE_URL: { secret: DATABASE_URL }
          SENTRY_DSN: { secret: SENTRY_DSN, optional: true }
          SESSION_KEY: { secret: SESSION_KEY }
        secret_files: [JWT_KEY, JWT_KEY_PUB]
  secrets:
    - name: DATABASE_URL
    - name: SENTRY_DSN
    - name: SESSION_KEY
      generate: hex:32
    - name: JWT_KEY
      generate: ed25519
```

1. Write non-secret values as literals (`LOG_LEVEL: info`).
2. Declare each secret under `spec.secrets` and reference it with `{ secret: NAME }`. The file
   holds the name only.
3. Set the value of a secret without `generate` before the first deploy: on the app's
   **Environment** page in the dashboard, or with `mooring secret import`
   (see [importing a `.env` file](./env-import.md)).
4. Add `optional: true` to deploy without a stored value. The variable is then empty.
5. Use `secret_files` for a secret the app reads from a file. It is mounted at
   `/run/secrets/<name>`.

Storage, generated secrets, config files and file modes are in
[config files and secrets](./config-files-and-secrets.md).

Check: the first deploy's log has `minted secret SESSION_KEY` and `minted secret JWT_KEY`.

Common refusals:

```text
mooring.yaml:10:9: service "api" env "DATABASE_URL" literal must not contain ${...} (use a secret reference)
```

At deploy, when a secret has no stored value:

```text
service "api" env DATABASE_URL: secret "DATABASE_URL" has no value — set it before deploying, or mark it optional: true
```

## Healthchecks

A healthcheck is a command Docker runs inside the container. Self-healing acts on its result, and a
deploy that starts services one at a time waits for each service to become healthy.

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: shop-api
spec:
  compose:
    services:
      api:
        image: ghcr.io/example/shop-api:1.4.0
        ports:
          - internal: 3000
        healthcheck:
          test: [wget, -qO-, http://localhost:3000/health]
          interval: 10s
          timeout: 5s
          retries: 3
          start_period: 60s
        self_healing:
          on_unhealthy: notify
      cache:
        image: redis:7.4
        healthcheck: [redis-cli, ping]
```

1. Write the command as a list of arguments. The program must exist in the image.
2. Use the list form for the command alone, or the mapping form to set the timing.
3. Set `start_period` for a service that starts slowly. Failed checks during it don't count, until
   one check has passed.
4. Set `self_healing.on_unhealthy: notify` to get an alert for a failing healthcheck without a
   restart. The default is `restart`.

Timing defaults and limits are in the [healthcheck reference](./definition-file.md#healthcheck).

Check: the service page shows the container's health as `healthy`.

Common refusals:

```text
mooring.yaml:11:11: healthcheck.test is the command's argv: drop the leading "CMD" (Mooring adds CMD; the shell form is not supported)
```

```text
mooring.yaml:10:9: healthcheck must be an exec array like [wget, -qO-, http://localhost:3000/health] or a mapping with test (the shell string form is not supported)
```

## Scaling and fixed copies

A service runs one copy unless it sets `replicas` or has an enabled `spec.scaling` entry.

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: shop
spec:
  compose:
    services:
      api:
        image: ghcr.io/example/shop-api:1.4.0
        ports:
          - internal: 3000
        mem_limit: 512m
        stop_grace_period: 30s
      worker:
        image: ghcr.io/example/shop-worker:1.4.0
        replicas: 2
        cpus: "0.5"
  edge:
    routes:
      - hostname: api.example.com
        service: api
        port: 3000
  scaling:
    - service: api
      enabled: true
      min: 1
      max: 4
      up_cpu_pct: 70
      down_cpu_pct: 30
      per_replica_mem_mib: 512
      per_replica_cpu_milli: 500
```

- `replicas: 2` runs a fixed two copies of `worker`.
- The `scaling` entry lets Mooring run between 1 and 4 copies of `api`, by CPU and memory use.
- `per_replica_mem_mib` and `per_replica_cpu_milli` are what one copy reserves. An enabled entry needs both; without them the deploy fails when the policy is saved.
- `mem_limit` limits each copy's memory. The memory trigger measures use against it.
- `stop_grace_period` is the time a copy gets to finish its requests when it is stopped.
- Use `replicas` or `scaling` for a service, not both.

Which services can be scaled, how the triggers work and the dashboard controls are in
[scaling and self-healing](./scaling-and-self-healing.md).

Check: the service page shows the number of running copies.

Common refusals:

```text
mooring.yaml:10:19: service "api" sets replicas and is under spec.scaling — use one or the other
```

```text
mooring.yaml:10:19: service "web" replicas 2: volume "/data" is writable — copies can't share it (mount it read_only or run one copy)
```

An enabled `scaling` entry with `max` above 1 is refused for the same services, a writable volume,
a published host port or a stateful image:

```text
mooring.yaml:24:12: service "web" scaling max 3: volume "/data" is writable — copies can't share it (mount it read_only or run one copy)
```

## Release commands

`spec.release` runs one command from a service's new image after the build and before any running
service is replaced. The usual use is a database migration.

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: shop-api
spec:
  compose:
    services:
      api:
        build:
          language: node
          build: npm run build
          start: [node, dist/main.js]
        ports:
          - internal: 3000
        env:
          DATABASE_URL: { secret: DATABASE_URL }
  secrets:
    - name: DATABASE_URL
  release:
    service: api
    command: [node, dist/migrate.js]
    timeout: 5m
```

1. Set `service` to the service whose image holds the command.
2. Write `command` as a list of arguments.
3. Set `timeout` if the command can take longer than 10 minutes (the default). The limit is 1 hour.

How it runs:

- The command runs in a new container of `service`, in place of the service's own command. It has
  the service's env, secrets, volumes, `mem_limit` and `cpus`, and publishes no ports. The container
  is removed afterwards.
- It runs once per deploy, including rollbacks and redeploys of the same commit.
- A service that `service` depends on and that is not running is started first, with the new
  version.
- While it runs, deploys, self-healing, auto-scaling and scheduled tasks of every app on the server
  wait.
- A non-zero exit or the timeout fails the deploy before any service is replaced. The previous
  version keeps running. Mooring puts back the app's compose file exactly as it was before the
  deploy (`release: put back the app's compose file as it was before this deploy`; on a first
  deploy it removes the file) and each build service's previous image. Containers the deploy
  [stopped before writing the release](./gitops.md#what-a-deploy-does) are started again, or
  removed when they can't start next to what runs.
- Services started for the command keep running the new version after a failure. Config files,
  secret files and certificates the deploy wrote stay in place.
- An image that can't be put back is named in the deploy log and keeps the tag
  `<slug>-<service>:mooring-previous`.
- On a PR preview the command runs only when the base app's deployed file sets `previews: true`.

Check: the deploy log shows the command, its output and `release: done`. On failure it shows:

```text
release: the deploy stopped before replacing any service; the previous release keeps running
```

- When the command started dependencies, their names come after `any service`:
  `release: the deploy stopped before replacing any service; db, which it started for the job, runs the new version; the previous release keeps running`.
- When the deploy had stopped containers before writing the release, the line goes on with
  `, except the containers the deploy stopped before writing the new release (shop-web-1): the lines below say what happened to each`.
  Those lines are listed in [When a deploy fails](./gitops.md#when-a-deploy-fails).

Common refusal:

```text
mooring.yaml:10:3: release targets unknown service "web"
```

## Scheduled tasks

A scheduled task runs a service's `command` on an interval, in a new container each time.

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: shop
spec:
  compose:
    services:
      web:
        image: ghcr.io/example/shop-web:1.4.0
        ports:
          - internal: 8080
      cleanup:
        image: ghcr.io/example/shop-web:1.4.0
        command: [python, manage.py, cleanup]
  scheduled_tasks:
    - name: nightly-cleanup
      service: cleanup
      every: 24h
      timeout: 1h
```

1. Add a service for the job. Its `command` is what runs.
2. Add an entry under `spec.scheduled_tasks` that names the service and sets `every`.
3. Set `timeout` if a run can take longer than 30 minutes (the default).

The service is not started with the app; it runs only as the task. Run history, logs and failure
reasons are on the [Scheduled tasks tab](./scheduled-tasks.md).

Check: the **Scheduled tasks** tab lists the run with the result `ok`.

Common refusal: a task that names a service with `ports`.

```text
mooring.yaml:14:16: scheduled_task "nightly-cleanup": service "web" publishes ports (it's a server) — a scheduled one-shot can't serve; use a separate service for the job
```

## Several apps from one repo

A repository can hold `mooring.yaml` and any number of `mooring.<variant>.yaml` files at its root.
Each file is its own app with its own slug, env values, routes and deploys.

1. Add a file per app, for example `mooring.staging.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: shop-staging
   spec:
     compose:
       services:
         web:
           image: ghcr.io/example/shop-web:1.5.0-rc1
           ports:
             - internal: 8080
     edge:
       base_domain: staging
       routes:
         - subdomain: shop
           service: web
           port: 8080
   ```

2. Give each file a different `metadata.slug`.
3. Check each file: `mooring validate --from mooring.staging.yaml`.
4. Connect the repository. When it has more than one file, the dashboard asks which one to connect.
   Connect again, or use **Add as app** on the apps page, to add another.

`edge.base_domain: staging` makes every `subdomain` in this file expand under the base domain named
`staging` in `config.yaml` `edge.base_domains`. The route above becomes `shop.<that domain>`.

Rules:

- A file whose slug is already a repository app opens that app. It does not replace it.
- A file whose slug is already an app deployed without `mooring.yaml` is listed under **Skipped** and is not offered. When no other file can be connected, the connect is refused; nothing is saved.
- A deploy of an app connected to a variant file fails when that file is missing from the commit.
- Two files with the same slug: only the first can be connected.

Common refusal, at deploy:

```text
spec.edge.base_domain "staging" is not a namespace declared in edge.base_domains (config.yaml or the dashboard settings)
```

## What happens on a deploy

Every deploy runs the same steps: a manual deploy, an auto-deploy, a rollback and a PR preview. The
deploy log shows them in this order:

1. The file is read from the repository at the commit and checked. A refused file is shown with its
   line and a hint.
2. Hostnames are expanded from `subdomain`. The deploy fails here, before anything is built, when:
   - a route is declared twice, or its hostname and path are another app's route;
   - a route or cert binding is on the dashboard hostname;
   - a route is on a hostname new to the app that another app has a cert binding for;
   - a catch-all route is new to the app and serves a cert binding of another app that does not
     route that hostname itself, or its base domain does not allow it;
   - a route names a CA not in `edge.cas`;
   - a cert binding is on a hostname another app routes or binds, or one another app's catch-all
     serves and this file does not route;
   - an L4 route's port is another app's;
   - a `spec.scaling` entry breaks a rule, or the ops settings refuse the `ops_interface` block.
3. Missing `generate` secrets are created (`minted secret NAME`), and every required secret is
   checked for a stored value. New secrets that would take the app's stored values over
   [16 MiB](./config-files-and-secrets.md#size-limit), and a `.env` over its
   [value](./config-files-and-secrets.md#value-limits) or
   [work limits](./config-files-and-secrets.md#work-limits), fail the deploy here.
4. Running containers of the app whose bind mounts conflict with the new release are stopped
   (`stopped <container> before writing the new release: …`); they are replaced or removed once
   the new release has started. Then the commit's files are written to the app's directory
   (`extracting <commit> → run dir`), with the generated Dockerfiles, config files and secret
   files. The generated compose file is written to
   `/var/lib/mooring/compose/<slug>/docker-compose.yml`. A `static` service without a build step
   gets a warning here when it serves `.env` files, SQL dumps or private keys
   ([Static files served as committed](#static-files-served-as-committed)).
5. A cert binding no longer in the file is removed, with the certificate and key copied for it
   (`removed the cert binding for <host> (no longer in mooring.yaml)`). For each cert binding, the
   deploy waits up to 2m30s for the edge to get the certificate.
6. Every `build` service is built (`$ docker compose build …`).
7. The release command runs, if `spec.release` is set.
8. Services start one at a time, dependencies first
   (`starting 2 service(s) one at a time: db, web`). Unchanged services are left running
   (`unchanged, left running: …`).
9. The file is stored, and its routes, scaling, self-healing and ops settings are applied.
10. Each route is checked: `✓ <hostname> → <address> (container <id>)`.
11. The log ends with `deployed <commit>`.

- A failure in steps 1 to 7 replaces nothing that is running. The containers stopped in step 4
  are started again, or removed when they can't start next to what runs, and the compose file is
  put back as it was (a failed first deploy leaves none). The repository page shows the update as
  blocked.
- In step 5, the deploy fails before the build when the app's cert binding registrations can't be
  read, also for an app without cert bindings
  (`could not read the app's cert binding records: …`), when a binding's registration can't be
  written (`cert_binding "<host>" (service "<service>") could not be registered: …`), or when
  Mooring can't record that the deploy registered them, also for an app without cert bindings
  (`could not record that this deploy registered the app's cert bindings: …`). The registrations
  are left as they were before the deploy.
- A failure in steps 5 to 8 also removes each cert binding the stored file does not have, with
  the certificate and key copied for it
  (`removed the cert binding for <host> (the deploy failed, and the deployed mooring.yaml doesn't have it)`),
  while no container of the new version may run. One may run once the release command in step 7
  succeeded or started a dependency, once step 8 started a service or a failed start in step 8 left
  a container of the new release (or the app's containers can't be read to tell, unless the start
  check refused every start), or once an
  **all at once** `up` ran Docker Compose, also when it failed. From then on the deploy's bindings
  stay. A binding that had a registration before the deploy is kept and gets the values of that
  registration back, for example a `ca` the deploy changed
  (`put back the cert binding for <host> as it was before this deploy (the deploy failed)`), also
  when the stored file can't be read ([When a deploy fails](./gitops.md#when-a-deploy-fails)).
- When every start in step 8 failed but a failed start left a container of the new release, the
  new compose file stays and the containers stopped in step 4 are removed, not started again
  (`kept the new compose file: a container of the new release of …`). When the app's containers
  can't be read to tell, the new compose file stays and the containers stopped in step 4 are
  started again through the start check
  (`kept the new compose file: this app's containers could not be read …`). Mooring reads the
  containers from Docker at that moment, not from the dashboard's container view. The deploy
  fails.
- In step 8, a service that fails to start or become healthy is reported with `⚠`, and the other
  services still start. A deploy in which no service started is a failed deploy.
- There is no automatic rollback. To go back, use the deploy history; see
  [deploy from Git](./gitops.md).
- Services are built on the server. A build has 45 minutes.
- The output of the last 5 deploys is kept. To read the output of a failed deploy, open the app's
  **Repository** page, then **Deploy logs**, or run `sudo mooring deploy-logs <app>` on the server
  ([deploy logs](./gitops.md#deploy-logs)).

`mooring validate` runs the checks of step 1 and the compose and route checks. Stored secret
values, other apps' hostnames and ports, certificates and the build are checked only at deploy.
