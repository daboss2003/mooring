# `mooring.yaml` reference

`mooring.yaml` (the definition file) describes one app: its services, secrets, routes, scaling and
jobs. This page lists every key with its type, default and allowed values. For how to write the
file task by task, see the [app guide](./app-guide.md).

See also: [App guide](./app-guide.md) · [Config files and secrets](./config-files-and-secrets.md) · [Deploy from Git](./gitops.md) · [Checking and editing `config.yaml`](./config-editing.md)

---

## Smallest valid file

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
```

Check a file before committing it:

```console
$ mooring validate
OK: hello (kind=App, compose.source=) is valid
```

`mooring validate` reads `mooring.yaml` in the current directory. It needs no database and no
running server.

| Flag | Default | Meaning |
|---|---|---|
| `--from FILE` | `mooring.yaml` | The file to check. |
| `--run-dir DIR` | none | The app directory that bind mounts must stay under. |
| `--json` | off | Print the result as JSON. |

| Exit status | Meaning |
|---|---|
| `0` | The file is valid. |
| `1` | The file is refused. |
| `2` | The file can't be read, or the command line is wrong. |

`mooring init --slug NAME [--image IMAGE] [--port N] [--out FILE]` writes a starter file with one
service named `web`. `--image` defaults to `nginx:1.27` and `--out` to `mooring.yaml`. It refuses
to overwrite an existing file, and `--out` must be a relative path.

## Top-level keys

| Key | Type | Required | Meaning |
|---|---|---|---|
| `apiVersion` | string | yes | Must be exactly `mooring/v1`. Any other value is refused. |
| `kind` | string | yes | `App`. |
| `metadata.slug` | string | yes | The app's name: `^[a-z][a-z0-9-]{1,30}$`. Read once, when the repository is connected. A later change to it in the file is ignored. |
| `spec` | mapping | yes | The blocks below. |

`metadata` has no other key.

| Block under `spec` | Type | Required | Configures |
|---|---|---|---|
| [`compose`](#compose) | mapping | yes | The services. |
| [`secrets`](#secrets) | list | no | Secret names, and which ones Mooring generates. |
| [`edge`](#edge) | mapping | no | HTTPS routes and TCP/UDP routes. |
| [`scaling`](#scaling) | list | no | Auto-scaling, one entry per service. |
| [`self_healing`](#self-healing) | mapping | no | Self-healing limits for this app. |
| [`ops_interface`](#ops-interface) | mapping | no | The app's ops endpoint. |
| [`scheduled_tasks`](#scheduled-tasks) | list | no | Commands run on an interval. |
| [`git`](#git) | mapping | no | Accepted, has no effect. |
| [`setup`](#setup) | mapping | no | A setup script. |
| [`release`](#release) | mapping | no | A command run before each deploy replaces any service. |

## File rules

| Rule | Detail |
|---|---|
| Location | The repository root. Files in subfolders are not read. |
| Name | `mooring.yaml`, or `mooring.<variant>.yaml` where `<variant>` matches `[a-z0-9][a-z0-9-]*`. `.yml` is accepted. Each file is its own app. |
| Size | At most 512 KiB. |
| Documents | Exactly one YAML document. A second document (`---`) is refused. |
| Unknown keys | Refused at every level. |
| Duplicate keys | Refused. |
| Anchors, aliases, merge keys | `&name`, `*name` and `<<` are refused. |
| Tags | An explicit YAML tag other than `!!str` (`!!binary`, `!!int`, `!custom`, …) is refused at its line and column: `YAML tags (!!binary) are not allowed in a definition: write the plain value instead`. A long or unusual tag is shown as `!tag`. `!!str`, its long form `!<tag:yaml.org,2002:str>` and a bare `!` are accepted. The same applies to a `kind: Host` file. An app deployed before v0.42.0 from a file with a tag keeps running; its next deploy is refused until the tag is removed. A [rollback](./gitops.md#roll-back) to a commit whose file has a tag is refused. |
| Variables (`$`) | Any `$`, `$$` included, is refused in a volume's `source` and `target` and in a `config_files` or `cert_bindings` `mount`. See [where a variable is not allowed](./config-files-and-secrets.md#where-a-variable-is-not-allowed). In `command` and `healthcheck` arguments, `${NAME}` is filled in by Docker Compose and counts toward the [limits of the compose file](./config-files-and-secrets.md#limits-of-the-compose-file) and the [work limits](./config-files-and-secrets.md#work-limits). |
| Path length | A volume's `source` and `target` and a `config_files` or `cert_bindings` `mount`: at most 4096 bytes, and 255 bytes between slashes. |
| Booleans | `true` or `false` without quotes. `"true"` and `1` are refused. |
| Reserved key names | See below. |

A mapping key with one of these names is refused anywhere in the file, including an `env` variable
name and a `bindings` key: `encryption_key`, `encryption_key_previous`, `ip_allowlist`,
`trusted_proxies`, `trust_proxy`, `bind_addr`, `bind`, `auth`, `password_hash`, `totp_secret`,
`username`, `acme_email`. The match is case-sensitive: `USERNAME` is accepted.

What a deploy does with the file at the deployed commit:

| Repository contents | Result |
|---|---|
| The app's file is at the root | It is parsed and deployed. |
| No root `mooring.yaml`, but a `mooring*.yaml` or `mooring*.yml` in a subfolder | The deploy fails and names that file. |
| No mooring file anywhere | Mooring deploys one service named `app`, built from the stack detected at the root. The deploy fails if no stack is detected. |
| The app was connected to a variant file and that file is missing | The deploy fails. |

## Refused files

A refused file is reported as `file:line:column`, with the line, a caret and, where there is one, a
hint. `mooring validate`, the deploy log and the setup upload show this form.

```console
$ mooring validate
mooring.yaml:14:9: unknown key "servce" in spec.edge.routes[0]
  13 |       - hostname: shop.example.com
  14 |         servce: web
     |         ^
   hint: did you mean service?
```

```console
$ mooring validate
mooring.yaml:8:12: YAML anchors (&ref) are not allowed in a definition
  7 |     services:
  8 |       web: &base
    |            ^
```

Every YAML, unknown-key and type problem in the file is listed. Of the values that validation
refuses, only the first is listed. The message forms are described in
[reading the errors](./config-editing.md#reading-the-errors).

## Editor support

A JSON Schema for `mooring.yaml` is published at
`https://daboss2003.github.io/mooring/schema/mooring.schema.json`. Use it in one of two ways:

- Put this comment on the first line of the file. `mooring init` writes it.

  ```yaml
  # yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/mooring.schema.json
  ```

- Map `mooring.yaml` and `mooring.*.yaml` to that URL in the editor's `yaml.schemas` setting.

`mooring config schema mooring` prints the schema. The schema is an editor aid. `mooring validate`
decides whether a file is valid. The two differ:

- The editor cannot check what `mooring validate` refuses: a missing required key (a key with no
  value counts as missing), a number or duration outside its range, a name that does not match its
  pattern (`metadata.slug`, a secret name, a hostname), and rules between keys (`image` and `build`
  together, a route to a service that does not exist).
- The editor flags these, which `mooring validate` accepts:
  - A fraction under a whole-number key (`replicas: 2.5`). Mooring drops the fraction.
  - A number written with `_` between digits or in binary (`8_080`, `0b1010`). The editor reads it
    as text.
- An explicit YAML tag (`!!binary`, `!custom`) is refused by `mooring validate`
  ([File rules](#file-rules)), whatever the editor shows for it.

The schema accepts a key with no value (`env:`, `routes: ~`), an unquoted number or boolean under a
text key (`ref: 1.2`, `mem_limit: 1073741824`), and `yes`, `no`, `on` and `off` for a `bool`. A
quoted `"true"` or `"false"` is flagged, and `mooring validate` refuses it.

## Compose

Mooring generates the app's compose file from `spec.compose.services`. A compose file or a
Dockerfile in the repository is not used.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `source` | string | `generated` | `generated` is the only value. |
| `services` | mapping | required | 1 to 20 services, keyed by name. A name matches `^[a-z0-9][a-z0-9_-]{0,62}$`. |
| `path`, `inline` | string | — | Refused when set. |

## Services

Keys of `spec.compose.services.<name>`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `image` | string | — | The image to pull. Needs a tag (`nginx:1.27`) or a digest (`name@sha256:<64 hex>`). Set exactly one of `image` and `build`. |
| `build` | mapping | — | Build the image from the repository. See [Build](#build). |
| `ports` | list | none | See [Ports](#ports). |
| `volumes` | list | none | See [Volumes](#volumes). |
| `env` | mapping | none | See [Env](#env). |
| `secret_files` | list of strings | none | Declared secret names. Each is mounted read-only as the file `/run/secrets/<name>`. |
| `config_files` | list | none | See [Config files](#config-files). |
| `cert_bindings` | list | none | See [Cert bindings](#cert-bindings). |
| `command` | list of strings | image default | The container command, as an argument list. No shell. An argument can't be empty or contain a newline. An argument `"<<"` is passed as it is. `${NAME}` is filled in with the app's value `NAME`; write `$$` for a literal `$`. |
| `healthcheck` | list or mapping | none | See [Healthcheck](#healthcheck). |
| `self_healing.on_unhealthy` | string | `restart` | `restart` or `notify`. With `notify`, a failing healthcheck raises an alert and the service is not restarted for it. A container that exits is still restarted. |
| `restart` | string | Docker's (`no`) | `no`, `always`, `on-failure` or `unless-stopped`. A stopped container with a policy other than `no` counts as live for [the start check](./security.md#the-start-check). |
| `depends_on` | list of strings | none | Services of this app that start first. A service can't depend on itself. A cycle is refused. |
| `ops_interface` | mapping | none | This service's ops endpoint. See [Ops interface](#ops-interface). |
| `mem_limit` | string | no limit | Memory limit per copy: a number with an optional unit `b`, `k`, `m`, `g`, `t` (`768m`, `1g`). |
| `mem_reservation` | string | none | Soft memory reservation per copy. Same form as `mem_limit`. |
| `stop_grace_period` | duration | Docker's (10s) | Time between `SIGTERM` and `SIGKILL` when a container is stopped (`60s`, `1m30s`). |
| `ulimits.nofile.soft`, `ulimits.nofile.hard` | int | Docker's | Open-file limit. Both are required when `ulimits` is set. `1 ≤ soft ≤ hard ≤ 1073741824`. `nofile` is the only limit. |
| `replicas` | int | 1 copy | A fixed number of copies, `1`–`20`. See the limits below. |
| `cpus` | string | no limit | CPU limit per copy in cores, at most two decimals (`"0.5"`, `"2"`). |
| `logs.retain` | duration | server default (48h) | How far back captured logs are kept (`72h`, `30d`). Capped by `server.service_log_max_retain`. |
| `logs.max_lines` | int | server default (2000) | Most recent captured lines kept, `1`–`10000000`. Capped by `server.service_log_max_lines`. |
| `shm_size` | string | Docker's (64 MB) | Size of `/dev/shm`. Same form as `mem_limit`. |
| `net_raw` | bool | `false` | `true` keeps Docker's `NET_RAW` capability (raw sockets). With `false` the service runs with `cap_drop: [NET_RAW]`. See below. |

`replicas` above 1 is refused for a service that has a writable volume, publishes a host port, or
uses a database, broker or store image. The same holds for an enabled `spec.scaling` entry that
allows more than one copy ([Scaling](#scaling)). `replicas` is refused together with a
`spec.scaling` entry or a scheduled task for the same service. A PR preview runs one copy and
ignores `logs`.

Without `net_raw: true` a service can't open raw sockets:

| Tool | Without `NET_RAW` |
|---|---|
| `ping` in Alpine and other busybox images | Works. |
| `ping` in Debian and Ubuntu based images | Does not start: `ping: Operation not permitted`. Their `/bin/ping` carries the `cap_net_raw` file capability. |
| `tcpdump`, `arping`, `nmap` | Need `NET_RAW`. |

Set `net_raw: true` on a service that needs one of them. The rule applies to services, scheduled
tasks, release jobs and PR previews. The containers of an app deployed before v0.38.0 are
recreated once at its next deploy.

Each value of a service that holds a variable (a `{ secret: NAME }` env value, a `${…}` in
`command` or `healthcheck`) counts once for each of its `replicas` toward the 16 MiB
[limit of the compose file](./config-files-and-secrets.md#limits-of-the-compose-file). Each
reference counts at least 4 KiB: a service with `replicas: 20` can hold at most about 200
references, fewer when the file has others.

Mooring sets `MOORING_COMMIT` (the deployed commit's full SHA) on every service that has `build`.

### Build

Keys of `services.<name>.build`. Mooring generates the Dockerfile.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `language` | string | `auto` | `auto`, `node`, `python`, `go`, `ruby`, `php`, `static` or `generic`. `auto` detects the runtime from the files in `dir`. |
| `version` | string | per runtime | The runtime version, used as the base image tag (`"22"`). |
| `dir` | string | repository root | Subfolder to build from. Relative, no `..`. No white space, `$`, `\` or quotes, and no `--` at the start ([Build paths](#build-paths)). |
| `base` | string | — | Base image. Required with `generic`, refused with any other language. |
| `install` | string | per runtime | Dependency install command. One line. |
| `build` | string | per runtime | Build command. One line. |
| `start` | list of strings | per runtime | The image's start command, as an argument list. |
| `env` | mapping | none | Variables set in the image (`ENV`). Values are strings, one line each. |
| `packages` | list of strings | none | OS packages to install. A name matches `^[A-Za-z0-9][A-Za-z0-9.+_-]*$`. |
| `output` | string | `dist` | `static` with `install` or `build` set: the folder the build writes, which the image serves. Without them the image serves `dir` as is, and the deploy log warns about `.env` files, SQL dumps and private keys in it ([Static files served as committed](./app-guide.md#static-files-served-as-committed)). Relative, no `..`. No white space, `$`, `\` or quotes ([Build paths](#build-paths)). |
| `run_as_nonroot` | bool | `true` | Run the image as user `app` (UID and GID 10001). `php` and `static` images ignore it. |

Runtime defaults:

| `language` | Detected by | Base image | Default `install` | Default `build` | Default `start` |
|---|---|---|---|---|---|
| `go` | `go.mod` | `golang:1.23-alpine`, then `alpine:3` | `go mod download` | `CGO_ENABLED=0 go build -o /out/app ./...` | `/app/app` |
| `node` | `package.json` | `node:20-alpine` | from the lockfile | none | none |
| `python` | `requirements.txt`, `pyproject.toml`, `Pipfile` | `python:3.12-slim` | from the lockfile | none | none |
| `ruby` | `Gemfile` | `ruby:3.3-alpine` | `bundle install` | none | none |
| `php` | `composer.json`, `index.php` | `php:8.3-apache` | none | none | Apache |
| `static` | `index.html` | `nginx:alpine` (`node:20-alpine` to build) | from the lockfile when a build runs | none | nginx |
| `generic` | never | `base` | none | none | none |

`auto` tries the runtimes in the order of the table. A runtime with no default `start` runs the
base image's own command unless `start` is set.

| Lockfile in `dir` | Default `install` |
|---|---|
| `pnpm-lock.yaml` | `pnpm install --frozen-lockfile` |
| `yarn.lock` and `.yarnrc.yml` | `yarn install --immutable` |
| `yarn.lock` | `yarn install --frozen-lockfile` |
| `package-lock.json`, `npm-shrinkwrap.json`, or none | `npm install` |
| `poetry.lock` | `poetry install --only main --no-root`, into the system interpreter |
| `Pipfile.lock` | `pipenv install --deploy --system` |
| `Pipfile` | `pipenv install --system` |
| none (Python) | `pip install --no-cache-dir -r requirements.txt` |

A `node` image drops development dependencies after the build when the install command starts with
the detected package manager (`pnpm prune --prod`, `yarn install --production`,
`npm prune --omit=dev`). Yarn with `.yarnrc.yml` does not prune.

#### Build paths

`build.dir` and `build.output` go into the generated Dockerfile's `COPY` lines. `mooring validate`
and a deploy refuse a value with white space, `$`, `\` or a quote (`'` or `"`), and a `build.dir`
that starts with `--`, at its key:

```text
mooring.yaml:12:16: service "site" build.dir "public ." contains white space, which the generated Dockerfile's COPY would read as more than one path: rename the folder so its path has none
mooring.yaml:12:16: service "site" build.dir "${NOPE:-.}" contains $, which Docker reads as a variable in a COPY path: rename the folder so its path has none
mooring.yaml:12:16: service "site" build.dir "\\." contains \, which Docker reads as an escape in a COPY path: rename the folder so its path has none
mooring.yaml:12:16: service "site" build.dir "'.'" contains a quote, which Docker removes from a COPY path: rename the folder so its path has none
mooring.yaml:12:16: service "site" build.dir "--chown=0:0" starts with "--", which the generated Dockerfile's COPY would read as an option: rename the folder so its path doesn't start with "--"
```

- `build.output` gets the first four messages, with `build.output`. It has no rule for `--`.
- A single leading `-` is accepted (`-site`, `./-x`).
- A definition stored before these rules fails its next deploy when the Dockerfile is generated,
  for every `language`, with the same text after `service "site": `
  (`generate Dockerfile: service "site": build.dir "public ." contains white space, …`). No
  Dockerfile is written.
- A [rollback](./gitops.md#roll-back) to a commit whose `mooring.yaml` breaks these rules is
  refused.

### Ports

Entries of `services.<name>.ports`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `internal` | int | required | The container port, `1`–`65535`. Not `9000`, `2019` or `2375`. |
| `publish` | bool | `false` | Publish the port on the server, on `127.0.0.1`. |
| `public` | bool | `false` | With `publish`: publish on all interfaces. |
| `protocol` | string | `tcp` | `tcp` or `udp`. |
| `published` | int | `internal` | With `publish`: the server port. Not `80`, `443`, `2019`, `2375`, `9000` or `9001`. |

A port that is not published is reachable from the app's other services and from the edge. Server
ports `80`, `443`, `2019`, `2375`, `9000` and `9001` can't be published, also when `published` is
left out and `internal` is one of them. A server port can't also be the `listen` port of one of
the app's `l4_routes`.

At deploy, the ports of Mooring's own listeners in `config.yaml` can't be published either:
`bind_addr`, `admin.edge_listen`, `docker.proxy_addr`, and `admin.listen` when it is a TCP
address. The message names the key:

```text
publishing host port 9100 is not allowed: Mooring listens on it (docker.proxy_addr in /etc/mooring/config.yaml); publish a different host port
```

`mooring validate` does not read `config.yaml` and does not check these.

### Volumes

Entries of `services.<name>.volumes`. Set exactly one of `name` and `source`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | — | A named volume: `^[a-z0-9][a-z0-9_-]{0,62}$`, at least two characters. |
| `source` | string | — | A folder under the app's directory `/var/lib/mooring-apps/<slug>/`. Relative, no `..`, no `:`, no `$`. Created when missing. See the rules below. |
| `target` | string | required | Absolute path in the container. No `:`, no `$`. |
| `read_only` | bool | `false` | Mount read-only. |

Rules for `source`:

- It can't be the app's directory itself (`.`), the folder `.mooring` or anything in it, or
  `docker-compose.yml` or `.dockerignore` at the top of the app's directory.
- It can't be inside another `source` of the same app, in the same service or another one. The
  same `source` in two services is allowed.
- `source` and `target` are at most 4096 bytes, and 255 bytes between slashes.

These rules apply to every `mooring.yaml` a deploy, rollback or preview reads, and to
`mooring validate`. For an app deployed before v0.35.0 that breaks one, see
[apps Mooring can't start or deploy again](./installation.md#apps-mooring-cant-start-or-deploy-again).

Each time a container of the app starts, Mooring also checks the bind sources of the app's
live containers: running ones, and stopped ones with a `restart` policy other than `no`. See
[the start check](./security.md#the-start-check).

### Env

`services.<name>.env` maps a variable name (`^[A-Za-z_][A-Za-z0-9_]*$`) to a value.

| Value | Type | Meaning |
|---|---|---|
| a scalar | string | A literal. It reaches the container as written. It can't contain `${` or a newline. |
| `{ secret: NAME }` | mapping | The value stored for the declared secret `NAME`. The deploy fails when no value is stored. |
| `{ secret: NAME, optional: true }` | mapping | As above, but the variable is empty when no value is stored. `optional` defaults to `false`. |

`MOORING_COMMIT` can't be set. See [env values and secrets](./config-files-and-secrets.md#env-values).

### Config files

Entries of `services.<name>.config_files`. See [config files](./config-files-and-secrets.md#config-files).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `repo` | string | — | Path of the file in the repository, read at the deployed commit. Relative, no `..`. Set exactly one of `repo` and `template`. |
| `template` | string | — | The file's content, inline. |
| `mount` | string | required | Absolute path in the container. No `$`. Mounted read-only. |
| `bindings` | mapping | none | Values for the file's `{{hm.KEY}}` tokens. A key matches `^[A-Za-z0-9_-]+$`. |

A binding value is one of:

| Value | Resolves to |
|---|---|
| a scalar | The literal. |
| `{ secret: NAME }` | The stored value of the declared secret `NAME`. |
| `{ env: KEY }` | The value of this service's `env` entry `KEY`. |
| `{ app: slug }` | The app's slug. `slug` is the only field. |
| `{ cert: HOST.crt }`, `{ cert: HOST.key }` | The container path of `tls.crt` or `tls.key` of this service's cert binding for `HOST`. |

`{ cert: HOST.ca }` is accepted and resolves to `<mount>/tls.ca`, but no `tls.ca` file is written.

### Cert bindings

Entries of `services.<name>.cert_bindings`. See [edge certificates](./edge-certificates.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `hostname` | string | — | The hostname the edge gets a certificate for. A full name, no wildcard. Set exactly one of `hostname` and `subdomain`. |
| `subdomain` | string | — | One DNS label, expanded to `<subdomain>.<base domain>`. `"*"` is refused here. |
| `base_domain` | string | `spec.edge.base_domain` | With `subdomain` only: the name of a base domain from `config.yaml` `edge.base_domains`. |
| `mount` | string | required | Absolute folder in the container. No `$`. Holds `tls.crt` and `tls.key`, read-only. |
| `ca` | string | `edge.acme_ca` | Name of a CA from `config.yaml` `edge.cas`: `^[a-z][a-z0-9-]{0,30}$`. An undefined name fails the deploy. A CA removed from `edge.cas` after the deploy leaves the hostname without a certificate ([Hostnames the edge leaves out](./edge-and-tls.md#hostnames-the-edge-leaves-out)). |

The hostname must not be the dashboard hostname, nor a hostname another app routes or has a cert
binding for, compared in any case with one trailing dot ignored. Nor may it be exactly one label
below the base domain of another app's catch-all route (`subdomain: "*"`), unless this app routes
the hostname itself, on any path, in the `mooring.yaml` being deployed: a route and a cert binding
added in one commit deploy, and a commit that removes the route but keeps the binding is refused.
When the deploy that adds them fails before a container of the new version may run, the binding
is removed again ([When a deploy fails](./gitops.md#when-a-deploy-fails)).
A deploy that breaks this fails before the build:
`cert_binding "…" is the dashboard hostname — pick a different one`,
`cert_binding "…" is used by app "…" — a cert binding can only name this app's own hostnames or one no other app uses` or
`cert_binding "…" is served by app "…"'s catch-all route "*.…" — a cert binding can only name this app's own hostnames or one no other app uses`.
Removing an entry and deploying removes the cert binding. See
[Hostnames a cert binding may name](./edge-certificates.md#hostnames-a-cert-binding-may-name).

### Healthcheck

`services.<name>.healthcheck` is a command run inside the container, as an argument list. Mooring
runs it without a shell. Write it as a list, or as a mapping to set the timing:

```yaml
        healthcheck: [redis-cli, ping]
```

```yaml
        healthcheck:
          test: [wget, -qO-, http://localhost:3000/health]
          interval: 10s
          timeout: 5s
          retries: 3
          start_period: 60s
```

| Key | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `test` | list of strings | required | non-empty | The command. No leading `CMD`, `CMD-SHELL` or `NONE`. `${NAME}` is filled in as in `command`. |
| `interval` | duration | `30s` | `1s`–`10m` | Time between checks. |
| `timeout` | duration | `30s` | `1s`–`5m` | Time one check may run. |
| `retries` | int | `3` | `1`–`20` | Consecutive failed checks before the container is `unhealthy`. |
| `start_period` | duration | `0s` | `0s`–`30m` | Start-up time during which failed checks don't count. |

An unset timing key uses the image's own `HEALTHCHECK` value when it has one, otherwise the default
in the table. A string (`test: "curl … || exit 1"`), `start_interval` and `disable` are not
supported. `healthcheck: []` means no healthcheck.

## Secrets

Entries of `spec.secrets`. The file holds names, never values. See
[secrets](./config-files-and-secrets.md#secrets).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | `^[A-Za-z_][A-Za-z0-9_]{0,63}$`. Every `{ secret: NAME }` and `secret_files` entry must name a declared secret. |
| `generate` | string | none | Mooring creates the value on the first deploy where none is stored. |

| `generate` | Value created |
|---|---|
| `hex:N` | `N` random bytes as hex. `N` is `16`–`1024`. |
| `base64:N` | `N` random bytes as base64. `N` is `16`–`1024`. |
| `password:N` | `N` letters and digits, without `0`, `O`, `1`, `l`, `I`. `N` is `16`–`256`. |
| `rsa:2048`, `rsa:3072`, `rsa:4096` | An RSA private key (PEM) in `NAME`, and its public key in `NAME_PUB`. |
| `ed25519` | An Ed25519 private key (PEM) in `NAME`, and its public key in `NAME_PUB`. |

- A keypair is created only while neither `NAME` nor `NAME_PUB` has a value. To get a new pair,
  remove both on the Environment page and deploy
  ([generated secrets](./config-files-and-secrets.md#generated-secrets)).
- A PR preview keeps only the secrets its pull request's `mooring.yaml` declares or uses: every
  name in `spec.secrets`, `NAME_PUB` of a keypair, and every `{ secret: NAME }`, `secret_files`
  entry and `ops_interface.secret`. A push removes the others, also secrets set by hand on the
  preview ([previews](./config-files-and-secrets.md#previews)).

An app has at most 1024 entries with `generate`, and at most 64 of them are keypairs (`rsa:` or
`ed25519`). A file over a limit is refused at the first entry past it:

```text
mooring.yaml:2061:7: secret "G1025": an app may have at most 1024 generate: secrets, and this file has 1025; remove the ones the app does not use
mooring.yaml:141:7: secret "K65": an app may have at most 64 generate: keypairs (rsa: or ed25519), and this file has 65; remove the ones the app does not use
```

A secret name may be declared only once, and may not be the public half of a keypair: a keypair
`K` also makes the secret `K_PUB`. Such a file is refused at the entry:

```text
mooring.yaml:11:7: secret "K_PUB": a keypair secret "K" already makes K_PUB (its public half); rename one of them
mooring.yaml:14:7: secret "DB" is declared twice; remove one of them
```

An app deployed with more keeps running; a deploy of a file over a limit is refused
([apps Mooring can't start or deploy again](./installation.md#apps-mooring-cant-start-or-deploy-again)).
Generated values count toward the
[16 MiB of stored values an app may have](./config-files-and-secrets.md#size-limit).

## Edge

| Key | Type | Default | Meaning |
|---|---|---|---|
| `base_domain` | string | the default base domain | Name of a base domain from `config.yaml` `edge.base_domains`, used by every `subdomain` in the app. A name (`^[a-z][a-z0-9-]{0,30}$`), not a domain. An undeclared name fails the deploy. |
| `routes` | list | none | HTTPS routes. See [Edge routes](#edge-routes). |
| `l4_routes` | list | none | TCP and UDP routes. See [L4 routes](#l4-routes). |

### Edge routes

Entries of `spec.edge.routes`. A deploy replaces the app's routes with the file's list. See
[the edge](./edge-and-tls.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `hostname` | string | — | The public hostname. A full name, no wildcard. Set exactly one of `hostname` and `subdomain`. |
| `subdomain` | string | — | One DNS label, expanded to `<subdomain>.<base domain>`. `"*"` makes the route the base domain's [catch-all](./edge-certificates.md). |
| `base_domain` | string | `spec.edge.base_domain` | With `subdomain` only: the name of a base domain from `config.yaml`. |
| `service` | string | required | The service of this app that receives the requests. |
| `port` | int | `80` | The service's container port. Not `9000`, `2019` or `2375`. |
| `path_prefix` | string | all paths | Route only this path and everything under it (`/api`). Starts with `/`, no `..`. |
| `hsts` | bool | `false` | Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses, and the two `security_headers` headers. |
| `security_headers` | bool | `false` | Send `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. |
| `redirect_http` | bool | `true` | `false` serves `http://` requests for this route's hostname and path instead of redirecting them to `https://`. |
| `path_guard` | bool | `true` | `false` turns the edge's [path guard](./edge-and-tls.md#path-guard) off for this route: requests for hidden files, dumps, backups, key files and definition files reach the app. A `.` or `..` segment followed by `;` or `\`, and a request target that doesn't start with `/`, still get `404` ([Dot segments with a semicolon or backslash](./edge-and-tls.md#dot-segments-with-a-semicolon-or-backslash)). |
| `path_guard_allow` | list of strings | none | Paths the path guard lets through on this route: an exact path (`/.nojekyll`) or a folder and every path under it (`/downloads/*`). Refused together with `path_guard: false`. See [Path guard entries](#path-guard-entries). |
| `upstream_scheme` | string | `http` | `http` or `https`: how the edge connects to the service. |
| `ca` | string | `edge.acme_ca` | Name of a CA from `config.yaml` `edge.cas`. An undefined name fails the deploy. A CA removed from `edge.cas` after the deploy leaves the hostname not served ([Hostnames the edge leaves out](./edge-and-tls.md#hostnames-the-edge-leaves-out)). Ignored on a catch-all route. |
| `lb` | string | `least_conn` | How a copy is chosen when the service runs several: `least_conn`, `round_robin`, `ip_hash` or `cookie`. |

Each route needs its own hostname and `path_prefix` pair. Hostnames are compared in any case, with
one trailing dot ignored; paths with trailing slashes ignored, so `""` and `/` are one path, and so are
`/api` and `/api/`. Two `subdomain` routes with the same subdomain and base domain are the same
hostname. A route declared twice is refused at its second entry:

```yaml
    routes:
      - hostname: shop.example.com
        path_prefix: /api
        service: api
        port: 3000
      - hostname: shop.example.com
        path_prefix: /api/
        service: web
        port: 8080
```

```text
mooring.yaml:21:9: edge route "shop.example.com/api/" is declared twice — keep one
```

`mooring validate` and a deploy refuse it, the deploy before the build. A deploy also refuses a
`subdomain` route that expands to the hostname and path of another route, such as `subdomain: api`
beside `hostname: api.<base domain>`. A `mooring.yaml` stored before v0.38.0 with a route declared
twice still reads, and the app keeps running; its next deploy, a rollback to it, and every
dashboard save that stores the app's definition (the **Auto-scaling** panel, **Managed config
files**) are refused with the same message. The app is listed as
[an app that can't be deployed again](./installation.md#apps-mooring-cant-start-or-deploy-again).

A deploy fails before the build when a route's hostname:

| Is | Message |
|---|---|
| Routed with the same `path_prefix` by another app | `hostname "…" is already in use by app "…" — pick a different one` |
| The dashboard hostname | `route "…" is the dashboard hostname — pick a different one` |
| A cert binding of another app, and not already a hostname of this app's routes | `route "…" is a cert binding of app "…" — pick a different one` |
| A catch-all (`subdomain: "*"`) the app does not have yet, while another app has a cert binding exactly one label below its base domain and has no route on that hostname | `catch-all route "*.…" would serve "…", a cert binding of app "…" — remove that binding first or pick a different namespace` |

#### Path guard entries

Rules for the entries of `path_guard_allow`:

- At most 32 entries. Each starts with `/` and is at most 256 bytes of UTF-8.
- An exact path, or a folder followed by `/*` for every path under it. A `*` anywhere else is
  refused, and so is an entry that covers every path of the route: a bare `/*`, or the route's
  `path_prefix` followed by `/*` in any letter case (use `path_guard: false`).
- None of `%` `{` `}` `?` `[` `]` `\` `;` `,`, no empty segment (`//`), no `.` or `..` segment.
- No control or invisible character: C0 and C1 control characters, `DEL`, U+2028, U+2029, and
  format characters such as U+200B, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069, U+061C,
  U+FEFF, U+00AD, U+2060 and the tag characters. U+200C (zero-width non-joiner) and U+200D
  (zero-width joiner) are accepted.
- Inside the route's `path_prefix`: on a route with `path_prefix: /api`, `/api/export.sql` or
  `/api/docs/*`.
- An entry is compared like the guard: letter case ignored, on the resolved path. It does not
  exempt a path from the
  [dot-segment rule](./edge-and-tls.md#dot-segments-with-a-semicolon-or-backslash).
- `path_guard_allow: []` is the same as no list.
- A stored route whose entries break a rule is guarded with no list until its app is deployed
  with entries that pass ([Turn the guard off or let paths through](./edge-and-tls.md#turn-the-guard-off-or-let-paths-through)).

`mooring validate` and a deploy refuse an entry that breaks a rule, at its line:

```text
mooring.yaml:23:41: edge route "shop.example.com": path_guard_allow entry "/a%2e" contains "%" (none of % { } ? [ ] \ ; , may be used)
mooring.yaml:32:9: edge route "files.example.com": path_guard_allow can't be used with path_guard: false — the guard is off for the whole route; remove one of them
```

| Message after `edge route "<host>": ` | Cause |
|---|---|
| `path_guard_allow has 33 entries; at most 32 are allowed` | Too many entries. |
| `path_guard_allow entry "…" must start with "/"` | A relative entry. |
| `path_guard_allow entry "…" is longer than 256 bytes` | The entry is too long. |
| `path_guard_allow entry "…" is not valid UTF-8` | Bytes that are not UTF-8. |
| `path_guard_allow entry "…" contains the control or invisible character U+0009` | A tab, a newline, another control character or an invisible format character; the message names its code point. |
| `path_guard_allow entry "…" contains "%" (none of % { } ? [ ] \ ; , may be used)` | A refused character; the message names it. |
| `path_guard_allow entry "/*" would let every path through; use path_guard: false to turn the guard off` | A bare `/*`. |
| `path_guard_allow entry "/api/*" would let every path of the route through; use path_guard: false to turn the guard off` | The route's `path_prefix` followed by `/*`, in any letter case. |
| `path_guard_allow entry "…" may use "*" only as a trailing "/*"` | A `*` that is not one trailing `/*`. |
| `path_guard_allow entry "…" has an empty segment ("//")` | Two slashes in a row. |
| `path_guard_allow entry "…" has a ".." segment` | A `.` or `..` segment; the message names it. |
| `path_guard_allow entry "…" is outside the route's path_prefix "/api"` | The entry is not the route's `path_prefix` or a path under it. |
| `path_guard_allow can't be used with path_guard: false — the guard is off for the whole route; remove one of them` | Both keys on one route. |

`<host>` is the route's `hostname`, or its `subdomain`.

### L4 routes

Entries of `spec.edge.l4_routes`. They need the L4 load balancer on the server. See
[proxies and load balancing](./edge-proxies-and-load-balancing.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `listen` | int | required | The server port. Not `80`, `443`, `2019`, `2375`, `9000` or `9001`. One `listen` and `protocol` pair per server. |
| `protocol` | string | required | `tcp` or `udp`. |
| `service` | string | required | The service of this app that receives the traffic. |
| `port` | int | required | The service's container port. |
| `tls` | string | none | `passthrough` is the only value. It changes nothing: traffic is always forwarded as received. `terminate` is refused. |
| `lb` | string | `round_robin` | `round_robin`, `least_conn` or `hash_client_ip`. Refused with `forward: kernel`. |
| `forward` | string | `proxy` | `proxy`: the L4 load balancer forwards the connection. `kernel`: Docker publishes `listen` on the service, on `0.0.0.0`, and the service sees the client's IP address. |

A service that is the target of a `forward: kernel` route runs one copy: `replicas` above 1 and an
enabled `spec.scaling` entry for it are refused. PR previews drop every L4 route.

## Scaling

Entries of `spec.scaling`, one per service. See
[scaling and self-healing](./scaling-and-self-healing.md). A service left out of the list keeps the
policy it already has.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `service` | string | required | The service to scale. One entry per service. Not a scheduled-task service or one with `replicas`. |
| `enabled` | bool | `false` | Turn auto-scaling on for the service. |
| `min` | int | `1` | Fewest copies. |
| `max` | int | `min` | Most copies. |
| `up_cpu_pct` | number | `80` | Add a copy at or above this CPU percentage. `0`–`100`. |
| `down_cpu_pct` | number | `40` | Allow removing a copy below this CPU percentage. At least 20 below `up_cpu_pct`. |
| `up_mem_pct` | number | `80` | Add a copy at or above this memory percentage (memory used ÷ `mem_limit`). |
| `down_mem_pct` | number | `40` | Allow removing a copy below this memory percentage. At least 20 below `up_mem_pct`. |
| `per_replica_mem_mib` | int | none | Memory one copy is expected to use, in MiB. Used to check the server has room for another copy. 0 or more. |
| `per_replica_cpu_milli` | int | none | CPU one copy is expected to use, in millicores. 0 or more. |
| `breach_for_secs` | int | `60` | How long a threshold must be crossed before a change. |
| `cooldown_up_secs` | int | `60` | Shortest time between two scale-ups. |
| `cooldown_down_secs` | int | `300` | Shortest time between two scale-downs. Not below `cooldown_up_secs`. |
| `scale_on_cpu_mem` | bool | `true` | `false` turns the CPU and memory triggers off. The service then scales only on `metrics`. |
| `metrics` | list | none | Extra signals. See below. |

A value of `0` for a threshold, window or cooldown means the default. Thresholds that break a rule
above, and an enabled entry without `per_replica_mem_mib` and `per_replica_cpu_milli`, fail the
deploy before the build: `apply scaling for "web": scaling policy invalid: …`, or
`apply scaling for "web": scaling requires non-zero per-replica memory and cpu reservations`.

An enabled entry that allows more than one copy (`max`, or `min` when it is larger, above 1) is
refused for a service that has a writable volume, publishes a host port, or uses a database, broker
or store image. `mooring validate`, a deploy and the dashboard's scaling form refuse it:

```text
service "web" scaling max 3: volume "/data" is writable — copies can't share it (mount it read_only or run one copy)
service "web" scaling max 3: port 8080 is published on the host — copies would collide (route it through the edge or run one copy)
service "db" scaling max 2: "postgres:16" is a stateful image (database, broker or store) — run one copy
```

An app deployed before v0.38.0 with such an entry keeps running. Its next deploy is refused until
the entry changes.

Entries of `spec.scaling[].metrics`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Label, unique within the entry: `^[a-z0-9][a-z0-9_-]{0,62}$`. |
| `source` | string | required | `ops`: a number from the service's ops endpoint. `edge`: a number the edge measures. |
| `select` | string | `""` | `ops`: `""` for the sum of all pending queue counts, or a queue or counter name. `edge`: `p95_latency_ms` or `req_per_sec` (required). |
| `up` | number | required | Add a copy at or above this value. Must be above `down`. |
| `down` | number | `0` | Allow removing a copy below this value. Not negative. |

Queue counts and `req_per_sec` are divided by the number of running copies before they are
compared. `p95_latency_ms` is compared as measured.

## Self-healing

Keys of `spec.self_healing`. An omitted key, or `0`, keeps the default. An omitted block keeps the
app's current settings. See [scaling and self-healing](./scaling-and-self-healing.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `sustain_ticks` | int | `2` | Consecutive failing checks before the first repair. |
| `attempt_cap` | int | `3` | Repairs per window before Mooring stops and alerts. |
| `stabilize_ticks` | int | `3` | Consecutive healthy checks before the service counts as recovered. |
| `oom_strike_cap` | int | `2` | Out-of-memory failures before Mooring stops and alerts. |
| `window_seconds` | int | `1800` | Length of the window `attempt_cap` counts in. |
| `backoff_base_secs` | int | `30` | First wait between repairs. It doubles per attempt. |
| `backoff_max_secs` | int | `600` | Longest wait between repairs. Not below `backoff_base_secs`. |
| `redeploy_enabled` | bool | `false` | Allow a full redeploy of the app as the last repair step. |

The per-service key is [`self_healing.on_unhealthy`](#services).

## Ops interface

Keys of `spec.ops_interface` (the app) and `services.<name>.ops_interface` (one service). See
[the app ops interface](./app-ops-interface.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Probe the endpoint. |
| `base_url` | string | required when enabled | `http://host[:port]` or `https://…`, with no path. Not `localhost`, a loopback or link-local address. |
| `secret_header` | string | none | Name of the request header that carries the shared secret (`X-Ops-Secret`). |
| `secret` | string | none | Name of a declared secret that holds the shared secret. |
| `mode` | string | `auto` | `auto`, `rich` or `basic`. |
| `base_path` | string | none | Path prefix under `base_url` (`/ops`). |
| `adapter` | string | `ops.v1` | Response format. |
| `alerts` | list | none | Alerts on values the endpoint reports. At most 16. Needs `enabled: true`. At most 8 `ops_interface` blocks per app may have alerts. |

An app-level block the ops settings refuse, for example with a shared secret under 16 characters,
fails the deploy before the build: `apply ops_interface: shared secret must be at least 16 characters`.

Entries of `alerts`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | `^[a-z0-9][a-z0-9-]{0,47}$`, unique within the block. |
| `metric` | mapping | required | `{ group, label }` for a `/metrics` item, or `{ queue, count }` for a `/queues` count. Each name is at most 128 bytes. |
| `when` | string | required | `increases`, `above` or `above_usual`. |
| `value` | number | `0` | `increases`: the rise that fires the alert, not negative. `above`: the limit, required and not `0`. Refused with `above_usual`. |
| `factor` | number | `5` | `above_usual` only: times the usual level, `1.5`–`1000`. |
| `min` | number | `0` | `above_usual` only: the value must also be at least this. Not negative. |
| `window` | duration | `5m` (`increases`), `1m` (others) | `increases`: compare with this long ago. Others: the condition must hold this long. `30s`–`24h`, `above_usual` at most `23h`. |
| `severity` | string | `high` | `low`, `medium`, `high` or `critical`. |

## Scheduled tasks

Entries of `spec.scheduled_tasks`. See [scheduled tasks](./scheduled-tasks.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | `^[a-z0-9][a-z0-9-]{0,38}$`, unique within the app. |
| `service` | string | required | The service whose `command` is the job. |
| `every` | duration | required | Time between runs (`15m`, `24h`). Values under `1m` run every minute. |
| `timeout` | duration | `30m` | Longest one run may take. At most `24h`. Values under `1m` count as `1m`. |

The service runs only as the task. It can't have `ports`, `replicas`, a `spec.scaling` entry, an
edge or L4 route, or be in another service's `depends_on`.

## Git

`spec.git` is accepted and has no effect. The repository, the branch and auto-deploy are set in the
dashboard when the repository is connected. See [deploy from Git](./gitops.md).

| Key | Type | Meaning |
|---|---|---|
| `repo` | string | Accepted, has no effect. |
| `ref` | string | Accepted, has no effect. |
| `auto_deploy` | bool | Not applied to deploys. `true` makes a `setup.trigger` of `on_first_deploy` or `before_each_deploy` invalid. |

## Setup

Keys of `spec.setup`: a shell script that runs in a sandbox on the server. It needs `setup.enabled`
in `config.yaml` (see [`config.yaml` reference](./host-file.md)).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `script` | string | required | The script. Not empty. |
| `trigger` | string | required | `never`, `on_demand`, `on_first_deploy` or `before_each_deploy`. |
| `produces` | list of strings | none | What the script outputs: `env:NAME` (`NAME` matches `[A-Z_][A-Z0-9_]*`) or `file:PATH` (relative, no `..`). `PATH` can't be `.mooring`, `.dockerignore` or `docker-compose.yml` at the top of the app's directory, or a path under one of them. |

## Release

Keys of `spec.release`. See [release commands](./app-guide.md#release-commands).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `service` | string | required | The service whose new image, env, secrets, volumes and limits the command runs with. |
| `command` | list of strings | required | The command, as an argument list. No shell. |
| `timeout` | duration | `10m` | Longest the command may run. `10s`–`1h`. |
| `previews` | bool | `false` | Also run on PR preview deploys. Only the value in the base app's deployed file counts. |

## The Host kind

`mooring validate` also accepts a file with `kind: Host` and checks its syntax. Mooring does not
read such a file when it runs: it has no effect on the server or on any app. Server settings are in
`/etc/mooring/config.yaml`; see the [`config.yaml` reference](./host-file.md).
