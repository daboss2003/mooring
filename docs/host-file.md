# `config.yaml` reference

`/etc/mooring/config.yaml` holds the server's settings: the master key, the dashboard sign-in, the
allowlist, the edge and every server-wide option. This page lists every key.

See also: [Checking and editing `config.yaml`](./config-editing.md) · [Command-line reference](./cli.md) · [Install Mooring](./installation.md) · [`mooring.yaml` reference](./definition-file.md)

---

## The file

| | |
|---|---|
| Path | `/etc/mooring/config.yaml`. Every command that reads it takes `--config PATH`. |
| Owner and mode | `root:mooring`, `0640`. |
| Read by | The service at start, and again on a reload for the keys marked `reload`. |
| Written by | You. The dashboard does not write it. |
| Dashboard settings | The keys listed in [Dashboard settings](./settings.md#keys) can also be set on the dashboard's Settings page or with `sudo mooring settings`. A key set in this file wins over the dashboard value. |

Mooring refuses the file when it is not owned by root, is writable or executable by its group, is
accessible by others, or is group-readable with a group that is neither `root` nor the service's.
The service cannot read a file with mode `0600`.

In a file larger than 1 MiB every key counts as set: no dashboard setting is applied, and the
Settings page shows every key as set in this file.

| Task | Command | Details |
|---|---|---|
| Create the file | `sudo mooring config init` | [Create the file](./config-editing.md#create-the-file), [Install Mooring](./installation.md) |
| Change it | `sudo mooring config edit` | [Edit the file](./config-editing.md#edit-the-file) |
| Check it | `sudo mooring config check` | [Check the file](./config-editing.md#check-the-file) |
| Apply a change | `sudo systemctl reload mooring` or `sudo systemctl restart mooring` | [Reload or restart](#reload-or-restart) |

An unknown key, a key written twice and a value of the wrong type are refused. So is every value
outside the limits in the tables below, unless the table says it is corrected or the limit is in
[Limits added in v0.37.0](#limits-added-in-v0370).

## Smallest valid file

Six values have no default. With `edge.mode: external`, `edge.acme_email` and `edge.acme_ca` are
not needed, and `trust_proxy` and `trusted_proxies` are.

```yaml
encryption_key: "<output of mooring gen-key>"
ip_allowlist:
  - "127.0.0.1/32"
  - "::1/128"
auth:
  username: "operator"
  password_hash: "<output of mooring hash-password>"
edge:
  acme_email: "you@example.com"
  acme_ca: "https://acme-v02.api.letsencrypt.org/directory"
```

`edge.acme_email` and `edge.acme_ca` can be set in the [dashboard settings](./settings.md)
instead. On a new server set them here: the dashboard and `mooring settings set` are available only
after the service has started once.

## Reading the tables

| Column | Meaning |
|---|---|
| Type | `string`, `bool`, `int`, `duration`, `list of strings` or `list` (of blocks). |
| Default | The value used when the key is absent. `none` means unset; `required` means the file is refused without it. |
| Applies on | `reload`: `sudo systemctl reload mooring` applies a change. `restart`: only `sudo systemctl restart mooring` does. |

A change made on the Settings page to a key marked `reload` applies at once, except `ip_allowlist`,
`trust_proxy`, `trusted_proxies`, `auth` and `users`, which are set only in this file.

A `duration` is a number and a unit, `s`, `m` or `h` (`90s`, `10m`, `1h30m`), or whole days
(`30d`). Days cannot be combined with another unit. A `bool` is `true` or `false` without quotes.

## Limits added in v0.37.0

These limits are not refused in this file. A value in `config.yaml` that breaks one starts the
service with a `WARN config: …` line, also printed by `mooring config check` and `mooring doctor`:

- a duration out of range is used at the nearest limit: `<rule>; using <limit>`, for example
  `monitor.poll_interval: must be at most 10m; using 10m`. A negative `edge.apply_probe_window`
  uses the default instead: `edge.apply_probe_window: must be between 0s and 30m; using 20s`;
- an email address or URL is used as it is: `<rule>; the value in config.yaml is used as it is`.

The same value in the [dashboard settings](./settings.md#limits) is refused:
`<rule> (<key> is set in the dashboard settings)`.

| Key | Rule |
|---|---|
| `session.idle_timeout` | `session.idle_timeout: must be between 1m and 7d` |
| `session.absolute_timeout` | `session.absolute_timeout: must be between 1m and 90d` |
| `monitor.poll_interval` | `monitor.poll_interval: must be at most 10m` |
| `monitor.metrics_retention` | `monitor.metrics_retention: must be between 1h and 365d` |
| `git.poll_interval` | `git.poll_interval: must be at most 24h (0 turns polling off)` |
| `edge.apply_probe_window` | `edge.apply_probe_window: must be between 0s and 30m` |
| `edge.acme_email` | `edge.acme_email: must be an email address such as ops@example.com, with no spaces, at most 254 characters` |
| `edge.acme_ca` | `edge.acme_ca: must be an https:// URL (the ACME directory) of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it, and a port from 1 to 65535 if it has one` |
| `alerting.eval_interval` | `alerting.eval_interval: must be at most 1h` |
| `alerting.notify_min_interval` | `alerting.notify_min_interval: must be at most 1h` |
| `alerting.dead_mans_url` | `alerting.dead_mans_url: must be an http:// or https:// URL of printable ASCII characters (an international domain name in its xn-- form), with no spaces, user name or password in it` |
| `alerting.dead_mans_interval` | `alerting.dead_mans_interval: must be at most 24h` |
| `server.version_check_interval` | `server.version_check_interval: must be at most 7d` |
| `server.image_scan_interval` | `server.image_scan_interval: must be at most 30d` |
| `server.image_update_interval` | `server.image_update_interval: must be at most 30d` |
| `backups.schedule` | `backups.schedule: must be at most 31d` |
| `retention.interval` | `retention.interval: must be at most 7d` |

`0` breaks none of these rules: it keeps the key's default, and for `git.poll_interval` turns
polling off.

## Top-level keys

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `bind_addr` | string | `127.0.0.1:9000` | A loopback IP address and a port. | Address the dashboard listens on. Reached through an SSH tunnel. | restart |
| `encryption_key` | string | required | Base64 of 32 bytes (`mooring gen-key`). | Master key. Encrypts the secrets Mooring stores and its backups. | restart |
| `encryption_key_previous` | string | none | Base64 of 32 bytes. | The master key used before a key change. Data encrypted with it can still be read, and each start moves that data to `encryption_key`. Remove it when the start log says it is no longer needed. See [the master key and key rotation](./backup-and-recovery.md#the-master-key-and-key-rotation). | restart |
| `encryption_key_previous_leaked` | bool | `false` | `true` or `false`. | Declares the key in `encryption_key_previous` leaked: the key change runs as a change after a leak, and the database lists that key as leaked for good. Once a start has recorded the change, the flag can be removed. `encryption_key` must be the new key: a start is refused when `encryption_key` already opens the database, no change from `encryption_key_previous` to it is recorded, the database does not already list `encryption_key_previous` as leaked, and no stored encrypted value opens only with `encryption_key_previous` ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). A start is also refused when the keys go back from an unfinished key change, or from the last, completed one (`encryption_key` its old key, `encryption_key_previous` its new key), and the database does not already list `encryption_key_previous` as leaked. The old key of the last change can't be the new key of a change after a leak: put a new key in `encryption_key` (`sudo mooring gen-key`). Without `encryption_key_previous` it has no effect now, but at the next change of `encryption_key` it declares that change's old key leaked. `config check` (`warning: …`), doctor and the start log (`WARN config: …`) then say `encryption_key_previous_leaked is set without encryption_key_previous: it has no effect now, but at the next change of encryption_key it declares that change's old key leaked. Remove it from config.yaml`. See [After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key). | restart |
| `ip_allowlist` | list of strings | required | IP addresses and CIDRs, at least one. No entry ending in `/0` with a dashboard hostname. | Addresses that may reach the dashboard. Others get a 404. | reload |
| `trust_proxy` | bool | `false` | `true` needs `trusted_proxies`. | The dashboard takes the client address from `X-Forwarded-For` when the peer is in `trusted_proxies`. See [Proxy keys](#proxy-keys). | reload |
| `trusted_proxies` | list of strings | none | IP addresses and CIDRs, `/24` or narrower (IPv6: `/120`). None may overlap `ip_allowlist`. Refused with `trust_proxy: false`. | The proxy in front of the dashboard with `edge.mode: external`. | reload |
| `data_dir` | string | `/var/lib/mooring` | An absolute path other than `/`, which the service can write. A trailing slash is ignored. | Database, git clones, compose files, backups and logs. App run directories are in `<data_dir>-apps`. A changed path must be added to the unit's `ReadWritePaths`. | restart |
| `protected_projects` | list of strings | none | Compose project names. | Projects Mooring refuses to deploy, start, stop or scale. Mooring adds its own projects. | restart |
| `settings_lock` | string | `none` | `none`, `security` or `all`. | What the dashboard's Settings page may change: `security` makes the security keys read-only there, `all` every key ([`settings_lock`](./settings.md#settings_lock)). `sudo mooring settings` is not limited by it. | restart; a stricter value holds on the Settings page at once |

An `ip_allowlist` entry without a prefix length is that one address. An IPv4-mapped IPv6 address
(`::ffff:198.51.100.7`) is the IPv4 address. Spaces around an entry are ignored. The dashboard and
the edge use the same list ([`ip_allowlist` at the edge](./config-editing.md#ip_allowlist-at-the-edge)).

## Auth

The owner's sign-in. A reload that changes `auth` or `users` signs every session out.

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `auth.username` | string | required | Any text. | The owner's username. | reload |
| `auth.password_hash` | string | required | An argon2id hash (`mooring hash-password`). | The owner's password hash. | reload |
| `auth.totp_secret` | string | none | A base32 secret (`mooring gen-totp`). | Turns on two-factor sign-in for the owner. | reload |

## Users

Additional accounts. Each entry of the `users` list has these keys.

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `users[].username` | string | required | Unique, and not `auth.username`. | The account's username. | reload |
| `users[].password_hash` | string | required | An argon2id hash with the same memory, time and parallelism as `auth.password_hash`. When the owner's hash has `m=8192` (8 MiB, the default before v0.38.0), make it with `mooring hash-password --memory-mib 8`. | The account's password hash. | reload |
| `users[].totp_secret` | string | none | A base32 secret. | Two-factor sign-in for the account. | reload |
| `users[].role` | string | required | `owner`, `deployer` or `viewer`. | What the account may do ([Roles](./security.md#roles)). | reload |

## Edge

The edge is the Caddy that Mooring runs for HTTPS. Tasks and background:
[Domains and HTTPS](./edge-and-tls.md), [Edge certificates](./edge-certificates.md),
[Proxies and load balancing](./edge-proxies-and-load-balancing.md).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `edge.mode` | string | `managed` | `managed` or `external`. `external` needs `trust_proxy: true` and `trusted_proxies`. | `managed`: Mooring runs the edge. `external`: Mooring runs no edge ([Managed and external mode](./edge-and-tls.md#managed-and-external-mode)). | restart |
| `edge.acme_email` | string | required with `managed`, here or in the dashboard settings | An email address such as `ops@example.com`, without spaces, at most 254 characters. | Contact of the ACME account. | restart |
| `edge.acme_ca` | string | required with `managed`, here or in the dashboard settings | An `https://` URL of an ACME directory in printable ASCII characters (an international domain name in its `xn--` form), without spaces or a user name and password. A port, if any, from `1` to `65535`. | The issuer of the edge's certificates. | restart |
| `edge.cas` | list | none | See [Additional issuers](#additional-issuers). | ACME issuers a route or cert binding selects by name. | restart |
| `edge.base_domain` | string | none | A lowercase domain name with at least two labels, no wildcard. | Default base domain for the `subdomain` key of routes. | restart |
| `edge.dns01.credential` | string | none | The `name` of an `edge.dns01_credentials` entry. Not together with `provider` and `api_token`. | The DNS provider and token for the wildcard certificate of `edge.base_domain`. Needs `edge.base_domain`. | restart |
| `edge.dns01.provider` | string | none | A DNS provider name: lowercase letters, digits, `.`, `_`, `-`. | DNS provider for the wildcard certificate of `edge.base_domain`, without `credential`. Needs `edge.base_domain`. | restart |
| `edge.dns01.api_token` | string | required with `edge.dns01.provider` | The provider's API token. | Credential for DNS-01. | restart |
| `edge.dns01_credentials` | list | none | See [DNS-01 credentials](#dns-01-credentials). | Named DNS provider tokens that `dns01` blocks refer to with `credential`. | restart |
| `edge.catch_all` | bool | `false` | `true` needs `edge.dns01`. | Allows one catch-all route on `edge.base_domain` ([Catch-all routes](./edge-certificates.md#catch-all-routes)). | restart; turning it off: reload |
| `edge.base_domains` | list | none | See [Named base domains](#named-base-domains). | Further base domains, selected by name. | restart; turning a catch-all off: reload |
| `edge.apply_probe_window` | duration | `20s` | `0s`–`30m` | How long a deploy waits for the edge to serve every route of the app. | reload |
| `edge.l4_enabled` | bool | `false` | — | Starts the [L4 load balancer](./edge-proxies-and-load-balancing.md#the-l4-load-balancer). | restart |
| `edge.l4_nginx_digest` | string | none | A SHA-256 digest. | Expected digest of the `nginx` binary ([The nginx digest pin](./edge-proxies-and-load-balancing.md#the-nginx-digest-pin)). | restart |
| `edge.caddy_sha256` | string | none | 64 lowercase hexadecimal characters, as `sha256sum` prints them. | The SHA-256 a downloaded Caddy build must have before Mooring installs it ([Pin the download](./edge-certificates.md#pin-the-download)). `config.yaml` only. | restart |
| `edge.trusted_proxies` | list of strings | none | CIDRs, IP addresses and the preset `cloudflare`. No entry that covers every address. `managed` only. | Proxies in front of the edge. See [Proxy keys](#proxy-keys). | restart |
| `edge.client_ip_header` | string | `CF-Connecting-IP` with the `cloudflare` preset, else `X-Forwarded-For` | A header name: letters, digits and `-`, at most 64 characters. Needs `edge.trusted_proxies`. | Header a trusted proxy's client address is read from. | restart |

`edge.client_ip_header` is refused for `Host`, `Forwarded`, `Cookie`, `Authorization`,
`Proxy-Authorization`, `Connection`, `Content-Length`, `Transfer-Encoding` and `Upgrade`.
`mooring doctor` reports a `dns01` provider Mooring does not support
([Wildcard certificates with DNS-01](./edge-certificates.md#wildcard-certificates-with-dns-01)).

### Additional issuers

Each entry of `edge.cas` ([Private and internal CAs](./edge-certificates.md#private-and-internal-cas)).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `edge.cas[].name` | string | required | A lowercase letter, then up to 30 lowercase letters, digits or `-`. Unique. | Name a route or cert binding gives as `ca`. | restart |
| `edge.cas[].directory_url` | string | required | A URL starting with `https://`. | The issuer's ACME directory. | restart |
| `edge.cas[].email` | string | `edge.acme_email` | An email address. | Contact of the ACME account at this issuer. | restart |
| `edge.cas[].trusted_root` | string | none | Path of a PEM certificate file that exists and can be read. | Root certificate Caddy trusts for the connection to the issuer. | restart |

### Named base domains

Each entry of `edge.base_domains` ([Named base domains](./edge-and-tls.md#named-base-domains)).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `edge.base_domains[].name` | string | required | A lowercase letter, then up to 30 lowercase letters, digits or `-`. Unique. | Name an app gives as `base_domain`. | restart |
| `edge.base_domains[].domain` | string | required | A lowercase domain name with at least two labels, no wildcard. Not equal to, above or below another base domain. | The domain. | restart |
| `edge.base_domains[].dns01.credential` | string | none | As `edge.dns01.credential`. | The DNS provider and token for this domain's wildcard certificate. | restart |
| `edge.base_domains[].dns01.provider` | string | none | As `edge.dns01.provider`. | DNS provider for this domain's wildcard certificate, without `credential`. | restart |
| `edge.base_domains[].dns01.api_token` | string | required with `dns01.provider` | The provider's API token. | Credential for DNS-01. | restart |
| `edge.base_domains[].catch_all` | bool | `false` | `true` needs `dns01` in the same entry. | Allows one catch-all route on this domain. | restart; turning it off: reload |

### DNS-01 credentials

Each entry of `edge.dns01_credentials`. A `dns01` block names one with `credential`; the
dashboard settings can only refer to a credential by its name
([DNS-01 credentials](./settings.md#dns-01-credentials)).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `edge.dns01_credentials[].name` | string | required | A lowercase letter, then up to 30 lowercase letters, digits or `-`. Unique. | Name a `dns01` block gives as `credential`. | restart |
| `edge.dns01_credentials[].provider` | string | required | As `edge.dns01.provider`. | The DNS provider. | restart |
| `edge.dns01_credentials[].api_token` | string | required | The provider's API token. | Credential for DNS-01. | restart |

```yaml
edge:
  base_domain: "apps.example.com"
  dns01:
    credential: "cloudflare-main"
  dns01_credentials:
    - name: "cloudflare-main"
      provider: "cloudflare"
      api_token: "<your-api-token>"
```

A `dns01` block that sets `credential` and also `provider` or `api_token` is refused. So is a
`credential` that names no entry.

## Admin

The dashboard hostname and the two internal listeners behind it
([Put the dashboard on its own hostname](./edge-and-tls.md#put-the-dashboard-on-its-own-hostname)).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `admin.hostname` | string | none | A lowercase domain name. Not a base domain itself. `edge.mode: managed` only. | Dashboard hostname. The edge serves the dashboard there to addresses in `ip_allowlist`. | restart |
| `admin.listen` | string | `unix//run/mooring/caddy-admin.sock` | A unix socket (`unix//path`), `127.0.0.1:2019` or `[::1]:2019`. | Address of Caddy's admin API. | restart |
| `admin.subdomain` | string | none | One DNS label. Needs `edge.base_domain`. Not together with `admin.hostname`. | Dashboard hostname `<subdomain>.<edge.base_domain>`. | restart |
| `admin.edge_listen` | string | `127.0.0.1:9001` | A loopback IP address and a port, different from `bind_addr`. | Address the edge proxies the dashboard hostname to. | restart |

Without `admin.hostname` and `admin.subdomain` the dashboard is reached through `bind_addr` only.

## Session

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `session.idle_timeout` | duration | `10m` | `1m`–`7d` | A session ends after this long without a request. An open, focused dashboard keeps its session alive. | reload |
| `session.absolute_timeout` | duration | `12h` | `1m`–`90d` | A session ends this long after sign-in. | restart |

## Cookie

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `cookie.prefix` | string | `__Host-` | `__Host-` or `__Secure-`. | Prefix of the session cookie's name. | restart |
| `cookie.base_path` | string | none | Required with `__Secure-`. With `__Host-` only `/` or unset. | Path of the session cookie with `__Secure-`. | restart |

## Docker

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `docker.proxy_addr` | string | `127.0.0.1:2375` | A loopback IP address and a port. | Address of the Docker socket proxy Mooring reads container state from. | restart |
| `docker.external_proxy` | bool | `false` | — | `true`: you run the proxy at `docker.proxy_addr`. `false`: Mooring starts its own. | restart |
| `docker.write_plane_min_mb` | int | `0` | `0` or less means the built-in 900. | RAM and swap together, in MiB, below which deploys and builds are disabled. | restart |

## Monitor

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `monitor.poll_interval` | duration | `10s` | Positive, at most `10m`. | How often host and container metrics are read. | restart |
| `monitor.metrics_retention` | duration | `168h` | `1h`–`365d` | How long container metrics and edge request history are kept. | restart |

## Git

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `git.poll_interval` | duration | `2m` | At most `24h`. `0` or a negative duration turns polling off. | How often connected repositories are fetched ([Fetch, deploy and auto-deploy](./gitops.md#fetch-deploy-and-auto-deploy)). | restart |

## GitHub

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `github.client_id` | string | none | — | Client ID of your GitHub OAuth App. | restart |
| `github.client_secret` | string | none | — | Its client secret. | restart |

**Connect with GitHub** is offered when both are set
([Set up Connect with GitHub](./gitops.md#set-up-connect-with-github)).

## Validation modes

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `caddy_editor.mode` | string | `strict` | `strict` or `review`. | Checked when the file is loaded. It has no effect. | restart |
| `compose_validation.mode` | string | `strict` | `strict` or `review`. | `strict`: a compose file that fails Mooring's compose checks stops the deploy, start, restart, redeploy, scaling change, self-healing recreate, scheduled task run or certificate-renewal recreate. A stop is not checked. `review`: each finding is a warning and the action continues, except the limits on filling in variables, a `scale` that holds a variable, YAML anchors that expand past 100,000 nodes or contain their own alias, and a second YAML document, which refuse in both modes ([review mode](./security.md#review-mode)). [The start check](./security.md#the-start-check) applies in both modes. | restart |

## Setup

The sandbox for setup scripts ([Setup scripts](./security.md#setup-scripts)). The limits are
checked only with `setup.enabled: true`.

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `setup.enabled` | bool | `false` | `true` needs a working sandbox on the host, or the service does not start. | Turns setup scripts on. | restart |
| `setup.image` | string | none | `name@sha256:…`. Required with `setup.enabled`. | Image the scripts run in. | restart |
| `setup.wall_clock` | duration | `5m` | `1s`–`1h` | Longest run of one script. The self-test and the script together are limited to this plus 2 minutes. | restart |
| `setup.cpus` | string | `1.0` | A CPU count. | CPU limit of the sandbox. | restart |
| `setup.memory_mb` | int | `512` | `16`–`8192` | Memory limit in MiB. | restart |
| `setup.pids_limit` | int | `256` | `1`–`4096` | Process limit. | restart |
| `setup.scratch_mb` | int | `512` | `1` or more | Writable scratch space in MiB. | restart |
| `setup.output_cap_kb` | int | `256` | `1` or more | Captured output kept, in KiB. | restart |

## Retention

Retention of the audit log.

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `retention.interval` | duration | `6h` | `1m`–`7d` | How often old audit rows, and sign-in lockout records whose window and lock have ended, are removed. | reload |
| `retention.events_max_age` | duration | `8760h` | `24h` or more | Audit rows older than this are removed. | reload |
| `retention.events_max_rows` | int | `200000` | `1000` or more | Most audit rows kept; the oldest go first. | reload |
| `retention.archive_max_mb` | int | `64` | `1` or more | Size at which the archive file of removed security rows is rotated, in MiB. | reload |

## Alerting

Channels and rules are set in the dashboard ([Alerts](./alerting.md)).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `alerting.enabled` | bool | `false` | — | Turns the alert engine on. | restart |
| `alerting.eval_interval` | duration | `30s` | Positive, at most `1h`. | How often rules are evaluated. | restart |
| `alerting.notify_min_interval` | duration | `5s` | Positive, at most `1h`. | Shortest time between two notifications sent. | restart |
| `alerting.quiet_start_hour` | int | `-1` | `0`–`23`, or `-1` for none. | Hour quiet hours start ([Quiet hours](./alerting.md#quiet-hours)). | restart |
| `alerting.quiet_end_hour` | int | `-1` | `0`–`23`, or `-1` for none. | Hour quiet hours end. | restart |
| `alerting.dead_mans_url` | string | none | An `http://` or `https://` URL in printable ASCII characters (an international domain name in its `xn--` form), without spaces or a user name and password. | Requested every `dead_mans_interval` while Mooring runs. | restart |
| `alerting.dead_mans_interval` | duration | `5m` | Positive, at most `24h`. | Time between two requests of `dead_mans_url`. | restart |

A quiet hour outside its range is not refused in this file: quiet hours are off, and Mooring logs a
`config:` warning at start. In the dashboard settings it is refused. `0` for both hours also means
no quiet hours.

## Server

Settings of the [Server tab](./server-tab.md), log capture, disk clean-up and builds.

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `server.file_roots` | list | none | See below. | Directories the Server tab's file viewer may show. | restart |
| `server.file_roots[].name` | string | required | A lowercase letter or digit, then up to 30 lowercase letters, digits or `-`. Unique. | Name shown and used in the URL. | restart |
| `server.file_roots[].path` | string | required | An absolute path. | The directory. | restart |
| `server.deb_cache_dir` | string | none | An absolute path. | Directory of downloaded `.deb` files the Server tab may clean up. | restart |
| `server.version_check_enabled` | bool | `true` | — | Checks GitHub for new Mooring releases and advisories. | restart |
| `server.version_check_interval` | duration | `6h` | At most `7d`. Below `1h` is raised to `1h`. | Time between two checks. | restart |
| `server.image_scan_enabled` | bool | `true` | — | Scans the apps' images for known vulnerabilities. | restart |
| `server.image_scan_interval` | duration | `24h` | At most `30d`. Below `1h` is raised to `1h`. | Time between two scans. The host scan uses it too. | restart |
| `server.host_scan_enabled` | bool | `true` | — | Scans the server's packages and the binaries Mooring runs. | restart |
| `server.image_update_check_enabled` | bool | `true` | — | Checks registries for newer images of services that pull an image. | restart |
| `server.image_update_interval` | duration | `24h` | At most `30d`. Below `1h` is raised to `1h`. | Time between two checks. | restart |
| `server.disk_gc_enabled` | bool | `true` | — | Removes dangling images and build cache when the disk fills up. | restart |
| `server.disk_gc_threshold` | int | `75` | `50`–`95`; a value outside is moved to the nearest limit. | Disk use in percent at which the clean-up runs. | restart |
| `server.route_error_log_enabled` | bool | `true` | — | Records 4xx and 5xx responses per route ([Errors](./errors.md)). | restart |
| `server.service_log_enabled` | bool | `true` | — | Captures service output for search. `false` also removes the captured files at the next start. | restart |
| `server.service_log_max_retain` | duration | `30d` | `1h`–`365d` | Longest `logs.retain` a service gets. | restart |
| `server.service_log_max_lines` | int | `200000` | `100`–`10000000` | Most `logs.max_lines` a service gets. | restart |
| `server.service_log_max_disk_mb` | int | `2048` | `64`–`102400` | Disk for all captured logs, in MiB. The oldest files go first. | restart |
| `server.build_cache_keep_enabled` | bool | `true` | — | Trims the build cache after a deploy that built an image. | reload |
| `server.build_cache_keep` | string | `5GB` | A size such as `2GB` or `512MB`, without a space. Any other text means `5GB`. | Build cache kept. | reload |
| `server.build_concurrency` | string | `auto` | `auto`, `serial` or `parallel`. | `serial`: a deploy builds one image at a time. `parallel`: all at once. `auto`: `serial` on a server with 1 or 2 CPUs. | reload |

Log capture: [Service trends and logs](./service-trends-and-logs.md).

### Start gate

Pacing of container starts ([Start pacing](./scaling-and-self-healing.md#start-pacing)).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `server.start_gate.enabled` | bool | `true` | — | Turns pacing on. | reload |
| `server.start_gate.cpu_busy_pct` | int | `85` | `10`–`100` | Host CPU use in percent at which automatic starts wait. | restart |
| `server.start_gate.settle_grace` | duration | `30s` | `0s`–`10m`, not above `max_settle`. | Shortest start-up time of a container without a healthcheck. | restart |
| `server.start_gate.cpu_settle_pct` | int | `50` | `1`–`1000` | Percent of one core below which such a container has settled. | restart |
| `server.start_gate.max_settle` | duration | `3m` | `10s`–`30m` | Longest one start holds others back. | reload |
| `server.start_gate.max_wait` | duration | `10m` | `1m`–`2h` | Longest an automatic action waits for CPU. | restart |
| `server.start_gate.deploy_wait` | duration | `2m` | `0s`–`30m`; `0s` means no wait. | Deploys and operator actions: total wait for CPU or other starts. | reload |
| `server.start_gate.service_settle` | duration | `15m` | `30s`–`1h` | Deploys and operator actions: longest wait for one service to become healthy. | reload |
| `server.start_gate.rollout_budget` | duration | `45m` | `1m`–`3h` | Deploys and operator actions: total pacing, after which the rest start unpaced. | reload |

## Backups

Scheduled backups of app data ([Backups and recovery](./backup-and-recovery.md)).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `backups.enabled` | bool | `false` | — | Turns scheduled backups of app volumes on. | restart |
| `backups.schedule` | duration | `24h` | At most `31d`. Below `1h` is raised to `1h`. | Time between two backup runs. | restart |
| `backups.retention` | int | `7` | `0` or less means `7`. | Backups kept per volume. | restart |
| `backups.helper_image` | string | `busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662` | An image reference (`name:tag`, or `name@sha256:…` to pin it) of an image with `tar`. | Image of the container that reads and writes volumes. | restart |
| `backups.s3.bucket` | string | required with `backups.s3` | — | Bucket name. The bucket must exist. | restart |
| `backups.s3.endpoint` | string | required with `backups.s3` | `host` or `host:port`, such as `s3.eu-west-1.amazonaws.com`. | The S3 endpoint. | restart |
| `backups.s3.region` | string | required with `backups.s3` | — | The bucket's region. | restart |
| `backups.s3.access_key_id` | string | required with `backups.s3` | — | Access key ID. | restart |
| `backups.s3.secret_access_key` | string | required with `backups.s3` | — | Secret access key. | restart |
| `backups.s3.prefix` | string | none | — | Start of every object key Mooring writes. | restart |
| `backups.s3.path_style` | bool | `true` | — | `true`: `endpoint/bucket/key` addresses. `false`: `bucket.endpoint/key`. | restart |
| `backups.s3.insecure` | bool | `false` | — | `true`: plain HTTP to the endpoint. | restart |

With `backups.s3` set, Mooring's own state is also uploaded once a day, with `backups.enabled`
on or off ([Daily copies in S3](./backup-and-recovery.md#daily-copies-in-s3)). With
`backups.enabled: false`, an incomplete `backups.s3` is not refused: the upload is off, and Mooring
logs a `config:` warning at start.

## Security logs

Collection, detection and automated response. This table lists the keys; the linked pages describe
them. Overview: [Security monitoring](./security-overview.md#configuration-blocks).

| Key | Type | Default | Allowed values | Meaning | Applies on |
|---|---|---|---|---|---|
| `security_logs.enabled` | bool | `true` | — | Turns collection on, and with it the feeds, detection, patterns and response. | restart |
| `security_logs.hot_retention` | duration | `14d` | `1d`–`90d` | How long events stay on the server. | restart |
| `security_logs.hot_max_disk_mb` | int | `10240` | `256` or more | Disk for the events on the server, in MiB. | restart |
| `security_logs.archive.retention` | duration | `365d` | `1d` or more | How long archived objects are kept in S3. | restart |
| `security_logs.archive.s3.bucket` | string | required with `archive.s3` | — | Bucket of the [S3 archive](./security-logs.md#s3-archive). The bucket must exist. | restart |
| `security_logs.archive.s3.endpoint` | string | required with `archive.s3` | As `backups.s3.endpoint`. | The S3 endpoint. | restart |
| `security_logs.archive.s3.region` | string | required with `archive.s3` | — | The bucket's region. | restart |
| `security_logs.archive.s3.access_key_id` | string | required with `archive.s3` | — | Access key ID. | restart |
| `security_logs.archive.s3.secret_access_key` | string | required with `archive.s3` | — | Secret access key. | restart |
| `security_logs.archive.s3.prefix` | string | none | Letters, digits, `/`, `-`, `_`, `.`; ends with `/`; at most 256 characters. | Start of every object key of the archive. | restart |
| `security_logs.archive.s3.path_style` | bool | `true` | — | As `backups.s3.path_style`. | restart |
| `security_logs.archive.s3.insecure` | bool | `false` | — | `true`: plain HTTP to the endpoint. | restart |
| `security_logs.pii.hash_fields` | list of strings | none | Up to 64 field names. | Further fields stored as a keyed hash ([Your own names](./security-logs.md#your-own-names)). | restart |
| `security_logs.pii.drop_fields` | list of strings | none | Up to 64 field names. | Further fields removed. | restart |
| `security_logs.pii.keep_fields` | list of strings | none | Up to 64 field names. | Names taken out of the built-in lists. | restart |
| `security_logs.host_logs.enabled` | bool | `true` | — | Reads the host's logs ([Host log access](./security-logs.md#host-log-access)). | restart |
| `security_logs.host_logs.auth_log` | string | none | An absolute path. | Auth log. Unset: `/var/log/auth.log`, else `/var/log/secure`. | restart |
| `security_logs.host_logs.fail2ban_log` | string | none | An absolute path. | Fail2Ban log. Unset: `/var/log/fail2ban.log`. | restart |
| `security_logs.host_logs.journal` | bool | unset | `true`, `false` or no value. | Reads sshd, sudo and su from the journal. Unset: only when there is no auth log file. | restart |
| `security_logs.feeds.geoip` | bool | `true` | — | Downloads the GeoIP databases ([Feeds](./security-logs.md#feeds)). | restart |
| `security_logs.feeds.spamhaus` | bool | `true` | — | Downloads the Spamhaus DROP lists. | restart |
| `security_logs.feeds.tor` | bool | `true` | — | Downloads the Tor exit list. | restart |
| `security_logs.feeds.dshield_contact` | string | none | An email address. | Set: also downloads the DShield block list ([DShield contact](./security-logs.md#dshield-contact)). | restart |
| `security_logs.detection.enabled` | bool | `true` | — | Runs the [detection rules](./security-detections.md#configuration). | restart |
| `security_logs.detection.patterns.enabled` | bool | `true` | — | Mines [log patterns](./security-patterns.md#configuration). | restart |
| `security_logs.detection.patterns.max_cpu_percent` | int | `5` | `1`–`25` | The pattern miner's share of one CPU core. | restart |
| `security_logs.detection.patterns.exclude_apps` | list of strings | none | Up to 256 app slugs. | Apps whose lines are not mined. | restart |
| `security_logs.response.mode` | string | `block` | `off`, `recommend`, `block` or `enforce`. | [Automated response](./security-responses.md#the-response-mode). Unset is `block` while detection runs. Written empty (`mode:`, `mode: ""`, `mode: ~`, `mode: null`), it counts as unset: the dashboard value applies, else `block`. | restart |
| `security_logs.response.max_blocks_per_hour` | int | `60` | `1`–`1000` | Automatic blocks placed in an hour. | restart |
| `security_logs.response.max_revokes_per_hour` | int | `3` | `1`–`100` | Automatic sign-outs in an hour. | restart |
| `security_logs.response.max_block_duration` | duration | `24h` | `1h`–`7d` | Longest automatic block. | restart |
| `security_logs.blocking.max_entries` | int | `1000` | `1`–`10000` | Automatic blocks in force. | restart |
| `security_logs.blocking.manual_max_duration` | duration | `30d` | `1h`–`30d` | Longest manual block. | restart |
| `security_logs.blocking.l4` | bool | `false` | Needs `edge.l4_enabled: true`. | L4 `forward: proxy` listeners refuse blocked IPv4 addresses. | restart |
| `security_logs.blocking.never_block` | list of strings | none | Up to 256 IP addresses and CIDRs. | Addresses never blocked ([Addresses that are never blocked](./security-responses.md#addresses-that-are-never-blocked)). | restart |

A number or duration of this block outside its range is not refused. Mooring uses the nearest
limit and logs a `config:` warning at start. Refused: an incomplete `archive.s3`, a wrong `prefix`,
a host log path that is not absolute, a wrong name in a `pii` list, a `dshield_contact` that is no email address, an unknown `response.mode`, a
`never_block` entry that is no address or CIDR, and an `exclude_apps` entry that is no app slug.

The `security_logs.blocking` keys apply with `security_logs.enabled: false` too. Without
`archive.s3`, Mooring logs a `config:` warning at start.

## Proxy keys

Two pairs of keys name trusted proxies. They are separate.

| Keys | Used with | Apply to | Rules |
|---|---|---|---|
| `trust_proxy`, `trusted_proxies` | `edge.mode: external` (required there) | The dashboard listener: which peer's `X-Forwarded-For` it reads. | Entries `/24` or narrower (IPv6: `/120`). No overlap with `ip_allowlist`. One without the other is refused. |
| `edge.trusted_proxies`, `edge.client_ip_header` | `edge.mode: managed` only | The edge: the client address apps receive. | CIDRs, IP addresses or `cloudflare`. No entry that covers every address. The header needs the list. |

With `edge.trusted_proxies` set, the edge route of the dashboard hostname still checks the
connecting address against `ip_allowlist`. Details:
[Behind a CDN or another proxy](./edge-proxies-and-load-balancing.md#behind-a-cdn-or-another-proxy).

## Reload or restart

| Changed keys | Apply with |
|---|---|
| `ip_allowlist`, `trust_proxy`, `trusted_proxies`, `auth`, `users`, `retention` | `sudo systemctl reload mooring` |
| `session.idle_timeout`, `edge.apply_probe_window`, `server.build_cache_keep_enabled`, `server.build_cache_keep`, `server.build_concurrency`, `server.start_gate.enabled`, `server.start_gate.deploy_wait`, `server.start_gate.service_settle`, `server.start_gate.rollout_budget`, `server.start_gate.max_settle`, and a catch-all turned off in `edge.catch_all` or `edge.base_domains` | `sudo systemctl reload mooring` |
| Every other key | `sudo systemctl restart mooring` |

A restart applies everything. A reload reads the file and the newest
[dashboard settings](./settings.md) together. It checks them first and changes nothing when the
file is refused, or when the stored dashboard settings fail their integrity check or can't be read
([Apply a change: reload or restart](./config-editing.md#apply-a-change-reload-or-restart)).
`mooring config check` (run as root) and `mooring config edit` print which of the two a change
needs: `reload` for the keys of the second row, except `edge.catch_all` and `edge.base_domains`,
which they list as `restart`.

## What is not in this file

| Setting | Where it is |
|---|---|
| An app's services, routes, scaling and scheduled tasks | The app's `mooring.yaml` ([`mooring.yaml` reference](./definition-file.md), [App guide](./app-guide.md)). |
| Secret values and env values of an app | The dashboard, or `mooring secret import` ([Command-line reference](./cli.md#mooring-secret-import)). |
| Alert channels and rules | The dashboard ([Alerts](./alerting.md)). |
| API tokens | `mooring token mint` ([Command-line reference](./cli.md#mooring-token-mint)). |
| Dashboard settings: the keys of this file set on the Settings page or with `mooring settings` | `mooring.db` ([Dashboard settings](./settings.md)). A key set in this file wins. |

A definition file with `kind: Host` is not a server configuration. `mooring validate` parses it and
checks it; Mooring does not read it when it runs, and it has no effect
([The Host kind](./definition-file.md#the-host-kind)).

## Editor support

A JSON Schema for `config.yaml` is published at
`https://daboss2003.github.io/mooring/schema/config.schema.json`. An editor with the YAML language
server uses it for completion and checks when the file's first line is:

```yaml
# yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/config.schema.json
```

`mooring config init` and the shipped example write that line.

| Schema | Printed by | Installed by the packages at |
|---|---|---|
| `config.yaml` | `mooring config schema` | `/usr/share/mooring/schema/config.schema.json` |
| `mooring.yaml` | `mooring config schema mooring` | `/usr/share/mooring/schema/mooring.schema.json` |
| A `kind: Host` file | `mooring config schema host` | `/usr/share/mooring/schema/host.schema.json` |

The schema is an editor aid. `mooring config check` decides whether the file is valid. The two
differ:

- The editor cannot check what `config check` refuses: a missing required key (a key with no value
  counts as missing), a number or duration outside its range, a name that does not match its
  pattern (`server.file_roots[].name`), and rules between keys (`edge.catch_all` without
  `edge.dns01`).
- The editor flags these, which `config check` accepts:
  - A fraction under a whole-number key (`memory_mb: 512.5`). Mooring drops the fraction.
  - A number written with `_` between digits or in binary (`1_024`, `0b1010`). The editor reads it
    as text.
  - A `!!binary` value under a key with a fixed set of values or a duration (`edge.mode`,
    `session.idle_timeout`). Mooring decodes the base64. The editor reads the text as written.
  - A value with a custom tag (`mode: !custom managed`). Mooring ignores the tag. The editor
    reports an unresolved tag.
  - A second YAML document after a `---` line. Mooring reads the first document only. The editor
    checks every document against the schema.

The schema accepts a key with no value (`backups:`, `protected_projects: ~`), an unquoted number or
boolean under a string key (`username: 1234`, `build_cache_keep: 10737418240`), and `yes`, `no`,
`on` and `off` for a `bool`. A quoted `"true"` or `"false"` is flagged, and `config check` refuses
it.

## Full example

The example the packages install as `/usr/share/mooring/config.example.yaml`. Lines that start
with `#` are off; the values in angle brackets are placeholders.

```yaml
# yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/config.schema.json
# Mooring configuration. `sudo mooring config init` writes /etc/mooring/config.yaml by
# asking a few questions. To write it by hand, copy this file there (owned root:mooring,
# mode 0640) and fill in the generated values. See `docs/installation.md`.
#
#   mooring gen-key        -> encryption_key
#   mooring hash-password  -> auth.password_hash
#   mooring gen-totp       -> auth.totp_secret (optional 2FA)
#
# The keys in docs/settings.md can also be set on the dashboard's Settings page; a key set here wins.

bind_addr: "127.0.0.1:9000"          # the dashboard binds loopback; the edge fronts it

encryption_key: "<from gen-key>"

ip_allowlist:                         # who may reach the dashboard
  - "127.0.0.1/32"                    # the SSH tunnel arrives from loopback: keep these two
  - "::1/128"
  # - "203.0.113.10/32"               # your IP / VPN, only with admin.hostname below

auth:
  username: "operator"
  password_hash: "<from hash-password>"
  # totp_secret: "<from gen-totp>"

edge:
  mode: "managed"                     # Mooring runs the web server + HTTPS for you
  acme_email: "you@example.com"
  acme_ca: "https://acme-v02.api.letsencrypt.org/directory"   # required in managed mode
  # base_domain: "apps.example.com"   # the domain app subdomains are created under
  # Optional: own a managed L4 (TCP/UDP) load balancer for non-HTTP stream services
  # (DNS 53, DoT 853, MQTTS 8883) so they can run as an auto-scaled internal replica
  # pool. Requires nginx and its stream module on the host (sudo mooring setup --l4 --yes).
  # Off by default.
  # l4_enabled: true
  # l4_nginx_digest: ""               # optional SHA-256 pin of the nginx binary
  # Optional: the SHA-256 (sha256sum) of the Caddy build Mooring downloads for DNS plugins or a
  # newer version. A download with another SHA-256 is refused. Unset: any download is used.
  # caddy_sha256: "<64 lower-case hex characters>"
  # DNS provider tokens for wildcard certificates (DNS-01). A dns01 block names one with
  # credential: "<name>"; the dashboard's Settings page offers these names.
  # dns01_credentials:
  #   - name: "cloudflare-main"
  #     provider: "cloudflare"
  #     api_token: "<your-api-token>"

# admin:
#   hostname: "admin.example.com"     # Mooring serves the dashboard here over HTTPS, behind
#                                     # ip_allowlist (add your IP above). Omit to use an SSH tunnel.

# What the dashboard's Settings page may change: none (default), security or all.
# settings_lock: security             # security: the keys marked security are read-only there

data_dir: "/var/lib/mooring"

# The Server tab watches for updates and scans your apps and this server for known
# vulnerabilities. All are ON by default — uncomment to turn one off. See docs/server-tab.md.
# server:
#   version_check_enabled: false      # stop checking GitHub for Mooring updates + advisories
#   image_scan_enabled: false         # stop the Trivy scan of your apps' images (it's a bit heavy)
#   host_scan_enabled: false          # stop the Trivy scan of this server's packages and binaries
#   build_concurrency: serial         # a deploy builds its services one at a time (auto: with 1-2 CPUs)

# Security logs collect app output, the edge's access log, Mooring's audit events and the
# host's sshd/sudo/su/Fail2Ban logs, with secrets and personal data removed. ON by default:
# 14 days are kept on this server; set archive.s3 to also keep an encrypted copy off it.
# Shown with the defaults. See docs/security-logs.md.
# security_logs:
#   enabled: true                     # false turns collection off
#   hot_retention: 14d                # kept and searchable on this server (1d–90d)
#   hot_max_disk_mb: 10240            # disk for the on-server copy (minimum 256)
#   archive:
#     retention: 365d                 # archived hours older than this are deleted (minimum 1d)
#     s3:                             # no default: without it nothing leaves this server
#       bucket: "my-security-logs"
#       endpoint: "s3.eu-west-1.amazonaws.com"
#       region: "eu-west-1"
#       access_key_id: "<access key id>"
#       secret_access_key: "<secret access key>"
#       prefix: "mooring/"            # optional; letters, digits, / - _ . and a trailing /
#       path_style: true
#       insecure: false               # true allows plain http:// (a private MinIO)
#   pii:
#     hash_fields: []                 # more field names stored as a keyed hash
#     drop_fields: []                 # more field names removed
#     keep_fields: []                 # names taken out of the built-in lists
#   host_logs:
#     enabled: true                   # false: no host logs
#     auth_log: ""                    # "" = /var/log/auth.log, else /var/log/secure
#     fail2ban_log: ""                # "" = /var/log/fail2ban.log
#     journal:                        # unset = the journal only when there is no auth log file
#   detection:
#     enabled: true                   # false: events are collected but not checked
#     patterns:
#       enabled: true                 # false: log lines are not grouped into patterns
#       max_cpu_percent: 5            # the pattern miner's share of one CPU core (1–25)
#       exclude_apps: []              # app slugs whose log lines are not mined
#   response:
#     # mode: block                   # off, recommend, block (the default when unset) or enforce
#     max_blocks_per_hour: 60         # automatic blocks an hour (1–1000)
#     max_revokes_per_hour: 3         # automatic sign-outs an hour (1–100)
#     max_block_duration: 24h         # the longest automatic block a repeat reaches (1h–7d)
#   blocking:
#     max_entries: 1000               # active automatic blocks (1–10000)
#     manual_max_duration: 30d        # the longest manual block (1h–30d)
#     l4: false                       # true: L4 forward: proxy listeners refuse blocked IPv4 addresses
#     never_block: []                 # addresses and CIDRs never blocked
```

Every key that is not in the example uses the default in the tables above.
