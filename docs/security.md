# Security and threat model

This page lists the protections Mooring has in force, the mechanism behind each one, and what Mooring does not protect against. Each section covers one boundary. Protections that exist but are off by default are listed separately under "Opt-in".

For how the processes, paths and loops fit together, see [Architecture](./architecture.md).

## Threat model

Mooring runs on one server, deploys containers through Docker and, by default, serves ports 80 and 443 through a managed edge. A flaw in Mooring can therefore affect the whole server.

Mooring assumes these attackers:

| Attacker | Assumed capability |
|---|---|
| Internet client | Sends any request to ports 80 and 443 and to the webhook URLs. |
| Signed-in operator with a lower role | Has a valid session as `viewer` or `deployer` and tries to do more than the role allows. |
| Deployed app | Is compromised and answers Mooring's health probes, writes any log line and serves any response. |
| Connected repository | Contains hostile git content and a hostile `mooring.yaml`. |

What Mooring protects, in order of impact:

| Asset | Where it lives |
|---|---|
| Master key (`encryption_key`) | `config.yaml` only |
| Operator password hashes and TOTP secrets | `config.yaml` only |
| The ability to run `docker` commands | The `mooring` account (member of the `docker` group) |
| Stored secrets (env values, git credentials, channel secrets) | `mooring.db`, encrypted with the master key |
| TLS private keys of the edge | `/var/lib/caddy` |
| Operator sessions | `mooring.db` (hash of the session id only) |

Mooring does not defend against an attacker who is already root on the server. See [Known limits](#known-limits).

## The dashboard

The dashboard is the HTTP control plane. Every request passes these steps in this order: allowlist, security headers, rate limit, session lookup, then per-route authentication, role check and CSRF check.

### Listeners

| Protection | Mechanism |
|---|---|
| Loopback only | `bind_addr` (default `127.0.0.1:9000`) must be a loopback address. `config.yaml` is refused otherwise. |
| No dashboard hostname by default | The edge serves the dashboard only when `admin.hostname` or `admin.subdomain` is set. Without it the dashboard is reached through an SSH tunnel. |
| Separate listener for the edge | With a dashboard hostname, a second loopback listener (`admin.edge_listen`, default `127.0.0.1:9001`) receives the edge's requests. It must be loopback and differ from `bind_addr`. |
| Edge listener takes loopback peers only | A request on `admin.edge_listen` whose TCP peer is not a loopback address gets `404`, before `X-Forwarded-For` is read, on every path. It writes an `allowlist_deny` audit event whose detail ends `; request on the edge listener not from loopback`. |
| Timeouts and size caps | Header read 10s, request read 30s, response write 60s, idle 120s, headers 1 MiB. Sign-in bodies are capped at 64 KiB, webhook bodies at 1 MiB. |

### IP allowlist

`ip_allowlist` is checked before any other processing. A request that fails gets a plain `404`.

| Protection | Mechanism |
|---|---|
| Empty list refused | `config.yaml` with an empty `ip_allowlist` does not load. |
| Checked on the TCP peer | On `bind_addr` the allowlist is compared with the connection's peer address. `X-Forwarded-For` is ignored unless the peer is in `trusted_proxies` and `trust_proxy` is on. |
| One forwarded address only | From a trusted peer, exactly one `X-Forwarded-For` value is required. A missing, malformed or multi-value header is denied. |
| `trusted_proxies` limits | Each entry must be /24 or narrower (IPv4) and must not overlap `ip_allowlist`. `trust_proxy` with an empty list is refused. |
| Second gate at the edge | For the dashboard hostname the edge matches `ip_allowlist` against the TCP peer of the client connection, then overwrites `X-Forwarded-For` with that peer. The dashboard checks the allowlist again on that value. `edge.trusted_proxies` does not apply to this route. |
| Webhook paths at the edge | On the dashboard hostname the edge forwards, from any address, only a `POST` whose target is exactly `/webhook/<token>` or `/webhook/pr/<token>`. The token is 16 to 128 letters, digits, `-` or `_`. |
| API deploys at the edge | On the dashboard hostname the edge also forwards a `POST` over HTTPS whose target is exactly `/api/v1/apps/<app>/deploy` (`<app>` matching `[a-z][a-z0-9-]{1,30}`, no query string) from an address inside the CIDRs of an active API token that holds a `deploy:write:<app>` scope, also when the address is outside `ip_allowlist`. The address is the TCP peer, also with `edge.trusted_proxies`. A range that admits every address is left out. Over `http://` this request is not forwarded to the dashboard. The dashboard then checks the token. See [API tokens](#api-tokens). |
| Other targets at the edge | A query string, a trailing slash, a further segment, a percent-encoded character or another case (`/WEBHOOK/…`) does not match. From outside `ip_allowlist` it gets `404`. A blocked address gets `403` first; `http://` gets `308`. A target the path guard's [dot-segment rule](./edge-and-tls.md#dot-segments-with-a-semicolon-or-backslash) refuses, or one that doesn't start with `/`, gets `404` before both, from every address, `ip_allowlist` included. |
| Webhook paths at the dashboard | From outside `ip_allowlist`, only `POST /webhook/<token>` and `POST /webhook/pr/<token>` pass, the token in the form Mooring issues: 43 letters, digits, `-` or `_`. The checks under [Git and webhooks](#git-and-webhooks) follow. |
| Other paths at the dashboard | Another method, another case, a percent-encoded character, a trailing slash or a further segment gets `404` and an `allowlist_deny` event. |
| `/api/v1` paths at the dashboard | A peer admitted only by an API token's CIDRs reaches only paths under `/api/v1/`, written literally: no percent-encoding, no `.` or `..` segment, no doubled or trailing slash. Anything else gets `404`. |
| Separate routers | A request from outside `ip_allowlist` is served by a router that holds only the two webhook handlers, or only the `/api/v1` routes. No other handler is reachable from it. |
| Path length | A request path over 1024 bytes gets `404`, from any address. |
| No session from outside | A request from outside `ip_allowlist` (a webhook call, or an `/api/v1` call admitted by a token's CIDRs) never reads, refreshes or clears the session cookie. Neither does a webhook path from an allowlisted address, nor `/healthz`. |
| No `/0` with a dashboard hostname | An `ip_allowlist` entry that admits every address is refused while a dashboard hostname is set, both at config load and when the edge config is rendered. |
| Denials are recorded | A denied request writes an `allowlist_deny` audit event, within the limits under [Audit log](#audit-log). |

Exemptions from the allowlist:

| Path | Why it is reachable | What gates it instead |
|---|---|---|
| `/healthz` | Liveness probe | Returns no data. No session is loaded |
| `POST /webhook/<token>`, `POST /webhook/pr/<token>` | CI runners have no fixed address | See [Git and webhooks](#git-and-webhooks) |
| `/api/v1/...` | A token may be bound to addresses outside `ip_allowlist` | The peer must be inside the CIDRs of at least one active token, then inside the presented token's own CIDRs. At the dashboard hostname the edge admits only `ip_allowlist` addresses for these paths, except `POST /api/v1/apps/<app>/deploy` from the CIDRs of active tokens with a `deploy:write` scope. See [API tokens](#api-tokens) |

### Sign-in

| Protection | Mechanism |
|---|---|
| No registration or password reset | Operators exist only in `config.yaml` (`auth` and `users`). No dashboard route creates a user or changes a password. |
| Password hashing | argon2id. `mooring hash-password` and `mooring config init` use 19 MiB of memory, 2 iterations, 1 thread (`--memory-mib` changes the memory). A hash made with another cost, such as the 8 MiB default before v0.38.0, keeps working. Every user's hash must have the owner's cost. |
| No username probing | A sign-in for an unknown username verifies against a dummy hash of the same cost and returns the same message. |
| Bounded verification | At most 2 password verifications run at once. A third waits up to 2s. A sign-in then gets `503` `server busy, try again`. The password check of app delete and provisioned app delete then answers `503` `server busy — app not deleted; try again`; a `security` settings save answers `503` `The server is busy. Try again in a moment. Nothing was saved.` (Restart Mooring: `… Mooring was not restarted.`), audited as `deny` with `server busy`. None of these is checked or counted toward the lockout. |
| Lockout | 5 failures for one username from one address within 15 minutes lock that pair for 15 minutes. 50 failures for one username from any address within 1 hour lock the username for 30 minutes. Each attempt is counted before its password is checked; the right password and code clear the count. The password checks of app delete, provisioned app delete, a `security` settings save and Restart Mooring count toward the same lockout. |
| Past the limit | An attempt counted past either limit within its window (the 6th from one address within 15 minutes, the 51st from any address within 1 hour) is refused without its password being checked, the right password included, and stays counted, until the lock of that window ends. This covers attempts sent at the same time, before the lock is set. When the lock ends before its window does (a username lock set within 30 minutes of the window's first counted attempt), one attempt at a time is checked until the window ends: while it is checked, the lock is set again and other attempts are refused the same way. The right password signs in and clears the lock, a wrong one keeps it, and one that is not counted toward the lockout gives it back. When the window ends first, the next attempt starts a new window. When no lock is set in a window (its lock could not be written, or attempts past the limit were counted while the attempt that reached it waited and was then not counted), attempts past the limit are refused until the window ends (15 minutes, or 1 hour, after its first counted attempt), the right password included. Sign-in answers `Too many attempts. Try again later.`; the password checks of app delete, provisioned app delete, a `security` settings save and Restart Mooring answer `429`. Each refusal is audited as `deny` with `locked out`. |
| Lockout records | A successful sign-in or password check removes the username's record and the record of the username from that address. The audit retention pass (`retention.interval`, default `6h`) removes the others once an hour has passed since their first counted failure and their lock has ended, also while audit retention is paused. |
| Lockout records unavailable | When Mooring can't read its lockout records, or can't record an attempt, nothing is checked. When it can't record the use of a right 2FA code (sent with the right password), the attempt is not counted. Sign-in answers `503` `Sign-in is unavailable right now. Try again in a moment.` App delete and provisioned app delete answer `503` `Mooring's database could not be read or written — app not deleted; try again`. A `security` settings save answers `503` `Mooring could not check the sign-in lockout. Try again in a moment. Nothing was saved.` (Restart Mooring: `… Mooring was not restarted.`). Each refusal is audited as `deny` with `lockout unavailable`; the database error is in `journalctl -u mooring`. The [sign-in rules](./security-detections.md#built-in-rules) `mooring.login_bruteforce`, `mooring.login_spray` and `mooring.login_success_after_failures` do not count these refusals. |
| Refusal audit events | A sign-in that was not checked because the server was busy (`server busy, try again`), or whose client disconnected while it waited for the check, writes no audit event. Neither does a sign-in or password check whose client disconnected before the lockout records answered. Every other refused sign-in or password check writes one, also when the client disconnects during the check. These events, and the `login_lockout` event of a lock they set, carry the browser's User-Agent. Each waits at most a minute for the database. |
| TOTP | Checked after the password when `totp_secret` is set for the user. A code is accepted one time step either side of the current one and can be used once. |

Opt-in:

- Two-factor sign-in: run `mooring gen-totp` and set `auth.totp_secret` (or `users[].totp_secret`).

### Sessions

| Protection | Mechanism |
|---|---|
| Opaque session id | 256 random bits. The database stores only its SHA-256 hash. |
| Cookie attributes | `HttpOnly`, `Secure`, `SameSite=Strict`, name prefix `__Host-` (default) or `__Secure-` with `cookie.base_path`. |
| Timeouts | `session.idle_timeout` (default 10m) and `session.absolute_timeout` (default 12h). The status poll of an unfocused tab does not extend the idle timer. |
| Revocation on any credential change | Mooring stores a fingerprint of every operator's username, password hash, TOTP secret and role. When it differs at start or at reload, all sessions are deleted. |
| When the delete fails | The running process refuses every session created before the change. It logs `auth config changed, but the sessions from before it could not be deleted from the database; …` at level `ERROR` and writes a `sessions_revoke` audit event (outcome `error`, level `security`). The new fingerprint is stored only after a delete works, so the next start or reload deletes them. Mooring starts either way. |

### Roles

Each state-changing route requires a role. The check runs on the server after authentication. A denial writes an audit event.

| Role | Can |
|---|---|
| `owner` | Everything, including revealing secrets, deleting apps, backups, setup scripts, revoking API tokens, the [dashboard settings](#dashboard-settings) and restarting Mooring from them. |
| `deployer` | Deploy, roll back, start and stop, read the deploy logs, edit env, config files, scaling and alert channels. |
| `viewer` | Read only, except the deploy logs. |

Deleting an app, including one deployed without `mooring.yaml`, requires the owner's password again, and a TOTP code when the owner has one.

A test (`internal/web/authz_posture_test.go`) fails when a route has no authentication gate, when a state-changing route has no CSRF check, or when an owner-only route lacks the `admin` permission.

### CSRF

| Protection | Mechanism |
|---|---|
| Token | A random token in an `HttpOnly`, `SameSite=Strict` cookie must equal the `csrf_token` form field or the `X-CSRF-Token` header. Compared in constant time. |
| Origin | The request must carry `Sec-Fetch-Site: same-origin`, or an `Origin` (or `Referer`) whose host equals the request host over `https`. `http` is accepted for loopback hosts only. |
| Coverage | Every state-changing dashboard route, including sign-in and sign-out. Webhooks and the token API use their own authentication instead. |

### Response headers

Set on every dashboard response:

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` |
| `X-Frame-Options` | `DENY` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `same-origin` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` |

With GitHub sign-in for repositories configured (`github.client_id`), `form-action` also allows `https://github.com`.

Pages are rendered with Go's `html/template`. A test in `internal/security` fails the build when the dashboard code uses `text/template` or converts a non-constant value to `template.HTML`.

### Rate limits

| Limit | Value |
|---|---|
| All requests, per client address | 300 per minute |
| Webhook, per webhook | 30 correctly signed calls per minute. Push and pull request webhooks are counted separately. |
| API deploy, per token | 6 per minute |
| Live log streams | 8 at once |

- An IPv4 client is counted by its address. An IPv6 client inside `ip_allowlist` is counted by
  its /64, an IPv6 client outside it by its /48.
- Addresses outside `ip_allowlist` (webhook callers, and API callers admitted by a token's CIDRs)
  are counted in a separate table. They cannot use up the table the operators are counted in.
- The per-webhook limit counts only correctly signed calls. A call with an unknown token, a
  missing or wrong signature, or a used nonce counts only against its address.
- A call answered `429` does not use up its nonce. The sender can retry with the same timestamp
  and nonce while the timestamp is valid, unless Mooring restarted in between: then it signs a
  new call.
- `/healthz` is not limited.

### Audit log

Sign-ins, lockouts, allowlist and role denials, config reloads, deploys, secret reveals and other privileged actions are written to the `events` table with actor, address, target and outcome. Retention is set by `retention.*` (default 365 days, 200,000 rows). Security-level rows are appended to `<data_dir>/events-archive.ndjson` before they are pruned; when that append fails, nothing is pruned.

| Rule | Value |
|---|---|
| Request refused by the allowlist | One `allowlist_deny` event, with the path as target and the resolved client address in the detail. A path whose first segment is `webhook`, in any letter case and with extra slashes ignored, is recorded as `/webhook/…`, or `/webhook/pr/…` when its next segment is `pr`: the rest of the path, which can be a webhook URL token, is not recorded. |
| `allowlist_deny` events | 5 per minute per address (an IPv6 /48 counts as one address), and 60 per minute in total. A request over a limit gets the same `404` and no event. |
| Webhook calls with an unknown token | Their `git_webhook` events (`unknown token`) count against the same two limits. |
| Other refused webhook calls from outside `ip_allowlist` | `git_webhook` events for a bad signature, a replayed nonce and previews not enabled count against the same two limits. |
| `/api/v1` calls from outside `ip_allowlist` refused before a token verifies | Their `api_request` events (session cookie sent, missing or malformed bearer, unknown, invalid or expired token) count against the same two limits. |
| Other events | Events caused from inside `ip_allowlist`, except the two kinds in the first rows, and events of a caller whose token verified are all recorded. |
| Last event before a limit | Its detail ends with `more from this address are not recorded for up to a minute`, or `more refused requests from outside ip_allowlist are not recorded for up to a minute`. |
| Long text | A target over 256 bytes and a detail over 1024 bytes are cut and end in `…[cut]`. |
| End of a git deploy | The `git_deploy` and `version_rollback` events written when a dashboard, rollback or API deploy ends wait at most 5 seconds for the database. An event not written in time is missing from the `events` table, and Mooring's log has `audit write failed` at level `ERROR`, with the event's action and target (`<app>@<commit>`). The event still goes to the [security logs](./security-logs.md) when they are on. |

## Configuration file

`/etc/mooring/config.yaml` holds the master key, the operators, the allowlist and the bind address.

| Protection | Mechanism |
|---|---|
| Owner and mode | `config.Load` refuses a file that is not owned by root, that is readable or writable by others, or that is writable or executable by the group. |
| Group | A group-readable file must belong to the group Mooring runs as. The packaged layout is `root:mooring`, mode `0640`, in `/etc/mooring` (`root:mooring`, `0750`). |
| Refused file stops the service | When the file does not parse, does not validate (alone, or together with the stored [dashboard settings](#dashboard-settings)), has a refused owner or mode, or cannot be read, `mooring serve` exits with status 78. The unit does not restart on 78. |
| Reload keeps the running config | `systemctl reload mooring` runs `mooring config check` first. A refused file fails the reload and the service keeps the config it has. So do stored dashboard settings that fail their integrity check or can't be read. |
| Messages carry no values | Validation errors name the key and what is expected. They never print a value read from the file. |
| Not written by the dashboard | No dashboard route writes the file. The Settings page reads it, as `config check` does, to show which keys it sets. The service reads it at start and on reload (SIGHUP). |
| Key must match the database | A value sealed with the master key is stored in the database. When neither `encryption_key` nor `encryption_key_previous` opens it, `mooring serve` exits with status 78. `mooring verify-key` runs the same check. Only `serve` writes it: on a new database, and when a key change completes. |

A missing file exits with status 1 and the unit retries every 2s.

Reload applies `ip_allowlist` (dashboard and edge), `trust_proxy`, `trusted_proxies`, operators, `retention.*` and the other keys listed under [Reload or restart](./host-file.md#reload-or-restart). Every other key needs a restart.

`mooring config edit` (root, on a terminal) validates the edited copy before it replaces the file and keeps the previous file as `config.yaml.last-good`. See [Editing config.yaml](./config-editing.md).

`MOORING_DEV_INSECURE_PERMS=1` skips the owner and group checks. It is for local development.

## Dashboard settings

The Settings page and `sudo mooring settings` set the `config.yaml` keys listed in
[Dashboard settings](./settings.md#keys). The values are stored in `mooring.db`. A key set in
`config.yaml` wins over the stored value.

| Protection | Mechanism |
|---|---|
| Owner only | Every Settings route (the page, History, the export, each save, restore and restart) needs the `owner` role. Every state-changing one needs the CSRF check. The **Settings** link is shown to owners only. |
| What stays in the file | The master key, the operators, `ip_allowlist`, the dashboard's proxy keys, `bind_addr`, the cookie, the dashboard hostname, the GitHub OAuth App, setup scripts, the edge mode, the Caddy build pin (`edge.caddy_sha256`), S3 credentials, DNS provider tokens and `settings_lock` are set only in `config.yaml` ([What stays in `config.yaml`](./settings.md#what-stays-in-configyaml)). A stored value for any of them is refused. |
| References, not credentials | A `dns01` block in the dashboard settings holds only the name of an `edge.dns01_credentials` entry of `config.yaml`. `edge.trusted_proxies` there is `[]` or `[cloudflare]`. No page, export or CLI output shows a DNS token. The page and its export show `alerting.dead_mans_url` as scheme and host only; `sudo mooring settings get` and `export` show it in full. |
| Two tiers | Each key is `owner` or `security`. A change of a `security` key needs the owner's password and a 2FA code at every save, and is refused for an owner without two-factor sign-in. A wrong password or code counts toward the sign-in lockout and is audited at level `security`. |
| Checked as at start | A save, a restore and every `mooring settings` write are refused unless `config.yaml` with the new settings passes the checks `mooring serve` runs at start. A dashboard value is also held to the [limits added in v0.37.0](./host-file.md#limits-added-in-v0370), which a value in `config.yaml` breaks only with a warning. A dashboard value that `config.yaml` overrides is checked too. |
| Moving the dashboard | A save or restore of `edge.base_domain` that moves the dashboard hostname needs the new hostname typed in, then the password and 2FA code, then a DNS check: every address the hostname resolves to must be an address of this server (a network interface other than Docker's, or an address the current dashboard hostname resolves to). Loopback, link-local and unspecified addresses do not count. The DNS check runs only after the password and code passed. |
| Audit | Each save, restore, reset, adopt and restart is an audit event (`settings_save`, `settings_restore`, `settings_reset`, `settings_adopt`, `settings_restart`) with the version and the changed key paths, never a value. A change of a `security` key, a `mooring settings` write and a restart are at level `security`. |
| Alert | A change of a `security` key raises `settings_changed` (`warning`), naming the keys, the user and the version. |
| Signed, append-only versions | Each save stores a new version; the newest 200 are kept. Each version carries an HMAC-SHA256, under a key derived from `encryption_key`, over its number, time, author, source, note and settings. It verifies under `encryption_key`, or under `encryption_key_previous` while that key is not declared leaked. |
| Integrity failure | When the newest version fails its check, Mooring does not use it and does not fall back to an older version. It runs on `config.yaml` and the defaults, raises `settings_tampered` (`critical`), shows a banner on the Settings page, refuses saves, restores, the export and reloads, and `doctor` fails. A version that fails its check is restored only by `sudo mooring settings restore ID --unverified --yes`, after a review, which stores it again signed with `encryption_key`. A start that finds it failing also runs the alert engine, unless `config.yaml` sets `alerting.enabled: false`, and until the next start deletes no audit event, no scheduled app backup, and no security log or archived security log for its age. |
| `settings_lock` | Set only in `config.yaml`. `security`: the `security` keys are read-only on the page. `all`: the page changes nothing. The page applies the stricter of the value the service started with and the value in the file now. |
| Restart Mooring | Needs the owner's password and a 2FA code, is refused while a deploy, an app delete, a fetch, a rollback, an operation on an app or a settings save runs, and is refused unless the service would start as things are: `config.yaml` with the stored settings, the master key against the database, an unfinished key change, and the setup sandbox when `setup.enabled` is set. A second request after an accepted one is answered without a password check. |

`mooring settings` runs as root on the server. It asks for no password and is not limited by
`settings_lock`. Its writes are audited with the `sudo` caller as `cli:<user>`.

## Secrets and encryption

| Protection | Mechanism |
|---|---|
| Encryption at rest | AES-256-GCM with a random nonce per value, under `encryption_key` (32 bytes, base64). |
| What is encrypted | App env values, git credentials and webhook signing secrets, managed config file templates, ops interface secrets, alert channel settings, setup scripts. |
| Key not in the database | The master key is read from `config.yaml` and kept in memory. It is not written to the database or the log. |
| Env history | Each save of an app's env values is a full encrypted copy. The last 20 are kept, 3 for a PR preview; each save deletes older ones in the same transaction. The database file does not shrink when they are deleted. A backup holds only the kept versions. |
| Redacted type | Secret values are held in a type whose `String`, `%v`-style formatting and JSON encoding return `••••`. Plaintext is obtained only through `Reveal()`. |
| Reveal is explicit | Showing an env secret is an owner-only `POST` that returns `text/plain` with `Cache-Control: no-store` and writes an audit event. |
| Secrets passed to containers | For each `docker compose` command Mooring writes a `0600` file under `<data_dir>/envfiles`, passes it with `--env-file`, then removes it. It holds the app's stored values, or, for an app with none, a byte-for-byte copy of the run dir's `.env`, read once. With neither, the file is `/dev/null`. Compose never reads the run dir's `.env` itself. Mooring refuses a `.env` that is a symbolic link, not a regular file, or larger than 1 MiB, and `.env` values larger than 1 MiB each or 4 MiB together once their variables are filled in, as Mooring reads the file, as Docker Compose reads it and read line by line. It also refuses a `.env` whose `${NAME:-…}`-style references would make Docker Compose read more than 1 MiB of it again or copy more than 64 MiB, each `$` that starts a variable and each `$$` counted as 64 bytes ([work limits](./config-files-and-secrets.md#work-limits)), and a `.env` with more than 16384 comment lines in a row. A deploy checks these before it stops a container or checks out the commit. Mooring's reads of the run dir's `.env` take at most 1 MiB and follow no link. Files a killed Mooring left in `envfiles` are removed at start. See [the `.env` file in the app's directory](./config-files-and-secrets.md#the-env-file-in-the-apps-directory). |
| Tamper check on stored definitions | Each stored `mooring.yaml` version carries an HMAC-SHA256 keyed from the master key over the YAML and its commit. A row that fails the check is not used for a deploy or rollback. |
| Webhook tokens | The database stores a hash of the URL token. The signing secret is encrypted. An `allowlist_deny` event for a webhook path, a security-log `http.request` event, an [Errors](./errors.md) page entry and Caddy's own error lines in Mooring's log record such a path as `/webhook/…` or `/webhook/pr/…`, without the token. Audit events, security-log events and archives, and lines in Mooring's log (`journalctl -u mooring`), written by versions before 0.39.0 can hold a webhook URL token; **Rotate webhook** ([Turn on auto-deploy and the webhook](./gitops.md#turn-on-auto-deploy-and-the-webhook)) issues a new URL, and the old token stops working. |
| Deploy logs | The output of the last 5 git deploys of each app is kept in `<data_dir>/deploy-logs/<app>/`, not encrypted: folders `0700`, files `0600`, owned by `mooring`. Before a line is written, the app's secret values, its plain env values that look like a secret, and credential-shaped text are replaced with `[redacted]`; a value shorter than 6 characters is not. The values masked are the ones the deploy read for the env file, the secret files and the config files, so secrets the deploy creates (`generate:`) are masked too. The error or problems text of a git deploy is masked the same way in the audit log, in Mooring's log and in the `deploy_problems` alert. The value of a pair whose key names personal data is hashed (`email=…`) or replaced with `[redacted]` (`location=…`) by the built-in lists of the [security logs](./security-logs.md#personal-data); the `security_logs.pii` lists do not apply to deploy logs. In the dashboard the logs need the `deploy` permission (`owner`, `deployer`); a `viewer` does not see the **Deploy logs** tab or the link to it and gets `403`. Each view and download is an audit event (`deploy_log_view`, `deploy_log_download`). The output a running deploy streams to the dashboard is not masked, except the lines of the release command. See [Deploy logs](./gitops.md#deploy-logs). |
| CLI input | `hash-password` reads the password from the terminal, not from an argument. |

Rendered config files, secret files and certificate copies inside an app's run dir are mode `0644`, so that the container's own user can read them. The run dir and its parent are `0700` and owned by `mooring`.

A container can create links, FIFOs and device nodes in the folders it mounts from the run dir. Mooring never writes, creates or removes anything in the run dir through a symbolic link: it opens each folder on the path without following links, and writes a file by creating a new one next to it and renaming it into place. A link, FIFO or device in the way fails that app's deploy with a message naming the path. Other apps are not affected. Docker itself follows links in a bind source each time it starts a container; [the start check](#the-start-check) covers that.

Key rotation: put the new key in `encryption_key` and the old key in `encryption_key_previous`, then restart. A value that does not open with the current key is tried with the previous one, and new writes use the current key. At each start with `encryption_key_previous` set, Mooring encrypts every stored value that opens only with the previous key again with the current key, signs again the stored `mooring.yaml` versions, the stored dashboard settings versions and the Caddy build record that verify only under the previous key, and then, in one transaction, stores the key check under the current key and records the change as done. Before the first of these steps it records the change as moving, by a fingerprint of each key (HMAC-SHA256 under the key), never the key. While a change is moving, the service starts only with its two keys, either way round; a start without `encryption_key_previous`, or with another pair, exits with status 78. A stored value or version that neither key opens is left as it is. A key change does not change the secrets themselves. When the old key leaked, `encryption_key_previous_leaked: true` declares it leaked: the start moves the stored values to the new key, signs nothing again, does not accept the `mooring.yaml` versions, dashboard settings versions and Caddy build record the leaked key signed, and logs which secrets and apps to change and deploy ([After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key)). The same start adds the leaked key to the database's list of keys declared leaked, which is never shortened. A change from a leaked key can only be finished, and a start whose `encryption_key` is on the list exits with status 78 ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). So does a start with `encryption_key_previous_leaked: true` whose `encryption_key` already opens the database while no change from `encryption_key_previous` to it is recorded, `encryption_key_previous` is not on the list yet, and no stored encrypted value opens only with `encryption_key_previous`, a start with `encryption_key_previous_leaked: true` while the keys go back from an unfinished key change, or from the last, completed one, and `encryption_key_previous` is not on the list yet, and a start on a database whose list is corrupt. Backups and security-log archives made before the change need the old key. See [the master key and key rotation](./backup-and-recovery.md#the-master-key-and-key-rotation).

Losing `encryption_key` makes every encrypted value and every backup unreadable. Keep a copy of `config.yaml` separate from the database backups. See [Backup and recovery](./backup-and-recovery.md).

## Docker access

Mooring reads container state through a socket proxy and changes containers by running the `docker` CLI.

### Socket proxy

| Protection | Mechanism |
|---|---|
| Read-only API | The monitor, log streams and container discovery use `docker-socket-proxy` on `127.0.0.1:2375`. Only `CONTAINERS`, `INFO` and `VERSION` are enabled. `EVENTS`, `PING`, `POST`, `EXEC`, `IMAGES`, `VOLUMES`, `NETWORKS`, `BUILD` and the rest are `0`. |
| Loopback | The proxy publishes on `127.0.0.1` only. `docker.proxy_addr` must be a loopback address. |
| Container settings | Image pinned by digest, `cap_drop: ALL`, `no-new-privileges`, the Docker socket mounted read-only. |
| Protected from actions | The proxy's compose project (`mooring-socket-proxy`) and `mooring-ntfy` are excluded from lifecycle actions, self-healing, scaling and git deploys. |

The proxy container's root filesystem is writable. The image writes its HAProxy config at start.

With `docker.external_proxy: true` Mooring does not start the proxy and uses the endpoint at `docker.proxy_addr`. The packages install a reference compose file with the same service as the proxy Mooring starts: `/usr/share/mooring/socket-proxy/docker-compose.yml`.

The proxy container is recreated once at the first start of v0.38.0, which added `EVENTS: "0"` and `PING: "0"`.

### Loopback guard

With Docker's userland proxy off (`"userland-proxy": false` in `/etc/docker/daemon.json`), Docker sets `route_localnet=1` on its bridge interfaces. A container that runs as root, or a build step, can then send packets to `127.0.0.1` on the server and reach services bound to the server's loopback address, such as the dashboard on `bind_addr` and `admin.edge_listen`.

| Protection | Mechanism |
|---|---|
| Rule | An nftables rule drops IPv4 packets addressed to `127.0.0.0/8` that arrive on an interface other than `lo`. It is in its own table, `ip mooring_loopback_guard`, hooked at `prerouting` with priority `-301`, before Docker's rules. The server still reaches its own `127.0.0.1` services and ports published on `127.0.0.1`. |
| Unit | `mooring-loopback-guard.service` loads `/usr/share/mooring/loopback-guard.nft` at boot, before Docker and Mooring start, and again when `nftables.service` is restarted or reloaded. Loading it again replaces the table; it never adds a second rule. |
| Turned on by | The package, at install and at every upgrade, when systemd runs and `nft` is installed: `systemctl enable`, then `systemctl reload-or-restart`. `sudo mooring setup --yes` does the same on every server with systemd, with or without `apt`, and installs `nftables` with `apt-get` when `nft` is missing and `mooring-loopback-guard.service` is installed. Without the unit setup installs no `nftables`, and its loopback guard step warns `mooring-loopback-guard.service isn't installed: …`. See [Run setup](./installation.md#run-setup). |
| When it can't load | The package and setup print a warning and leave the unit disabled (`systemctl disable --now`). The package install and the rest of setup go on. Without `nft` the package prints `mooring: nftables is not installed; run sudo mooring setup --yes to install it and turn on the loopback guard` (on a server without `apt-get`, such as an RPM install: `mooring: nftables is not installed; install the nftables package, then run sudo mooring setup --yes to turn on the loopback guard`), and a package upgrade disables a guard that was enabled; when the rule does not load, `mooring: the loopback guard could not load its rule; see sudo mooring doctor`. Doctor's `loopback guard` line says why the rule is not loaded. |
| Checked by | The `loopback guard` line of `sudo mooring doctor`. It also lists the interfaces that have `route_localnet=1`. Reading the rule needs root. The rule counts as loaded only when the drop rule is the first rule of a chain of the table on the `prerouting` hook at priority `-301` (`raw - 1`); a table changed by hand otherwise counts as not loaded. A rule that isn't loaded is `✗`, or `!` while no interface has `route_localnet=1` ([the loopback guard line](./cli.md#mooring-doctor)). When systemd runs but `systemctl` can't read the unit's state (without root it needs D-Bus), the line is skipped without root; as root doctor reads the rule, `✓` when it is loaded and `!` otherwise. Without systemd (no `/run/systemd/system`) the line is skipped while no interface has `route_localnet=1`; otherwise it is `!` with the command that loads the rule by hand, `sudo nft -f /usr/share/mooring/loopback-guard.nft` (after installing the `nftables` package when `nft` is missing), or `✓` when doctor runs as root and finds the rule loaded. |
| With the userland proxy on | Docker does not set `route_localnet`, the kernel drops such packets itself, and the rule changes nothing. |
| Turning it off | Mask the unit: `sudo systemctl mask --now mooring-loopback-guard`. The package and setup leave a masked unit off, and turn a disabled one on again at the next upgrade or setup run. Setup lists the step as `skipped: mooring-loopback-guard is masked (turned off by the operator); unmask it to turn it on`, and doctor shows `!` with the command that puts it back. To turn it back on: `sudo systemctl unmask mooring-loopback-guard && sudo mooring setup --yes`. |
| Removed with the package | Removing the package disables and stops the unit. When systemd runs the system, it also deletes the table; inside a chroot the table is left alone. |

Known limit: starting `nftables.service` while the guard is loaded removes the guard's table (and Docker's). The unit stays active. `sudo mooring doctor`, run as root, reports the missing rule; `sudo systemctl restart mooring-loopback-guard` loads it again.

### Docker commands

Every change to an app's containers goes through `internal/dockerexec`. The vulnerability scanner
runs and removes its own scan containers (`mooring-scan-…`) directly, outside the one-command slot
([vulnerability scans](./server-tab.md#scanning-your-apps-for-known-vulnerabilities)).

| Protection | Mechanism |
|---|---|
| No shell | Commands are built as an argument list. A service name always follows `--`. A test in `internal/security` fails the build on `sh -c` style execution outside the setup sandbox. |
| Fixed actions | Dashboard lifecycle actions map to a fixed set (`start`, `stop`, `restart`, `redeploy`). Any other action name returns `404`. |
| One docker child at a time | A single semaphore covers deploys, lifecycle actions, self-healing, scaling, scheduled tasks, backups, disk reclaim and the setup sandbox. Background loops skip their turn when it is taken. |
| Minimal environment | The child gets only `PATH`, `HOME`, `TMPDIR`, `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CONFIG` and `XDG_RUNTIME_DIR`, plus `BUILDX_NO_DEFAULT_ATTESTATIONS=1` and fixed Compose settings that an env file cannot change: `COMPOSE_PROFILES`, `COMPOSE_COMPATIBILITY`, `COMPOSE_IGNORE_ORPHANS`, `COMPOSE_PARALLEL_LIMIT`, `COMPOSE_REMOVE_ORPHANS`, `COMPOSE_ANSI`, `COMPOSE_MENU`, `COMPOSE_RELAY_IMAGE`, `COMPOSE_EXPERIMENTAL`, `COMPOSE_EXPERIMENTAL_GIT_REMOTE`, `COMPOSE_EXPERIMENTAL_OCI_REMOTE`, `COMPOSE_EXPERIMENTAL_WATCH_TAR`, `COMPOSE_CONVERT_WINDOWS_PATHS` and `DOCKER_DEFAULT_PLATFORM`. The other Compose settings are overridden by `-p`, `-f` and `--env-file`, or read before the env file, or not read; no `DOCKER_` key of an env file reaches them. See [keys that are ignored](./env-import.md#keys-that-are-ignored). |
| Deadline | A command runs in its own process group. When its deadline passes, the whole group is killed. |
| Memory gate | Container changes are disabled when RAM plus swap is below 900 MiB. See [Read plane and write plane](./architecture.md#read-plane-and-write-plane). |
| Same daemon | Deploys are refused while the socket proxy and the `docker` CLI report different Docker daemons. |
| Own containers | The containers Mooring runs itself (volume backups and restores, the volume-owner fix) may mount named volumes only, never a host path. A volume name starts with a letter or a digit. |
| Own commands | Outside compose, Mooring runs only `docker run`, `info`, `ps`, `image inspect`, `container inspect`, `volume ls` and `buildx imagetools inspect`, with nothing before the command. Starts and restarts of one container by id go through the start check. |

### The start check

Docker resolves a bind source on the server each time it starts a container, and follows a symbolic link in it. Before every command that can create or start a container of an app, Mooring reads the app's containers through the socket proxy and refuses the command when:

| Refused when | Message starts with |
|---|---|
| A live container of the app has a writable bind whose source contains a bind source the command mounts. | `not started: container <name> of this app can write <dir>, which contains <dir> that … mounts` |
| The same, and that container is stopped with a restart policy. | `not started: container <name> of this app is stopped, but Docker starts it again by itself (restart policy <policy>), and it can write …` |
| The command mounts a writable bind whose source contains a bind source of a live container of the app. | `not started: … would be able to write <dir>, which contains <dir> that container <name> of this app mounts` |
| What the command starts mounts a writable bind that contains another of its bind sources, for example when it starts an existing container created from an earlier release. | `not started: … can write <dir>, which contains <dir> that … mounts` |
| A folder or file on the path of a bind source under the app's directory is a symbolic link, or a folder on it is not a directory. | `not started: the bind source <path> of this app is a symbolic link`, `… goes through the symbolic link <path>` |
| The app's containers can't be read. Every start of the app is refused until they can. | `not started: this app's containers can't be checked (…)` |
| Mooring is starting and the dashboard server is not ready yet. | `not started: Mooring is still starting and can't check this app's containers yet` |
| The compose file's mounts or dependencies can't be read, for example a compose file with `extends`, `volumes_from` or a top-level `include` (possible only with `compose_validation.mode: review`). | `not started: the mounts of this app's compose file can't be checked: …`, `not started: the dependencies of this app's compose file can't be checked: …` |

- A live container is one that is running, restarting or paused, or one that is stopped (exited or created) with a restart policy other than `no`, `unless-stopped` included: Docker can start it again by itself.
- "Contains" means a parent folder. Two binds of the same folder are allowed.
- `docker compose start -- <service>` is judged with the services it depends on (`depends_on`, `links`, `volumes_from` and `service:` network or namespace modes), which compose starts with it.
- Checked commands: `docker compose up`, `run`, `create`, `start`, `restart` and every other compose command that can start a container, and `docker start` and `docker restart` of one copy. This covers deploys, rollbacks, previews, dashboard actions, self-healing, scaling, scheduled tasks and certificate renewals. `stop`, `down`, `kill`, `rm`, `logs` and `ps` are not checked.
- `compose_validation.mode: review` does not change the start check.
- Mooring's own projects (`mooring-socket-proxy`, `mooring-ntfy`) are not checked.

Before a deploy writes anything into the run dir, it stops each running container of the app that conflicts in this way with the new release. A conflicting container that is already stopped but has a restart policy is left stopped. When the deploy ends before it starts the new release's services, its release command fails, or a paced start starts none of them, the containers it stopped are started again, each through the start check. Once it has started the new release's services, whatever the outcome, it removes each of these containers that still exists and is not running. A paced start that started none counts as started when a failed start left a container of the new release; the deploy reads the app's containers from Docker to tell, not from the dashboard's container view. When it can't read them, the containers it stopped are still started again through the start check, which refuses while the app's containers can't be read ([when a deploy fails](./gitops.md#when-a-deploy-fails)). For these starts and removals the end of the deploy waits up to 15 minutes for the docker slot. When the slot stays busy that long, the containers stay stopped and unchecked, and the deploy log and Mooring's log say so. See [what a deploy does](./gitops.md#what-a-deploy-does).

From the stop step until the deploy ends, an operator's **Start**, **Restart** and **Redeploy** of the app are refused (`409`), and a paced one stops before its next start. **Stop** is never refused.

Known limit: an operator action that passed that check before the deploy began can still be waiting for the docker slot when the deploy begins, and then runs. The start check still judges its mounts against the app's containers at that moment.

Known limit: Docker's own restart policy (`restart: always`, `on-failure`, `unless-stopped`) restarts a container without Mooring, so the start check does not see that start. A container created before v0.35.0 with a bind source of `.`, `.mooring` or a folder inside another bind source stays exposed to this until the app's `mooring.yaml` is fixed and deployed.

### Generated compose

| Protection | Mechanism |
|---|---|
| No operator compose | Mooring generates the compose file from `mooring.yaml`. A `docker-compose.yml` in the repository is ignored and never written into the run dir. There is no field for raw compose. |
| Compose file out of reach | The file is `<data_dir>/compose/<slug>/docker-compose.yml`, `0600` in `0700` folders. No bind source may reach `data_dir`. Every compose command takes the file and the project directory from the app's name, never from container labels. |
| Unknown keys refused | `mooring.yaml` is decoded strictly. An unknown key at any level fails validation. Keys such as `privileged`, `cap_add`, `devices` and `network_mode` do not exist in the schema. |
| No raw sockets | Every generated service, scheduled task, release job and PR preview service runs with `cap_drop: [NET_RAW]`, unless the service sets `net_raw: true` ([`net_raw`](./definition-file.md#services)). Without `NET_RAW` a container can't capture packets or send crafted or spoofed packets (ARP, ICMP) on the app's network. |
| Validator on the generated file | Before every deploy the generated compose is checked. The file is parsed first; each value is then filled in on its own, as docker compose does. A multi-document file is refused. |
| Tags and repeated keys | An explicit YAML tag (`!!binary`, `!!int`, `!reset`, `!override`, …) and a key written twice in one mapping are refused before any other check. Generated compose has neither. `mooring.yaml` refuses both too, a tag other than `!!str` at its line ([File rules](./definition-file.md#file-rules)). |
| Env values are content | An env value can hold any text except a NUL byte: YAML syntax, `#`, quotes, `---`, tabs. It reaches the container unchanged and cannot add a key, a list entry, a comment or a second document to the compose file. |
| No `$` in mount paths | In `mooring.yaml`, a `$` is refused in a volume's `source` and `target` and in a `config_files` or `cert_bindings` `mount`, `$$` included. |
| No variables in checked values | A variable (`${NAME}`, `$NAME`, any `$` not written `$$`) is refused in a service's volume entry or long-form `source`, `env_file`, a `ports` entry or `published`, `build` context and dockerfile, a top-level `configs` or `secrets` `file`, and a volume's `driver_opts.device`. |
| Variables elsewhere | Allowed in every other value, for example `environment` and `command`. `$$` is a literal dollar. |
| Bounded filling in | The values that hold a variable can come to at most 16 MiB together once filled in, as Mooring or as Docker Compose fills them in, each reference at least 4 KiB, a service's values counted once per copy (`scale`). `${NAME:-…}`-style references may make compose read at most 1 MiB of text again and copy at most 64 MiB; each `$` that starts a variable and each `$$` count 64 bytes of that 1 MiB. A `scale` that holds a variable is refused. See [limits of the compose file](./config-files-and-secrets.md#limits-of-the-compose-file). |
| Anchors and merge keys | YAML anchors are expanded before the checks, up to 100,000 nodes. An anchor that contains its own alias is refused, and so is a merge key (`<<`). Generated compose has neither. |
| Key allowlist | Only the keys and forms Mooring generates pass (table below). Every other key is refused, for example `privileged`, `cap_add`, `devices`, `network_mode`, `deploy`, `container_name`, `labels`, `logging`, `user`, `env_file` and top-level `networks`. |
| Bind mounts confined | A bind source, build context, env file or file-backed config must resolve inside the app's run dir. `/`, `/etc`, `/proc`, `/sys`, `/dev`, `/boot`, `/root`, `/var/run`, `/var/lib/docker`, the Docker socket, Mooring's data dir and its config dir are refused. |
| Mooring's files not mountable | A bind source can't be the run dir, `.mooring` or a path in it, or `docker-compose.yml` or `.dockerignore` at the top of the run dir. Exception: Mooring's own read-only mounts under `.mooring/cfg`, `.mooring/secrets` and `.mooring/certs`. |
| No nested bind sources | A bind source inside another bind source of the same app, in any service, is refused. The same source in two services is allowed. |
| Path length | Every path the validator checks is at most 4096 bytes, and 255 bytes between slashes. |
| Reserved host ports | Host ports 80, 443, 2019, 2375, 9000 and 9001 can't be published, nor the port of `bind_addr`, `admin.edge_listen`, `docker.proxy_addr` or a TCP `admin.listen`. A ports entry whose host port can't be read is refused. |

What the validator accepts:

| Part | Accepted |
|---|---|
| Top-level keys | `name`, `services`, `volumes`, `version`, and keys starting with `x-`. |
| Service keys | `image`, `build`, `restart`, `ports`, `volumes`, `environment`, `command`, `healthcheck`, `depends_on`, `mem_limit`, `mem_reservation`, `stop_grace_period`, `ulimits`, `cpus`, `scale`, `shm_size`, `profiles`, `cap_drop`. |
| `cap_drop` | Exactly `[NET_RAW]`, written out, not through a variable. Anything else gets `cap_drop must be [NET_RAW], the form Mooring writes (net_raw: true in mooring.yaml keeps NET_RAW)`. `cap_add` is refused. |
| `build` | `context: .` and `dockerfile: .mooring/Dockerfile.<service>`. No other option. |
| Long-form volume | `type` (`bind` or `volume`), `source`, `target`, `read_only`. |
| Short-form volume | `source:target`, `source:target:ro` or `source:target:rw`. A one-letter name before `:` is refused. |
| Top-level volume | A plain named volume: no `driver`, `driver_opts`, `external`, `name` or `labels`. |
| `ulimits` | `nofile` only. |

The same validator checks the app's compose file before a start, restart or redeploy, a scale change, a self-healing recreate, a scheduled task run and a certificate-renewal recreate. It never refuses a stop. An app without a compose file can't be started, restarted, redeployed or scaled until it is deployed. A stop of such an app, or of an app whose `.env` is refused, runs by project name (`docker compose -p <slug> stop`), without a compose file. `mooring validate` runs the validator without deploying and without the paths and ports from `config.yaml`.

#### Review mode

`compose_validation.mode: review` turns validator findings into warnings and lets the action continue. The default is `strict`.

Review mode does not waive these findings. They refuse the deploy, a start, restart or redeploy, a scale change, a self-healing recreate, a scheduled task run and a certificate-renewal recreate in both modes, and they are listed in the record of [apps Mooring can't start or deploy again](./installation.md#apps-mooring-cant-start-or-deploy-again):

- Values that hold a variable and come to more than 16 MiB once filled in, and the [work limits](./config-files-and-secrets.md#work-limits).
- A `scale` that holds a variable.
- YAML anchors that expand past 100,000 nodes, or an anchor that contains its own alias.
- A second YAML document in the compose file.

| Where | What it shows |
|---|---|
| Deploy log | `generated compose rejected by the compose validator:`, the findings, then `compose_validation.mode: review doesn't waive these: they limit the work of filling in variables`. |
| **Start**, **Restart**, **Redeploy** | HTTP `422`, `<action> blocked by the compose validator:` and the findings. |

A missing compose file is refused in both modes, and so is a start [the start check](#the-start-check) refuses.

## Builds

Mooring generates one Dockerfile per build service from the `build:` block of `mooring.yaml`.

| Protection | Mechanism |
|---|---|
| No operator Dockerfile | The Dockerfile is written to `.mooring/Dockerfile.<service>` on each deploy. A Dockerfile in the repository is not used. |
| Non-root user | Generated images for `node`, `python`, `go`, `ruby` and `generic` run as user `app`, uid 10001. `php` (Apache) and `static` (nginx) images keep the base image's own user. |
| Command lines checked | `install`, `build` and package names are validated so that a value cannot add Dockerfile instructions. |
| Build context confined | The context is the app's run dir (`.`). Each deploy writes `.mooring/Dockerfile.<service>.dockerignore` for every build service, which BuildKit reads in place of the root `.dockerignore`, and rewrites the root `.dockerignore`, which the classic builder reads (Docker Compose uses it when the buildx plugin is missing). Both are the deployed commit's `.dockerignore`, read from git, followed by Mooring's lines `.mooring` and `.mooring/**`, so no `!` pattern in the repository brings `.mooring/` into a build. The checkout never writes the root `.dockerignore`. At each start Mooring writes these files again from each app's deployed commit. |
| Stale Dockerfiles removed | Each deploy removes every `.mooring/Dockerfile.*` file it did not write. |
| Static files checked | A deploy of a `static` service without a build step, which serves `build.dir` as committed, warns in the deploy log about `.env` files, SQL dumps, key stores and private keys (PEM, PGP and SSH2) in it that the `.dockerignore` does not exclude. Past the check's limits on the `.dockerignore`, the warning lists every such file; a check that runs out of time says so. The warning does not fail the deploy. See [Static files served as committed](./app-guide.md#static-files-served-as-committed). |

Base images are referenced by tag (for example `node:20-alpine`), not by digest.

## The edge

The edge is a Caddy process that Mooring starts and configures. Mooring renders the whole Caddy config from its stored routes and loads it through Caddy's admin API.

| Protection | Mechanism |
|---|---|
| Recorded Caddy builds | Mooring records the SHA-256 of each Caddy build it installs, under an HMAC keyed from `encryption_key`, and does not run an unrecorded file at `<data_dir>/bin/caddy`. A process that can write files under `data_dir` without the key cannot make the edge run its binary. The download itself is protected by TLS only unless `edge.caddy_sha256` is set (opt-in, below), and the system `caddy` package is not checked. See [Edge certificates](./edge-certificates.md#the-record-of-installed-builds). |
| No operator Caddy config | There is no Caddyfile, no raw config field and no snippet mechanism. Routes come from `mooring.yaml` and from `config.yaml`. |
| Admin API not routable | `admin.listen` must be a unix socket (default `/run/mooring/caddy-admin.sock`, in a `0700` directory) or `127.0.0.1:2019`. The config sets `enforce_origin` with loopback origins. |
| Only configured hostnames | Certificates are requested only for hostnames of stored routes, certificate bindings and the dashboard hostname. On-demand TLS is not rendered. A request for an unknown hostname gets `404`. |
| Upstream checks | A route's upstream may not use port 9000, 2019 or 2375, a loopback, link-local or unspecified address, or `localhost`. Checked when the route is stored and again at render. |
| Container addresses only | The edge dials the addresses of the app's running containers, read through the socket proxy. A service name is never handed to Caddy. A route with no running container answers `503`. |
| One owner per hostname | A deploy fails when a route's hostname and path belong to another app, when a route's hostname is the dashboard hostname, when a hostname new to the app's routes is a cert binding of another app, when a catch-all new to the app would serve another app's cert binding (one label below its base domain) on a hostname that app does not route itself, and when a cert binding's hostname is the dashboard hostname, one another app routes or binds, or one another app's catch-all serves and the app does not route itself (at a deploy, in the `mooring.yaml` deployed). These refusals, and those of scaling entries and the `ops_interface` block, come before the build. Cert binding hostnames are compared in any case, with one trailing dot ignored. An app's own routes must differ in hostname or path. |
| Cert binding keys | A cert binding copies the hostname's certificate and private key into the app. The check above runs again before every copy, at deploy and at the hourly renewal. A refused binding gets no copy, and the copy made earlier is removed ([Certificates for app containers](./edge-certificates.md#certificates-for-app-containers)). A binding deleted on the dashboard, or dropped from `mooring.yaml` (removed by the deploy before it builds), loses its copy too: `tls.crt` and `tls.key` are removed with its row, never through a symbolic link; a dashboard delete removes the copy also when the binding has no row. A deploy that fails while no container of its version may run removes the rows and copies of the bindings it added, except those that had a row before it, and gives each row it keeps its values from before the deploy back (a changed `ca`, say); once a container of its version may run, they stay. A paced start whose failed start left a container of the new release, or that can't read the app's containers, counts as one that may run. A row that can't be written, or a failure to record that the deploy wrote them, fails the deploy before the build, and the rows it wrote are put back as they were, with no copy made. The hourly renewal copies a binding only while it has its row, and removes the copy of a binding of the stored `mooring.yaml` without one (`critical` `cert_binding_not_copied`). The first start of v0.38.0 writes the missing row of each binding of a stored `mooring.yaml` that a deploy would accept and the store does not refuse, without copying a key; an app whose stored `mooring.yaml` could not be read then gets its rows at the first later start at which it reads. An app a v0.38.0 deploy registered is never registered by it again, also when its first run has not finished, so a binding that deploy removed is not written back. It makes its copies under the git lock, taken without waiting, so a deploy or dashboard change can't remove a binding between the renewal's read and its copy; while the lock is busy, the rest of that hourly check copies nothing. |
| Hostnames left out | The edge serves no route and requests no certificate for a hostname that is the dashboard hostname, or whose `ca` is not in `edge.cas`. The dashboard hostname keeps working. An `edge_route_not_served` alert (`critical`) names each one ([Hostnames the edge leaves out](./edge-and-tls.md#hostnames-the-edge-leaves-out)). |
| Rejected config changes nothing | A render that fails validation is not sent. A config Caddy rejects leaves the running config in place. |
| Dashboard route | Rendered only with a dashboard hostname, with the allowlist matcher described under [IP allowlist](#ip-allowlist). Its upstream is fixed to `admin.edge_listen`. |
| API deploy route | On the dashboard hostname, only `POST /api/v1/apps/<app>/deploy` over HTTPS, from the CIDRs of active tokens with a `deploy:write` scope, matched on the TCP peer. Placed after the block list and the path guard's [dot-segment rule](./edge-and-tls.md#dot-segments-with-a-semicolon-or-backslash). Not rendered while no such token exists, and not in the configuration a newly started Caddy boots on: the first refresh adds it. |
| Block list | A request from a blocked address gets `403` before every app route and the path guard's names. A path with a `.` or `..` segment followed by `;` or `\`, a segment that starts with `;`, or a `.` or `..` segment after a `\`, and a target that doesn't start with `/`, get the path guard's `404` instead, before the block list. Automated response places blocks by default (`security_logs.response.mode: block`); an owner places them by hand. See [Automated response](./security-responses.md). |
| Path guard | On every app route the edge answers `404`, before the app and before the `http://` redirect, for paths that name a hidden file or folder (except `/.well-known/`), a database dump or backup, an editor leftover, a private key file or a Mooring or Compose definition file. The path is compared decoded, resolved and in any letter case. A path with a `.` or `..` segment followed by `;` or `\`, a segment that starts with `;`, or a `.` or `..` segment after a `\`, and a request target that doesn't start with `/`, get `404` too, compared as sent, on every hostname (the dashboard hostname included) and from every address (`ip_allowlist` and blocked addresses included), under `/.well-known/` and on a route with `path_guard: false` as well. These two rules are in every configuration the edge loads, an edge without app routes and Caddy's start-up configuration included. A route opts out of the names with `path_guard: false` or lists paths with `path_guard_allow`. With Caddy 2.8.0 or later each answer is marked in the access log, and the rule `edge.guarded_path` blocks an address that asks for 3 such paths in 10 minutes. See [Path guard](./edge-and-tls.md#path-guard). |
| HTTP redirected | An `http://` request for an app route or the dashboard hostname gets a `308` redirect to `https://`, except a request for exactly `/.well-known/acme-challenge/<token>`, on a route with `redirect_http: false`, and a request the path guard answers `404` (a target that doesn't start with `/` is never copied into a redirect). `Strict-Transport-Security` (`hsts: true`) is sent on HTTPS responses only. |
| Catch-all routes | A `subdomain: "*"` route needs `catch_all: true` on its base domain in `config.yaml` and a DNS-01 wildcard. One per base domain. |
| PR previews | A preview's routes are forced onto the base app's base domain. Custom hostnames, certificate bindings, L4 routes and published host ports from the pull request are dropped. |
| Deploy check | After a deploy, Mooring verifies that every route of the app dials only that app's running containers. |

Who can change routes: a deploy of a `mooring.yaml` (role `deployer` or `owner`, or an automatic deploy), and an edit of `config.yaml` (root). A compromised `mooring` account can load any config into Caddy through the admin socket.

Opt-in:

- `edge.trusted_proxies` with `edge.client_ip_header`: take the client address from a header when the TCP peer is a listed proxy or CDN. Applies to app routes and the block list, not to the dashboard route. See [Proxies and load balancing](./edge-proxies-and-load-balancing.md).
- `edge.l4_nginx_digest`: the L4 load balancer's `nginx` binary is started only when its SHA-256 equals this value.
- `edge.caddy_sha256`: every Caddy build Mooring downloads (setup, the DNS plugin install at start, the build refresh) must have this SHA-256; another build is deleted before it runs and the current Caddy stays in use ([Pin the download](./edge-certificates.md#pin-the-download)).

With `edge.mode: external` Mooring starts no edge. `trust_proxy` and a specific `trusted_proxies` entry are then required.

## Git and webhooks

### Git

A connected repository is treated as hostile input.

| Protection | Mechanism |
|---|---|
| Remote URL | `https` or `ssh` only. No credentials in the URL. Leading and trailing spaces are removed; a URL that then starts with `-` gets `repo URL must not start with "-"`, and one with a whitespace or control character inside it gets `repo URL must not contain spaces or control characters (write a space in the path as %20)`, or, in the scp form (`git@host:path`, which git sends as written), `repo URL must not contain spaces or control characters (for a path with a space, write it as ssh://user@host/path with the space as %20)`. A percent-encoded control character (`%00` to `%1F`, `%7F`) anywhere, in every form, gets `repo URL must not contain a percent-encoded control character (%00 to %1F, or %7F)`. In an `https://` or `ssh://` URL (git decodes `%XX` in an `ssh://` URL's user and host before it passes them to ssh), a user or host that starts with `-` once decoded (from the start of the part after `://`, or after any `@` in it, `%40` included, inside brackets too) gets `repo URL user or host must not start with "-" (also when percent-encoded as %2D)`. Git gets the URL after `--`, never as an option. `localhost` and literal loopback or link-local addresses are refused. The host is an IP address, or a DNS name of letters, digits and `-` in dot-separated labels whose last label starts with a letter: each label 1 to 63 characters, not starting or ending with `-`, the name at most 253 characters, no trailing dot. Numeric forms such as `127.1`, `2130706433` or `0x7f000001`, underscores, and names that are not ASCII (write them in their `xn--` form) get `repo URL host must be a DNS name (letters, digits and hyphens, dot-separated) or an IP address`. An IPv6 address goes in brackets, in the `ssh://` and `https://` forms and in the scp form (`git@[2001:db8::1]:owner/repo.git`), and gets the same address checks. Brackets that hold anything but an IPv6 address get `repo URL host in brackets must be an IPv6 address, as in git@[2001:db8::1]:owner/repo.git`; an IPv6 zone (`%eth0`) in any form gets `repo URL host must not name an IPv6 zone (%…)`. The rule is checked again before every fetch of a stored URL. |
| Host checked before every fetch | Before every fetch the host is resolved. The fetch is refused when any address is loopback, link-local (`169.254.169.254` included), multicast or unspecified: `git: the repo host resolves to a loopback address (127.0.0.1); Mooring doesn't fetch from loopback, link-local or metadata addresses`. A name that does not resolve is refused: `git: could not resolve the repo host — check the repo URL and the server's DNS`. When the fetch's deadline or a cancel comes during this lookup, the fetch fails with `git: fetch timed out` or `git: fetch cancelled`. Private addresses are allowed. |
| Fetch pinned to the checked addresses | A fetch connects only to the checked addresses: at most 8, in the order the resolver returned them. HTTPS: every fetch passes all of them to git (`http.curloptResolve`); git 2.37 or later tries them in order (Ubuntu 24.04 ships 2.43). Older git ignores the setting, and curl resolves the name itself after Mooring's check (Ubuntu 22.04 ships 2.34 and is not pinned). SSH connects to one address per attempt, with a 20-second connect timeout, and tries the next address only when the last line of ssh's own log (`ssh -E`) is ssh's failure to connect to that address (connection refused, timed out, no route to host, network unreachable), at most 4 addresses. Git's stderr, which carries the server's messages, is not read for this. A host key, authentication or repository error ends the fetch at that address. The host key is checked under the host name (`[host]:port` on a port other than 22, the form `ssh-keyscan -p` writes). |
| No config or hooks | Every `git` command runs with the system and global config disabled and `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`, `protocol.ext.allow=never`, `protocol.file.allow=never`, `submodule.recurse=false`, LFS smudge disabled. |
| No worktree | Files are read from the object store with `git cat-file` at a full commit sha. Diffs use `--no-textconv --no-ext-diff`. Symlink and submodule entries are refused when a file is read. |
| Credentials | An HTTPS token is passed through an askpass helper, an SSH key through `GIT_SSH_COMMAND` with `StrictHostKeyChecking=yes` and a stored `known_hosts`. Neither appears in a command argument. |
| Fetch only | Mooring never pushes. |
| Commit pinning | A deploy from the dashboard names a 40-character sha that must still equal the fetched commit. A rewritten history (force-push) is never deployed automatically. |
| One at a time | One fetch or deploy runs at a time across all apps. A fetch is capped at 90s. A fetch or checkout that reaches its deadline or is cancelled has git and every process in its process group killed, and returns within about 5 seconds, also when a process git started holds its output open. The fetch fails with `git: fetch timed out` or `git: fetch cancelled`. |
| Stale lock retry | When git's own stderr has git's lock error (another git process seems to be running, or a `*.lock` file exists), Mooring removes the clone's top-level `*.lock` files and the locks of its staged and deployed refs, and fetches once more. Fetches run one at a time, so no live git command holds them. ssh's own log (`ssh -E`), which can hold any line the server sends in its disconnect message, is not read for this. |

### Push webhook

`POST /webhook/<token>` is reachable from any address.

| Protection | Mechanism |
|---|---|
| Signature | `X-Mooring-Signature` must be the HMAC-SHA256 of `<timestamp>.<nonce>` under the app's signing secret. Compared in constant time. |
| Replay | The timestamp must be at most 5 minutes old (60s ahead allowed). Each nonce is accepted once. The nonce cache is in memory. A call signed before the Mooring process started is answered `401`; the sender signs a new call. |
| Rate limit | 30 correctly signed calls per minute per webhook. The signature and the nonce are checked first: an unsigned, wrongly signed or replayed call is bounded only by the per-address limit. A call answered `429` does not use up its nonce. |
| Body ignored | The request body is not read for the repository, branch or commit. |
| Audit | Accepted, queued and refused calls write an audit event. |
| Unknown token | Answered `404`, the same response as the allowlist's `404`, without the dashboard's headers. |

What a valid webhook call does: it fetches the app's configured branch. If `auto_deploy` is on for the app and the fetch is a fast-forward, it deploys that commit through the same pipeline as the Deploy button. Otherwise it only marks an update as available. It never runs a setup script.

### Pull request webhook

`POST /webhook/pr/<token>` is used for PR previews and is off until previews are turned on for an app.

| Protection | Mechanism |
|---|---|
| Signature | GitHub's `X-Hub-Signature-256` over the raw body, under the app's signing secret. |
| Freshness | A `pull_request` event's `pull_request.updated_at` must be at most 5 minutes old, at most 60 seconds ahead of the server's clock, and not before the Mooring process started. A missing or unreadable `updated_at` is refused too. Answered `401`. A `closed` event is not checked for freshness: it is accepted whatever its age, also across a restart. |
| Repository | The event's `repository.full_name` and `pull_request.base.repo.full_name` must both equal the owner and name in the app's repository URL, in any case, a trailing `.git` in the URL ignored. The head repository is not compared, so pull requests from forks work. A repository URL without an owner and name refuses every event: `422` `the app's repo URL has no GitHub owner/name — update it in Mooring`. Another repository is answered `422` `the pull request is not for this app's repository — if the repository was renamed or transferred, update the app's repo URL in Mooring`. |
| Replay | The same signed body is accepted once. A second delivery answers `409` `replay rejected`. A copy of a `closed` event is refused only within 6 minutes of the accepted one; a later copy removes that pull request's preview again. |
| Rate limit | 30 correctly signed calls per minute per webhook. A wrong signature answers `401` before the limit is counted. |
| Limits | 10 live previews per app. A preview is removed when the pull request closes, or after 14 days. |
| Secrets | A preview does not receive the base app's secret values. Generated secrets are created for the preview at its first deploy. At each push the preview keeps only the secrets the pull request's `mooring.yaml` declares or uses, and removes the others ([previews](./config-files-and-secrets.md#previews)). A base app variable with the name of a kept secret is not copied. A preview keeps the last 3 versions of its env values. |

A preview builds and runs code from the pull request on the server. Turn previews on only for repositories whose pull requests you trust to that extent.

## API tokens

| Protection | Mechanism |
|---|---|
| Created by the CLI only | `sudo mooring token mint`. No dashboard or API route creates a token. The dashboard can list and revoke. |
| Mandatory expiry and addresses | A token needs an expiry and at least one CIDR. A `/0` CIDR is refused. A request from outside the token's CIDRs is refused. |
| Scopes | `status:read`, `metrics:read`, `events:read`, `audit:read`, `deploy:write:<app>`. No scope reveals a secret, changes config, runs a setup script or creates a token. |
| Storage | The secret half is hashed with argon2id. The plaintext is shown once. |
| No timing difference | An unknown token id costs one dummy verification. |
| Verify limit | 2 verifications run at once, separate from sign-in. A call that waits more than 2 seconds, or arrives when 64 calls already wait, gets `503` with `Retry-After: 2`. Nothing was decided about the token; the call can be retried. |
| Denials of a valid token | A request outside the token's scopes or CIDRs writes an `api_request` audit event at most once per token and kind (scope, CIDR) every 5 minutes. |
| No cookies | A request to `/api/v1` that carries a session cookie is refused. |
| Deploy scope | `POST /api/v1/apps/<app>/deploy` fetches the configured branch and deploys its head. The caller cannot name a commit. A rewritten history is refused, and so is an app whose automatic deploys were paused by a rollback. |
| Deploys through the edge | The CIDRs of active tokens that hold a `deploy:write:<app>` scope reach `POST /api/v1/apps/<app>/deploy` on the dashboard hostname, also from outside `ip_allowlist` ([IP allowlist](#ip-allowlist)). Tokens with only read scopes add nothing at the edge. `sudo mooring doctor` lists the ranges on its `api deploy` line. |

The allowlist reads the active tokens' CIDRs every 2 minutes, at a reload and at a restart. A token created or revoked with the CLI is in or out of the allowlist within 2 minutes, or at once after `sudo systemctl reload mooring`. A token revoked in the dashboard leaves it at once. The edge's API deploy route follows the deploy-scoped tokens on the same schedule, and at once after a revoke in the dashboard or an app delete; the edge config is written again when its ranges change. A revoked token is rejected on its next request in every case. See [API](./api.md).

## Outbound requests

Mooring makes outbound requests to addresses that an app or an operator supplies. The guard differs per client.

| Client | Guard |
|---|---|
| App ops interface probes: destination | The base URL is set by the operator and may not be loopback, link-local or a control port (9000, 2019, 2375). The app can supply only a relative path matching `^/[A-Za-z0-9._/-]{0,128}$`. |
| App ops interface probes: connection | Each connection re-checks the resolved address and refuses loopback, link-local, multicast and unspecified addresses. Redirects are not followed. Responses are capped at 1 MiB. |
| Alert channels (webhook, Slack, Discord, Telegram, ntfy) and the heartbeat URL | The connection is refused when the resolved address is loopback, link-local or unspecified. Redirects are not followed. Private addresses are allowed. |
| SMTP and Gmail alert channels | The same rule, on the address the connection is made to after DNS: `alert: refusing to deliver to a loopback/link-local address (smtp host <host>)`. There is no exception for a relay on the server itself. TLS is required (implicit on 465, STARTTLS otherwise). Connecting may take 10 seconds, the whole exchange 30 seconds. |
| Managed ntfy channel | Dials loopback only. |
| Threat-intelligence and GeoIP feeds | HTTPS to a fixed list of host names. Every resolved address must be public. No proxy, no redirects. |
| Git remotes | See [Git](#git). |

These clients have no address guard and connect to what the operator configured in `config.yaml` or the dashboard:

| Client | Destination |
|---|---|
| S3 (backups, security-log archive) | `backups.s3.endpoint` and the archive endpoint |
| Update check | `api.github.com` |
| GitHub sign-in for repositories | `github.com` and `api.github.com` |
| Caddy build download (DNS-01 plugins) | `caddyserver.com`, HTTPS only |
| Image and host scans | Trivy's registries, from inside the scanner container |

A test in `internal/security` fails the build when code outside the listed clients uses `http.Get` or `http.DefaultClient`.

A process-wide egress filter is available as an opt-in systemd setting. See [The systemd unit](#the-systemd-unit).

## The systemd unit

Mooring runs as the unit `mooring.service`, as user and group `mooring` with supplementary group `docker`. The packages also add `mooring` to the `adm` group when the server has one, for read access to the auth logs.

Active in the shipped unit:

| Directive | Value |
|---|---|
| `NoNewPrivileges` | `true` |
| `ProtectSystem` | `strict` |
| `ReadWritePaths` | `/var/lib/mooring /var/lib/mooring-apps /var/lib/caddy` |
| `RuntimeDirectory` | `mooring` (`/run/mooring`, mode `0700`) |
| `ProtectHome`, `PrivateTmp`, `PrivateDevices` | `true` |
| `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | `true` |
| `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute` | `true` |
| `RestrictAddressFamilies` | `AF_UNIX AF_INET AF_INET6` |
| `SystemCallArchitectures` | `native` |
| `SystemCallFilter` | `@system-service`, minus `@privileged @obsolete`. A denied call returns `EPERM`. |
| `CapabilityBoundingSet`, `AmbientCapabilities` | `CAP_NET_BIND_SERVICE` |
| `MemoryMax` | `1G` for the whole unit, with `GOMEMLIMIT=600MiB` for the Mooring process |
| `OOMPolicy` | `continue` |
| `OOMScoreAdjust` | `-100` |
| `RestartPreventExitStatus` | `78` |
| `SuccessExitStatus`, `RestartForceExitStatus` | `75`: the exit of **Restart Mooring** on the Settings page, after which systemd starts the service again |

Facts that follow from the unit:

- Caddy, the L4 load balancer's `nginx`, `git` and the `docker` CLI run as children in the same unit, with the same user, the same cgroup and the same sandbox settings. `MemoryMax` covers all of them together.
- When the unit reaches `MemoryMax`, the kernel kills one process in it, the one using the most memory. With `OOMPolicy=continue`, a killed child (`docker compose`, `git`, `journalctl`) fails its command (`signal: killed`) and Mooring, Caddy and `nginx` keep running. When Mooring itself is killed, systemd stops the whole unit and starts it again after 2 seconds (`Restart=on-failure`).
- `CAP_NET_BIND_SERVICE` is held by the Mooring process as well as by Caddy and `nginx`.
- Containers are started by the Docker daemon. The unit's sandbox and memory limit do not apply to them.
- A `data_dir` other than `/var/lib/mooring` must be added to `ReadWritePaths`. Mooring checks at start that its directories are writable.

Opt-in:

- Egress filter. The unit contains `IPAddressDeny=any` and `IPAddressAllow=` lines as comments. They are not active. Enabling them without allowing the ACME CA and the Docker networks stops certificate issuance and proxying.
- No capabilities. With `edge.mode: external` and no L4 load balancer, a drop-in with empty `AmbientCapabilities=` and `CapabilityBoundingSet=` removes `CAP_NET_BIND_SERVICE`.

## Setup scripts

Setup scripts are off by default (`setup.enabled: false`). When enabled, an owner can run a stored script for an app in a throwaway container.

| Protection | Mechanism |
|---|---|
| Owner only | Saving, running and deleting a script need the `owner` role. Runs are confirmed with a single-use token. |
| Pinned image | `setup.image` must be referenced by digest. |
| Container flags | `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, a `noexec` tmpfs on `/tmp`, memory with swap off, `--pids-limit`, `--cpus`. Limits come from `setup.*`. |
| User | The script runs with the uid and gid of the `mooring` account, so files it writes are owned by Mooring. It is not a separate account. |
| No Docker socket | The socket, the config dir and the data dir are not mounted. One scratch directory is writable. |
| Self-test before each run | A probe container with the same flags must report no capabilities, no network interface other than loopback and a read-only root. Otherwise the run is refused. |
| Start check | With `setup.enabled: true` and no usable sandbox, `mooring serve` exits with status 78. |
| Captured output | Captured env keys and values are validated, and captured file paths are confined to the app's run dir. Output is capped by `setup.output_cap_kb`. |

A setup run continues when the page is closed. It waits at most 10 minutes for another docker action to finish; past that the run is refused and recorded as blocked. The self-test and the script together then run for at most `setup.wall_clock` plus 2 minutes. Other docker actions wait while the self-test and the script run, not while the run saves its captured outputs.

A setup run and a delete of its app:

- While the app is being deleted, a run is refused with `409` and `the app is being deleted`. The script does not run.
- When a delete of the app begins while a run waits for another docker action, the run runs neither the self-test nor the script once the wait ends. It ends with `[refused: the app is being deleted; nothing was run]` and is not recorded.
- When a delete of the app begins during a run, the run saves nothing its script produced. It ends with `[capture refused: the app is being deleted; nothing was saved]` and is recorded as failed.
- A run refused after its 10-minute wait, or whose self-test fails, is not recorded as blocked when a delete of the app began during the run.
- A delete that begins while a run saves its captured outputs waits for the save to end, then deletes them with the app. After 2 minutes it gives up with `409` and deletes nothing.

Uploading the setup script (**Sync from mooring.yaml** on the app's **Setup script** page) saves nothing in these cases:

| Case | Answer |
|---|---|
| The app is being deleted. | `409`, `the app is being deleted` |
| No app has that name: no repository app, no app deployed without `mooring.yaml`, and none running. | `404`, `app not found` |
| The app's repository settings can't be read, so whether the app auto-deploys is not known. | `503`, `the app's repository settings could not be read; try again` |
| Mooring's database refuses the read of whether the app is one deployed without `mooring.yaml`. | `503`, `could not check whether the app exists; try again` |
| Mooring's database stays busy for a minute, while the upload reads the app's settings, checks that the app exists, or saves the script. | `503`, `Mooring's database stayed busy, so the setup script was not saved; try again` |

An upload goes on when the page is closed. A delete that begins while an upload saves the script waits for the save to end, then deletes the script with the app.

While a setup run is in progress, its script and its save included, **Restart Mooring** on the Settings page is refused ([restart](./settings.md#restart-mooring)).

A `setup_run` audit entry with outcome `error` is written when the sandbox run fails, the script exits non-zero (`script exited <n>`), the capture is rejected (`capture rejected`), the scratch directory can't be created, or the run is refused or saves nothing because the app is being deleted (`the app is being deleted`). The checks that refuse a run before its script runs write `deny`. A `setup_sync` audit entry with outcome `error` is written when an upload is refused because the app is being deleted (`the app is being deleted`), its repository settings can't be read (`the app's repository settings could not be read`), the database refuses the read of whether the app is one deployed without `mooring.yaml` (`the app could not be checked`) or the database stays busy (`the database stayed busy`). One with outcome `deny` is written when no app has that name (`app not found`).

## Vulnerability scanning

All three are on by default and can be turned off under `server.*`.

| Scan | What it does | Default |
|---|---|---|
| Image and dependency scan | Trivy scans each app's pulled images from the registry and each build checkout as a filesystem. High and Critical findings raise an alert. | `image_scan_enabled`, every 24h |
| Host scan | Trivy scans the server's OS packages and the binaries Mooring runs (Caddy, Docker, containerd, runc, Mooring). A new fixable High or Critical finding raises an alert. | `host_scan_enabled`, same schedule |
| Update and advisory check | Asks `api.github.com` for newer Mooring releases and for advisories that affect the running version. | `version_check_enabled`, every 6h |

The scanner image is pinned by digest. Its container runs with all capabilities dropped and without the Docker socket. Host files are mounted read-only.

Mooring also restarts Caddy and the L4 `nginx` when a package upgrade replaced the files they run. See [Server tab](./server-tab.md).

## Security monitoring

Mooring collects app, edge, host and its own audit logs, redacts secrets, stores them on the server, evaluates detection rules and groups findings into incidents. Collection and detection are on by default (`security_logs.enabled`). Automated response blocks an address at the edge by default and records sign-outs as recommendations (`security_logs.response.mode`, default `block`); `enforce` also signs accounts out, `recommend` and `off` place no block by themselves. See [Security monitoring overview](./security-overview.md).

## Backups

| Protection | Mechanism |
|---|---|
| Encrypted archives | Mooring-state backups (`.mbk`) and app volume snapshots are AES-256-GCM streams keyed with the master key. Tampering, reordering and truncation are detected on restore. |
| File modes | The backup directory is `0700`, archives are `0600`. |
| Off-server copies | Only encrypted archives are uploaded to S3. The key is not uploaded. |
| Restore | `mooring restore` needs the key the backup was made with, as `encryption_key` or `encryption_key_previous`, and `--force`. A backup made with a key declared leaked is restored with a warning that what it holds may be forged. A restore whose `encryption_key` is a key declared leaked is refused, and the restored database keeps the live database's list of keys declared leaked when that list can be read. Archive contents are treated as hostile on restore (path confinement, size checks). |
| Security-log archive | Segments uploaded to S3 are encrypted in the same format, with a seal object that records each segment's hash chain. |

App volume backups are off by default (`backups.enabled`). See [Backup and recovery](./backup-and-recovery.md).

## Release integrity

| Item | State |
|---|---|
| Build | GoReleaser builds static `linux/amd64` and `linux/arm64` binaries (`CGO_ENABLED=0`, `-trimpath`) in the release workflow on a `v*` tag. |
| Artifacts | Per architecture a `.tar.gz`, a `.deb` and an `.rpm`, plus `checksums.txt`. |
| Signature | `checksums.txt` has a detached GPG signature (`checksums.txt.sig`). |
| APT repository | Built from the release's `.deb` files and signed with the same GPG key. |
| Security gate | `scripts/security-gate.sh` runs `go vet`, `go build`, `go test ./...`, the deploy-log tests again with the race detector (`go test -race`), a short fuzz pass on each fuzz target, and the scanners `govulncheck`, `staticcheck`, `gosec`, `gitleaks` (full history) and `trivy fs`. The `ci` workflow runs it on every push to `main` and every pull request; the maintainer also runs it before each release. |
| External scanners | CI installs each scanner at a pinned version (the downloaded `gitleaks` and `trivy` archives are checked against their SHA-256). Run locally, the gate reports a missing scanner as skipped. |
| Workflow actions | Both workflows reference every GitHub Action by commit, not by tag. |

There is no SBOM, no cosign signature and no build provenance attestation.

To verify a download:

```
gpg --verify checksums.txt.sig checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

## Known limits

- Root on the server can read `config.yaml`, the database and every key. Mooring does not defend against it.
- The `mooring` account is in the `docker` group. Code running as that account can start any container, which is equivalent to root on the server. The socket proxy limits Mooring's read path. It does not limit the account.
- A compromised `mooring` account controls the edge config, can read TLS private keys in `/var/lib/caddy`, and holds the master key in memory.
- An `owner` can run any image with any command through a deploy. A `deployer` can deploy any commit of a connected repository. The compose validator limits what a container may be granted, not what code runs in it.
- App containers share the Docker daemon and its networks with each other. Mooring does not add network policy between apps.
- Caddy and `nginx` run in the same unit and as the same user as Mooring.
- There is no outbound network filter by default. A flaw in an outbound client is limited only by that client's own checks.
- Base images of generated Dockerfiles are referenced by tag. The helper image of volume backups and of the volume-owner fix is pinned by digest (`busybox:1.36@sha256:73aaf090…`).
- A git fetch over HTTPS is pinned to the checked addresses only with git 2.37 or later. A redirect from the git server to another host is not checked.
- ssh writes some fields the SSH server sends into its own log as they arrive. A hostile server can end that log with a line that looks like ssh's failure to connect, and the fetch then tries the next checked address of the same name.
- Git's stderr carries what the git server prints: its `remote: ` lines, and over SSH the server's own stderr, unprefixed. A hostile server can print git's lock error there, and Mooring then removes the clone's lock files and fetches once more.
- A `closed` pull request event has no time window: a copy of a signed `closed` event, sent again more than 6 minutes after it was accepted or after a restart, removes that pull request's preview again.
- The webhook nonce cache is in memory and is empty after a restart. A push webhook call signed before the Mooring process started is refused; a call signed in the second of the start is accepted.
- Password hashes made by `mooring hash-password` and `mooring config init` use 19 MiB of memory. Raise it with `--memory-mib`. API token secrets are 32 random bytes and are hashed with 8 MiB.
- The path guard covers HTTP routes only, not L4 routes, and only the names it lists. A path encoded twice (`/%252eenv`) passes it; an app that decodes paths a second time is not protected by it.
- Mooring manages one server. There is no failover and no second copy of the control plane.
- `compose_validation.mode: review` and `MOORING_DEV_INSECURE_PERMS=1` each turn off a check described on this page.
- The integrity check of the dashboard settings detects a changed version, not a removed one. Someone who can write `mooring.db` can delete the newest versions, and the newest one left that verifies is then in force.
- `settings_lock` limits the Settings page only. Root on the server changes every dashboard setting with `mooring settings`.
- Deploy logs mask the values Mooring knows and credential-shaped text. A secret value shorter than 6 characters, one printed in another form (base64, or broken over two lines), and a credential that matches no pattern are written as they are. So are a stored value longer than 64 KiB (for a value of several lines, a line longer than 64 KiB) and the content of a stored file (base64) that is not text; the base64 form is masked. Docker's output lines reach Mooring cut at 8 KiB, before masking: a secret that the cut splits keeps its start in the log and in the lines webhook, API and PR preview deploys write to Mooring's log. The logs keep what build steps print until the app's next 5 deploys replace them.
- Mooring's size and work limits on a `.env` copy and on a compose file follow its own reading and Docker Compose v5.6's (compose-go v2.16.1). Another Compose version can read the file differently. A `docker compose` process that uses too much memory is killed alone, with `OOMPolicy=continue`.

## Reporting a vulnerability

Report a vulnerability privately to the maintainer as described in `CONTRIBUTING.md` in the repository. Do not open a public issue.
