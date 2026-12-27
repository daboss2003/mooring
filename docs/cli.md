# Command-line reference

`mooring` is one binary: the service that systemd runs, and the commands you run on the server
over SSH. This page lists every command with its flags, exit status and an example.

See also: [`config.yaml` reference](./host-file.md) · [Checking and editing `config.yaml`](./config-editing.md) · [`mooring.yaml` reference](./definition-file.md) · [Install Mooring](./installation.md)

---

## Commands

| Command | What it does | Reads `config.yaml` |
|---|---|---|
| [`serve`](#mooring-serve) | Runs the service. | yes |
| [`doctor`](#mooring-doctor) | Checks the server and prints a fix for what is wrong. Changes nothing. | yes |
| [`setup`](#mooring-setup) | Prints a plan that installs what is missing; `--yes` applies it. | yes |
| [`config init`](#mooring-config-init) | Writes a first `config.yaml` from a few questions. | writes it |
| [`config check`](#mooring-config-check) | Checks `config.yaml` as the service does at start. | yes |
| [`config edit`](#mooring-config-edit) | Edits `config.yaml` and installs it only when it is valid. | yes |
| [`config schema`](#mooring-config-schema) | Prints a JSON Schema. | no |
| [`settings …`](#mooring-settings) | Reads and changes the dashboard settings. | yes |
| [`validate`](#mooring-validate) | Checks a `mooring.yaml`. | no |
| [`init`](#mooring-init) | Writes a starter `mooring.yaml`. | no |
| [`secret import`](#mooring-secret-import) | Imports a `.env` file into an app's encrypted store. | yes |
| [`deploy-logs`](#mooring-deploy-logs) | Lists an app's deploy logs, or prints one. | yes |
| [`restore`](#mooring-restore) | Restores Mooring's database from a backup. | yes |
| [`restore-volume`](#mooring-restore-volume) | Restores one app volume from a backup. | yes |
| [`security-logs fetch`](#mooring-security-logs-fetch) | Downloads archived security logs from S3. | yes |
| [`security-logs verify`](#mooring-security-logs-verify) | Checks downloaded security logs. | yes |
| [`security-logs decrypt`](#mooring-security-logs-decrypt) | Decrypts one archived object. | yes |
| [`token mint`](#mooring-token-mint) | Creates an API token. | yes |
| [`token list`](#mooring-token-list) | Lists API tokens. | yes |
| [`token revoke`](#mooring-token-revoke) | Revokes an API token. | yes |
| [`gen-key`](#mooring-gen-key) | Prints a new master key. | no |
| [`hash-password`](#mooring-hash-password) | Prints the hash of a password. | no |
| [`gen-totp`](#mooring-gen-totp) | Prints a new TOTP secret. | no |
| [`verify-key`](#mooring-verify-key) | Checks the configured keys against the database and the key change. | yes |
| [`version`](#mooring-version) | Prints the version. | no |
| [`help`](#mooring-help) | Prints the command list. | no |

There is no `mooring backup` command: the running service writes the backups
([Backups and recovery](./backup-and-recovery.md)).

## Conventions

| Rule | Detail |
|---|---|
| `sudo` | `config.yaml` is `root:mooring`, mode `0640`. Run every command that reads it with `sudo`. |
| `--config PATH` | The config file. Default `/etc/mooring/config.yaml`. |
| Flags | Written `--flag value` or `--flag=value`. One dash works too (`-flag`). |
| Secret values | Never given as arguments. Passwords are read from the terminal; `.env` values from a file. |
| App slugs | Match `^[a-z][a-z0-9-]{1,30}$`. A slug cannot change after the app exists. |
| Errors | Printed on stderr as `mooring <command>: <error>`. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | The command failed. `doctor`: at least one check is a `fail`. `validate`: the file is refused. `config init` and `config edit`: nothing was written. `settings`: nothing was stored, or a check failed. |
| `2` | No command, an unknown command, or wrong arguments of `config …`, `settings …`, `validate` and `deploy-logs`. `config check` and `validate`: the file is missing or cannot be read. `config init` and `config edit`: not root, or no terminal. |
| `75` | `serve`: stopped by **Restart Mooring** on the Settings page. The systemd unit starts it again. |
| `78` | `config check`: `config.yaml` is refused, or the start would refuse its keys. `serve`: a start that a restart cannot fix. The systemd unit does not restart on this status. |

Each command's section lists its own.

---

## `mooring serve`

```text
mooring serve [--config PATH]
```

Loads `config.yaml`, opens the database and runs the dashboard, the edge and the background
jobs. The systemd unit runs it as the `mooring` user.

| Flag | Default | Meaning |
|---|---|---|
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

### Exit status at start

`serve` logs one `ERROR` line with `detail` and `hint` and exits in these cases. The systemd unit
does not restart on `78`. On `1` it starts the service again every 2 seconds.

| Cause | Exit status | `msg` |
|---|---|---|
| `config.yaml` does not exist | `1` | `config.yaml not found; not starting` |
| `config.yaml` cannot be reached for another reason than its permissions | `1` | `config.yaml can't be read; not starting` |
| The service may not read `config.yaml` (permission denied) | `78` | `config.yaml can't be read; not starting` |
| `config.yaml` is group-readable and its group is neither `root` nor the service's | `78` | `config.yaml belongs to another group than the service's; not starting` |
| `config.yaml` is refused | `78` | `config.yaml is not valid; not starting` (with `file`, `line` and `problems`) |
| `data_dir`, `<data_dir>-apps` or, with `edge.mode: managed`, `/var/lib/caddy` is missing or not writable | `1` | `a required directory is missing or not writable; not starting` |
| The database's list of keys declared leaked is corrupt | `78` | `the list of keys declared leaked in the database is corrupt; not starting` |
| Neither `encryption_key` nor `encryption_key_previous` opens the database | `78` | `encryption_key does not match the database; not starting` |
| A key change is unfinished and `encryption_key_previous` is not set | `78` | `a change of encryption_key has not finished; not starting` |
| A key change is unfinished and the two configured keys are not its keys | `78` | `encryption_key and encryption_key_previous are not the two keys of the unfinished key change; not starting` |
| `encryption_key` is a key declared leaked | `78` | `encryption_key is a key declared leaked; not starting` |
| `encryption_key_previous_leaked: true` while the keys go back from an unfinished key change (`encryption_key` its old key, `encryption_key_previous` its new key), and `encryption_key_previous` is not declared leaked yet | `78` | `encryption_key_previous_leaked is set while the keys go back from an unfinished key change; not starting` |
| `encryption_key_previous_leaked: true` while `encryption_key` is the old key of the last, completed key change and `encryption_key_previous` its new key (the key the database uses now), and `encryption_key_previous` is not declared leaked yet | `78` | `encryption_key_previous_leaked is set while encryption_key is the old key of the last key change; not starting` |
| `encryption_key_previous_leaked: true`, and `encryption_key` already opens the database while no change from `encryption_key_previous` to it is recorded, `encryption_key_previous` is not declared leaked yet, and no stored encrypted value opens only with `encryption_key_previous` | `78` | `encryption_key_previous_leaked is set, but encryption_key is the key this database uses now; not starting` |
| `setup.enabled: true` without a working sandbox | `78` | `setup.enabled is set but this host has no working sandbox; not starting` |
| The stored [dashboard settings](./settings.md) cannot be read (a database error) | `1` | `the dashboard settings can't be read; not starting` |
| The newest stored dashboard settings are not settings this version of Mooring takes | `78` | `the stored dashboard settings are refused; not starting` |
| `config.yaml` together with the newest stored dashboard settings is refused | `78` | `config.yaml with the dashboard settings is not valid; not starting` (with `file`, `line` and `problems`) |
| The newest stored dashboard settings fail their integrity check, and `config.yaml` alone is refused | `78` | `the stored dashboard settings fail their integrity check, and config.yaml alone is not valid; not starting` |
| The newest stored dashboard settings are signed with `encryption_key_previous`, declared leaked, and `config.yaml` alone is refused | `78` | `key change after a leak: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked, and config.yaml alone is not valid; not starting` |

`config.yaml` is judged together with the stored dashboard settings. Without stored settings, a
key that the dashboard settings could hold and nobody set (`edge.acme_email`) gives
`config.yaml is not valid; not starting` with a problem that ends
`(set it in config.yaml or in the dashboard settings)`.

Every other start failure exits `1`. Do what the `hint` says; after status `78` run
`sudo systemctl start mooring`. The hints:
[a refused file at start, reload and upgrade](./config-editing.md#start).

When the only problems are those of dashboard values `config.yaml` overrides (not in force), the
service starts and logs, once per problem,
`settings: a dashboard value config.yaml overrides breaks a rule; it is not in force, so Mooring starts, but reloads and dashboard saves other than removals are refused until it is removed`
(`ERROR`, with `key`, `problem` and `fix`: `remove the dashboard value: sudo mooring settings unset <key>`).
A refusal (status `78`) whose problems include such a value adds
`; remove a dashboard value marked "config.yaml overrides it" with sudo mooring settings unset <key>`
to its `hint`.

When the newest stored dashboard settings fail their integrity check and `config.yaml` alone is
valid, the service starts on `config.yaml` and the defaults and logs
`the newest stored dashboard settings fail their integrity check; running on config.yaml and the defaults alone`
(`ERROR`) ([Integrity check](./settings.md#integrity-check)). When the newest version is signed
with `encryption_key_previous` declared leaked, the line is
`key change after a leak: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked; running on config.yaml and the defaults alone until they are reviewed and accepted`
([After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key)).

After **Restart Mooring** on the Settings page, `serve` logs
`mooring stopped for a restart; systemd starts it again` and exits with status `75`. The unit
starts it again (`SuccessExitStatus=75`, `RestartForceExitStatus=75`)
([Restart Mooring](./settings.md#restart-mooring)).

### Reload

`sudo systemctl reload mooring` runs `mooring config check --errors-only` and sends `SIGHUP` only
when the file is valid. A reload reads `config.yaml` and the newest stored
[dashboard settings](./settings.md) once and applies `ip_allowlist`, `trust_proxy`,
`trusted_proxies`, `auth`, `users`, `retention`, and the keys a reload applies in
[Reload or restart](./host-file.md#reload-or-restart). Every other key needs a restart. A `SIGHUP`
sent during start-up is handled once start-up finishes.

| Level | Log message | Meaning |
|---|---|---|
| `INFO` | `config reloaded (allowlist + auth)` | The configuration was applied. |
| `INFO` | `settings: the newest stored dashboard settings verify again; the integrity alert is resolved` | The reload applied stored settings that verify and resolved the `settings_tampered` alert ([Integrity check](./settings.md#integrity-check)). |
| `ERROR` | `config reload rejected; keeping previous` | The file did not load, or not together with the dashboard settings. Nothing was applied. When a dashboard value `config.yaml` overrides breaks a rule, the line has `hint` `remove a dashboard value marked "config.yaml overrides it" with sudo mooring settings unset <key>`. |
| `ERROR` | `config reload rejected; keeping previous: the newest stored dashboard settings fail their integrity check` | Nothing was applied, `config.yaml` changes included ([Integrity check](./settings.md#integrity-check)). |
| `ERROR` | `config reload rejected; keeping previous: the dashboard settings can't be read` | Nothing was applied. |
| `ERROR` | `config reload: the dashboard refused the config; nothing was applied …` | The file loaded and the dashboard refused it. Nothing was applied. |

The lines about `ip_allowlist` at the edge:
[`ip_allowlist` at the edge](./config-editing.md#ip_allowlist-at-the-edge). All of it:
[Apply a change: reload or restart](./config-editing.md#apply-a-change-reload-or-restart).

### The S3 check at start

For each S3 block that is set (`backups.s3`, and `security_logs.archive.s3` with security logs on),
`serve` checks the bucket about 15 seconds after it starts. The check does not delay the start.

| Step | Request |
|---|---|
| List | One list request for one key. |
| Write | A zero-byte object written as `<prefix>mooring-check/write-test`. |
| Read | That object read back. |
| Delete | That object deleted, also when the read failed. |

| Level | Log message | Meaning |
|---|---|---|
| `INFO` | `s3 check: the bucket is usable` | Every step worked. |
| `WARN` | `s3 check: the bucket is usable, but the test object could not be deleted` | Uploads work. Old copies cannot be removed. No alert. |
| `WARN` | `s3 check: the bucket takes uploads, but the test object could not be read back` | `backups.s3` only. Uploads work; a restore from S3 would not. No alert. |
| `WARN` | `s3 check: the bucket takes uploads, but the key can't list it` | The list was denied and the write test worked. Uploads work; old copies are not removed and the bucket can't be listed for a restore. No alert. |
| `WARN` | `s3 check: the bucket can't be used` | The list or the write failed, or for the archive the read. `problem` says what is wrong, `hint` what to do. The bucket's alert is raised. |
| `WARN` | `s3: uploads to the bucket are failing` | The provider refused an upload (`refused=true`), or 3 uploads in a row failed (`failed_in_a_row`). The bucket's alert is raised. |
| `WARN` | `s3: an upload worked, but the key can't list the bucket` | An upload worked after a check whose list was denied. The bucket's alert ends; the warning stays on the page. |
| `INFO` | `s3: an upload worked; the bucket is usable again` | An upload worked after a failure. The alert ends. |
| `WARN` | `s3 check: the alert could not be recorded; it is tried again at the next check or upload result` | The alert store returned an error. |

Each `s3 check` line has `block` (the config key), `bucket` and `endpoint`; a line about a problem
also has `stage`, `problem`, `hint` and `err`. A check that fails is repeated every 10 minutes
until a check or an upload works; a repeat of the same problem is logged at `DEBUG`. A bucket that
works is not checked again. When re-checks run and when they write:
[The bucket check at start](./backup-and-recovery.md#the-bucket-check-at-start).

Each failed upload has its own `WARN` line with `problem` and `err`: `backup: s3 upload
<app>/<volume>`, `mooring-state backup: upload to S3 failed; retrying hourly`, or `security-log
archive: upload failed`.

### Caddy notices that are not logged

`serve` passes Caddy's log lines to the journal, with `dns01` API tokens written as `[redacted]`
and webhook paths as `/webhook/…` or `/webhook/pr/…` ([Logs](./edge-and-tls.md#logs)). It drops
these three, which Caddy writes at level `warn` on every start and every config load. A line with
any other field, such as `error`, is kept.

| Logger | Message | Dropped when |
|---|---|---|
| `admin` | `admin endpoint on open interface; host checking disabled` | `address` is a unix socket. |
| `http` | `HTTP/2 skipped because it requires TLS` | `network` is `tcp` and `addr` is `:80`. The same line for `:443` is logged. |
| `http` | `HTTP/3 skipped because it requires TLS` | `network` is `tcp` and `addr` is `:80`. The same line for `:443` is logged. |

### Example

```console
$ sudo journalctl -u mooring -n 20 --no-pager
… level=INFO msg="mooring serving" bind=127.0.0.1:9000 edge_mode=managed db=/var/lib/mooring/mooring.db
```

---

## `mooring doctor`

```text
sudo mooring doctor [--l4] [--config PATH]
```

Checks what the service needs and whether it is working, and prints a fix for each problem. It
changes nothing. Linux only.

| Flag | Default | Meaning |
|---|---|---|
| `--l4` | off | Also check what the L4 load balancer needs. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file the checks read. |

| Exit status | Meaning |
|---|---|
| `0` | No check is a `fail`. Warnings do not change it. |
| `1` | At least one check is a `fail`. |

### Output

One line per check: a mark, the check's name and what was found. A line that is not `ok` is
followed by `→` and the fix.

| Mark | State |
|---|---|
| `✓` | `ok` |
| `!` | `warn` |
| `✗` | `fail` |
| `-` | `skip`: the check does not apply or could not run. |

```console
$ sudo mooring doctor
  ✓ docker           found at /usr/bin/docker — container read/write plane
  ✓ dns              host name resolution works
  ✓ service          mooring.service is running
  ! dns record       admin.example.com does not resolve
      → create a DNS record at your DNS provider: admin.example.com  A  <this server's public IPv4 address> (AAAA for IPv6); a new record can take a few minutes to appear
  ✓ edge ports       127.0.0.1:80 and 127.0.0.1:443 accept connections (the edge's ports)
  ✓ memory           3912 MiB of RAM and 0 MiB of swap

Required prerequisites are present.
```

The example shows some of the lines.

### What doctor does on the network

| What | Where to |
|---|---|
| DNS lookups | The dashboard hostname (A and AAAA) and `github.com` (the `dns` check), through the server's resolver. |
| Loopback connections | `127.0.0.1:80`, `127.0.0.1:443`, `admin.edge_listen` and the Docker socket proxy. |
| S3 requests | The endpoint of each configured S3 block: one list, then a zero-byte write, a read and a delete of `<prefix>mooring-check/write-test`. |
| A TCP connection | `caddyserver.com:443`, only when a `dns01` provider's plugin is missing. |

It asks no other service for the server's public address.

### The config line

| `config.yaml` | State | Detail |
|---|---|---|
| Loads | no line | Each warning is a `warn` line named `config`. The fix of a warning about a key the dashboard settings can hold (`monitor.poll_interval: must be at most 10m; using 10m`) says where that key is set and whether a reload or a restart applies it; any other warning's fix is `fix it in /etc/mooring/config.yaml, then sudo systemctl restart mooring`. |
| Refused | `fail` | The problems, as `config check` prints them. The other checks use the defaults. |
| Loads, and is refused together with the stored dashboard settings | `fail` | `<path> is refused together with the dashboard settings (version N); the service will not start with them:` and the problems. Fix: change the key in `config.yaml` or in the dashboard settings, then `sudo mooring config check`. The other checks use `config.yaml` alone. |
| Loads, and only dashboard values `config.yaml` overrides break a rule | `fail` | `<path> is refused together with the dashboard settings (version N): a dashboard value config.yaml overrides breaks a rule. The service starts (it logs an error), but reloads and dashboard saves other than removals are refused:` and the problems. Fix: `remove the dashboard value: sudo mooring settings unset <key>`, one per key, joined with `; `. The other checks use the config the service starts with. When other problems are refused too, the fix of that line adds the same. |
| Loads, and a key the dashboard settings could hold is missing in both (`edge.acme_email`) | `fail` | `<path> is refused; the service will not start with it:` and the problems. Fix: `set edge.acme_email and edge.acme_ca in /etc/mooring/config.yaml, or all of them in one call: sudo mooring settings set edge.acme_email VALUE edge.acme_ca VALUE (or sudo mooring settings import FILE)`; without a database: `set … in /etc/mooring/config.yaml (there is no database yet, so the first start needs them there)`, followed by `; config.yaml alone is refused for other reasons too (sudo mooring config check says why)` when it has other problems too. The other checks use `config.yaml` alone. |
| Loads, no database yet, and refused by a rule between two keys (`edge.catch_all` needs `edge.dns01`) | `fail` | `<path> is refused; the service will not start with it:` and the problems. Fix: `config.yaml alone is refused, and there is no database yet, so the first start uses it alone: edit it with sudo mooring config edit, then check again: sudo mooring config check (doctor's other checks used config.yaml alone)`. |
| Loads, the dashboard settings can't be read, and the file is refused without them | `warn` | `<path> passes on its own; without the dashboard settings, which could not be read (see the settings line), the service would refuse it:` and the problems. Fix: `sudo mooring doctor`. |
| Loads for root, and the service cannot use it | `fail` | `… the service will not start with it (what is in the file is valid)`, with the `chown` and `chmod` command. |
| Missing | `warn` | `there is no <path> yet (runtime checks use the defaults)`. Fix: `sudo mooring config init`. |
| Not readable by this user, or of another group | `warn` | Run `doctor` with `sudo`. |

`doctor` reads `config.yaml` with the newest stored [dashboard settings](./settings.md), read-only,
and runs its checks on the two together. A fix that changes a key the dashboard settings can hold
names where to change it and how the change applies:

| The key is set in | Where | Applies |
|---|---|---|
| `config.yaml` | `in /etc/mooring/config.yaml` | `, then sudo systemctl reload mooring` for a key a reload applies ([Reload or restart](./host-file.md#reload-or-restart)), else `, then sudo systemctl restart mooring`. |
| The dashboard settings | `in the dashboard settings, where it is set now (Settings page / sudo mooring settings set)` | For a key a reload applies: `; set with the CLI it applies after a reload (sudo systemctl reload mooring), on the Settings page at once`. Else `, then sudo systemctl restart mooring`. |
| Neither | `in /etc/mooring/config.yaml or the dashboard settings (Settings page / sudo mooring settings set)` | As for `config.yaml`. |

### The settings line

When `config.yaml` loads, a line named `settings` says what the stored dashboard settings add to
it.

| State | Text | Fix |
|---|---|---|
| `ok` | `N keys set in the dashboard settings (version V)`, and `; config.yaml overrides N keys of them: <keys>` when the file also sets some. | — |
| `ok` | `no dashboard settings`, `no dashboard settings (there is no database yet)` or `no key is set in the dashboard settings (version V)`. | — |
| `skip` | `the database has no settings yet (from before v0.37.0)`, or for a database that was never set up (no schema version and none of the tables, indexes or views Mooring creates) `the database has no settings yet (the database has not been set up yet; the service sets it up at its next start)` | — |
| `warn` | `the dashboard settings could not be read (<reason>): doctor judged config.yaml without them` | `run doctor as root: sudo mooring doctor`; when the reason is not a permission: `run doctor again; if it stays so: sudo mooring settings verify`. |
| `fail` | `the stored settings fail their integrity check (version V); Mooring runs on config.yaml and the defaults` | `sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies) or sudo mooring settings reset`. When `config.yaml` alone is refused too: `sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies), or set the missing keys in config.yaml (<keys>)`. |
| `fail` | `the stored dashboard settings (version V) are signed with encryption_key_previous, which is declared leaked; Mooring runs on config.yaml and the defaults` | `review them with sudo mooring settings show V, then accept them with sudo mooring settings restore V --unverified --yes`. While the key change is unfinished: `set the keys in config.yaml, then: sudo systemctl restart mooring; sudo mooring settings restore is refused until the key change is complete, after that review them with sudo mooring settings show V, then accept them with sudo mooring settings restore V --unverified --yes`. When `config.yaml` alone is refused: `set the missing keys in config.yaml (<keys>); then review them …`, or while the key change is unfinished `set the missing keys in config.yaml (<keys>); then sudo mooring settings restore is refused until the key change is complete, after that review them …`. |
| `fail` | `the configured encryption_key does not open this database's key check, so the stored settings (version V) can't be checked with it; the service will not start with this key` | `put back the encryption_key this database was created with (if you changed it, set encryption_key_previous to the old key); check with: sudo mooring verify-key` |
| `fail` | `the newest stored settings (version V) are refused: <reason>; the service will not start with them` | `sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies) or sudo mooring settings reset` |

### Readiness checks

Whether the service is up and reachable. Without a loaded `config.yaml` the checks that read it
are replaced by one `skip` line named `readiness`.

| Name | Checks | `ok` | `warn` | `fail` | `skip` |
|---|---|---|---|---|---|
| `service` | The state of `mooring.service`. | Running. | Stopped, not started, or starting. | Stopped on exit `78`; restarting in a loop. | No systemd, or the unit is not installed. |
| `hostnames` | The hostnames `config.yaml` requests certificates for. | The list. | `admin.subdomain` repeats the first label of `edge.base_domain`. | — | — |
| `dns record` | The DNS record of the dashboard hostname against this server's addresses. | Resolves to this server. | Does not resolve, resolves elsewhere, or is proxied through a CDN. | — | The network interfaces cannot be read. |
| `edge ports` | Connections to `127.0.0.1:80` and `127.0.0.1:443`. | Both accept. | One accepts; or neither accepts and the state of `mooring.service` can't be read or the unit is not installed. | The service runs and neither accepts. | `edge.mode: external`, or `mooring.service` is installed and not running. |
| `dashboard` | `GET /healthz` for the dashboard hostname through the edge, and its certificate. | Answers, with a valid certificate. | The certificate is from a CA this server does not trust, or the running service uses another `ip_allowlist` than the file. | No answer, no route, or a wrong or expired certificate. | `mooring.service` is installed and not running (`not checked: mooring.service is not running`), or port 443 does not accept. Probed when the unit is not installed or its state can't be read. |
| `memory` | RAM and swap against the limit for deploys. | Enough. | Deploys are disabled, or under 2 GiB without swap or serial builds. | — | Cannot be read. |
| `fail2ban` | Whether Fail2Ban is installed. | — | Installed. | — | — |
| `backups` | `backups.enabled` and `backups.s3`. | On, with a complete `backups.s3`. | Off, or without a complete `backups.s3`. | — | — |
| `backups bucket` | The `backups.s3` bucket: list, write, read, delete. | Usable. | No answer from the provider; the read or the delete failed; the list is denied and the write test works; or the block can't be used. | The provider answered the list or the write with an error: missing bucket, wrong key or region, or a `5xx`. | — |
| `archive bucket` | The `security_logs.archive.s3` bucket, with security logs on: the same steps. | Usable. | No answer from the provider; the delete failed; the list is denied and the write test works; or the block can't be used. | As `backups bucket`, and when the provider answered the read with an error. | — |

`dns record` and `dashboard` have no line without a dashboard hostname or with
`edge.mode: external`. `fail2ban` has no line when Fail2Ban is not installed.

Details an operator searches for:

| Line | Text | What to do |
|---|---|---|
| `service` | `stopped: config.yaml was refused (exit 78)` | `sudo mooring config check`, fix the file, `sudo systemctl start mooring`. |
| `service` | `restarting every 2 seconds: the service exits … and systemd starts it again` | `sudo journalctl -u mooring -n 50 --no-pager` shows the `ERROR` line. Usual causes: no `config.yaml`, or a missing directory. |
| `dns record` | `<host> does not resolve` | Create the A (and AAAA) record. |
| `dns record` | `… which is not an address of this server; fine if … is this server's public IP behind NAT` | Compare with the public address your provider shows. |
| `dns record` | `… proxied through a CDN (Cloudflare)` | Set the dashboard's record to DNS only. See [Behind a CDN or another proxy](./edge-proxies-and-load-balancing.md#behind-a-cdn-or-another-proxy). |
| `edge ports` | `mooring.service is running, but nothing accepts connections on 127.0.0.1:80 or 127.0.0.1:443: the edge is not running` | Read the `caddy`, `caddy conflict` and `net-bind cap` lines. |
| `dashboard` | `the edge answered 404 to this server, which is outside ip_allowlist, as expected` | Nothing. `127.0.0.1` is not in `ip_allowlist`, so the request is refused as it should be. |
| `memory` | `deploys and builds are disabled below 900 MiB of RAM+swap` | Add swap, then restart the service. |

A `service` that restarted since it was started is read twice, 3 seconds apart, so `doctor` takes
3 seconds longer there.

The `caddy build` line appears only when a file exists at `<data_dir>/bin/caddy` and `config.yaml`
is loaded:

| State | Text | What to do |
|---|---|---|
| ok | `the Caddy build Mooring installed is a recorded build` | Nothing. |
| fail | `refused: <path>: <reason> (sha256 <digest>) — the edge runs <what> instead` | `sudo mooring setup --yes` installs a fresh build. If you did not replace the file, treat the server as compromised. After an upgrade without a restart: `sudo systemctl restart mooring`; the first start records the installed build. |
| fail | `refused: <path>: the record of builds Mooring installed (bin/caddy.sums) was made with a key declared leaked (encryption_key_previous) and is no longer trusted …` | `sudo mooring setup --yes (installs a fresh build recorded under encryption_key)` ([After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key)). |
| skip | `can't read <path> as this user` | Run `sudo mooring doctor`. |

### Prerequisite checks

| Name | Checks | Can `fail` |
|---|---|---|
| `caddy` | The Caddy the edge runs: the Mooring-installed build `<data_dir>/bin/caddy` when it is a recorded build, else the system `caddy`. Missing fails. Older than 2.11 fails with `edge.trusted_proxies`, a `dns01` block, `catch_all`, or `security_logs.response.mode` set to `recommend`, `block` or `enforce` while detection runs; it warns when the mode is not set and detection is on (`… automatic blocks are refused until the edge runs Caddy 2.11.0 or newer (security_logs.response.mode is block by default)`). Skipped with `edge.mode: external`. | yes |
| `caddy (system)` | The system `caddy` older than 2.11 while the edge runs the Mooring-installed build. | no |
| `caddy conflict` | An enabled or running distribution `caddy.service`. | yes |
| `dns plugin <provider>` | The Caddy DNS plugin of each `dns01` provider. An unknown provider fails; a missing plugin fails when `caddyserver.com:443` is unreachable. | yes |
| `docker` | The `docker` command. | yes |
| `docker daemons` | Running `dockerd` processes. More than one fails. | yes |
| `docker installs` | Docker installations in `/usr/bin`, `/usr/local/bin` and `/snap/bin`. Two fail. | yes |
| `docker logs` | A size limit on Docker's container logs. | no |
| `loopback guard` | The [loopback guard](./security.md#loopback-guard) rule is loaded and `mooring-loopback-guard.service` is enabled. Lists the interfaces with `route_localnet=1`. Reading the rule needs root. | yes |
| `dns` | Name resolution on the server. | yes |
| `net-bind cap` | `CAP_NET_BIND_SERVICE` in the unit. | no |
| `state dirs` | The directories the service writes exist, belong to `mooring` and are in `ReadWritePaths`. | yes |
| `2fa (totp)` | `auth.totp_secret` is set. | no |
| `boot-enabled` | The unit is enabled. | yes |
| `run dir` | The directory of Caddy's admin socket. Managed edge only. | yes |
| `egress` | The unit's outbound filter leaves more than loopback open. Managed edge only. | yes |
| `deploy env` | The unit sets `HOME`. | yes |
| `socket-proxy` | The Docker socket proxy answers on `docker.proxy_addr`. | no |
| `daemon match` | The socket proxy and the `docker` command reach the same Docker daemon. | yes |

With `--l4`: `nginx` (can fail), `nginx conflict` (can fail), `nginx stream` and `port 53`. With
`edge.mode: external` there is one skipped `l4` line.

The `loopback guard` line:

| State | Text | `→` fix |
|---|---|---|
| ok | `loaded: packets for 127.0.0.0/8 that arrive on an interface other than lo are dropped; <interfaces>` (without systemd, or when the unit's state can't be read: root only) | — |
| skip | `the state of mooring-loopback-guard.service couldn't be read: systemctl failed (without root it needs D-Bus); <interfaces>` (without root; systemd runs) | `run: sudo mooring doctor` |
| warn | `the state of mooring-loopback-guard.service couldn't be read: systemctl failed, and the rule isn't loaded; <interfaces>` (root; systemd runs) | `sudo systemctl status mooring-loopback-guard shows why; then sudo mooring setup --yes`, or without `/usr/sbin/nft` `install nftables (on Debian and Ubuntu sudo mooring setup --yes does), then sudo mooring setup --yes` |
| warn | `mooring-loopback-guard.service is masked (turned off by the operator), so the rule isn't loaded at boot; <interfaces>` | `sudo systemctl unmask mooring-loopback-guard && sudo mooring setup --yes` |
| fail or warn | `mooring-loopback-guard.service isn't installed, so the rule isn't loaded; <interfaces>` | `install the mooring package again (it ships the unit), then sudo mooring setup --yes; for the raw binary install deploy/systemd/mooring-loopback-guard.service from the release as /usr/local/lib/systemd/system/mooring-loopback-guard.service and deploy/systemd/mooring-loopback-guard.nft as /usr/share/mooring/loopback-guard.nft (see docs/installation.md)` ([Other Linux](./installation.md#other-linux-install-the-raw-binary)) |
| fail or warn | `/usr/sbin/nft isn't installed, so the unit can't load the rule; <interfaces>` | `install nftables (on Debian and Ubuntu sudo mooring setup --yes does), then sudo mooring setup --yes` |
| fail or warn | `mooring-loopback-guard.service failed, so the rule isn't loaded; <interfaces>` | `sudo journalctl -u mooring-loopback-guard shows why; then sudo mooring setup --yes` |
| fail or warn | `mooring-loopback-guard.service stopped this boot and is disabled (setup and the package stop it when it can't load its rule; or it was disabled by hand), so the rule isn't loaded; <interfaces>` (root only: the unit's journal has an entry from this boot) | `sudo journalctl -u mooring-loopback-guard shows why; then sudo mooring setup --yes` |
| fail or warn | `mooring-loopback-guard.service is <state> and <boot state>, so the rule isn't loaded; <interfaces>`, for example `is inactive and disabled` | `sudo mooring setup --yes` |
| fail or warn | `the rule isn't loaded (table ip mooring_loopback_guard), though mooring-loopback-guard.service is active: the table was removed or changed (starting nftables.service removes it); <interfaces>` (root only) | `sudo systemctl restart mooring-loopback-guard   (or: sudo mooring setup --yes)` when the unit is enabled, else `sudo mooring setup --yes` |
| warn | `the rule is loaded, but mooring-loopback-guard.service failed: it may be gone after a reboot; <interfaces>` (root only) | `sudo journalctl -u mooring-loopback-guard shows why; then sudo mooring setup --yes` |
| warn | `the rule is loaded, but mooring-loopback-guard.service isn't enabled: it is gone after a reboot; <interfaces>` (root only) | `sudo mooring setup --yes` |
| warn | `mooring-loopback-guard.service is active and <boot state>: the rule is gone after a reboot; <interfaces>` (without root) | `sudo mooring setup --yes` |
| warn or skip | `mooring-loopback-guard.service is active and enabled; reading the rule itself needs root; <interfaces>` (without root; a warning when an interface has `route_localnet=1`) | `run: sudo mooring doctor` |
| warn | `systemd isn't running here, so mooring-loopback-guard.service can't load the rule (the guard needs systemd); <interfaces>` (without systemd; an interface has `route_localnet=1`, and the rule is not loaded or doctor runs without root) | `load the rule by hand, and again at every boot: sudo nft -f /usr/share/mooring/loopback-guard.nft (deploy/systemd/mooring-loopback-guard.nft in the release; it drops packets for 127.0.0.0/8 that arrive on an interface other than lo); then sudo mooring doctor shows it loaded`. Without `/usr/sbin/nft` it starts `install the nftables package, then `. |
| skip | `systemd isn't running here, so the guard (mooring-loopback-guard.service) can't be checked` (without systemd; no interface has `route_localnet=1`) | — |

`<interfaces>` is `no interface has route_localnet=1 now`, or
`route_localnet=1 on <interfaces> (Docker's userland proxy is off): without the rule, a container can reach services on the host's 127.0.0.1`.

A `fail or warn` line, a rule that isn't loaded, is `fail` (`✗`) while an interface (or `all` or
`default`) has `route_localnet=1`. While none has, it is `warn` (`!`), its `<interfaces>` is
`no interface has route_localnet=1, so nothing is exposed now`, and it does not make doctor exit
with status `1`.

Without systemd means `systemctl show` fails and `/run/systemd/system` does not exist. When the
folder exists and `systemctl show` fails (without root it needs D-Bus), the line is the `couldn't be read`
skip without root; as root doctor reads the rule: `ok` when it is loaded, the `couldn't be read … and the
rule isn't loaded` warning otherwise.

The rule counts as loaded (`ok`) when `nft list table ip mooring_loopback_guard` has a chain on the
`prerouting` hook at priority `raw - 1` (`-301`) with `policy accept` whose first rule is the drop
rule (`iifname != "lo" ip daddr 127.0.0.0/8 counter … drop`, the counter optional). In a table
changed by hand, the drop rule in a chain without that hook, or after another rule, counts as not
loaded.

### The app rules lines

One `app rules` line for each app Mooring can't start or deploy again, read from
`<data_dir>/compose/<slug>/problems.json`. The service writes that file when it starts and after
each deploy. See [apps Mooring can't start or deploy again](./installation.md#apps-mooring-cant-start-or-deploy-again).

| State | Text | `→` fix |
|---|---|---|
| ok | `every app has its compose file and no app's deployed mooring.yaml breaks a rule this version of Mooring enforces (checked when the service last started or deployed an app)` | — |
| warn | `app <slug> can't be started or restarted: <rule> (mooring.yaml line <n> (<key>))` | `change mooring.yaml line <n> (<key>) and push it, then deploy <slug>; until then only stop works (the containers keep running)` |
| warn | `app <slug>'s deployed version can't be deployed again: <rule> (mooring.yaml line <n> (<key>))` | `change mooring.yaml line <n> (<key>) and push it, then deploy <slug>; the app keeps running meanwhile` |
| warn | `app <slug> can't be started or restarted: <reason>` | `deploy <slug> again (a deploy writes its compose file); until then only stop works (the containers keep running)` |
| warn | `app <slug> can't be started or restarted: its .env is refused: <message>` | `for <slug>, fix the app's .env as the reason says, or add the app's variables on its Environment page; the next start or deploy checks it again; until then only stop works (the containers keep running)` |
| warn | `app <slug> can't be started or restarted: its stored environment can't be read: <message>` | `for <slug>, roll the app's environment back to an earlier, smaller version on its Environment page; the next start or deploy checks it again; until then only stop works (the containers keep running)` |
| warn | `app <slug> can't be started or restarted: its stored environment can't be read: a database or decryption error (the reason is in Mooring's log)` | `for <slug>, roll the app's environment back on its Environment page, or check the database and the master key (encryption_key); the reason is in Mooring's log; the next start or deploy checks it again; until then only stop works (the containers keep running)` |
| warn | `app <slug> can't be started or restarted: its env file can't be written: <message>` | `for <slug>, fix what the reason names, in the app's .env or in its variables on its Environment page; the next start or deploy checks it again; until then only stop works (the containers keep running)` |
| warn | `can't read <path>: it is a symbolic link (not followed)`, or `<dir> is a symbolic link (not followed): the service writes neither the app's compose file nor its record through it` | `remove the link: sudo rm <path> (the service does not follow or replace a link there; it writes the record again when it next starts or deploys the app)` |
| warn | `can't read <path>: …` | `the service writes it again when it starts: sudo systemctl restart mooring (apps keep running)` |
| skip | `can't read <path> as this user` | `sudo mooring doctor` |

- Every `app rules` line is a warning. None makes doctor exit with status `1`.
- An app with more than one problem has `and N more (the app's page lists them)` after the first.
- `<reason>` is one of the [reasons an app has no usable compose file](./installation.md#apps-mooring-cant-start-or-deploy-again).
  After a change of `encryption_key` the fix adds
  `; after a change of encryption_key, see docs/backup-and-recovery.md (The master key and key rotation)`.
- With a rule on `spec.setup.produces`, the second fix ends
  `; the app keeps running meanwhile, but a setup run fails when it captures the file a setup.produces entry names`.
- The file is read without the database or the master key.

### The edge host and api deploy lines

With `edge.mode: managed`, doctor reads the routes, cert bindings and API tokens from
`mooring.db` without changing it.

| Name | State | Text | `→` fix |
|---|---|---|---|
| `edge host` | fail | `<host> (app <app>) is not served: <reason>` | See below. |
| `edge host` | fail | `<host> (a cert binding of app <app>) gets no certificate: <reason>` | See below. |
| `api deploy` | ok | `POST /api/v1/apps/<app>/deploy through <host> is open at the edge to <ranges> (the address ranges of active API tokens with deploy:write; each request still needs its token)` | — |
| `api deploy` | ok | `no active API token has deploy:write: POST /api/v1/apps/<app>/deploy through <host> is open only to ip_allowlist` | — |
| `edge hosts` | skip | `could not read <data_dir>/mooring.db: …` | `run doctor with sudo` |
| `edge hosts` | skip | `<data_dir>/mooring.db is from an older version of Mooring (schema version N; this version's is M): the service upgrades it when it starts, and these checks need it` | `start the service (sudo systemctl restart mooring), then run doctor again` |
| `edge hosts` | skip | `<data_dir>/mooring.db: the database has not been set up yet; the service sets it up at its next start` | `start the service (sudo systemctl restart mooring), then run doctor again` |

- Before the service has upgraded `mooring.db` to this version (after a package upgrade, until
  the next start), or set it up, the `edge host` and `api deploy` lines are replaced by one
  `edge hosts` skip line.
- One `edge host` line for each hostname the edge leaves out
  ([Hostnames the edge leaves out](./edge-and-tls.md#hostnames-the-edge-leaves-out)). `<reason>` is
  `is the dashboard hostname`, with the fix
  `give it another hostname in the app's mooring.yaml and deploy the app again (the dashboard's is admin.hostname in config.yaml)`;
  or `uses CA "<name>", which is not in config.yaml edge.cas`, with the fix
  `add the CA to edge.cas in config.yaml and restart Mooring (sudo systemctl restart mooring), or remove the CA from the app's mooring.yaml and deploy the app again`.
- `api deploy` appears only with a dashboard hostname. It lists at most 10 ranges, then
  `and N more`. See [Deploying from CI](./api.md#deploying-from-ci).

### Security log checks

Run while `security_logs` is on ([Host log access](./security-logs.md#host-log-access)). None can
`fail`.

| Name | Checks |
|---|---|
| `adm group` | The `mooring` user is in `adm`, and the running service has the group. |
| `auth log`, `fail2ban log`, `journal` | The service can read each host log security logs follow. |
| `security archive` | `security_logs.archive.s3` is set. |
| `memory max` | The loaded unit's `MemoryMax` is not below the shipped unit's `1G`. |

---

## `mooring setup`

```text
sudo mooring setup [--l4] [--restart] [--yes] [--config PATH]
```

Prints the steps that install what `doctor` found missing. With `--yes` it runs them. Linux only.
On a server without `apt-get` it prints how to install Caddy by hand, then
`Setup still loads the loopback guard here when systemd runs.`, and plans only the loopback guard. When there is
nothing to plan, the next line is one of:

| Line | When |
|---|---|
| `The loopback guard needs systemd, which isn't running here, so setup can't load it. sudo mooring doctor says whether this host needs the rule and how to load it by hand.` | Systemd is not running: `systemctl show` fails and `/run/systemd/system` does not exist. Exit status `0`. |
| `The loopback guard is in place — nothing to do.` | The unit is enabled and the rule is loaded (without root: the unit is active). |

| Flag | Default | Meaning |
|---|---|---|
| `--yes` | off | Apply the plan. Needs root. Without it nothing changes. |
| `--l4` | off | Also install `nginx` and `libnginx-mod-stream`. |
| `--restart` | off | Restart the mooring service at the end. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file setup reads `edge.mode`, `data_dir`, the `dns01` providers and the settings that need Caddy 2.11 from. |

| Exit status | Meaning |
|---|---|
| `0` | The plan was printed or applied, also when a step printed a `WARNING`. |
| `1` | Not Linux, `--yes` without root, or a step failed. On a server without `apt-get`, also a loopback guard that can't be loaded: `mooring setup: the loopback guard isn't loaded: <reason>`. |

What `--yes` does:

| Step | When | Detail |
|---|---|---|
| Install `caddy` | No `caddy` on `PATH`. Managed edge only. | Adds Caddy's apt repository and installs the package. A failed install stops setup. |
| Upgrade `caddy` | The system `caddy` is older than 2.11. Managed edge only. | Upgrades from the same repository. On failure setup warns, keeps the current `caddy` and goes on. |
| Install a Caddy build | A `dns01` plugin is missing, or Caddy is older than 2.11 (after the upgrade step) and a setting needs 2.11 or `security_logs.response.mode` is not set while detection is on, or the file at `<data_dir>/bin/caddy` is not a recorded build. | Downloads a build from `caddyserver.com` to `<data_dir>/bin/caddy` after checking it ([The Caddy build with the DNS plugin](./edge-certificates.md#the-caddy-build-with-the-dns-plugin)). With `edge.caddy_sha256` set, a download with another SHA-256 is not installed ([Pin the download](./edge-certificates.md#pin-the-download)). |
| Install `nginx` | `--l4`. Managed edge only. | Installs `nginx` and `libnginx-mod-stream`. |
| Disable units | Managed edge only. | Disables the distribution's `caddy` and `nginx` services. |
| Install `nftables` | `/usr/sbin/nft` is missing, `mooring-loopback-guard.service` is installed, and the loopback guard is to be loaded. `apt-get` only. Without the unit there is no such step, and the loopback guard step warns `mooring-loopback-guard.service isn't installed: …`. | `apt-get install -y nftables`. On failure setup warns and goes on. |
| Load the loopback guard | `mooring-loopback-guard.service` is not enabled, or its rule is not loaded. Every edge mode, with or without `apt-get`. Not on a server without systemd. When systemd runs but `systemctl` can't read the unit's state, the plan has this step and no `nftables` step; applying it goes ahead and reports the `systemctl` or rule failure, and disables the unit again only after its own `systemctl enable` succeeded. | `systemctl enable` and `systemctl reload-or-restart mooring-loopback-guard`, then checks the rule is loaded and prints `loaded: table ip mooring_loopback_guard` ([Loopback guard](./security.md#loopback-guard)). On failure setup warns and goes on (below). With a masked unit the step is `load the loopback guard (mooring-loopback-guard.service is masked, so setup leaves it off)` and prints `skipped: mooring-loopback-guard is masked (turned off by the operator); unmask it to turn it on`. |
| Limit Docker logs | Docker's logs have no size limit. | Merges `log-opts.max-size` into `/etc/docker/daemon.json`, keeps a backup, restarts Docker. |
| Add `mooring` to `adm` | The group exists, the user is not in it, and host logs are on. | `usermod -aG adm mooring`. |
| Enable the service | The unit is disabled. | `systemctl enable mooring`. |

Notes:

- The Docker restart restarts running containers. It is a step of the printed plan.
- With `edge.mode: external` setup installs, upgrades and disables no Caddy or nginx. The report
  has a skipped `edge` line.
- Without a file at `--config`, setup plans for `edge.mode: managed`. With a file that does not
  load, it leaves Caddy and nginx alone and prints an `edge` warning.
- Every `apt-get` command runs with `DEBIAN_FRONTEND=noninteractive` and `NEEDRESTART_MODE=l`.
- Setup does not change host DNS or free port 53. It prints those steps.
- The loopback guard step runs before the Docker restart.
- On a masked loopback guard unit the plan always has its skipped step, so setup never prints
  `Nothing to install`.
- At the end it prints whether the running service needs a restart. `--restart` does it.

A loopback guard step that fails prints a warning. Setup disables the unit again when the step
turned it on or found it on, and runs the next step:

```text
       $ systemctl disable --now mooring-loopback-guard.service
       WARNING: <reason>
       The loopback guard stays off (not enabled at boot); the rest of setup goes on. Its log: sudo journalctl -u mooring-loopback-guard; its state: sudo mooring doctor
```

| `<reason>` | Cause |
|---|---|
| `mooring-loopback-guard.service isn't installed: install the mooring package again (it ships the unit), then sudo mooring setup --yes; for the raw binary install deploy/systemd/mooring-loopback-guard.service from the release as /usr/local/lib/systemd/system/mooring-loopback-guard.service and deploy/systemd/mooring-loopback-guard.nft as /usr/share/mooring/loopback-guard.nft (see docs/installation.md)` | No unit file. |
| `/usr/sbin/nft isn't installed: install the nftables package, then run sudo mooring setup --yes again` | No `nft`. |
| `mooring-loopback-guard.service couldn't be enabled: <err>` | `systemctl enable` failed. |
| `mooring-loopback-guard.service couldn't load its rule: <err>` | `systemctl reload-or-restart` failed, for example in an LXC or OpenVZ container or on a kernel without `nf_tables`. |
| `the rule isn't loaded after starting mooring-loopback-guard.service` | The unit started and the rule is not there, or not in the form doctor counts as loaded. |
| `apt-get install nftables: <err>` | The `nftables` install failed, for example while another `apt` process holds the lock. |
| `systemd isn't running here, so mooring-loopback-guard.service can't load the rule` | Systemd stopped running between the plan and the step. |

On a server without `apt-get` the last line is
`The loopback guard stays off (not enabled at boot). Its log: sudo journalctl -u mooring-loopback-guard; its state: sudo mooring doctor`,
and setup exits with status `1`.

```console
$ sudo mooring setup            # prints the plan
$ sudo mooring setup --yes      # applies it
```

---

## `mooring config init`

```text
sudo mooring config init [--config PATH]
```

Asks a few questions on the terminal and writes a first `config.yaml`. It generates the master
key, the password hash and the TOTP secret. It never replaces a file.

| Flag | Default | Meaning |
|---|---|---|
| `--config PATH` | `/etc/mooring/config.yaml` | The file to write. |

The questions, in order:

| Question | Default | Notes |
|---|---|---|
| `Owner username [operator]:` | `operator` | At most 64 bytes, printable characters. |
| `Password (at least 12 characters; it is not shown):` and `Confirm password:` | — | Not echoed. Asked again when too short or different. |
| `Two-factor sign-in with an authenticator app? (Y/n):` | yes | Shows a QR code and the secret once, then asks for a code from the app. After a wrong code, `skip` goes on without two-factor sign-in. |
| `Email address for the certificate authority's account (Let's Encrypt):` | — | Becomes `edge.acme_email`. |
| `How the dashboard is opened:` `Choice [1]:` | `1` | `1`: through an SSH tunnel. `2`: at its own hostname. |
| `Dashboard hostname, for example mooring.example.com …` | blank: tunnel only | Only after choice `2`. Becomes `admin.hostname`. |
| `IP addresses or CIDRs allowed to open the dashboard, separated by commas:` | The address of your SSH session, when it is known. | Only with a hostname. Added to `ip_allowlist`. |
| `Base domain for the apps' subdomains, for example apps.example.com (blank: none):` | none | Becomes `edge.base_domain`. |

An answer `config.yaml` would be refused for is asked again, with the reason.

What the file holds:

| Key | Value |
|---|---|
| First line | The schema comment ([Editor support](./host-file.md#editor-support)). |
| `encryption_key` | A new key. It is not printed. |
| `ip_allowlist` | `127.0.0.1/32`, `::1/128`, then your entries. |
| `auth` | The username, the password hash and, with two-factor sign-in, `totp_secret`. |
| `edge` | `acme_email`, `acme_ca` (Let's Encrypt) and, when given, `base_domain`. |
| `admin.hostname` | When given. |
| `server.build_concurrency: serial` | Only on a server with less than 2 GiB of RAM and swap together. |

The file is created as `root:mooring`, mode `0640`. Every other key uses its default.

On a server with less than 2 GiB of RAM and swap, the file also lists `image_scan_enabled: false`
and `host_scan_enabled: false` as comments; no scan is turned off. The command prints the commands
that add a 2 GiB swap file and does not run them. Below 900 MiB it prints
`Below 900 MiB of RAM and swap deploys are disabled: add swap before starting the service.`

| Exit status | Meaning |
|---|---|
| `0` | The file was written. |
| `1` | Nothing was written: the input ended, the run was interrupted, another `config edit` or `config init` holds the lock, the directory is missing or unsafe, or a file appeared at the path meanwhile. |
| `2` | Not root, not on a terminal, the file exists, or wrong arguments. |

| Refusal | Message contains |
|---|---|
| Not root, or stdin is not a terminal | `config init needs root and a terminal` |
| The file exists (a symlink counts) | `already exists: edit it with sudo mooring config edit` |
| An argument besides `--config` | `config init takes no arguments` |
| The directory does not exist | `does not exist (the packages create it)` |
| `Ctrl-C`, `SIGTERM`, `SIGHUP`, `SIGQUIT` | `interrupted; <file> was not created` |
| The end of input at a question | `stopped; <file> was not created` |
| A file appeared while the questions were answered | `appeared while the questions were being answered; it was not overwritten` |

Nothing is created before the last answer. Answers are not taken from arguments, the environment
or a pipe.

```console
$ sudo mooring config init
This writes /etc/mooring/config.yaml: a new encryption key, the owner's sign-in and the edge's settings.
Nothing is written before the last answer. Ctrl-C stops without writing.

Owner username [operator]:
…
/etc/mooring/config.yaml created (uid 0, gid 998, mode 0640)

Back up the encryption key now: the encryption_key line of /etc/mooring/config.yaml (readable by root).
Keep a copy off this server. Without it the secrets Mooring stores and its backups cannot be read.
It is not printed here.

Next:
  sudo mooring doctor
  sudo systemctl enable --now mooring
```

---

## `mooring config check`

```text
sudo mooring config check [--config PATH] [--quiet] [--errors-only] [--json]
```

Runs the checks `mooring serve` runs on `config.yaml` at start, without starting anything: the file,
its `encryption_key` and `encryption_key_previous` against the database, and the file together with
the newest stored [dashboard settings](./settings.md). It reads `mooring.db` read-only, changes
nothing and prints no value from the file.

| Flag | Default | Meaning |
|---|---|---|
| `--config PATH` | `/etc/mooring/config.yaml` | The file to check. |
| `--quiet` | off | Print nothing; the exit status is the answer. Not with `--errors-only` or `--json`. |
| `--errors-only` | off | Print nothing when the file is valid; print what is wrong when it is not. |
| `--json` | off | Print the result as one line of JSON on stdout. |

| Exit status | Meaning |
|---|---|
| `0` | The file is valid. |
| `78` | The file is refused: its content, or its owner, group or mode, its keys, or the file together with the stored dashboard settings. Run as root: also a file the service cannot use. |
| `2` | The file is missing or cannot be read, cannot be judged as this user, the stored dashboard settings, what the database records about the keys, or the stored encrypted values of keys that look swapped cannot be read for a reason other than a permission, or wrong arguments. |

For a valid file it prints `OK: <file> is valid`, a `Dashboard settings:` line, the warnings, the
hostnames a certificate is requested for and, when `config.yaml.last-good` exists, the settings
changed since it with the command that applies each. For a refused file it prints every problem on
stderr with its line and a caret. `--json` output has a `settings` object, except when the file is refused
on its own (its content, owner, group or mode) or for its keys, or is not judged (exit status `2`). Formats, the JSON fields and the judgement
as the `mooring` user:
[Check the file](./config-editing.md#check-the-file).

| Stored dashboard settings | What `config check` does |
|---|---|
| None, or no database yet | Judges the file with the defaults. `Dashboard settings: none` (or `none (there is no database yet)`, `none (the database is from before v0.37.0)`). A `mooring.db` that was never set up (no schema version and none of the tables, indexes or views Mooring creates: 0 bytes, or a SQLite file with only other tables) gives `none (the database has not been set up yet; the service sets it up at its next start)`; the service creates the tables at its start. |
| A newest version this version of Mooring does not take | Refuses (`78`) and prints `To fix it: sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies) or sudo mooring settings reset`. |
| A valid newest version | Judges the file with them. `Dashboard settings: N keys set (version V): <keys>`, and `; config.yaml overrides <keys>` for keys both set. A refusal ends `<file> is refused together with the dashboard settings (version V): mooring will not start or reload with them.` |
| The newest version fails its integrity check | Judges the file with the defaults, as the service runs, and prints `warning: the stored settings fail their integrity check (version V); the service would run on config.yaml and the defaults (to fix: …)`, with `--errors-only` too. |
| Can't be read as this user (a permission error) | Judges the file alone and prints `note: the dashboard settings were not checked (<reason>), so this is config.yaml alone; to check it with them: sudo mooring config check`. When the file alone is refused, it adds `note: without the dashboard settings it is refused:` and the problems, and exits `0`. |
| Can't be read for another reason | Exits `2`: `the dashboard settings can't be read (<reason>): <file> was not checked with them, and mooring will not start or reload until they can be`. `systemctl reload mooring` then fails. When the database opens and what it records about the keys can't be read either, the keys' line below comes instead. |

The keys are checked before the stored settings are read, as the start checks them:

| Keys | What `config check` does |
|---|---|
| The start would refuse them | Refuses (`78`) with the start's reason and `hint`, in the start's order: a corrupt list of keys declared leaked, neither key opens the database's key check, an unfinished key change the keys are not the two of, an `encryption_key` declared leaked, `encryption_key_previous_leaked: true` while the keys go back from an unfinished key change, `encryption_key_previous_leaked: true` while `encryption_key` is the old key of the last, completed key change and `encryption_key_previous` its new key, the keys the wrong way round under `encryption_key_previous_leaked: true`. It prints `<reason>, so the service would not start. To fix: <hint>`, then `<file> is refused: mooring will not start or reload with it.` `--json`: one problem without a position, with the reason as `msg` and the `hint`. |
| No database yet, or a database that was never set up (no schema version and none of the tables, indexes or views Mooring creates) | Only `encryption_key_previous_leaked: true` with the same key in both is refused. |
| The database can't be read as this user (a permission error) | Not checked. A valid file's report adds `note: encryption_key and encryption_key_previous were not checked against the database (<reason>); to check them: sudo mooring config check`; `--json` has it as `keys_note`. |
| What the database records about the keys can't be read for another reason: the key-change record (a corrupt one included), the list of keys declared leaked, or the key check. A database without a `settings` table is one of these when it has a schema version or any of the tables, indexes or views Mooring creates (its `schema_meta` emptied or removed, for example), or when its `schema_meta` can't be read. | Exits `2`: `what the database records about the keys can't be read (<reason>): <file> was not checked with them, and mooring will not start until it can be`. Also with `encryption_key_previous` set. |
| For keys that look swapped under `encryption_key_previous_leaked: true`, the stored encrypted values can't be read | Exits `2`: `the stored encrypted values can't be read to check which key they are under (<reason>): <file> was not checked with these keys, and mooring will not start with them until the values can be read`. `<reason>` starts `checking whether stored values open with encryption_key_previous: `. |

The reason is the `detail` of the start's `ERROR` line, and the hint its `hint`
([Keys in the copy](./config-editing.md#keys-in-the-copy),
[Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). A key mismatch is
`KEY MISMATCH: …, so the service would not start. To fix: <hint>`.

`systemctl reload mooring` (`config check --errors-only`) and the package upgrade
(`config check --quiet`) run this command before they touch the service. When it refuses the file
or its keys (exit status `78`), the reload sends no signal and the upgrade does not restart the
service: the running service keeps running
([A refused file at start, reload and upgrade](./config-editing.md#a-refused-file-at-start-reload-and-upgrade)).

```console
$ sudo mooring config check
/etc/mooring/config.yaml:3:1: unknown key on this line
  2 | encryption_key: …
  3 | …
    | ^
   hint: did you mean ip_allowlist?

/etc/mooring/config.yaml is refused: mooring will not start or reload with it.
$ echo $?
78
```

---

## `mooring config edit`

```text
sudo mooring config edit [--config PATH]
```

Opens `config.yaml` in an editor and installs the result only when it passes the checks of
`config check`, apart from some of its key checks: a key mismatch, a corrupt list of keys declared
leaked, and what the database records about the keys when it can't be read do not refuse the copy
([Keys in the copy](./config-editing.md#keys-in-the-copy)). Root, on a terminal. It reloads and
restarts nothing.

| Flag | Default | Meaning |
|---|---|---|
| `--config PATH` | `/etc/mooring/config.yaml` | The file to edit. |

| Exit status | Meaning |
|---|---|
| `0` | The new file was installed, or nothing was changed. |
| `1` | Nothing was installed: discarded, the editor failed, locked, changed underneath, interrupted, or the offer to start from the example declined. |
| `2` | Not root, no terminal, or wrong arguments. |

| Topic | Behaviour |
|---|---|
| Editor | The first installed of `$SUDO_EDITOR`, `$VISUAL`, `$EDITOR`, `sensible-editor`, `nano`, `vi`. |
| Copy | The editor works on a private copy (`0600`) in the same directory, under the lock `/etc/mooring/.config.lock`. |
| A refused copy | Asks `(e)dit again / (x) discard`. A refused file is never installed. |
| Dashboard settings | The copy is judged together with the newest stored [dashboard settings](./settings.md), read-only. A copy refused with them prints `The edited file is refused together with the dashboard settings (version V); <path> was not changed.` A copy that leaves a key to them is accepted. When the copy's `encryption_key_previous` is declared leaked and the newest version is signed with it, the copy is judged with `config.yaml` and the defaults alone; refused, it prints `note: the stored dashboard settings (version V) are signed with encryption_key_previous, which is declared leaked, so the service would not start with the edited file: …` ([Edit the file](./config-editing.md#edit-the-file)). |
| Keys | A copy whose keys the service would refuse after its key check is refused with the start's reason and `hint`: `<reason>, so the service would not start. To fix: <hint>`, then `The edited file is refused; <path> was not changed.` That is an unfinished key change the keys are not the two of, an `encryption_key` that is a key declared leaked, `encryption_key_previous_leaked: true` while the keys go back from an unfinished key change, `encryption_key_previous_leaked: true` while `encryption_key` is the old key of the last, completed key change and `encryption_key_previous` its new key, or keys the wrong way round under `encryption_key_previous_leaked: true` ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). When what the database records about the keys can't be read (a corrupt key-change record or list included) and `encryption_key_previous` is not set, the install is preceded by `note: what the database records about the keys can't be read (<reason>), so the service will not start until it can be`. |
| Caddy build | Before the install, when the record of installed Caddy builds would be refused after a restart, a `note: after the restart Mooring refuses to run its Caddy build (…): …` line says to run `sudo mooring setup --yes` first ([`mooring verify-key`](#mooring-verify-key)). |
| Install | The new file gets the owner, group and mode of the old one. The old one is kept as `config.yaml.last-good`. |
| After the install | Prints which changed settings need a reload and which a restart. |
| A missing file | Offers to start from `/usr/share/mooring/config.example.yaml`, then `/etc/mooring/config.example.yaml`. |
| Signals | `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` stop the editor, remove the copy and exit `1`. |

Steps, refusals and job control: [Edit the file](./config-editing.md#edit-the-file).

```console
$ sudo mooring config edit
/etc/mooring/config.yaml installed; the previous file is kept as /etc/mooring/config.yaml.last-good
To apply (nothing was reloaded or restarted):
  reload  (sudo systemctl reload mooring): ip_allowlist
```

---

## `mooring config schema`

```text
mooring config schema [config|mooring|host]
```

Prints a JSON Schema (draft-07) on stdout. It reads no file.

| Argument | Schema of | Published at |
|---|---|---|
| `config` (the default) | `config.yaml` | `https://daboss2003.github.io/mooring/schema/config.schema.json` |
| `mooring` | `mooring.yaml` | `https://daboss2003.github.io/mooring/schema/mooring.schema.json` |
| `host` | A `kind: Host` file | `https://daboss2003.github.io/mooring/schema/host.schema.json` |

The packages install the same files in `/usr/share/mooring/schema/`. The schemas are editor aids:
`config check` and `validate` decide what is valid ([Editor support](./host-file.md#editor-support)).

| Exit status | Meaning |
|---|---|
| `0` | The schema was printed. |
| `2` | An unknown name, or more than one argument. |

```console
$ mooring config schema mooring > mooring.schema.json
$ mooring config schema bogus
mooring config: unknown schema "bogus"
usage: mooring config schema [config|mooring|host]
```

---

## `mooring settings`

```text
sudo mooring settings list [--section S] [--config PATH]
sudo mooring settings get KEY [--config PATH]
sudo mooring settings set KEY VALUE [KEY VALUE …] [--config PATH]
sudo mooring settings unset KEY [--config PATH]
sudo mooring settings export [--config PATH]
sudo mooring settings import FILE [--config PATH]
sudo mooring settings history [--limit N] [--config PATH]
sudo mooring settings show ID [--config PATH]
sudo mooring settings restore ID [--unverified --yes] [--config PATH]
sudo mooring settings verify [--config PATH]
sudo mooring settings reset [--config PATH]
sudo mooring settings adopt [--yes] [--config PATH]
```

Reads and changes the [dashboard settings](./settings.md): the `config.yaml` keys that the Settings
page can also set, stored as signed versions in `mooring.db`. A key `config.yaml` sets wins over
the dashboard value. `settings_lock` does not limit this command.

| Flag | Default | Meaning |
|---|---|---|
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. Its `data_dir` locates `mooring.db`. |
| `--section S` | every section | `list`: one section only. `general`, `edge`, `alerts`, `upkeep`, `start_gate`, `backups`, `audit_retention` or `security_logs`. |
| `--limit N` | `20` | `history`: the newest `N` versions, `1`–`200`. |
| `--yes` | off | `adopt`: store the copied keys. Without it `adopt` prints its plan and stores nothing. `restore`: confirms `--unverified`. |
| `--unverified` | off | `restore`: also store a version that fails its integrity check. Needs `--yes`. |

Flags may come before or after the arguments. A `VALUE` that starts with `-` goes after `--`:
`sudo mooring settings set alerting.quiet_start_hour -- -1`. `KEY` is a key path from
[Keys](./settings.md#keys), such as `server.start_gate.deploy_wait`.

| Exit status | Meaning |
|---|---|
| `0` | Done, also when nothing changed. |
| `1` | Nothing was stored: the change was refused or failed. `list`, `get`: the config the settings make with `config.yaml` is refused, or the settings can't be read. `verify`: a check failed. A `KEY` that only `config.yaml` sets: `<key> can only be set in config.yaml`. |
| `2` | No subcommand, an unknown subcommand or flag, a wrong number of arguments (for `set`: not `KEY VALUE` pairs), a `KEY` that is not a dashboard setting (`"<key>" is not a dashboard setting; see: sudo mooring settings list`), part of one, or a group of them, or a `KEY` given twice to `set` (`settings set: <key> is given twice`). An `ID` that is not a version number (`settings <command>: ID is a version number (see: sudo mooring settings history)`). `restore` with `--yes` and without `--unverified` (`settings restore: --yes confirms --unverified; a version that verifies is restored without either`). |

### Reading

`list`, `get`, `export`, `history`, `verify`, `show` and `adopt` without `--yes` read `mooring.db`
read-only and never write it. They work before the service has created the database, except
`show`: `there is no database yet (<path>): no dashboard settings are stored`.

| Command | Prints |
|---|---|
| `list` | `config.yaml: <path>`, a line saying which stored version applies, then one table per section: `KEY`, `VALUE` (the value in force, defaults included), `FROM` (`config.yaml line N`, `dashboard` or `default`; `(overrides the dashboard value)` when both set it), `APPLIES` (`after a reload`, `at restart`, or `off: after a reload; on: at restart`) and `TIER` (`owner` or `security`). |
| `get KEY` | The key's value in force, and `from:`, `applies:` and `tier:` lines. `alerting.dead_mans_url` is shown in full. |
| `export` | The values stored in the newest version, without defaults, as YAML in the shape of `config.yaml`. A key `config.yaml` also sets is commented out under `# overridden by config.yaml`. A `dns01` value is the name of a credential. `alerting.dead_mans_url` is shown in full. Without stored settings: `no dashboard settings are stored` on stderr, exit `0`. When the newest version can't be read by this version of Mooring: `version N can't be read by this version of Mooring (another version stored it). To fix it: go back to a version this version of Mooring can read (sudo mooring settings history, then sudo mooring settings restore ID), store an empty one (sudo mooring settings reset), or run the version of Mooring that stored it`, exit `1`; `adopt` without `--yes` prints the same. |
| `history` | One row per version, newest first: `ID`, `TIME`, `ACTOR`, `SOURCE` (`dashboard`, `cli`, `restore` or `reset`), `CHECK` (`ok`, `FAILS`, or `LEAKED KEY` for a version signed with `encryption_key_previous` declared leaked), `CHANGED` (the keys that differ from the version before; `-` for none) and `NOTE`. When a row shows `LEAKED KEY`, the table is followed by `LEAKED KEY: signed with a key declared leaked (encryption_key_previous); the service does not use such a version: review one with sudo mooring settings show ID, then accept it with sudo mooring settings restore ID --unverified --yes`. |
| `show ID` | Version `ID`, whatever its integrity check says: `version N`, then `time:`, `actor:`, `source:`, `note:` and `verifies under:` lines, an empty line, and the stored settings as stored. See below. |
| `verify` | Each kept version with `ok`, `FAILS its integrity check` or `signed with a key declared leaked`, then `the newest version (N) is ok` followed by `<n> older version(s) are signed with a key declared leaked (encryption_key_previous): a plain restore refuses them; review one with sudo mooring settings show ID, then accept it with sudo mooring settings restore ID --unverified --yes` and `<n> older version(s) fail their integrity check: a plain restore refuses them; review one with sudo mooring settings show ID, then accept it with sudo mooring settings restore ID --unverified --yes` when there are such versions, then whether the config the settings make with `config.yaml` is accepted. When only dashboard values `config.yaml` overrides break a rule: `the config these settings make with config.yaml is refused: mooring starts with it (it logs an error), but will not reload with it`, the problems, and `To fix it: remove the dashboard value: sudo mooring settings unset <key>`. `list` and `get` print the same, with `the config these settings make is refused: mooring starts with it (it logs an error), but will not reload with it`. When other problems come with such values, the refusal ends `For the values config.yaml overrides: remove the dashboard value: sudo mooring settings unset <key>`. When the newest version can't be read by this version of Mooring, it ends `To fix it: go back to a version this version of Mooring can read (sudo mooring settings history, then sudo mooring settings restore ID), store an empty one (sudo mooring settings reset), or run the version of Mooring that stored it`. When the newest version is signed with `encryption_key_previous` declared leaked: `the newest version (N) is signed with encryption_key_previous, which is declared leaked: the service does not use the stored settings and runs on config.yaml and the defaults`, then what to do. |

`verify` exits `1` when the newest version fails its check, the configured `encryption_key` does not
open the database's key check, the config is refused, or the settings can't be read.

While a key change is unfinished, `history` and `verify` end those lines with
`sudo mooring settings restore is refused until the key change is complete; after that, review one with sudo mooring settings show ID, then accept it with sudo mooring settings restore ID --unverified --yes`
instead.

Without a stored version, `history` and `verify` print one line instead of the versions:

| Database | Line |
|---|---|
| None yet | `there is no database yet (<path>): no dashboard settings are stored` |
| Never set up (no schema version and none of the tables, indexes or views Mooring creates) | `no dashboard settings are stored (the database has not been set up yet; the service sets it up at its next start)` |
| From before v0.37.0 | `no dashboard settings are stored (the database is from before v0.37.0)` |
| No version stored | `no dashboard settings are stored` |

`history` then exits `0`. `verify` then checks `config.yaml` with the defaults:
`config.yaml with the defaults is accepted`, or
`config.yaml with the defaults alone is refused: mooring will not start or reload with it`, the
problems, and exit `1`.

While `encryption_key_previous` is declared leaked
([After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key)), a
version signed only with it fails its check in `list`, `get`, `export`, `history` and `verify`, which
name it as signed with a key declared leaked.

| Stored settings | The state line `list` prints, and what `export` does |
|---|---|
| No database yet | `dashboard settings: none (no database yet at <path>): config.yaml and the defaults apply`. |
| A database that was never set up (no schema version and none of the tables, indexes or views Mooring creates: an empty `mooring.db`, for example) | `dashboard settings: none (the database has not been set up yet; the service sets it up at its next start): config.yaml and the defaults apply`. |
| A database from before v0.37.0 | `dashboard settings: none yet (the database is from before v0.37.0; the service adds the table at its next start)`. |
| None | `dashboard settings: none stored`. |
| A valid newest version | `dashboard settings: version N (<time>, <actor>, <source>)`. |
| The newest version fails its integrity check | `dashboard settings: version N fails its integrity check and is not applied: showing config.yaml and the defaults`, with what to do. `export` refuses. |
| The newest version is signed with `encryption_key_previous`, declared leaked | `dashboard settings: version N is signed with encryption_key_previous, which is declared leaked, and is not applied: showing config.yaml and the defaults`, then `review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes`. While the key change is unfinished, that line is `sudo mooring settings restore is refused until the key change is complete, after that review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes`. When `config.yaml` alone is refused, that line starts `set the missing keys in config.yaml (<keys>), or `. `export` refuses: `the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked: ` and the same line. |
| `encryption_key` does not open the database's key check | `dashboard settings: version N can't be checked: the configured encryption_key does not open this database's key check; showing config.yaml and the defaults`. `export` refuses: `the configured encryption_key does not open this database's key check: the stored settings can't be checked with it (see: sudo mooring verify-key)`. |
| Can't be read | `dashboard settings: can't be read (<error>): showing config.yaml and the defaults`. Exit `1`. |

`get` prints the same line when no stored version is applied: no database, a database from before
v0.37.0, a version that fails its check or can't be checked, or settings that can't be read.

```console
$ sudo mooring settings get session.idle_timeout
session.idle_timeout: 30m
  from: the dashboard settings, version 3
  applies: after a reload
  tier: security
```

`show ID` is for reviewing a version before `restore ID --unverified --yes`:

| Line | When |
|---|---|
| `verifies under: encryption_key` | The version is valid. |
| `verifies under: encryption_key_previous` | The version is valid while `encryption_key_previous` is set. |
| `verifies under: encryption_key_previous (declared leaked)`, then `not accepted: after a review, store it as the newest settings with: sudo mooring settings restore N --unverified --yes` | The version is signed with a key declared leaked. |
| `verifies under: neither key (not accepted)`, then `not accepted: it changed after it was signed, or a key this configuration does not have signed it` | The version fails its integrity check. |
| `the configured encryption_key does not open this database's key check: the version can't be checked with it (see: sudo mooring verify-key)` | `encryption_key` does not open the database's key check. |
| `(an empty document: no dashboard setting is set)` | In place of the settings: the version is empty. |
| `note: N character(s) that can't be shown are printed as ?` | The settings hold control characters or bytes that are not UTF-8. Each is printed as `?`. |
| `note: this version of Mooring can't read the document: <error>` | The settings are not settings this version takes. |

An unknown version: `there is no settings version N (see: sudo mooring settings history)`, exit
`1`. An empty `actor` or `note` is printed as `-`.

```console
$ sudo mooring settings show 7
version 7
  time: 2026-12-20 09:14 UTC
  actor: admin
  source: dashboard
  note: -
  verifies under: encryption_key_previous (declared leaked)
  not accepted: after a review, store it as the newest settings with: sudo mooring settings restore 7 --unverified --yes

<the stored settings, as YAML>
```

### Writing

`set`, `unset`, `import`, `restore`, `reset` and `adopt --yes` store a new version, as a save on
the Settings page does.

| Command | Stores |
|---|---|
| `set KEY VALUE [KEY VALUE …]` | The settings in force with each `KEY` set to its `VALUE`, as one version, checked together. `VALUE` is YAML: `30m`, `true`, `[cloudflare]`, `"[{name: eu, domain: eu.example.com}]"`. `@FILE` reads it from `FILE`, at most 256 KiB. |
| `unset KEY` | The settings in force without `KEY`. Also for a key `config.yaml` sets. |
| `import FILE` | The keys of `FILE` (the shape `export` prints, at most 256 KiB) as the whole settings: a key not in `FILE` is removed. Comments are dropped. |
| `restore ID` | The settings of version `ID`, as a new version. |
| `reset` | An empty version: `config.yaml` and the defaults only. |
| `adopt --yes` | The settings in force with every key `config.yaml` sets that the dashboard settings can hold, at `config.yaml`'s value ([Adopt](#adopt)). |

Before it stores anything, a writer:

1. Refuses a key `config.yaml` sets (`set`, `import`):
   `<key> is set in config.yaml (line N); change it there`.
2. Needs the database: `there is no database yet (<path>): start the service once (sudo systemctl start mooring), then run this again`.
   When `config.yaml` lacks keys the first start needs:
   `there is no database yet (<path>), and the first start needs edge.acme_email and edge.acme_ca: set them in config.yaml (sudo mooring config edit)`
   (`set it` for one key). When `config.yaml` alone is also refused for another reason, the line
   ends `; config.yaml alone is refused for other reasons too (sudo mooring config check says why)`.
   When `config.yaml` alone is refused by a rule between two keys (`edge.catch_all` needs `edge.dns01`):
   `there is no database yet (<path>), and config.yaml alone is refused, so the first start would be too: edit it with sudo mooring config edit (sudo mooring config check says why)`.
3. Runs the key checks of [`secret import`](#mooring-secret-import): `encryption_key` opens the
   database, no key change is unfinished, and `encryption_key` is not a key declared leaked.
4. Refuses while the newest version fails its integrity check, except `restore` of a version that
   verifies and `reset`:
   `` the stored settings fail their integrity check: run `sudo mooring settings verify`, then `sudo mooring settings restore ID` (a valid version) or `sudo mooring settings reset` ``.
   When `config.yaml` alone is refused too:
   `the stored settings fail their integrity check, and config.yaml alone is refused: sudo mooring settings verify, then sudo mooring settings restore ID (a version that verifies), or set the missing keys in config.yaml (<keys>)`.
   `reset` is then refused at step 6. When the newest version is signed with `encryption_key_previous`
   declared leaked:
   `the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked: review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes, or restore a version that verifies (sudo mooring settings history, then sudo mooring settings restore ID)`,
   followed by `, or set the missing keys in config.yaml (<keys>)` when `config.yaml` alone is
   refused. While the newest version can't be read by this version of
   Mooring (another version stored it), `set`, `unset`, `import` and `adopt --yes` refuse:
   `version N can't be read by this version of Mooring (another version stored it); nothing was saved. To fix it: go back to a version this version of Mooring can read (sudo mooring settings history, then sudo mooring settings restore ID), store an empty one (sudo mooring settings reset), or run the version of Mooring that stored it`.
5. Refuses a change of `edge.trusted_proxies` while `config.yaml` sets `edge.client_ip_header` and
   not `edge.trusted_proxies` (`set`, `import`, `restore`). While the newest version fails its
   integrity check, the change is judged against the newest version that verifies. Not checked
   when the version compared with can't be read by this version of Mooring (step 6 still runs):
   `config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here (set edge.trusted_proxies in config.yaml too); nothing was saved`.
6. Checks `config.yaml` together with the new settings as the service does at start, and each
   dashboard value against its [limits](./settings.md#limits). A refusal prints the problems and
   `nothing was saved: mooring would not start or reload with these settings`. When the only
   problems are those of dashboard values `config.yaml` overrides, it prints
   `nothing was saved: mooring would start with these settings (it logs an error), but would not reload with them`
   and, for such values the stored settings hold,
   `To fix it: remove the dashboard value: sudo mooring settings unset <key>` (several joined with `; `).
   When other problems come with them, the first line is followed by
   `For the values config.yaml overrides: remove the dashboard value: sudo mooring settings unset <key>`
   for such values the stored settings hold.
   A change that only removes dashboard values (`unset`) is stored when Mooring would start with the
   result and the only problems left are those of dashboard values `config.yaml` overrides, so
   several such values can be removed one after another.

When the settings change between its read and its write, the writer reads them again and tries
once more. A second change gives
`the dashboard settings changed while this ran, twice: nothing was saved; run it again`.

| Output line | Meaning |
|---|---|
| `saved as dashboard settings version N` | The version was stored. |
| `version N can't be read by this version of Mooring, so changes are listed against no settings` | `restore` or `reset` when the version the change is compared with (the newest one, or while it fails its integrity check the newest that verifies) was written by another version of Mooring. The command still stores the new version. |
| `changed: <keys>` | The keys that differ from the version before. |
| `changed against version N, the newest version that verifies: <keys>`, or `no setting changed against version N, the newest version that verifies` | `restore` or `reset` while the newest version fails its integrity check: the keys that differ from the newest version that verifies. The audit detail, the `settings_changed` alert and the `warning:` lines use the same comparison. With no version that verifies: `changed: <keys>` or `no setting changed`. |
| `config.yaml also sets <keys>: its value stays in force until it is deleted there` | The new dashboard value is not used. |
| `applies after a reload: <keys>` | Run `sudo systemctl reload mooring`. |
| `applies at the next restart: <keys>` | Run `sudo systemctl restart mooring`. A catch-all key shows `(turned off: a reload applies it)`. |
| `The newest stored settings verify again. A running Mooring applies them at a reload (sudo systemctl reload mooring: the keys a reload applies) or a restart (sudo systemctl restart mooring: all of them); the settings_tampered alert closes then.` | `restore` or `reset` after a failed check. The alert stays open until then. |
| `warning: <text>` | A warning the new settings bring that the config did not have before. |
| `version N was taken without verification: the new version is signed with encryption_key` | `restore N --unverified --yes` stored a version that fails its integrity check. |
| `still refused: a dashboard value config.yaml overrides breaks a rule; mooring starts (it logs an error), but reloads and changes other than removals are refused`, then `To fix it: remove the dashboard value: sudo mooring settings unset <key>` (several joined with `; `) | The new settings still hold such a value, for example after `unset` of the first of two. |

A command that changes nothing prints why (`<key> already has this value; nothing changed`, or for
several pairs `these settings already have these values; nothing changed`) and exits `0`.

Each stored version names `root` as its actor and `cli`, `restore` or `reset` as its source. Each
write is in the audit log as `settings_save` (`set`, `unset`, `import`), `settings_restore`,
`settings_reset` or `settings_adopt`, with the actor `cli:<user>` (the `sudo` caller), the address
`local`, level `security`, and the changed key paths, never a value. The detail is
`version N: <keys>`, or `version N (<what>): <keys>` where `<what>` is `import`, `reset`,
`adopted N keys`, `restored from version M` or `restored from version M without verification`. When the version compared with can't be read by
this version of Mooring, `restore` and `reset` compare with no settings, and the detail reads
`version M (<what>; against no settings: version N can't be read): <keys>`. A change of a security
key queues the `settings_changed` alert ([Alerts](./alerting.md)); compared with no settings, its
summary ends `(version M, against no settings: version N can't be read): <keys>`. A `restore` or `reset` that replaces a newest
version that fails its integrity check prints
`The newest stored settings verify again. A running Mooring applies them at a reload (sudo systemctl reload mooring: the keys a reload applies) or a restart (sudo systemctl restart mooring: all of them); the settings_tampered alert closes then.`
It does not resolve the `settings_tampered` alert: the reload or the start that applies the version
does, or a later dashboard save or restore that changes a key a reload applies.

`restore` refuses an unknown version (`there is no settings version N (see: sudo mooring settings history)`).
Without `--unverified` it refuses a version that fails its integrity check:
`version N fails its integrity check and can't be restored: pick a version that is ok (sudo mooring settings history) or run sudo mooring settings reset`
(when `config.yaml` alone is refused, the end is `, or set the missing keys in config.yaml (<keys>)`).
A version signed with `encryption_key_previous` declared leaked is refused with
`version N is signed with encryption_key_previous, which is declared leaked, so it is not restored: review it with sudo mooring settings show N, then accept it with sudo mooring settings restore N --unverified --yes`.
`set edge.base_domain` does not ask for the confirmation the Settings page asks for.

`restore N --unverified --yes` stores version `N` whatever its integrity check says: signed with a
key declared leaked, or with neither key. Review it with `show N` first. The new version is signed
with `encryption_key`, and its note is `restored from version N without verification`. Every other
check of a writer applies, step 3 included: during an unfinished key change it is refused.

| Command line | Result |
|---|---|
| `restore N --unverified` | Refused, exit `1`: `settings restore --unverified stores version N as the newest settings, signed with encryption_key, whatever its integrity check says. Review it first: sudo mooring settings show N; then run: sudo mooring settings restore N --unverified --yes` |
| `restore N --yes` | Refused, exit `2`: `settings restore: --yes confirms --unverified; a version that verifies is restored without either` |
| `restore N --unverified --yes` of a version that verifies | Stored as `restore N` stores it. |

```console
$ sudo mooring settings set server.start_gate.deploy_wait 5m
saved as dashboard settings version 4
changed: server.start_gate.deploy_wait
applies after a reload: server.start_gate.deploy_wait
  run: sudo systemctl reload mooring
$ sudo mooring settings set auth.username admin
mooring settings: auth.username can only be set in config.yaml
$ echo $?
1
```

### Adopt

`adopt` moves keys from `config.yaml` into the dashboard settings. It never edits `config.yaml`.

1. `sudo mooring settings adopt` prints the keys it would copy, the lines of `config.yaml` to delete
   afterwards (`delete these lines from <path> (sudo mooring config edit):`), and
   `nothing is stored without --yes: sudo mooring settings adopt --yes`.
2. `sudo mooring settings adopt --yes` stores them and prints the same lines.
3. Delete those lines with `sudo mooring config edit`, then run `sudo mooring config check`.

A section whose every key is adopted is listed whole (`lines 7-9    edge (nothing else is under it)`).
When deleting the lines would change a value, it prints a warning. Some keys can't be deleted by
line number:

| Line | When |
|---|---|
| `by hand      <key>: line N also holds keys that stay in config.yaml; delete only this key there` | The key shares its line with keys that are not adopted, as in `edge: {mode: managed, acme_email: ops@example.com}`. |
| `?            <key> (written through an alias or a merge key: delete it by hand)` | The key is written through a YAML alias or a merge key (`<<`). |

These keys stay in `config.yaml` and are listed under `not adopted (they stay in config.yaml):`:

| Key | Why |
|---|---|
| `edge.dns01`, `edge.base_domains` with a `dns01` block that holds an `api_token` | Move the token to `edge.dns01_credentials` and write `dns01: {credential: NAME}` first. |
| `edge.trusted_proxies` other than `[]` or `[cloudflare]` | The dashboard settings hold only these two. |
| A value the dashboard settings refuse, such as one outside the [limits added in v0.37.0](./host-file.md#limits-added-in-v0370) | Fix the value in `config.yaml`, then adopt it. |
| A key written without a value | — |

---

## `mooring validate`

```text
mooring validate [--from mooring.yaml] [--run-dir DIR] [--json]
```

Checks a `mooring.yaml` with the checks a deploy runs. It needs no database and no `config.yaml`,
and changes nothing.

| Flag | Default | Meaning |
|---|---|---|
| `--from PATH` | `mooring.yaml` | The definition file. |
| `--run-dir DIR` | none | The app run directory bind mounts must stay under. |
| `--json` | off | Print the result as one line of JSON on stdout. |

| Exit status | Meaning |
|---|---|
| `0` | The file is valid. |
| `1` | The file is refused. |
| `2` | The file is missing or cannot be read, the `.env` beside it cannot be read, or a flag is wrong. |

| Topic | Behaviour |
|---|---|
| Errors | On stderr: file, line and column, the line with a caret, and a hint ([Reading the errors](./config-editing.md#reading-the-errors)). |
| How many | Every YAML, unknown-key and type problem; of the values the validation refuses, the first. |
| `--json`, valid | `{"ok":true,"file":…,"kind":"App","slug":…}`. For `kind: Host`, `"apps": N` in place of `slug`. |
| `--json`, refused | `{"file":…,"problems":[…]}` with the fields of [`config check --json`](./config-editing.md#a-refused-file). |
| `--json`, unreadable | `{"ok":false,"file":…,"error":…}` on stdout. |
| `.env` | A `.env` file beside the definition is read to resolve `${VAR}` references. It must be a regular file of at most 1 MiB; otherwise `validate` exits with status `2`: `mooring validate: read .env: not a regular file`, or `… larger than 1 MiB, the most Mooring reads of an app's .env`. |
| Cert bindings with `subdomain` | Checked with the hostname `<subdomain>.subdomain.invalid`. The base domain is in `config.yaml`, which `validate` does not read. Also with `--run-dir`. |
| `kind: Host` | Accepted and checked. Mooring does not read such a file when it runs ([The Host kind](./definition-file.md#the-host-kind)). |

```console
$ mooring validate --from mooring.yaml
OK: billing-api (kind=App, compose.source=generated) is valid

$ mooring validate --from mooring.yaml
mooring.yaml:17:9: unknown key "servce" in spec.edge.routes[0]
  16 |       - hostname: app.example.com
  17 |         servce: web
     |         ^
   hint: did you mean service?
```

---

## `mooring init`

```text
mooring init --slug SLUG [--image IMAGE] [--port N] [--out PATH]
```

Writes a starter `mooring.yaml` with one service named `web`. The first line is the schema
comment for editors.

| Flag | Default | Meaning |
|---|---|---|
| `--slug SLUG` | required | The app slug. |
| `--image IMAGE` | `nginx:1.27` | Image of the `web` service. |
| `--port N` | `0` | Container port of the `web` service. `0` writes no port. |
| `--out PATH` | `mooring.yaml` | Where to write. A relative path inside the current directory. |

| Exit status | Meaning |
|---|---|
| `0` | The file was written. |
| `1` | `--slug` is missing, `--out` is absolute or leaves the directory, or the file exists. |

An existing file is not overwritten: `mooring.yaml already exists (refusing to overwrite)`.

```console
$ mooring init --slug billing-api --image nginx:1.27 --port 8080
wrote mooring.yaml — edit spec.compose.services (each service's image:/build:, env, ports), spec.secrets, and spec.edge.routes, then `mooring validate`
$ head -5 mooring.yaml
# yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/mooring.schema.json
apiVersion: mooring/v1
kind: App
metadata:
  slug: billing-api
```

Next: [App guide](./app-guide.md).

---

## `mooring secret import`

```text
sudo mooring secret import --slug SLUG --from FILE [--confirm-rotations] [--config PATH]
```

Imports the entries of a `.env` file into an app's encrypted store. The next deploy writes the
app's environment from the store ([Importing a `.env` file](./env-import.md)).

| Flag | Default | Meaning |
|---|---|---|
| `--slug SLUG` | required | The app. |
| `--from FILE` | required | The `.env` file to read. |
| `--confirm-rotations` | off | Also apply entries that change a stored secret or turn a secret into a plain value. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

| Exit status | Meaning |
|---|---|
| `0` | The entries were stored. |
| `1` | A flag is missing, the file cannot be read or parsed, an entry is refused, neither `encryption_key` nor `encryption_key_previous` opens the database, a [key change](./backup-and-recovery.md#the-master-key-and-key-rotation) is not complete, or `encryption_key` is a key declared leaked. |

While `encryption_key_previous` is set, the import runs only after the service's start log has said
`key change: the move to encryption_key is complete` for these two keys. Before that it stores nothing
and prints `encryption_key_previous is set and the change to encryption_key is not recorded as complete: start the service (sudo systemctl restart mooring) and wait for its log to say the move is complete, then run this again`.
While a key change is unfinished, keys the service would refuse are refused here too, with the
start's `hint`. An `encryption_key` that is a key declared leaked is refused with the start's reason
and `hint`, for example `encryption_key is a key declared leaked on this database; put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then: sudo systemctl restart mooring`
([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)).

Without `--confirm-rotations`, entries that would change a stored secret are listed and left as
they are; the other entries are applied. The entries are applied to the values stored at that
moment: a change saved meanwhile on the Environment page or by a deploy is kept. The import adds
a version to the app's [History](./config-files-and-secrets.md#history-and-rollback), which keeps
the last 20 versions (3 for a PR preview). It is recorded in the audit log, with counts only.

```console
$ sudo mooring secret import --slug billing-api --from ./.env.production
imported into "billing-api": 2 added, 0 changed, 3 unchanged (2 applied)
the live .env re-renders from the encrypted store on the next deploy; the imported file is not the live file
```

## `mooring deploy-logs`

```text
sudo mooring deploy-logs APP [ID] [--config PATH]
```

Lists the [deploy logs](./gitops.md#deploy-logs) of an app, newest first, or prints one. It reads
them from `<data_dir>/deploy-logs/<app>/`, without the database: the service does not need to run.
Reading a log with this command is not recorded in the audit log.

| Argument or flag | Default | Meaning |
|---|---|---|
| `APP` | required | The app's slug. A PR preview's logs are under its own slug, `<app>-pr<n>`. |
| `ID` | none | A log's ID from the list. The command writes that log to stdout. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. The command uses its `data_dir`. |

Flags may come before or after the arguments.

To a terminal, a log is written with each control character except a line break and a tab as `?`.
In a terminal escape sequence only the control character is replaced: `ESC[31m` is written as
`?[31m`. Piped or redirected to a file, it is written with the file's bytes as they are.

| Column | Meaning |
|---|---|
| `ID` | The log's ID. IDs count up from 1 for each app. |
| `STARTED` | When the deploy started, in UTC. |
| `TRIGGER` | What started the deploy: `manual` (**Deploy**), `rollback`, `webhook`, `api` or `preview`. |
| `BY` | Who started it: the dashboard user, `webhook` for an auto-deploy and a PR preview, `api:<token id>` for an API deploy. |
| `COMMIT` | The first 12 characters of the commit. |
| `RESULT` | `deployed`, `deployed with problems`, `failed`, or `unfinished` while the deploy runs, when Mooring stopped during it, and when the end of the deploy could not be recorded (the disk was full). |
| `DURATION` | How long the deploy took, to the second. `-` for an unfinished deploy. |
| `SIZE` | The size of the log file. |

A log whose `<id>.json` is missing or can't be read is listed with its ID and size, `-` in the
other columns, as `unfinished`. An app without logs prints `no deploy logs for <app>`.

| Exit status | Meaning |
|---|---|
| `0` | The list or the log was printed, or the app has no logs. |
| `1` | `config.yaml` can't be read or is refused, the app has no log with that ID (`mooring deploy-logs: deploy log <id> of <app> not found`), or a log can't be read. When this user may not read a file, the message ends in `(run it with sudo)`. |
| `2` | No app, a name that is not an app slug, an ID that is not a whole number from 1 up, more than two arguments, or an unknown flag. |

```console
$ sudo mooring deploy-logs shop
ID  STARTED                  TRIGGER   BY        COMMIT        RESULT                  DURATION  SIZE
5   2026-12-22 17:40:02 UTC  manual    operator  9b8a7c6d5e4f  unfinished              -         12.6 KiB
4   2026-12-22 16:12:45 UTC  webhook   webhook   9b8a7c6d5e4f  deployed                2m11s     38.4 KiB
3   2026-12-22 15:03:10 UTC  manual    operator  1a2b3c4d5e6f  failed                  3m5s      1.2 MiB
2   2026-12-21 11:20:31 UTC  rollback  operator  0c9d8e7f6a5b  deployed with problems  46s       12.1 KiB
1   2026-12-20 09:14:58 UTC  manual    operator  7e6d5c4b3a29  deployed                1m42s     41.0 KiB
$ sudo mooring deploy-logs shop 3
deploy shop @ 1a2b3c4d5e6f (manual, by operator), started 2026-12-22T15:03:10Z
…
result: failed: docker compose build failed: exit status 1, finished 2026-12-22T15:06:15Z after 3m5s
```

---

## `mooring restore`

```text
sudo mooring restore --from ARCHIVE --force [--config PATH]
sudo mooring restore --from-s3 latest|list|NAME --force [--config PATH]
```

Replaces Mooring's database with the one in an encrypted backup (`.mbk`). Stop the service first.
The backup must have been made with `encryption_key` or `encryption_key_previous`.

| Flag | Default | Meaning |
|---|---|---|
| `--from ARCHIVE` | none | A backup file on this server. |
| `--from-s3 WHICH` | none | A daily backup in the `backups.s3` bucket: `latest`, `list`, or a name from the list (its start is enough when it matches one backup). |
| `--force` | off | Confirm the replacement. Without it the backup is checked and nothing is replaced. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

Give `--from` or `--from-s3`, not both.

| Exit status | Meaning |
|---|---|
| `0` | The database was restored, or `--from-s3 list` printed the list. |
| `1` | Wrong flags, no `--force`, `encryption_key` is a key declared leaked, a backup that does not decrypt or is no Mooring database, not enough free space, or an S3 request failed. |

| Step | Detail |
|---|---|
| Key check | Before anything else: `encryption_key` must not be a key declared leaked on the database about to be replaced ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). Its list of keys declared leaked and its key-change record are read one apart from the other; either one that can be read refuses: `encryption_key is a key declared leaked (nothing was restored); put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then run this command again`. When the database's last change is complete and went to the key in `encryption_key_previous`, the part after `; ` is `encryption_key_previous is the key the live database uses now: set encryption_key to it and remove encryption_key_previous (to restore a backup made with the leaked key, put the leaked key in encryption_key_previous instead), then run this command again`. When `encryption_key` is the leaked old key of the database's unfinished key change and `encryption_key_previous` its new key, it is `encryption_key is the leaked old key of the live database's unfinished key change: set encryption_key to the change's new key and encryption_key_previous to the leaked key, then run this command again`. When the database's last change is complete and went from the key in `encryption_key`, and `encryption_key_previous` is not set or is not that change's new key, it is `encryption_key is the leaked key the live database's last key change moved away from: set encryption_key to the key the live database uses now (the new key of that change); to restore a backup made with the leaked key, also put the leaked key in encryption_key_previous, otherwise remove encryption_key_previous; then run this command again`. |
| Download (`--from-s3`) | Into `data_dir`, which needs about twice the backup's size free. The download is removed afterwards. |
| Decrypt | With `encryption_key`, or `encryption_key_previous` when `encryption_key` does not open the backup. Then it prints `the backup was made with encryption_key_previous; decrypted with it`. A wrong key or a damaged file fails here; nothing is replaced. |
| Leak check | Only for a backup that opened with `encryption_key_previous`, when that key is declared leaked by `encryption_key_previous_leaked: true` or by what can be read of the database about to be replaced (its list of keys declared leaked, or its key-change record). It prints a warning and goes on. See below. |
| Check | The file must be a Mooring database this version can open. A database of a newer version is refused. |
| Keys declared leaked | The restored database gets every key declared leaked that can be read on the database about to be replaced: its list and the leaked old key of its key-change record, added to the backup's own list. A backup whose own list declares `encryption_key` leaked is refused: `in the backup: encryption_key is a key declared leaked (nothing was replaced); put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then run this command again`. |
| Replace | The current database is kept as `mooring.db.pre-restore-<unix time>`. |

A failed S3 request is printed as one sentence and what to do, not as the provider's answer:

```console
$ sudo mooring restore --from-s3 list
mooring restore: listing s3://example-backups/mooring/mooring-state/: can't resolve s3.example.invalid. What to do: check endpoint in config.yaml, and this server's DNS.
```

| Sentence | What to do |
|---|---|
| `bucket <name> doesn't exist in <region>` | `create the bucket, or fix the name in config.yaml` |
| `the access key can't use bucket <name>, or the bucket doesn't exist` | `check the key's policy and the bucket name in config.yaml` |
| `the provider doesn't know this access_key_id` | `check access_key_id and endpoint in config.yaml` |
| `secret_access_key doesn't match the access key` | `check secret_access_key in config.yaml; if it is right, switch path_style (true or false)` |
| `bucket <name> is in region <region>, but config.yaml says <region>` | `set region to <region> in config.yaml, and endpoint to the one for <region>` |
| `this server's clock is off` | `fix time sync on this server (NTP)` |
| `can't resolve <endpoint>` | `check endpoint in config.yaml, and this server's DNS` |
| `can't connect to <endpoint>` | `check endpoint (and its port) in config.yaml, and that this server can reach it` |
| `can't verify <endpoint>'s certificate` | `check endpoint in config.yaml; insecure: true is only for a private store on a trusted network` |
| `the storage provider is failing or throttling requests` | `usually temporary; the request is retried` |

The same sentences are used by `security-logs fetch`, `doctor`, the S3 check at start and the
alerts.

```console
$ sudo systemctl stop mooring
$ sudo mooring restore --from /var/lib/mooring/backups/2026-06-15.mbk --force
previous database kept at /var/lib/mooring/mooring.db.pre-restore-1718409600
restored /var/lib/mooring/mooring.db from /var/lib/mooring/backups/2026-06-15.mbk
start Mooring again: systemctl start mooring
```

| Line | When |
|---|---|
| `warning: encryption_key_previous is declared leaked, and this backup was made with it: whoever had the key could have made or changed the backup, so what it holds may be forged` | After `the backup was made with encryption_key_previous; decrypted with it`, when `encryption_key_previous` is declared leaked. |
| `note: could not check whether encryption_key_previous is declared leaked (the live database's <part> can't be read: <error>); if it is, what the backup holds may be forged` | In its place, when `encryption_key_previous` is not declared leaked by the flag or by what can be read, and a part of the live database can't be read. `<part>` is `key-change record`, `list of keys declared leaked`, or `key-change record and its list of keys declared leaked`. |
| `warning: the restored database may not get every key declared leaked on the live database: its <part> can't be read` | A part of the live database can't be read, a corrupt list included. The restore goes on with what can be read. When `encryption_key_previous` is set and is not declared leaked by the flag or by what was read, the line ends `; if encryption_key_previous is a key that has leaked, set encryption_key_previous_leaked: true in config.yaml before you start the service`. |
| `the restored database keeps the keys declared leaked on the live database (<N> not in the backup's list)` | After the replace, when the restored database got keys its own list did not have. |

Procedure: [Restoring Mooring onto a fresh server](./backup-and-recovery.md#restore-mooring-on-a-new-server),
[Daily copies in S3](./backup-and-recovery.md#daily-copies-in-s3),
[Backups and archives made with an old key](./backup-and-recovery.md#backups-and-archives-made-with-an-old-key).

---

## `mooring restore-volume`

```text
sudo mooring restore-volume --backup ID --force [--volume NAME] [--config PATH]
```

Replaces the contents of one Docker volume with a volume backup. Stop the app's containers first.
The backup must have been made with `encryption_key` or `encryption_key_previous`; with the
previous key it prints `the backup was made with encryption_key_previous; decrypted with it`.
When that key is declared leaked, by `encryption_key_previous_leaked: true` or by what can be read
of the database (its list of keys declared leaked, or its key-change record), it then prints the
warning `restore` prints ([`mooring restore`](#mooring-restore)), or the note naming the part that
can't be read, and goes on. These lines come with `--force`, before the volume is written.

When `encryption_key` is a key declared leaked
([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)), it changes nothing:
`encryption_key is a key declared leaked (the volume was NOT touched); put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then run this command again`.
The part after `; ` is the one `restore` gives for the same keys ([`mooring restore`](#mooring-restore)).

| Flag | Default | Meaning |
|---|---|---|
| `--backup ID` | required | The backup's ID, from the dashboard's Backups page. |
| `--volume NAME` | The volume recorded in the backup. | Restore into another Docker volume. |
| `--force` | off | Confirm. Without it the command names the volume and the app and changes nothing. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

| Exit status | Meaning |
|---|---|
| `0` | The volume was restored. |
| `1` | `--backup` is missing, the ID is unknown or is not a volume backup, no `--force`, `encryption_key` is a key declared leaked, or the restore failed. |

The backup is decrypted and checked before anything is written; a wrong key or a damaged file
changes nothing. The files are written by a container of `backups.helper_image` that mounts only
that volume. The command takes `backups.helper_image` from `config.yaml` with the stored
[dashboard settings](./settings.md). When those can't be read, fail their integrity check or are
refused with `config.yaml`, it uses `config.yaml` alone (or the default) and prints
`note: <why>; using backups.helper_image from config.yaml alone: <image>`. When the newest version
is signed with a key declared leaked, `<why>` is
`the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked (review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes)`.
While the key change is unfinished, the part in brackets is
`(sudo mooring settings restore is refused until the key change is complete, after that review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes)`.

```console
$ sudo mooring restore-volume --backup 4f1c9a0e7b2d --force
restoring volume "billing-api_pgdata" (app "billing-api") from backup 4f1c9a0e7b2d …
restored volume "billing-api_pgdata". Start the app again from the dashboard.
```

Procedure: [Restoring an app's data volume](./backup-and-recovery.md#restore-a-data-volume).

---

## `mooring security-logs fetch`

```text
sudo mooring security-logs fetch --from TIME --to TIME -o DIR [--config PATH]
```

Downloads the objects of a time range from the security-log archive
(`security_logs.archive.s3`), still encrypted.

| Flag | Default | Meaning |
|---|---|---|
| `--from TIME` | required | Start: RFC 3339 (`2026-11-22T14:00:00Z`) or a UTC date (`2026-11-22`). |
| `--to TIME` | required | End, in the same forms. A date includes that whole day. |
| `-o DIR` | required | Directory to write into. Created with mode `0700` when missing. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

Every segment whose hour overlaps the range is fetched, for every server under the prefix. Each
object is written as a `0600` file under its key without the prefix
(`<dir>/v1/YYYY/MM/DD/HH/<box>-<seq>.…`). When one of the files exists already, nothing is
downloaded. A failed S3 request is printed as a sentence and what to do
([the list under `restore`](#mooring-restore)).

| Exit status | Meaning |
|---|---|
| `0` | The objects were downloaded. |
| `1` | `security_logs.archive.s3` is not set, a file exists already, or an S3 request failed. |

```console
$ sudo mooring security-logs fetch --from 2026-11-20 --to 2026-11-22 -o ./audit
fetched 144 object(s) (72 segment(s), 10485760 bytes) to ./audit
```

The objects in the bucket and their seals: [Objects in the bucket](./security-logs.md#objects-in-the-bucket),
[Archive seals](./security-logs.md#archive-seals).

## `mooring security-logs verify`

```text
sudo mooring security-logs verify DIR [--config PATH]
```

Checks a directory of downloaded objects, for example one written by `fetch`.

| Check | Detail |
|---|---|
| Pairs | Every `.ndjson.gz.enc` object has its `.seal.json`, and every seal its object. |
| Seal | Each seal's `mac` verifies with `encryption_key` or `encryption_key_previous`. |
| Object | Each object decrypts, and its size and hashes are the seal's. |
| Names | Each file name and its directories match the seal's `box`, `seq` and `hour`. |
| Chain | Per server, the seals form one chain: no missing segment, fork, restart or duplicate. |

| Exit status | Meaning |
|---|---|
| `0` | No problem was found. |
| `1` | At least one `problem:` line, or the directory holds no seals. |

The directory is read recursively; symlinks are not followed. Segments missing after the newest
one in the directory cannot be detected. When the range starts after a server's first segment,
verify prints a `note:` line, not a problem.

```console
$ sudo mooring security-logs verify ./audit
note: box web-1: the chain starts at v1/2026/11/20/00/web-1-0001; the segments before it are not in this directory
checked 72 segment(s) from 1 host(s) (web-1), 2026-11-20T00:00Z to 2026-11-22T23:00Z: 72 verified
OK
```

## `mooring security-logs decrypt`

```text
sudo mooring security-logs decrypt FILE [-o OUT] [--config PATH]
```

Decrypts one archive object (`.ndjson.gz.enc`) to gzip NDJSON, one event per line.

| Flag | Default | Meaning |
|---|---|---|
| `-o OUT` | The input path without `.enc`. | The output file (`0600`). `-` writes to stdout. An existing file is not overwritten. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

It tries `encryption_key`, then `encryption_key_previous`. With a wrong key or a damaged object
the command fails (exit `1`) and writes nothing.

```console
$ sudo mooring security-logs decrypt ./audit/v1/2026/11/21/09/web-1-0001.ndjson.gz.enc
wrote ./audit/v1/2026/11/21/09/web-1-0001.ndjson.gz (48213 bytes, gzip NDJSON)
```

`mooring security-logs help` prints the usage of the three commands. Flags may come before or
after the file or directory.

---

## `mooring token mint`

```text
sudo mooring token mint --scopes LIST --cidrs LIST --ttl DURATION [--label TEXT] [--config PATH]
```

Creates a token for [the HTTP API](./api.md). The token is printed once; Mooring stores its hash.
Tokens are created only with this command.

| Flag | Default | Meaning |
|---|---|---|
| `--scopes LIST` | required | Comma-separated: `status:read`, `metrics:read`, `events:read`, `audit:read`, `deploy:write:<slug>`. |
| `--cidrs LIST` | required | Comma-separated CIDRs the token may be used from. An entry that covers every address is refused. |
| `--ttl DURATION` | required | Lifetime, such as `720h`. |
| `--label TEXT` | none | A note. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

Exit status `0` when the token was created, `1` otherwise. The allowlist admits the token's
CIDRs within 2 minutes, or at once after `sudo systemctl reload mooring`.

```console
$ sudo mooring token mint --scopes status:read,metrics:read --cidrs 203.0.113.0/24 --ttl 720h --label ci-readonly
token minted — copy the value below, it is shown ONCE and cannot be recovered:

  <token>

id:      <token id>
scopes:  status:read metrics:read
cidrs:   203.0.113.0/24
expires: 2026-12-25T00:00:00Z

the allowlist admits the token's CIDRs within 2 minutes; to admit them at once:
  sudo systemctl reload mooring
```

## `mooring token list`

```text
sudo mooring token list [--config PATH]
```

Lists the tokens: ID, state (`active`, `expired` or `revoked`), expiry and scopes. It never prints
a token. Without tokens it prints `no API tokens`.

```console
$ sudo mooring token list
ID          STATE   EXPIRES               SCOPES
<token id>  active  2026-12-25T00:00:00Z  status:read metrics:read
```

## `mooring token revoke`

```text
sudo mooring token revoke --id ID [--config PATH]
```

Revokes a token. Requests with it are refused at once.

| Flag | Default | Meaning |
|---|---|---|
| `--id ID` | required | The token's ID, from `token list`. |
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

Exit status `0` when the token was revoked, `1` for an unknown ID or another failure. `mint` and
`revoke` are recorded in the audit log.

```console
$ sudo mooring token revoke --id <token id>
token <token id> revoked: it is refused at once; its CIDRs leave the allowlist within 2 minutes, or at once with: sudo systemctl reload mooring
```

---

## `mooring gen-key`

```text
mooring gen-key
```

Prints a new master key as an `encryption_key:` line. It has no flags and writes no file.
`mooring config init` generates the key itself.

```console
$ mooring gen-key
encryption_key: "<base64 key>"
Paste this into /etc/mooring/config.yaml (root:mooring, mode 0640). Back it up offsite, separately from the DB.
```

Keep a copy of the key off the server. Without it the stored secrets and the backups cannot be
read. `encryption_key` is read at start: a changed key needs a restart.

## `mooring hash-password`

```text
mooring hash-password [--memory-mib N]
```

Asks for a password twice on the terminal and prints its argon2id hash as a `password_hash:` line
for `auth.password_hash` or a `users` entry. The password must be at least 12 characters.

| Flag | Default | Meaning |
|---|---|---|
| `--memory-mib N` | `19` | Memory cost of the hash in MiB, from 1 to 4194303 (`--memory-mib must be from 1 to 4194303` otherwise). Every account's hash must use the same value as the owner's. Before v0.38.0 the default was `8`. |

```console
$ mooring hash-password
New password:
Confirm password:
password_hash: "$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>"
```

A changed hash is applied by `sudo systemctl reload mooring`.

A `users` entry hashed with another cost than `auth.password_hash` is refused:
``users[N].password_hash: argon2 cost must match the auth owner's (m=8 MiB): hash it with `sudo mooring hash-password --memory-mib 8`, or hash every account again with the same settings``.
`m=` in the owner's hash is in KiB: `m=8192` is 8 MiB, `m=19456` is 19 MiB.

## `mooring gen-totp`

```text
mooring gen-totp [--account NAME] [--issuer NAME]
```

Prints a new TOTP secret as a `totp_secret:` line, then a QR code and the `otpauth://` URL for an
authenticator app.

| Flag | Default | Meaning |
|---|---|---|
| `--account NAME` | `operator` | Account name shown in the app. |
| `--issuer NAME` | `Mooring` | Issuer name shown in the app. |

```console
$ mooring gen-totp
totp_secret: "<base32 secret>"
Scan this with your authenticator app:
  <QR code>

Or add it manually:
otpauth://totp/Mooring:operator?secret=<base32 secret>&issuer=Mooring&algorithm=SHA1&digits=6&period=30
```

A changed secret is applied by `sudo systemctl reload mooring`.

## `mooring verify-key`

```text
sudo mooring verify-key [--config PATH]
```

Checks the keys in `config.yaml` against the database in `data_dir`: which key opens its key check,
and the [key-change record](./backup-and-recovery.md#the-master-key-and-key-rotation). It writes
nothing. Run it after restoring a database or a `config.yaml`, and during a
[key change](./backup-and-recovery.md#change-the-key).

| Flag | Default | Meaning |
|---|---|---|
| `--config PATH` | `/etc/mooring/config.yaml` | The config file. |

| Output | Meaning |
|---|---|
| `verify-key: OK — key matches the DB` | `encryption_key` opens the key check, and `encryption_key_previous` is not set. |
| `verify-key: OK — the key change is complete; encryption_key_previous is no longer needed.` | The change from `encryption_key_previous` to `encryption_key` is recorded as `done`. Remove `encryption_key_previous` from `config.yaml`, and keep a copy offline while backups or security-log archives made before the change are kept. |
| `verify-key: the key change is not recorded as finished: start the service once with encryption_key_previous set; the start log says when it is complete.` | `encryption_key_previous` is set, and no change between these two keys is recorded as `done`. |
| `verify-key: the key change has not finished: start the service with encryption_key set to the new key and encryption_key_previous to the old key (the configured keys are the change's two keys).` | A change is recorded as `moving`, `encryption_key` is its new key and `encryption_key_previous` its old key. |
| `verify-key: the key change has not finished, and encryption_key is its old key: the next start goes back to the old key and moves the data back to it; the start log says when the move is complete (the configured keys are the change's two keys).` | A change is recorded as `moving`, `encryption_key` is its old key and `encryption_key_previous` its new key: the next start goes back from the change ([Go back to the old key](./backup-and-recovery.md#go-back-to-the-old-key)). |
| `verify-key: this database has no key check yet; the service stores one at its next start` | The database has no key check. |
| `mooring verify-key: a change of encryption_key has not finished: …; the configured keys are not the change's two keys: …` | A change is recorded as `moving`; `encryption_key_previous` is not set, or the pair is not the change's. The end says which configured key is the change's old or new key. The service does not start with these keys. |
| `mooring verify-key: KEY MISMATCH: …` | Neither key opens the key check. Without `encryption_key_previous` the error adds: `If you changed encryption_key, set encryption_key_previous to the old key and start the service: it moves the data to the new key`. |

During a [key change after a leak](./backup-and-recovery.md#after-a-leak-of-the-master-key)
(`encryption_key_previous_leaked: true`, or a change recorded as `moving-leaked` or `done-leaked`)
the lines are:

| Output | Meaning |
|---|---|
| `verify-key: the key change after a leak has not finished: start the service with encryption_key set to the new key and encryption_key_previous to the old key (the configured keys are the change's two keys).` | The change is recorded as `moving-leaked`, `encryption_key` is its new key and `encryption_key_previous` its old key. |
| `verify-key: the key change has not finished, and encryption_key is its old key: the next start goes back to the old key after a leak of encryption_key_previous and moves the data back to it; the start log says when the move is complete (the configured keys are the change's two keys).` | A change is recorded as `moving`, `encryption_key` is its old key, `encryption_key_previous` its new key, and the database already declares `encryption_key_previous` leaked: the next start goes back from the change as a change after a leak. |
| `verify-key: OK, the key change after a leak is complete; encryption_key_previous is no longer needed by the database.` | The change from `encryption_key_previous` to `encryption_key` is recorded as `done-leaked`. A second line follows: `Before you remove it and encryption_key_previous_leaked from config.yaml: change the values the start log lists at their source and enter them again, review the dashboard settings, and deploy the apps it lists. If Mooring runs its own Caddy build and you did not run sudo mooring setup --yes before the restart, run it now. Keep a copy of the old key offline while backups or security-log archives made with it are kept.` |
| `verify-key: the key change after a leak is not recorded as finished: start the service once with encryption_key_previous set; the start log says when it is complete.` | `encryption_key_previous` is set and declared leaked, and no change after a leak between these two keys is recorded as `done-leaked`. This includes a routine change of the same keys recorded as `done`: the next start runs the pass of a change after a leak. |
| `verify-key: encryption_key_previous_leaked is set, so the next start declares encryption_key_previous leaked: this database then lists it as leaked for good, and nothing it signed is signed again or accepted. If that key has not leaked, remove encryption_key_previous_leaked from config.yaml before you restart.` | After the first line, when `encryption_key_previous_leaked: true` is set and the database does not list `encryption_key_previous` as declared leaked yet ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). |
| `mooring verify-key: encryption_key is a key declared leaked …, so the service would not start: <hint>` | `encryption_key` is a key declared leaked. The reason and the `hint` are those of the start's refusal ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). Exit status `1`. |
| `mooring verify-key: encryption_key_previous_leaked is set, but encryption_key is the old key of the unfinished key change and encryption_key_previous is its new key: which of them leaked is not known, so the service would not start: if encryption_key, the old key of the change, is the key that leaked: swap encryption_key and encryption_key_previous and keep encryption_key_previous_leaked: true, then: sudo systemctl restart mooring. If encryption_key_previous, the new key of the change, is the key that leaked: swap them and remove encryption_key_previous_leaked, then: sudo systemctl restart mooring, and wait for the start log to say the move is complete; then change from that key after a leak: move it to encryption_key_previous, put a new key in encryption_key (sudo mooring gen-key), set encryption_key_previous_leaked: true, then: sudo systemctl restart mooring` | `encryption_key_previous_leaked: true` while the keys go back from an unfinished key change (`encryption_key` its old key, `encryption_key_previous` its new key), and the database does not declare `encryption_key_previous` leaked yet. Refused whatever values the change has moved ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). Checked after the key declared leaked. Exit status `1`. |
| `mooring verify-key: encryption_key_previous_leaked is set, but encryption_key is the old key of the last key change and encryption_key_previous is its new key, the key this database uses now: which of them leaked is not known, so the service would not start: if encryption_key, the old key of the last change, is the key that leaked: swap encryption_key and encryption_key_previous and keep encryption_key_previous_leaked: true, then: sudo systemctl restart mooring. If encryption_key_previous, the key this database uses now, is the key that leaked: put a new key in encryption_key (sudo mooring gen-key), keep encryption_key_previous and encryption_key_previous_leaked: true, then: sudo systemctl restart mooring` | `encryption_key_previous_leaked: true` while the last key change is complete, `encryption_key` is its old key and `encryption_key_previous` its new key (the key the database uses now), and the database does not declare `encryption_key_previous` leaked yet. Refused whatever the key check and the stored values are under ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). Without the flag the same keys are a key change back to the old key. Exit status `1`. |
| `mooring verify-key: encryption_key_previous_leaked is set, but encryption_key already opens this database, so it is not the new key, so the service would not start: if encryption_key is the key that leaked, move it to encryption_key_previous, put a new key in encryption_key (sudo mooring gen-key) and keep encryption_key_previous_leaked: true; if encryption_key_previous is an older key that nothing in this database is stored under any more, remove encryption_key_previous and encryption_key_previous_leaked from config.yaml; then: sudo systemctl restart mooring` | The keys are the wrong way round, or `encryption_key_previous` is a key nothing in the database is stored under any more: `encryption_key` opens the key check, the database does not declare `encryption_key_previous` leaked yet, no change from `encryption_key_previous` to `encryption_key` is recorded, and no stored encrypted value opens only with `encryption_key_previous` ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). Checked after the row above. Exit status `1`. |
| `mooring verify-key: checking whether stored values open with encryption_key_previous: …` | The stored values for the check of the row above can't be read. Exit status `1`. |
| `mooring verify-key: the list of keys declared leaked in the database is corrupt, so the service would not start: restore the database from a state backup (sudo mooring restore --from FILE --force, or --from-s3 latest --force); if encryption_key_previous is a key that has leaked, set encryption_key_previous_leaked: true in config.yaml, then: sudo systemctl restart mooring` | The database's list of keys declared leaked is corrupt ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). Checked before the key check, as the start does: also when neither key opens it. Exit status `1`. |
| `mooring verify-key: the key-change record in the database is corrupt` | The key-change record is not one this version writes. Checked before the key check, as the start does. Exit status `1`. |

Without `encryption_key_previous`, `verify-key` makes the same check of the stored values as the
service at its start ([Values that don't open with encryption_key](./backup-and-recovery.md#change-the-key)):

| Output | Meaning |
|---|---|
| `verify-key: warning: N stored values don't open with encryption_key (<table>=<n>, …). If you changed encryption_key, set encryption_key_previous to the old key and restart. Setting encryption_key_previous can't help for values that neither key opens: enter those again (<what>, …); the start log names the apps and alert channels they belong to.` | Stored values that `encryption_key` does not open. The service starts, and they can't be read. The text is the `key_values_unreadable` alert's ([Change the key](./backup-and-recovery.md#change-the-key)). |
| `verify-key: note: N older environment versions don't open with encryption_key: a rollback to one of them fails. If you changed encryption_key, set encryption_key_previous to the old key and restart.` | Older environment versions that only another key opens. |
| `verify-key: could not check that the stored values open with encryption_key: <error>` | The check could not run. |

When `encryption_key_previous` is declared leaked and the newest dashboard settings version is
signed with it, `verify-key` checks what the service does with it after a restart:

| Output | Meaning |
|---|---|
| `verify-key: the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked: after the restart the service does not use them, and runs on config.yaml and the defaults alone, until they are reviewed and accepted (sudo mooring settings show N, then sudo mooring settings restore N --unverified --yes)` | The service starts with `config.yaml` and the defaults. |
| `mooring verify-key: the service would not start after the restart: the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked, so they are not used, and config.yaml with the defaults alone is refused: …; set … in config.yaml before the restart` | `config.yaml` and the defaults alone are refused. The end names the keys to set, or says `fix config.yaml before the restart (sudo mooring config check says why)`. |

With `edge.mode: managed` and a file at `<data_dir>/bin/caddy`, `verify-key` checks the record of
installed Caddy builds with the keys the service starts with
([The record of installed builds](./edge-certificates.md#the-record-of-installed-builds)). When the
record would be refused after a restart, the last line is one of:

| Output | When |
|---|---|
| `verify-key: after the restart Mooring refuses to run its Caddy build (<data_dir>/bin/caddy): the record of builds Mooring installed (<data_dir>/bin/caddy.sums) was made with a key declared leaked. Install a fresh build recorded under encryption_key before the restart: sudo mooring setup --yes` | The record was made with `encryption_key_previous`, declared leaked. |
| `verify-key: after the restart Mooring refuses to run its Caddy build (<data_dir>/bin/caddy): the record of builds Mooring installed (<data_dir>/bin/caddy.sums) was made with neither encryption_key nor encryption_key_previous (for example with a key declared leaked, once encryption_key_previous is removed). Install a fresh build recorded under encryption_key before the restart: sudo mooring setup --yes` | The record verifies under neither configured key. |

`config edit` and **Restart Mooring** make the same check
([Edit the file](./config-editing.md#edit-the-file), [Restart Mooring](./settings.md#restart-mooring)).

Exit status `0` when the service starts with these keys, `1` when it does not, or the file or
database cannot be opened. The warning and note lines, and the Caddy line, leave the status at `0`.

```console
$ sudo mooring verify-key
verify-key: OK — the key change is complete; encryption_key_previous is no longer needed.
Remove it from config.yaml, and keep a copy offline while backups or security-log archives made with it are kept.
```

---

## `mooring version`

Prints the version: `mooring <version>`.

## `mooring help`

Prints the command list. `mooring -h` and `mooring --help` do the same. `mooring` without a
command prints it on stderr and exits `2`.
