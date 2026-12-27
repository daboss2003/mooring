# Dashboard settings

The **Settings** page of the dashboard and the `mooring settings` command set the `config.yaml`
keys listed under [Keys](#keys) without editing `config.yaml`. A key set in `config.yaml` always
wins over the dashboard value.

See also: [`config.yaml` reference](./host-file.md) · [Command-line reference](./cli.md#mooring-settings) · [Checking and editing `config.yaml`](./config-editing.md) · [Security and threat model](./security.md#dashboard-settings)

---

## Where a value comes from

Each key in the [table below](#keys) takes its value from the first of these that sets it:

1. `config.yaml`.
2. The dashboard settings: the Settings page or `sudo mooring settings`.
3. The default.

| Rule | Detail |
|---|---|
| A key set in `config.yaml` | Read-only on the page: `Set in config.yaml, line N. Change it there.` `mooring settings set` refuses it with `<key> is set in config.yaml (line N); change it there`. |
| A dashboard value of a key `config.yaml` also sets | Kept and not used. The page shows `overrides the dashboard value` and a **Remove the dashboard value** box. Deleting the key from `config.yaml` puts the dashboard value in force. The value is still checked against the key's own rules and against keys only `config.yaml` sets (for example `edge.client_ip_header` needs `edge.trusted_proxies`); a value that breaks one is refused with `(<key> is set in the dashboard settings; config.yaml overrides it)`. Saves other than removals, `config check`, `config edit` and reloads refuse it; a start runs, logs `settings: a dashboard value config.yaml overrides breaks a rule; it is not in force, so Mooring starts, but reloads and dashboard saves other than removals are refused until it is removed` (`ERROR`) and `doctor` fails. Remove it with **Remove the dashboard value** or `sudo mooring settings unset <key>`. A change that only removes dashboard values is stored when Mooring would start with the result and the only problems left are those of dashboard values `config.yaml` overrides, so several such values can be removed one after another. Removing a [security key](#security-keys) on the page still needs your password and 2FA code. |
| A key `config.yaml` sets with an empty value (`journal:`) | Counts as set in `config.yaml`. One exception: `security_logs.response.mode` written empty (`mode:`, `mode: ""`, `mode: ''`, `mode: ~` or `mode: null`) counts as not set, so the dashboard value applies, and without one the default `block`. The Settings page, `mooring settings set`, `config check`, `doctor` and `setup` read it the same way. |
| A key `config.yaml` writes through a YAML alias (`*name`), a merge (`<<`), or with a tag (`!!binary`, `!!str`) | Counts as set in `config.yaml`. |
| Keys not in the table | `config.yaml` only ([What stays in `config.yaml`](#what-stays-in-configyaml)). |
| A `config.yaml` larger than 1 MiB | Every key counts as set in it: the dashboard settings are not applied, and the page shows every key as set in `config.yaml`. |

The page reads `config.yaml` as it is at each page load. A key added to `config.yaml` shows as
set there at once and takes effect at the next reload or restart.

The dashboard settings are stored in `mooring.db` as versions. Each save stores every dashboard
value together as a new version, and the newest version is in force. The newest 200 versions are
kept. Each version is signed with a key derived from `encryption_key`
([Integrity check](#integrity-check)).

`edge.acme_email` and `edge.acme_ca` are required with `edge.mode: managed`, in `config.yaml` or in
the dashboard settings. Without either, the start is refused with
`edge.acme_ca: required in managed mode (pin a single ACME issuer) (set it in config.yaml or in the dashboard settings)`.

| Server | Set them |
|---|---|
| No database yet (before the first start) | In `config.yaml`. `mooring settings set` refuses: `there is no database yet (<path>), and the first start needs edge.acme_email and edge.acme_ca: set them in config.yaml (sudo mooring config edit)`. |
| With a database | In `config.yaml`, or both in one command: `sudo mooring settings set edge.acme_email VALUE edge.acme_ca VALUE`, or `sudo mooring settings import FILE`. |

## The Settings page

Open **Settings** in the sidebar. The page is at `/settings` and needs the `owner` role.

The page has one section per group of keys: **General**, **Edge & TLS**, **Alerts**, **Server
upkeep**, **Start gate**, **Backups**, **Audit retention** and **Security logs**. Each section is
its own form with its own **Save** button.

| Column | Shows |
|---|---|
| Setting | The label, the key path and a `security` badge for a [security key](#security-keys). |
| In force | The value in force with the defaults applied, and when a change applies. A change that waits for a restart shows `restart` and `running <value> until then`. A change that applies at once but is not in force yet shows `not applied` and `running <value> until a reload (sudo systemctl reload mooring)`: one made with `sudo mooring settings` or in `config.yaml` before a reload, or a longer `session.idle_timeout` that could not be applied (the log has `session idle timeout not raised`). A save on this page that changes a key that applies now, or `edge.catch_all` or `edge.base_domains`, applies every such change too. `not applied` is not shown while the stored settings fail their integrity check, can't be read, or are refused. |
| Set in | `config.yaml, line N`, `dashboard` or `default`. |
| Change | The field, or why the key can't be changed here. |

| Field | Entered as |
|---|---|
| On or off | **Default**, **On** or **Off**. |
| Number | A whole number. |
| Duration | `30s`, `5m`, `12h`, `30d`. |
| Text | Text. |
| List | One entry per line. |
| Named base domains | YAML: a list of `name`, `domain`, optionally `dns01: {credential: NAME}` and `catch_all: true`. |
| DNS-01 credential | A name from `edge.dns01_credentials` in `config.yaml` ([DNS-01 credentials](#dns-01-credentials)). |
| Behind Cloudflare | A box ([Behind Cloudflare](#behind-cloudflare)). |

- Clear a field, or choose **Default**, to remove the dashboard value. The key goes back to the
  default.
- A save that changes nothing prints `Nothing changed, so nothing was saved.`
- A save prints `Saved as version N.`, then `In force now: <keys>.` and
  `Applies at the next restart: <keys>.` A restore prints
  `Saved as version N (restored from version M).` A change of `edge.catch_all` or
  `edge.base_domains` is listed under `In force now` only when it turns a catch-all off
  ([When a change applies](#when-a-change-applies)).
- A save made after someone else saved prints
  `The settings changed since you opened the page, so nothing was saved. Reload the page and make your change again.`
- A refused save keeps the stored values in the fields. It marks the fields with their problem.

When `config.yaml` together with the stored settings is refused (`config.yaml` changed after the
last save), the page shows `The current settings don't make a valid configuration. The service
keeps running with what it started with.` and the problems.

### The heartbeat URL

`alerting.dead_mans_url` is never shown in full on the page or in its export.

- **In force** shows it as `scheme://host/…`, or `set (hidden)` when it is not a URL.
- The field is empty, with the placeholder `stored value kept` and the hint
  `Shown as scheme and host only. Leave it empty to keep the stored URL.` A save with the field
  empty keeps the stored URL. Type a URL to replace it. Any URL typed in the field is a change of a
  security key, the stored URL too: the save asks for the password and 2FA code and stores a new
  version.
- **Remove the dashboard value** removes it.
- **Export as YAML** leaves it out and adds
  `# alerting.dead_mans_url is set (left out here): sudo mooring settings get alerting.dead_mans_url shows it.`
- `sudo mooring settings get alerting.dead_mans_url` and `sudo mooring settings export` show it in
  full.

## Saving

A save on the page is refused, and nothing is saved, unless, in this order:

1. Every field holds a value of its type. Otherwise: `Nothing was saved. Fix the fields marked below.`
2. No changed key is set in `config.yaml`. Otherwise:
   `<key> is set in config.yaml, so it can't be changed here. Nothing was saved.` Removing the
   dashboard value of such a key with **Remove the dashboard value** is allowed.
3. **Behind Cloudflare** is not changed while `config.yaml` sets `edge.client_ip_header` and not
   `edge.trusted_proxies`. Otherwise:
   `config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here. Nothing was saved.`
4. [`settings_lock`](#settings_lock) allows the change.
5. `config.yaml` as it is now, together with the new settings, is a valid configuration: the checks
   `mooring serve` runs at start, and the [limits](#limits) of each dashboard value. A refusal
   prints `Nothing was saved: with this change the configuration is not valid.` and the problems at
   the fields. A problem caused by a dashboard value names that key:
   `(<key> is set in the dashboard settings)`, for example
   `edge.trusted_proxies applies only to edge.mode: managed (Mooring renders no edge in any other mode) (edge.trusted_proxies is set in the dashboard settings)`.
6. A change of `edge.base_domain` that moves the dashboard has the new address typed in the confirm
   field ([Moving the dashboard's base domain](#moving-the-dashboards-base-domain)).
7. A change of a security key comes with the owner's password and 2FA code.
8. A change of `edge.base_domain` that moves the dashboard passes the DNS check.

A restore from the History tab runs checks 3 to 8.

### Limits

Some keys have limits that `config.yaml` did not check before v0.37.0
([Limits added in v0.37.0](./host-file.md#limits-added-in-v0370)). A value from the dashboard
settings that breaks one is refused, on the page and by `mooring settings`:
`<rule> (<key> is set in the dashboard settings)`, for example
`monitor.poll_interval: must be at most 10m (monitor.poll_interval is set in the dashboard settings)`.
The same value in `config.yaml` is not refused: the service starts, uses the nearest limit (or,
for an email or URL, the value as it is), and logs a warning.

A quiet hour outside `-1`–`23` is refused the same way:
`alerting.quiet_start_hour: must be an hour from 0 to 23 (0 is midnight), or -1 to turn quiet hours off (alerting.quiet_start_hour is set in the dashboard settings)`.
In `config.yaml` it turns quiet hours off with a warning.

### Security keys

Every key has a tier, `owner` or `security` ([Keys](#keys)).

| | `owner` key | `security` key |
|---|---|---|
| Who may change it | The `owner` role. | The `owner` role, with two-factor sign-in set up. |
| A save asks for | Nothing more. | The password and a 2FA code, at every save. |
| Without two-factor sign-in | Saved. | Refused: `Set up two-factor sign-in to change security settings. Nothing was saved.` |
| Audit log | `settings_save` (or `settings_restore`), level `info`. | `settings_save` (or `settings_restore`), level `security`. |
| Alert | None. | `settings_changed` (`warning`), naming the keys, the user and the version. |

- A save of a security key with an empty password field prints
  `Changing a security setting needs your password and 2FA code. Nothing was saved.`
- A wrong password or code prints `The password or 2FA code is incorrect. Nothing was saved.` and
  counts toward the sign-in lockout. When the lockout holds, or the attempt is counted past its
  limit: `Too many attempts. Try again later. Nothing was saved.`
- When Mooring's database refuses the read of the sign-in lockout or the write of the attempt, the
  save answers `503` with `Mooring could not check the sign-in lockout. Try again in a moment. Nothing was saved.`
  and checks neither the password nor the code. The same answer comes when the password and code
  are right and the use of the code can't be recorded; that attempt is not counted.
- When two password checks are already running and the save waits 2 seconds for one of them to
  end, it answers `503` with `The server is busy. Try again in a moment. Nothing was saved.` It
  checks neither the password nor the code, and the attempt is not counted toward the lockout.
- A form sent again with the 2FA code the same session just used, after a refusal that came after
  the password check, prints `This 2FA code was already used. Enter the next code. Nothing was saved.` It does not count
  toward the lockout, and is in the audit log as `deny` with `2FA code already used by this session`.
- Each refused password check is in the audit log at level `security`.
- A section with both tiers shows the password fields. A save that changes only `owner` keys does
  not need them.
- The audit event's target is `settings`. Its detail is the version and the changed key paths,
  never a value.
- Set up two-factor sign-in with `mooring gen-totp` and `auth.totp_secret`
  ([Sign-in](./security.md#sign-in)).

## When a change applies

| Applies | Keys | After a save on the page | After `mooring settings` |
|---|---|---|---|
| now | `session.idle_timeout`, `edge.apply_probe_window`, `server.build_cache_keep_enabled`, `server.build_cache_keep`, `server.build_concurrency`, `server.start_gate.enabled`, `server.start_gate.deploy_wait`, `server.start_gate.service_settle`, `server.start_gate.rollout_budget`, `server.start_gate.max_settle`, `retention.*` | In force at once. | In force after `sudo systemctl reload mooring`. |
| catch-all off: now | `edge.catch_all`, `edge.base_domains` | A catch-all turned off is in force at once. Every other change applies at the next restart. | The same, with `sudo systemctl reload mooring` for a catch-all turned off. |
| restart | Every other key. | At the next restart. | At the next restart. |

- A changed `session.idle_timeout` applies to every session from its next request. Raising it does
  not bring back a session that had already timed out.
- A catch-all turned off (`edge.catch_all` or an entry's `catch_all` set to `false` or removed)
  stops being served at the next refresh of the edge, within about 15 seconds, without a deploy.
  Its hostnames answer `404` ([Catch-all routes](./edge-certificates.md#catch-all-routes)).
- A catch-all stays served until the next restart when its base domain's `domain` changes, or when
  its entry is removed from `edge.base_domains`.
- While a change waits for a restart, the page shows a **Waiting for a restart** panel with the
  changed settings and the **Restart Mooring** button.
- A restart applies every change.

## Restart Mooring

The **Restart Mooring** panel is at the bottom of the Settings page, or at the top as **Waiting
for a restart** when a change waits for one.

1. Enter your password and a 2FA code.
2. Click **Restart Mooring** and confirm.
3. The page **Restarting Mooring** opens the settings again after about 10 seconds. The dashboard
   is unavailable for a few seconds; apps keep running.

When the check before the restart found notes (see below), the page lists them under
`The check before the restart found:`, each with its first letter in upper case, and does not open
the settings by itself. **Open the settings** opens them. The restart goes ahead.

A request sent again after the restart was accepted (a second click) shows the **Restarting
Mooring** page, with the same notes. It does not check the password or code and does not count
toward the sign-in lockout.

| Check | Refusal |
|---|---|
| Two-factor sign-in is set up. | The panel shows `Set up two-factor sign-in to restart Mooring from the dashboard, or run sudo systemctl restart mooring on the server.` A request without it: `Set up two-factor sign-in to restart Mooring from the dashboard. Mooring was not restarted.` |
| No work runs that a restart would cut short: a deploy, an app delete, a [setup run](./security.md#setup-scripts) (its script and its save of what the script produced), a git fetch, a rollback, a start, restart or rollout of an app, a certificate change, a settings save or restore, or another operation started from the dashboard. Checked before and after the password check. | `Mooring was not restarted: a deploy of my-app is running. Try again when it ends.` For a setup run: `Mooring was not restarted: a setup run of my-app is running. Try again when it ends.` |
| The password and code are right. | `The password or 2FA code is incorrect. Mooring was not restarted.` During the sign-in lockout, or for an attempt counted past its limit: `Too many attempts. Try again later. Mooring was not restarted.` The same form sent again with the 2FA code the session just used, after a refusal past this check: `This 2FA code was already used. Enter the next code. Mooring was not restarted.` (not counted toward the lockout). When Mooring's database refuses the read of the sign-in lockout or the write of the attempt (`503`, nothing checked): `Mooring could not check the sign-in lockout. Try again in a moment. Mooring was not restarted.` When two password checks are already running and the request waits 2 seconds for one of them to end (`503`, nothing checked, not counted toward the lockout): `The server is busy. Try again in a moment. Mooring was not restarted.` |
| The service would start with `config.yaml`, the database and the newest stored settings as they are now. A dashboard value `config.yaml` overrides that breaks a rule does not stop it: the start runs and logs an error. | See below. |

The start check refuses with `Mooring was not restarted: ` and one of:

| Cause | Text |
|---|---|
| `config.yaml`, or `config.yaml` with the stored settings, is refused. | `the service would not start with config.yaml and the dashboard settings: <problem>` |
| The list of keys declared leaked in the database is corrupt. | `the list of keys declared leaked in the database is corrupt, so the service would not start. To fix: restore the database from a state backup (sudo mooring restore --from FILE --force, or --from-s3 latest --force); if encryption_key_previous is a key that has leaked, set encryption_key_previous_leaked: true in config.yaml, then: sudo systemctl restart mooring` |
| `encryption_key` does not open the database (no `encryption_key_previous`). | `encryption_key in config.yaml does not open this database, so the service would not start. Put back the encryption_key this database was created with; to change the key, also set encryption_key_previous to the old key` |
| Neither key opens the database. | `neither encryption_key nor encryption_key_previous in config.yaml opens this database, so the service would not start. Put the key this database was created with back as encryption_key or encryption_key_previous` |
| A key change is unfinished and the configured keys are not its two keys. | `<reason>, so the service would not start. To fix: <hint>`. `<reason>` starts with `a change of encryption_key has not finished` or `encryption_key and encryption_key_previous are not the two keys of the unfinished key change`. `<hint>` is the start's: `set encryption_key to the new key and encryption_key_previous to the old key, or the other way round to go back to the old key, then: sudo systemctl restart mooring`, or for a change from a key declared leaked `a change from a leaked key can only be finished: set encryption_key to the new key and encryption_key_previous to the leaked key, then: sudo systemctl restart mooring`. |
| `encryption_key` is a key declared leaked ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). | `<reason>, so the service would not start. To fix: <hint>`, for example `encryption_key is a key declared leaked on this database, so the service would not start. To fix: put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then: sudo systemctl restart mooring`. When the last key change went to the key in `encryption_key_previous`, `<hint>` is `encryption_key_previous is the key this database uses now: set encryption_key to it and remove encryption_key_previous, then: sudo systemctl restart mooring`. |
| `encryption_key_previous_leaked: true` while the keys go back from an unfinished key change (`encryption_key` its old key, `encryption_key_previous` its new key), and `encryption_key_previous` is not declared leaked yet, whatever values the change has moved ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). | `encryption_key_previous_leaked is set, but encryption_key is the old key of the unfinished key change and encryption_key_previous is its new key: which of them leaked is not known, so the service would not start. To fix: if encryption_key, the old key of the change, is the key that leaked: swap encryption_key and encryption_key_previous and keep encryption_key_previous_leaked: true, then: sudo systemctl restart mooring. If encryption_key_previous, the new key of the change, is the key that leaked: swap them and remove encryption_key_previous_leaked, then: sudo systemctl restart mooring, and wait for the start log to say the move is complete; then change from that key after a leak: move it to encryption_key_previous, put a new key in encryption_key (sudo mooring gen-key), set encryption_key_previous_leaked: true, then: sudo systemctl restart mooring` |
| `encryption_key_previous_leaked: true` while `encryption_key` is the old key of the last, completed key change and `encryption_key_previous` its new key (the key the database uses now), and `encryption_key_previous` is not declared leaked yet, whatever the key check and the stored values are under ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). | `encryption_key_previous_leaked is set, but encryption_key is the old key of the last key change and encryption_key_previous is its new key, the key this database uses now: which of them leaked is not known, so the service would not start. To fix: if encryption_key, the old key of the last change, is the key that leaked: swap encryption_key and encryption_key_previous and keep encryption_key_previous_leaked: true, then: sudo systemctl restart mooring. If encryption_key_previous, the key this database uses now, is the key that leaked: put a new key in encryption_key (sudo mooring gen-key), keep encryption_key_previous and encryption_key_previous_leaked: true, then: sudo systemctl restart mooring` |
| `encryption_key_previous_leaked: true`, and `encryption_key` already opens the database while no change from `encryption_key_previous` to it is recorded, `encryption_key_previous` is not declared leaked yet, and no stored encrypted value opens only with `encryption_key_previous` ([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)). | `encryption_key_previous_leaked is set, but encryption_key already opens this database, so it is not the new key, so the service would not start. To fix: if encryption_key is the key that leaked, move it to encryption_key_previous, put a new key in encryption_key (sudo mooring gen-key) and keep encryption_key_previous_leaked: true; if encryption_key_previous is an older key that nothing in this database is stored under any more, remove encryption_key_previous and encryption_key_previous_leaked from config.yaml; then: sudo systemctl restart mooring` |
| The key-change record in the database is corrupt. | `the service would not start: the key-change record in the database is corrupt` |
| What the database records about the keys, its key check, or, for keys that look swapped, the stored values can't be read (a database error). | `the service might not start: <error>`, for example `the service might not start: checking whether stored values open with encryption_key_previous: …`. |
| The newest stored settings fail their integrity check and `config.yaml` alone is refused. | `the service would not start: the stored dashboard settings fail their integrity check, and config.yaml alone is not valid: <problem>` |
| The newest stored settings are signed with a key declared leaked ([Versions signed with a leaked key](#versions-signed-with-a-leaked-key)) and `config.yaml` alone is refused. | `the service would not start: the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked, so they are not used, and config.yaml alone is not valid: <problem>` |
| The stored settings can't be read. | `the dashboard settings can't be read, so the service might not start: <error>` |
| `setup.enabled: true` without a working sandbox. | `setup.enabled is set but this host has no working sandbox (<why>), so the service would not start. Install what the sandbox needs, or set setup.enabled: false in config.yaml` |
| `config.yaml` changed while it was checked. | `config.yaml changed while it was checked; try again` |

The checks run in the start's order: `config.yaml`, the keys, the stored settings, the sandbox.

Then the service logs `restarting Mooring (Restart Mooring on the Settings page)` with `actor`,
and with `note` when the check found notes. The notes are joined with `; `. The **Restarting
Mooring** page shows the same notes:

| When | Note |
|---|---|
| The newest stored settings fail their integrity check | `the newest stored dashboard settings fail their integrity check; the service starts on config.yaml and the defaults alone` |
| The newest stored settings are signed with a key declared leaked | [Versions signed with a leaked key](#versions-signed-with-a-leaked-key) |
| The record of installed Caddy builds would be refused after the restart ([`mooring verify-key`](./cli.md#mooring-verify-key)) | `after the restart Mooring refuses to run its Caddy build (<path>): <why>. Install a fresh build recorded under encryption_key before the restart: sudo mooring setup --yes` |

The restart goes on. It stops as on `systemctl stop`, logs
`mooring stopped for a restart; systemd starts it again` with `exit_status=75`, and exits with
status `75`. The unit starts it again: `SuccessExitStatus=75` and `RestartForceExitStatus=75`. A
unit without these two lines restarts it through `Restart=on-failure` and records the exit as a
failure.

Each restart, and each restart refused at the password check or the start check, is in the audit
log as `settings_restart`, target `mooring`, level `security`.

## History, restore and export

The **History** tab (`/settings/history`) lists every kept version, newest first.

| Column | Shows |
|---|---|
| Version | The version number. The one in force is marked `newest`. |
| Saved | The time. |
| By | The dashboard user, or `root` for a version stored by `mooring settings`. |
| How | `dashboard`, `cli`, `restore` (with the version it restored) or `reset`. |
| Changed | The keys that differ from the version before. A version that fails its integrity check shows `integrity check failed`; one signed with a key declared leaked shows `signed with a key declared leaked`. |

**Restore** on a row stores that version's settings again as a new version. It runs the checks of
a save: **Behind Cloudflare** while `config.yaml` sets `edge.client_ip_header` and not
`edge.trusted_proxies`, `settings_lock`,
`config.yaml` with the restored settings, the confirm field and the DNS check when it moves the
dashboard, and the password and 2FA code when it changes a security key. It is not offered for
the newest version, for a version equal to the settings in force, for a version that fails its
integrity check, and, with `settings_lock: security`, for a version that changes a security key.

**Export as YAML** (`/settings/export.yaml`) downloads `mooring-settings.yaml`: the newest version's
keys in the shape of `config.yaml`. A key `config.yaml` also sets is commented out under
`# overridden by config.yaml`. The file holds no token; a `dns01` value is the name of a
credential. `alerting.dead_mans_url` is left out ([The heartbeat URL](#the-heartbeat-url)).
`sudo mooring settings import` stores such a file as the new settings, and its keys can be copied
into `config.yaml`.

## Behind Cloudflare

**Behind Cloudflare** in the **Edge & TLS** section stores `edge.trusted_proxies: [cloudflare]`.
The edge then takes each app request's client address from the `CF-Connecting-IP` header when the
request comes from one of Cloudflare's published ranges
([Behind a CDN or another proxy](./edge-proxies-and-load-balancing.md#behind-a-cdn-or-another-proxy)).
Turn it on only when every request reaches the server through Cloudflare.

- It applies at the next restart. Clearing the box removes the dashboard value.
- It is offered when `config.yaml` sets neither `edge.trusted_proxies` nor
  `edge.client_ip_header`. With `edge.client_ip_header` in `config.yaml` the row says
  `config.yaml sets edge.client_ip_header, so set edge.trusted_proxies there too.`, and a save or
  restore that changes `edge.trusted_proxies` is refused while `config.yaml` does not set it:
  `config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here. Nothing was saved.`
  `mooring settings set`, `import` and `restore` refuse it too.
- Other proxies and another header are set in `config.yaml`. In the dashboard settings
  `edge.trusted_proxies` is `[]` or `[cloudflare]`. A stored `[]` shows as off.
- It needs Caddy 2.11 or later ([Caddy version](./edge-proxies-and-load-balancing.md#caddy-version)).

## DNS-01 credentials

DNS provider tokens stay in `config.yaml`, under `edge.dns01_credentials`. The dashboard refers to
one by its name.

```yaml
edge:
  dns01_credentials:
    - name: cloudflare-main
      provider: cloudflare
      api_token: "<your-api-token>"
```

| Key | Meaning |
|---|---|
| `edge.dns01_credentials[].name` | A lowercase letter, then up to 30 lowercase letters, digits or `-`. Unique. |
| `edge.dns01_credentials[].provider` | The DNS provider ([Wildcard certificates with DNS-01](./edge-certificates.md#wildcard-certificates-with-dns-01)). |
| `edge.dns01_credentials[].api_token` | The provider's API token. Required. |

- **DNS-01 credential for the base domain** sets `edge.dns01` to `{credential: NAME}`.
- In **Named base domains**, an entry takes `dns01: {credential: NAME}`.
- In the dashboard settings a `dns01` block holds only `credential`. A `dns01` block in
  `config.yaml` takes `credential`, or `provider` and `api_token`, not both.
- Without an entry in `edge.dns01_credentials` the row says
  `Add a credential under edge.dns01_credentials in config.yaml (name, provider, api_token) to choose it here.`
- The page shows a `dns01` block as `credential <name>`, or as `<provider> (token in config.yaml)`
  for one written in full in `config.yaml`. It never shows a token.
- Every credential's token is removed from the Caddy log lines Mooring passes to the journal.
- A changed token in `config.yaml` applies at the next restart.

## Moving the dashboard's base domain

With `admin.subdomain` set, the dashboard is at `<admin.subdomain>.<edge.base_domain>`. A change of
`edge.base_domain` on the page moves the dashboard there at the next restart.

The section then shows a confirm field. The save, in this order:

1. Needs the new address typed in the confirm field:
   `This change moves the dashboard to admin.apps2.example.com at the next restart. Type admin.apps2.example.com in the confirm field to save it. Nothing was saved.`
2. Needs the password and 2FA code (`edge.base_domain` is a security key).
3. Looks the new address up. It must resolve:
   `admin.apps2.example.com does not resolve to an address. Add an A or AAAA record for it that points at this server. Wait for the next 2FA code before you save again: each code works once. Nothing was saved.`
4. Needs every address it resolves to to be an address of this server: an address of a network
   interface, or an address the current dashboard hostname resolves to. Addresses of Docker's
   interfaces (`docker*`, `br-*`, `veth*`) and loopback, link-local and unspecified addresses do
   not count:
   `admin.apps2.example.com resolves to 203.0.113.5, 198.51.100.20, and every address it resolves to must be an address of this server (this server: 203.0.113.5; not this server: 198.51.100.20). Point its DNS records at this server. Wait for the next 2FA code before you save again: each code works once. Nothing was saved.`

A restore of a version with another `edge.base_domain` asks for the same confirmation. A change of
`edge.base_domains` does not move the dashboard. `mooring settings set edge.base_domain` does not
ask for it.

When the dashboard is not reachable at its new address after the restart, open it through the
SSH tunnel ([Install Mooring](./installation.md#through-an-ssh-tunnel)), or on the server run:

```bash
sudo mooring settings unset edge.base_domain
sudo systemctl restart mooring
```

## `settings_lock`

`settings_lock` in `config.yaml` limits what the dashboard may change. Only `config.yaml` sets it.

| Value | The dashboard |
|---|---|
| `none` (default) | Changes every key `config.yaml` does not set. |
| `security` | Security keys are read-only (`Read-only: settings_lock: security in config.yaml.`). A save or restore that changes one is refused. |
| `all` | Saves and restores are refused: `settings_lock: all is set in config.yaml, so the dashboard can't change settings.` |

- Stored dashboard values stay in force.
- The page uses the stricter of the value the service started with and the value in `config.yaml`
  now. A lock added to `config.yaml` holds at once; a lock removed holds until the next restart.
- `sudo mooring settings` is not limited by `settings_lock`.

## Integrity check

Each stored version carries an HMAC-SHA256 under a key derived from `encryption_key`. A version is
valid when it verifies under `encryption_key`, or under `encryption_key_previous` while that key
is not declared leaked. A [key change](./backup-and-recovery.md#change-the-key) signs the stored
versions again. A key change after a leak does not
([Versions signed with a leaked key](#versions-signed-with-a-leaked-key)). A key declared leaked
stays declared leaked on the database for good
([Keys declared leaked](./backup-and-recovery.md#keys-declared-leaked)): a version signed with it is
never valid again.

When the newest version fails its check, Mooring never uses an older one. While it fails:

- the `settings_tampered` alert (`critical`) is raised, once while it lasts;
- the Settings and History tabs show the banner
  `The stored settings fail their integrity check. Mooring runs on config.yaml and the defaults. See sudo mooring settings verify. Nothing can be saved or restored until it is resolved.`
  A save or restore sent anyway is refused (`409`) with `Nothing was saved.` or
  `Nothing was restored.` under the banner. The export is refused (`409`) with
  `The stored settings fail their integrity check. Mooring runs on config.yaml and the defaults. See sudo mooring settings verify.`;
- doctor's `settings` line fails, and `config check` prints a warning;
- a reload is refused, and everything stays as it runs, `config.yaml` changes included:
  `config reload rejected; keeping previous: the newest stored dashboard settings fail their integrity check`.

A start that finds it failing runs on `config.yaml` and the defaults alone and logs
`the newest stored dashboard settings fail their integrity check; running on config.yaml and the defaults alone`
(`ERROR`). Until the next start, that process also:

| Does | Logs at start (`INFO`) |
|---|---|
| Runs the alert engine when `alerting.enabled` is off and `config.yaml` does not set it. | `settings: the alert engine runs although alerting.enabled is false, so the integrity alert reaches the alert channels` |
| Keeps the alert engine off when `config.yaml` sets `alerting.enabled: false` (not when a `config.yaml` over 1 MiB only counts every key as set). The failed check shows on the Settings page and in doctor. | `settings: config.yaml sets alerting.enabled: false, so the alert engine stays off; the failed integrity check shows on the Settings page and in sudo mooring doctor` |
| Deletes no audit event: audit retention is paused. | `settings: audit retention is paused until Mooring starts with dashboard settings that verify; no audit event is deleted meanwhile` |
| With `backups.enabled`, keeps every scheduled app backup: `backups.retention` is not applied. | `settings: old scheduled app backups are kept until Mooring starts with dashboard settings that verify; backups.retention is not applied meanwhile` |
| With `security_logs.enabled`, removes no security log and no archived security log for its age: `security_logs.hot_retention` and `security_logs.archive.retention` are not applied. `security_logs.hot_max_disk_mb` still applies. | `settings: security logs are not removed for their age until Mooring starts with dashboard settings that verify; the disk cap still applies` |

A reload does not end the pauses. Mooring's own daily backups keep their 10 newest. Metrics,
captured app logs and log-pattern sample lines are removed as their settings say.

When `config.yaml` alone is not valid, the service does not start (exit status `78`):
`the stored dashboard settings fail their integrity check, and config.yaml alone is not valid; not starting`.

Someone with write access to `mooring.db` may have changed the stored settings. To recover:

1. List the versions and which fail: `sudo mooring settings verify`.
2. Store a version that verifies as the newest, `sudo mooring settings restore <id>`, or store an
   empty one, `sudo mooring settings reset`. When `config.yaml` alone is not valid, `reset` is
   refused: restore a version, or set the missing keys in `config.yaml`.
3. Restart: `sudo systemctl restart mooring`. A reload, `sudo systemctl reload mooring`, applies
   only the keys a reload applies, and does not end the pauses above.

`restore` and `reset` print
`The newest stored settings verify again. A running Mooring applies them at a reload (sudo systemctl reload mooring: the keys a reload applies) or a restart (sudo systemctl restart mooring: all of them); the settings_tampered alert closes then.`
They do not resolve the `settings_tampered` alert. It is resolved by a reload that applies a version
that verifies, by a dashboard save or restore that then changes a key a reload applies, and by a
start that finds one. The resolve of a reload or a save says
`The newest dashboard settings verify again; a config reload applied them. Settings that apply at a restart take effect at the next restart.`,
followed by `Until then audit retention, app backup pruning and security-log retention stay paused.`
when the process started while they failed.

When the service started while the newest version failed and a version that verifies is now the
newest, the Settings page shows
`Mooring started while the stored settings failed their integrity check. Settings that apply at a restart come from config.yaml and the defaults until the next restart; audit retention, app backup pruning and security-log retention stay paused until then.`
Saves and restores work again.

While the newest version fails, `restore` of a valid version, `restore ID --unverified --yes` and
`reset` are the only `mooring settings` commands that store a version. To run with a key's value
meanwhile, set the key in `config.yaml`.

### Versions signed with a leaked key

While `encryption_key_previous` is declared leaked
([After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key)), a
version that verifies only under it is not valid. When the newest version is one, Mooring treats it
as a version that fails its check: it runs on `config.yaml` and the defaults alone, with the
alert, the banner, the refusals and the pauses above. These texts differ:

| Where | Text |
|---|---|
| Start log (`ERROR`), with `version` and `hint` | `key change after a leak: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked; running on config.yaml and the defaults alone until they are reviewed and accepted` |
| Its `hint` | `review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes; or restore a version that verifies (sudo mooring settings restore <id>), or set the keys in config.yaml; then: sudo systemctl restart mooring` |
| Its `hint` while the key change is unfinished | `set the keys in config.yaml, then: sudo systemctl restart mooring; sudo mooring settings restore is refused until the key change is complete, after that review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes` |
| Start refused when `config.yaml` alone is not valid (exit status `78`) | `key change after a leak: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked, and config.yaml alone is not valid; not starting` |
| Reload log (`ERROR`), with `version` and the same `hint` | `key change after a leak: config reload rejected; keeping previous: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked` |
| `settings_tampered` alert | `The newest dashboard settings (version N) stored in mooring.db are signed with encryption_key_previous, which is declared leaked, so Mooring does not use them and runs on config.yaml and the defaults alone. Review them with: sudo mooring settings show N; accept them with: sudo mooring settings restore N --unverified --yes (or restore a version that verifies, or set the keys in config.yaml), then restart Mooring.` |
| `settings_tampered` alert while the key change is unfinished | `The newest dashboard settings (version N) stored in mooring.db are signed with encryption_key_previous, which is declared leaked, so Mooring does not use them and runs on config.yaml and the defaults alone. The key change is not complete, so sudo mooring settings restore is refused until it is: set the keys in config.yaml, then restart Mooring. After that, review them with: sudo mooring settings show N; accept them with: sudo mooring settings restore N --unverified --yes.` |
| Settings and History banner | `The newest stored settings (version N) are signed with encryption_key_previous, which is declared leaked. Mooring runs on config.yaml and the defaults until they are reviewed and accepted: sudo mooring settings show N, then sudo mooring settings restore N --unverified --yes. Nothing can be saved or restored here until then.` |
| Settings and History banner while the key change is unfinished | `The newest stored settings (version N) are signed with encryption_key_previous, which is declared leaked. Mooring runs on config.yaml and the defaults. The key change is not complete, so sudo mooring settings restore is refused until it is: set the keys in config.yaml, then sudo systemctl restart mooring. After that, review them with sudo mooring settings show N and accept them with sudo mooring settings restore N --unverified --yes. Nothing can be saved or restored here until then.` |
| Refused export (`409`) | `The newest stored settings (version N) are signed with encryption_key_previous, which is declared leaked. Mooring runs on config.yaml and the defaults until they are reviewed (sudo mooring settings show N) and accepted (sudo mooring settings restore N --unverified --yes).` |
| Refused export while the key change is unfinished | `The newest stored settings (version N) are signed with encryption_key_previous, which is declared leaked. Mooring runs on config.yaml and the defaults. The key change is not complete, so sudo mooring settings restore is refused until it is: set the keys in config.yaml, then restart Mooring (sudo systemctl restart mooring). After that, review them (sudo mooring settings show N) and accept them (sudo mooring settings restore N --unverified --yes).` |
| doctor's `settings` line (`fail`) | `the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked; Mooring runs on config.yaml and the defaults`. The fix: `review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes`; while the key change is unfinished, the start's `hint` for that case. |
| `config check` warning | `the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked, so the service would run on config.yaml and the defaults (to fix: …)` |
| Restart log `note`, also on the **Restarting Mooring** page | `the stored dashboard settings (version N) are signed with encryption_key_previous, which is declared leaked; the service starts on config.yaml and the defaults alone until they are reviewed and accepted (review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes)`. While the key change is unfinished, the brackets hold `sudo mooring settings restore is refused until the key change is complete, after that review them with sudo mooring settings show N, then accept them with sudo mooring settings restore N --unverified --yes`. |

The leak alert is raised once while it lasts, apart from the alert about a version that fails its
check. Each wording has its own dedupe key: `settings:leaked`, and `settings:leaked-unfinished`
while the key change is unfinished (`settings:tampered` for a version that fails its check). A
start or reload that finds the leak raises the alert in the wording that applies now, and closes
without a notification:

- an open alert about a version that fails its check, with
  `The newest dashboard settings are signed with a key declared leaked; the alert about that replaces this one.`;
- an open leak alert in the other wording, with
  `The key change is complete; the alert with the steps that apply now replaces this one.` when
  the key change is complete now, or
  `The key change is not complete; the alert with the steps for that replaces this one.` when it
  is not.

A start, reload or dashboard change that finds a newest version that verifies resolves every one
of the three that is open.

`sudo mooring settings history` shows `LEAKED KEY` in the `CHECK` column for such a version, and
`sudo mooring settings verify` names it as `signed with a key declared leaked`
([`mooring settings`](./cli.md#mooring-settings)).

To accept a version, review it and store it again signed with `encryption_key`:

```bash
sudo mooring settings show 7
sudo mooring settings restore 7 --unverified --yes
sudo systemctl restart mooring
```

`show` prints the version's time, actor, source and note, which key it verifies under, and the
settings. `restore --unverified --yes` stores them as a new version, with the note
`restored from version 7 without verification`. It runs the checks of every `restore` except the
integrity check. A plain `restore` of a version signed with the leaked key is refused:
`version N is signed with encryption_key_previous, which is declared leaked, so it is not restored: review it with sudo mooring settings show N, then accept it with sudo mooring settings restore N --unverified --yes`.
While the key change is unfinished, every `restore` is refused
([`mooring settings`](./cli.md#mooring-settings)): finish the change first.

The dashboard's **Restore** is not offered for such a version. Its row says
`Review it with sudo mooring settings show N; accept it with sudo mooring settings restore N --unverified --yes`.
A restore posted for it anyway, while the newest version verifies, is refused with
`Version N is signed with encryption_key_previous, which is declared leaked, so it can't be restored here. Review it with sudo mooring settings show N; accept it with sudo mooring settings restore N --unverified --yes.`
While the key change is unfinished, the row says
`Review it with sudo mooring settings show N. The key change is not complete, so sudo mooring settings restore is refused until it is; after that, accept it with sudo mooring settings restore N --unverified --yes`,
and the refusal is
`Version N is signed with encryption_key_previous, which is declared leaked, so it can't be restored here. Review it with sudo mooring settings show N. The key change is not complete, so sudo mooring settings restore is refused until it is; after that, accept it with sudo mooring settings restore N --unverified --yes.`

## Command line

`sudo mooring settings` reads and writes the same versions as the Settings page. It is not limited
by `settings_lock` and does not ask for a password.

| Command | Does |
|---|---|
| `sudo mooring settings list [--section S]` | Every key: the value in force (defaults included), where it comes from, when it applies, tier. |
| `sudo mooring settings get KEY` | One key. `alerting.dead_mans_url` in full. |
| `sudo mooring settings set KEY VALUE [KEY VALUE …]` | Stores values (YAML: `30m`, `true`, `[cloudflare]`; `@FILE` reads it from a file). Several pairs are stored as one version and checked together. |
| `sudo mooring settings unset KEY` | Removes a dashboard value. |
| `sudo mooring settings export` | Prints the stored settings as YAML: the stored values only, `alerting.dead_mans_url` in full. |
| `sudo mooring settings import FILE` | Replaces the stored settings with the file's. |
| `sudo mooring settings history [--limit N]` | The stored versions. |
| `sudo mooring settings show ID` | One version: its time, actor, source, note, which key it verifies under, and its settings. |
| `sudo mooring settings restore ID` | Stores version `ID` again as the newest. |
| `sudo mooring settings restore ID --unverified --yes` | Stores version `ID` again as the newest, signed with `encryption_key`, whatever its integrity check says. Review it with `show` first. |
| `sudo mooring settings verify` | Checks every version and the config they make with `config.yaml`. |
| `sudo mooring settings reset` | Stores an empty version. |
| `sudo mooring settings adopt [--yes]` | Copies the keys `config.yaml` sets into the dashboard settings, except values the dashboard settings refuse. |

Each change is in the audit log with the actor `cli:<user>`, at level `security`, and a change of
a security key raises `settings_changed`. A command that stores a version prints which keys apply
after `sudo systemctl reload mooring` and which at the next restart. It refuses what the Settings
page refuses: a key `config.yaml` sets, a value outside a key's [limits](#limits), and a change of
`edge.trusted_proxies` while `config.yaml` sets `edge.client_ip_header` and not `edge.trusted_proxies`
(`config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here (set edge.trusted_proxies in config.yaml too); nothing was saved`).
Every flag, output and exit status: [`mooring settings`](./cli.md#mooring-settings).

## Keys

`Tier`: `owner` or `security` ([Security keys](#security-keys)). `Applies`: `now`, `restart`, or
`catch-all off: now` ([When a change applies](#when-a-change-applies)). Allowed values and
defaults: [`config.yaml` reference](./host-file.md).

### General

| Key | On the page | Tier | Applies |
|---|---|---|---|
| `session.idle_timeout` | Sign out after inactivity | security | now |
| `session.absolute_timeout` | Longest session | security | restart |
| `monitor.poll_interval` | Container check interval | owner | restart |
| `monitor.metrics_retention` | Keep metrics for | owner | restart |
| `git.poll_interval` | Repository check interval | owner | restart |

### Edge & TLS

| Key | On the page | Tier | Applies |
|---|---|---|---|
| `edge.acme_email` | ACME account email | security | restart |
| `edge.acme_ca` | ACME directory URL | security | restart |
| `edge.base_domain` | Base domain | security | restart |
| `edge.dns01` | DNS-01 credential for the base domain | security | restart |
| `edge.catch_all` | Allow a catch-all route on the base domain | security | catch-all off: now |
| `edge.base_domains` | Named base domains | security | catch-all off: now |
| `edge.l4_enabled` | TCP and UDP load balancer | security | restart |
| `edge.trusted_proxies` | Behind Cloudflare | security | restart |
| `edge.apply_probe_window` | Route check after a change | owner | now |

### Alerts

| Key | On the page | Tier | Applies |
|---|---|---|---|
| `alerting.enabled` | Alerts | security | restart |
| `alerting.eval_interval` | Rule check interval | security | restart |
| `alerting.notify_min_interval` | Least time between notifications | security | restart |
| `alerting.quiet_start_hour` | Quiet hours start (hour, -1 for none) | security | restart |
| `alerting.quiet_end_hour` | Quiet hours end (hour, -1 for none) | security | restart |
| `alerting.dead_mans_url` | Heartbeat URL | security | restart |
| `alerting.dead_mans_interval` | Heartbeat interval | owner | restart |

### Server upkeep

| Key | On the page | Tier | Applies |
|---|---|---|---|
| `server.version_check_enabled` | Check for Mooring updates | security | restart |
| `server.version_check_interval` | Update check interval | owner | restart |
| `server.image_scan_enabled` | Scan app images for vulnerabilities | security | restart |
| `server.image_scan_interval` | Image scan interval | security | restart |
| `server.host_scan_enabled` | Scan the server for vulnerabilities | security | restart |
| `server.image_update_check_enabled` | Check for newer app images | owner | restart |
| `server.image_update_interval` | Image update check interval | owner | restart |
| `server.disk_gc_enabled` | Free disk space when the disk fills up | owner | restart |
| `server.disk_gc_threshold` | Disk use that starts a cleanup (%) | owner | restart |
| `server.route_error_log_enabled` | Keep the per-route error log | owner | restart |
| `server.service_log_enabled` | Keep app logs | security | restart |
| `server.service_log_max_retain` | Keep app logs for at most | owner | restart |
| `server.service_log_max_lines` | Most app log lines per service | owner | restart |
| `server.service_log_max_disk_mb` | Disk for app logs (MB) | owner | restart |
| `server.build_cache_keep_enabled` | Trim the build cache after a deploy | owner | now |
| `server.build_cache_keep` | Build cache to keep | owner | now |
| `server.build_concurrency` | Build services (auto, serial or parallel) | owner | now |
| `docker.write_plane_min_mb` | Least free memory for deploys (MB) | owner | restart |

### Start gate

| Key | On the page | Tier | Applies |
|---|---|---|---|
| `server.start_gate.enabled` | Start gate | owner | now |
| `server.start_gate.deploy_wait` | Deploy waits at most | owner | now |
| `server.start_gate.service_settle` | Wait for one service to settle at most | owner | now |
| `server.start_gate.rollout_budget` | Whole rollout at most | owner | now |
| `server.start_gate.max_settle` | Settle after a start at most | owner | now |
| `server.start_gate.cpu_busy_pct` | CPU busy above (%) | owner | restart |
| `server.start_gate.settle_grace` | Settle grace | owner | restart |
| `server.start_gate.cpu_settle_pct` | CPU settled below (%) | owner | restart |
| `server.start_gate.max_wait` | Start waits at most | owner | restart |

### Backups

| Key | On the page | Tier | Applies |
|---|---|---|---|
| `backups.enabled` | Scheduled volume backups | security | restart |
| `backups.schedule` | Backup interval | owner | restart |
| `backups.retention` | Backups kept per volume | security | restart |
| `backups.helper_image` | Backup helper image | security | restart |

### Audit retention

| Key | On the page | Tier | Applies |
|---|---|---|---|
| `retention.interval` | Audit cleanup interval | security | now |
| `retention.events_max_age` | Keep audit events for | security | now |
| `retention.events_max_rows` | Most audit events kept | security | now |
| `retention.archive_max_mb` | Audit archive size (MB) | security | now |

### Security logs

| Key | On the page | Tier | Applies |
|---|---|---|---|
| `security_logs.enabled` | Security logs | security | restart |
| `security_logs.hot_retention` | Keep searchable logs for | security | restart |
| `security_logs.hot_max_disk_mb` | Disk for searchable logs (MB) | security | restart |
| `security_logs.archive.retention` | Keep archived logs for | security | restart |
| `security_logs.pii.hash_fields` | Extra fields stored as a hash | security | restart |
| `security_logs.pii.drop_fields` | Extra fields removed | security | restart |
| `security_logs.pii.keep_fields` | Fields kept as they are | security | restart |
| `security_logs.host_logs.enabled` | Read the server's own logs | security | restart |
| `security_logs.host_logs.journal` | Read the systemd journal | security | restart |
| `security_logs.feeds.geoip` | IP location data | owner | restart |
| `security_logs.feeds.spamhaus` | Spamhaus DROP list | owner | restart |
| `security_logs.feeds.tor` | Tor exit list | owner | restart |
| `security_logs.feeds.dshield_contact` | DShield contact email | owner | restart |
| `security_logs.detection.enabled` | Detection rules | security | restart |
| `security_logs.detection.patterns.enabled` | Log pattern learning | security | restart |
| `security_logs.detection.patterns.max_cpu_percent` | Pattern learning CPU (% of one core) | owner | restart |
| `security_logs.detection.patterns.exclude_apps` | Apps left out of pattern learning | security | restart |
| `security_logs.response.mode` | Automated responses (off, recommend, block or enforce) | security | restart |
| `security_logs.response.max_blocks_per_hour` | Most automatic blocks per hour | security | restart |
| `security_logs.response.max_revokes_per_hour` | Most automatic sign-outs per hour | security | restart |
| `security_logs.response.max_block_duration` | Longest automatic block | security | restart |
| `security_logs.blocking.max_entries` | Most blocked addresses | security | restart |
| `security_logs.blocking.manual_max_duration` | Longest manual block | security | restart |
| `security_logs.blocking.l4` | Block on TCP and UDP listeners too | security | restart |
| `security_logs.blocking.never_block` | Never block these addresses | security | restart |

## What stays in `config.yaml`

These keys, and every key under them, are set only in `config.yaml`. The Settings page does not
show them, and `mooring settings` refuses them with `<key> can only be set in config.yaml`.

| Keys | |
|---|---|
| `encryption_key`, `encryption_key_previous`, `encryption_key_previous_leaked`, `data_dir`, `bind_addr` | The master key and the server's paths and listener. |
| `ip_allowlist`, `trust_proxy`, `trusted_proxies` | Who may reach the dashboard. |
| `auth`, `users`, `cookie` | Sign-in, accounts and the session cookie. |
| `admin` | The dashboard hostname and its listeners. |
| `github`, `setup` | The GitHub OAuth App and setup scripts. |
| `edge.mode`, `edge.cas`, `edge.l4_nginx_digest`, `edge.caddy_sha256`, `edge.client_ip_header`, `edge.dns01_credentials` | Edge settings and credentials. |
| `docker.proxy_addr`, `docker.external_proxy` | The Docker socket proxy. |
| `caddy_editor`, `compose_validation`, `protected_projects` | Validation modes and protected projects. |
| `server.file_roots`, `server.deb_cache_dir` | The Server tab's folders. |
| `backups.s3`, `security_logs.archive.s3` | S3 credentials. |
| `security_logs.host_logs.auth_log`, `security_logs.host_logs.fail2ban_log` | Host log paths. |
| `settings_lock` | [`settings_lock`](#settings_lock). |
