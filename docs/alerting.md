# Alerts

How to turn alerting on, where alerts are sent, which alerts Mooring raises by itself, how to add
your own rules, and the settings for quiet hours and the heartbeat. Alerting is off until
`alerting.enabled` is `true`.

See also: [Scaling and self-healing](./scaling-and-self-healing.md) ·
[Backup and recovery](./backup-and-recovery.md) · [Security monitoring](./security-overview.md)

---

## Turn alerting on

1. Run `sudo mooring config edit` and add:

   ```yaml
   alerting:
     enabled: true
   ```

2. Restart Mooring. A reload does not apply `alerting` keys; see
   [reload or restart](./config-editing.md#apply-a-change-reload-or-restart).

   ```bash
   sudo systemctl restart mooring
   ```

3. Check the log: `sudo journalctl -u mooring | grep "alert engine started"`.
4. [Add a channel](#add-a-channel). Without a channel no alert is sent.

Channels and rules are set in the dashboard, not in `config.yaml` or `mooring.yaml`. The other
`alerting` keys are under [Quiet hours](#quiet-hours) and
[Intervals and the heartbeat](#intervals-and-the-heartbeat).

The `alerting` keys can also be set in the **Alerts** section of the dashboard's Settings page
([Dashboard settings](./settings.md)). A change applies at the next restart.

## Add a channel

Needs the `deployer` or `owner` role.

1. Open **Alerts**, then **Channels**.
2. Click **+ Add a channel**.
3. Enter a **Name**, pick a **Kind** and fill in its fields (table below).
4. Click **Save channel**.
5. Click **send test** on the channel's row. The test message arrives on the channel.

| Kind | Fields | Notes |
|---|---|---|
| **ntfy (external)** | **Server URL**, **Topic**, **Token** (optional) | See [ntfy](#ntfy). |
| **ntfy (Mooring-hosted)** | **Hostname**, **Topic** | See [ntfy hosted by Mooring](#ntfy-hosted-by-mooring). |
| **webhook** | **URL**, **HMAC secret** (optional) | A JSON `POST` with `title`, `body` and `level`. With a secret, the header `X-Mooring-Signature: sha256=<hex>` is the HMAC-SHA256 of the body. |
| **slack** | **Slack incoming-webhook URL** | |
| **discord** | **Discord webhook URL** | |
| **telegram** | **Bot token**, **Chat ID** | |
| **Gmail** | **Gmail address**, **App password**, **Send alerts to** (optional) | See [Gmail](#gmail). |
| **smtp** | **Host**, **Port**, **Username**, **Password**, **From**, **To** | Port 465 uses TLS from the start; other ports use STARTTLS. An unencrypted connection is refused. See [SMTP](#smtp). |

Passwords, tokens and secrets of a channel are stored encrypted and are not shown again. To change
one, delete the channel and add it again. **delete** removes a channel.

### SMTP

The **smtp** and **Gmail** channels connect to the mail server through the same address check as
the other channels:

- An address on the server itself is refused: a loopback, link-local or unspecified address,
  checked on the address connected to after DNS. A relay on `127.0.0.1` cannot be used. Addresses
  on a private network are allowed. The error is
  `alert: refusing to deliver to a loopback/link-local address (smtp host <host>)`.
- Connecting may take 10 seconds. The whole exchange must end within 30 seconds.
- An IPv6 address works as the **Host**.

Saving a channel is refused with `alert: the SMTP host is required` without a host, and with
`alert: the SMTP port must be between 1 and 65535 (587 for STARTTLS, 465 for TLS)` for another
port.

A failed send names the step: `alert: smtp dial failed`, `alert: smtp server did not greet`,
`alert: smtp tls handshake failed`, `alert: smtp EHLO failed`, and so on, with ` (timed out)` added
when the server did not answer in time.

### Gmail

1. Turn on 2-Step Verification for the Google account.
2. Create an app password at
   [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords).
3. Add a channel of kind **Gmail** with the **Gmail address** and the 16-character
   **App password**. Leave **Send alerts to** empty to send to the same address.
4. Click **send test**.

The account's normal password does not work. Mooring connects to `smtp.gmail.com` over TLS.

### ntfy

1. Add a channel of kind **ntfy (external)**:
   - **Server URL**: `https://ntfy.sh` or your own ntfy server.
   - **Topic**: on `ntfy.sh` anyone who knows the topic can read it. Use a long random name.
   - **Token**: only for a topic or server that needs one.
2. Install the ntfy app and subscribe to the same topic. For your own server, subscribe with the
   full URL (`https://ntfy.example.com/<topic>`).
3. Click **send test**.

### ntfy hosted by Mooring

Mooring can run its own ntfy server. Requirements: `edge.mode: managed`, and a hostname whose DNS
record points at this server.

1. Add a channel of kind **ntfy (Mooring-hosted)** with the **Hostname** (for example
   `ntfy.example.com`) and a **Topic**.
2. The **Channels** page then shows **Server URL**, **Topic**, **Username** (`phone`) and
   **Password**.
3. In the ntfy Android app: **Settings → Manage users → Add user**, with the server URL, the
   username and the password. Then add a subscription to the topic with **Use another server** and
   the same server URL.
4. On the web or iOS: open the server URL, click **Sign in**, then subscribe to the topic.
5. Click **send test**.

- Add the user before subscribing. Subscribing without signing in shows the error
  `WebSocket not supported` in the ntfy app.
- The account `phone` can only receive. Mooring publishes with its own token, which is not shown.
- The ntfy container runs only while this channel exists. Deleting the channel stops and removes
  it. One hosted ntfy channel can exist.
- When sign-in is refused with `user phone not authorized` or `invalid credentials`, save the
  channel form again with the same name, hostname and topic. Mooring restarts the ntfy server with
  a new password; use the one the **Channels** page then shows.
- iOS push goes through `ntfy.sh`, which receives a hash of the topic and not the message.

## Built-in alerts

Mooring raises these without a rule. Each goes to every enabled channel.

- Level `critical` is sent at once. Level `warning` is held during [quiet hours](#quiet-hours).
- "Resolves" says whether Mooring ends the alert by itself and sends a recovery message.
- A condition that lasts is alerted once, not on every check. After a restart of Mooring a
  condition that still holds can be alerted once more.
- The `backup`, `security_log_archive_failed`, `caddy_build_refused` and `scheduled_task_skipped`
  alerts are sent once per outage and resolved once. A restart does not send them again.
- After a restart, `edge_unroutable` and `edge_route_not_served` are not raised or resolved until
  Mooring has read the edge alerts open before the restart. While it can't, each check logs at
  level `WARN`
  `edge alerts: the alerts open before the restart can't be read; no edge alert is raised or resolved until they can`
  and tries again at the next check.
- After a restart, `docker_daemon_mismatch` is not raised or resolved until Mooring has read the
  alert open before the restart. While it can't, each comparison of the two Docker daemons (the
  background check, and each deploy's check) logs at level `WARN`
  `docker daemon alerts: the alert open before the restart can't be read; no daemon mismatch alert is raised or resolved until it can`
  and tries again at the next one. Deploys are still refused, and restarts and scaling paused,
  while the daemons differ.
- While `alerting.enabled` is `false` the alerts are recorded and not sent.

Apps and deploys:

| Kind | Level | Raised when | Resolves |
|---|---|---|---|
| `deploy_problems` | `warning` | A deploy ended with services that did not start or become healthy. Names them. | Yes, by the next deploy without problems. |
| `edge_unroutable` | `warning` | A route has answered `503` for more than 60 seconds. Not during a deploy or for a stopped service. | Yes. |
| `cert_binding_not_copied` | `critical` when the binding is refused, else `warning` | The hourly copy of a [cert binding](./edge-certificates.md#certificates-for-app-containers)'s certificate into the app was refused (the hostname is not allowed, or the binding is not registered) or failed (also when the app's registrations can't be read). Its service is not recreated. While a git operation runs, the copy is skipped and the alert stays as it is. One per app, service and hostname. | Yes, when it is copied again or the binding is removed. |
| `route_error_rate` | `warning` | A route returned 10 server errors (5xx) within 5 minutes. At most once per 15 minutes per route. See [Errors](./errors.md). | No. |
| `scheduled_task` | `warning` | A run of a [scheduled task](./scheduled-tasks.md) failed (gives the last output line), or was not run (`… was not run: <reason>`). A skipped run raises none; see `scheduled_task_skipped`. | No. |
| `scheduled_task_skipped` | `warning` | A [scheduled task](./scheduled-tasks.md#when-a-task-waits) has been skipped for longer than its own `every`, counted from the first skipped attempt, because Mooring can't read the app's containers: `scheduled task "<task>" for <app> has not run since 2026-11-26 14:05 UTC: Mooring can't read the app's containers`. A skip during a deploy or restart of the app raises none. | Yes, when the task runs again, whatever the result (`scheduled task "<task>" for <app> ran again`), or when the start check reads the app's containers and refuses the run (`scheduled task "<task>" for <app> is no longer skipped: Mooring can read the app's containers again, and the start check refused the run`). A run refused before the start check resolves nothing. |
| `scale_refused_no_capacity` | `warning` | A service needs another copy and the server has no room for it. | Yes, when it scales up or no longer needs to. |
| `image_update_available` | `warning` | A newer image exists for a service's tag. Once per new image. See [Image updates](./server-tab.md#image-updates). | No. |
| `image_vulnerabilities` | `critical` with a Critical finding, else `warning` | A scan of an app's images finds High or Critical findings. Again when the counts change. | No. |

Self-healing (see [Self-healing](./scaling-and-self-healing.md#self-healing)):

| Kind | Level | Raised when | Resolves |
|---|---|---|---|
| `crashloop_capped` | `critical` | Self-healing gave up on a service that keeps stopping. | Yes, when the service recovers. |
| `unhealthy_capped` | `critical` | Self-healing gave up on a service that keeps failing its healthcheck. | Yes, when the service recovers. |
| `copies_missing` | `critical` | Self-healing could not start the missing copies of a service with `replicas`. | Yes, when the service recovers. |
| `oom_killed_repeated` | `critical` | A service was killed for memory repeatedly and is not restarted again. | Yes, when the service recovers. |
| `low_headroom` | `warning` | A failing service needs a restart and less than 256 MiB of server memory is free. Once per failure. | Yes, when the service recovers. |
| `dependency_wait` | `warning` | A failing service has waited 10 minutes for a service it depends on. | Yes, when the service recovers. |
| `unhealthy_reported` | `warning` | A service with `on_unhealthy: notify` fails its healthcheck. | Yes, when the healthcheck passes. |

**clear & retry** on the Incidents page closes a service's self-healing alert without a message.

The server:

| Kind | Level | Raised when | Resolves |
|---|---|---|---|
| `disk_pressure` | `warning` | Disk use reached `server.disk_gc_threshold` (75%) and Mooring removed unused images and build cache, or could not. At most once per 6 hours. | No. |
| `docker_daemon_mismatch` | `critical` | The container list and the `docker` CLI reach different Docker daemons. Deploys are refused; restarts and scaling are paused. | Yes. |
| `host_vulnerabilities` | `critical` with a new Critical finding, else `warning` | A [server scan](./server-tab.md#host-vulnerabilities) finds a High or Critical finding with a fixed version that was not alerted before. | No. |
| `host_reboot_required` | `warning` | After a server scan while `/run/reboot-required` exists. Again when its package list changes. | No. |
| `security_update_available` | `critical` | A published security advisory affects the running Mooring version. | No. |
| `key_values_unreadable` | `warning` | At a start without `encryption_key_previous`, stored encrypted values don't open with `encryption_key`: `<N> stored values don't open with encryption_key (<table>=<count>, …). If you changed encryption_key, set encryption_key_previous to the old key and restart. Setting encryption_key_previous can't help for values that neither key opens: enter those again (<what>, …); the start log names the apps and alert channels they belong to.` Older versions of an app's environment are only logged. Once while the counts stay the same. When the old key leaked, also set `encryption_key_previous_leaked: true` ([After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key)). See [the master key](./backup-and-recovery.md#change-the-key). | Yes, at a start without `encryption_key_previous` that finds none (`Every stored value opens with encryption_key again.`). A start that finds other counts resolves it with `The stored values that don't open with encryption_key changed; a new alert has the current count.` and raises a new one. |

The edge:

| Kind | Level | Raised when | Resolves |
|---|---|---|---|
| `edge_child_restarted` | `warning` | A package upgrade replaced files of the edge's Caddy or the L4 nginx, and Mooring restarted it. | No. |
| `edge_child_stale` | `warning` | Caddy or the L4 nginx runs replaced files and Mooring did not restart it. Gives the reason. | No. |
| `caddy_build_refreshed` | `warning` | Mooring replaced its own Caddy build after a server scan found a fixed vulnerability in it. | No. |
| `caddy_build_refresh_failed` | `warning` | That replacement failed. The installed build keeps running. At most once a day. Between `sudo mooring setup --yes` after a key change and the restart, the text asks for the restart ([The record of installed builds](./edge-certificates.md#the-record-of-installed-builds)). | No. |
| `caddy_build_refused` | `critical` | A file at `<data_dir>/bin/caddy` is not a build Mooring installed. Mooring does not run it; the edge uses the previous build or the system `caddy`, and a running Caddy is not stopped. When the record of installed builds was made with a key declared leaked ([After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key)), the edge uses the system `caddy` and the text ends `To install a fresh build recorded under encryption_key: sudo mooring setup --yes`. Not raised for a build that `sudo mooring setup --yes` recorded under the `encryption_key` the next restart uses: that build runs after the restart ([The record of installed builds](./edge-certificates.md#the-record-of-installed-builds)). Any other file at that path until the restart raises it. | Yes, when the file is a recorded build again or is removed. |
| `edge_catchall_dark` | `critical` | A base domain with a catch-all route does not serve its wildcard certificate. Names the base domain and the cause. | Yes. |
| `edge_route_not_served` | `critical` | The edge leaves out a hostname of a route or cert binding: it is the dashboard hostname, or its `ca` is not in `edge.cas`. One per hostname, with the fix. See [Hostnames the edge leaves out](./edge-and-tls.md#hostnames-the-edge-leaves-out). | Yes. |
| `edge_guard_served` | `warning` | The one-time scan at the first start of v0.42.0 found paths that apps served (answered `2xx` other than `204`, to a request other than `HEAD`) in the last 14 days and the [path guard](./edge-and-tls.md#path-guard) now answers `404` for. Names up to 10 hostname and path pairs, each path as the edge cleans it: `Since v0.42.0 the edge answers 404 for these paths, which apps served in the last 14 days: shop.example.com/.nojekyll, … (and <n> more). If an app must serve one, add it to path_guard_allow on that route in mooring.yaml and redeploy.` A path the app served on several hostnames of a catch-all is named once, followed by `(and 1 other host)`, `(and <n> other hosts)` or `(and 20 or more other hosts)`; the count includes the hostnames that asked for it before it was named. A target that doesn't start with `/` is named with a space after the hostname, as the app received it: `shop.example.com dump.sql`. When too many were found to name any, the list is replaced by `Since v0.42.0 the edge answers 404 for <n> paths that apps served in the last 14 days (too many paths were found to name them)`. Paths whose every answer of more than 0 bytes had the same size as the answers to 3 or more other guarded paths on their route are left out, and the alert adds `1 other path is left out: every answer to it had the same size as the answers to 3 or more other guarded paths on its route (an app answering every path with one page).` or `<m> other paths are left out: every answer to them had the same size as the answers to 3 or more other guarded paths on their route (an app answering every path with one page).`; with every path left out there is no alert. When the scan stopped early, the alert adds `The scan stopped early (<why>) after it read <read>, so there may be more; the start log lists what it found.`, where `<read>` is, for example, `the newest 7 hours in full and part of the 8 hours before`. Once per server. See [the upgrade to v0.42.0](./installation.md#keep-mooring-up-to-date). | No. |

Details: [Package upgrades of Caddy and nginx](./edge-and-tls.md#package-upgrades-of-caddy-and-nginx),
[Updating the build](./edge-certificates.md#updating-the-build),
[Catch-all routes](./edge-certificates.md#catch-all-routes).

Backups (see [Backup and recovery](./backup-and-recovery.md)):

| Kind | Level | Raised when | Resolves |
|---|---|---|---|
| `backup` | `warning` | The `backups.s3` bucket can't be used or uploads to it are failing: the check of the bucket failed (the list or the write), the provider refused an upload, or 3 uploads in a row failed. Backups are kept on the server. | Yes, when an upload works, or a check whose write test works (`The S3 bucket for backups (backups.s3) works again.`). |
| `backup` | `warning` | `backups.s3` is set and can't be used: the block is incomplete or not valid, or backups can't be encrypted. | Yes, by a start where the bucket works, or when the block is removed. |
| `backup` | `critical` | A backup of an app's data volume could not be made (`Backup failed`). | Yes, when that volume's next backup works (`Backup works again`). |
| `backup` | `warning` | A volume backup's file could not be opened for the upload. | Yes, when it opens (`Backup can be read for the off-box upload again`). |
| `backup` | `warning` | A volume backup is larger than 5 GiB and is not uploaded. It is kept on the server. | Yes, when that volume's backup is sent to S3 again (`Backup fits in one S3 upload again`). |
| `backup` | `warning` | One volume's upload failed 3 times in a row while the bucket is not failing (`Backup off-box upload keeps failing`). | Yes, when that volume's next upload works (`Backup off-box upload works again`). |
| `backup` | `warning` | The daily Mooring-state backup could not be made, or its file not opened. | Yes, when it is made and uploaded (`Mooring state backup can be made and read again`). |
| `backup` | `warning` | The daily Mooring-state backup is larger than 5 GiB and is not uploaded. | Yes, when it is sent to S3 again (`Mooring state backup fits in one S3 upload again`). |
| `backup` | `warning` | The upload of the daily Mooring-state backup failed 3 times in a row while the bucket is not failing (`Mooring state backup upload keeps failing`). | Yes, when an upload works (`Mooring state backup uploads work again`). |

Each row is alerted once per outage, with the first reason of the outage. A failed request to S3
is the bucket's alert (the first row), not one alert per volume:
[S3 bucket alerts](#s3-bucket-alerts).

Dashboard settings (see [Dashboard settings](./settings.md)):

| Kind | Level | Raised when | Resolves |
|---|---|---|---|
| `settings_changed` | `warning` | A save or restore on the Settings page, or a `mooring settings` command, changed a [security key](./settings.md#security-keys). Names the keys, the user and the version: `Security settings changed in the dashboard by <user>: <keys> (version N)` (`restored from version M` in place of `changed` after a restore), or ``security settings changed by cli:<user> with `mooring settings <command>` (version N): <keys>``. A `restore` or `reset` over a version this version of Mooring can't read sends ``security settings may have changed by cli:<user> with `mooring settings <command>` (version M replaces version N, which can't be read)`` when it names no key; while the newest version fails its [integrity check](./settings.md#integrity-check), it ends ``(version M replaces version T; compared with no settings: version N can't be read)``, T being the version that fails. Once per version. | No. |
| `settings_tampered` | `critical` | At a start or a reload, the newest stored settings version fails its integrity check. Mooring runs on `config.yaml` and the defaults. Once while it lasts. A start that finds it runs the alert engine also when `alerting.enabled` is off, unless `config.yaml` sets `alerting.enabled: false`, so this alert is sent. See [Integrity check](./settings.md#integrity-check). During a key change after a leak, a start or a reload whose newest version verifies only under the leaked `encryption_key_previous` sends `The newest dashboard settings (version N) stored in mooring.db are signed with encryption_key_previous, which is declared leaked, so Mooring does not use them and runs on config.yaml and the defaults alone. …` ([Versions signed with a leaked key](./settings.md#versions-signed-with-a-leaked-key)). That alert is raised once while it lasts, apart from the other, and has its own wording while the key change is unfinished. Raising it closes, without a notification, an open alert about a version that fails its check (`The newest dashboard settings are signed with a key declared leaked; the alert about that replaces this one.`) and an open leak alert in the other wording (`The key change is complete; the alert with the steps that apply now replaces this one.` or `The key change is not complete; the alert with the steps for that replaces this one.`). | Yes, every one that is open: at a start that finds a newest version that verifies (`The newest dashboard settings verify again; Mooring runs on them.`), and at a reload that applies one or a dashboard save or restore that then changes a key a reload applies (`The newest dashboard settings verify again; a config reload applied them. Settings that apply at a restart take effect at the next restart.`, followed by `Until then audit retention, app backup pruning and security-log retention stay paused.` when the process started while they failed). `sudo mooring settings restore` and `reset` do not resolve it. |

Security monitoring:

| Kind | Level | Raised when | Resolves |
|---|---|---|---|
| `security_log_archive_failed` | `warning` | The archive bucket can't be used or uploads to it are failing: the check of the bucket failed (the list, the write or the read), the provider refused a request of an upload, or 3 upload attempts in a row failed. See [S3 bucket alerts](#s3-bucket-alerts). | Yes, when an upload works, or a check whose write test works. |
| `security_log_archive_failed` | `warning` | Segments can't be uploaded for a cause on the server (the store, a segment or temp file, the encryption) for an hour, or with 6 segments waiting. See [S3 archive](./security-logs.md#s3-archive). | Yes, when an upload works (`Security-log uploads to S3 work again.`). |
| `security_log_archive_failed` | `warning` | `security_logs.archive.s3` loads and can't be used. | Yes, by a start where the bucket works, or when the block is removed. |
| `security_log_segment_changed` | `critical` | A sealed log segment changed on the server before upload, or its archive key holds another segment's seal. See [Archive seals](./security-logs.md#archive-seals). | No. |
| `security_logs_not_running` | `warning` | Security logs are on and could not start. Gives the error. | Yes, by the next start that works. |
| `security_detection_not_running` | `warning` | Detection is on and could not start. Events are collected and not checked. | Yes, by the next start that works. |
| `security_feeds_not_running` | `warning` | The [enrichment feeds](./security-logs.md#enrichment) could not start. | Yes, by the next start that works. |
| `security_detection` | `warning` (high), `critical` (critical) | A detection of severity high or critical. See [Severities and alerts](./security-detections.md#severities-and-alerts). | No. |
| `security_incident` | `warning` (high), `critical` (critical) | An incident reached high or critical. See [incident alerts](./security-incidents.md#alerts). | No. |
| `security_response` | `critical` (sign-out), else `warning` | An account was signed out, an hourly cap was reached, or automated response could not start. See [response alerts](./security-responses.md#alerts). | Only "could not start". |
| `security_blocking` | `warning` | The edge did not take the block list, the list is full, a CDN address was refused, or the list could not be read. See [response alerts](./security-responses.md#alerts). | Yes, except the CDN refusal. |

### S3 bucket alerts

Each configured S3 block has one alert: `backups.s3` (kind `backup`) and
`security_logs.archive.s3` (kind `security_log_archive_failed`). Every failed request to the
bucket counts toward that alert, whichever volume or segment it was for.

The alert is raised:

| When | Text starts with |
|---|---|
| The check of the bucket fails. It runs about 15 seconds after start: a list, then a zero-byte test object written, read back and deleted. | `The S3 bucket for backups (backups.s3) can't be used, so backups are kept on this server only:` |
| The provider refuses a request of an upload: 403; 404 `NoSuchBucket`; 404 with no S3 error code on an upload or a list; 301, 307 or 308; 400 `AuthorizationHeaderMalformed` or `IllegalLocationConstraintException`. Raised at the first refusal. | The same. |
| 3 upload attempts in a row fail for another reason (5xx, 429, a timeout, a connection error), with no working upload in between. The attempts are counted across all volumes and the Mooring-state backup, or across all segments. | `Uploads to the S3 bucket for backups (backups.s3) are failing, so backups are kept on this server only:` |

For the archive the texts are `The S3 bucket for the security-log archive
(security_logs.archive.s3) can't be used, so security logs are kept on this host only:` and
`Uploads to the S3 bucket for the security-log archive (security_logs.archive.s3) are failing, so
security logs are kept on this host only:`. The reason and what to do follow:

```text
The S3 bucket for backups (backups.s3) can't be used, so backups are kept on this server only: bucket <your-bucket> doesn't exist in us-east-1. What to do: create the bucket, or fix the name in config.yaml.
```

```text
Uploads to the S3 bucket for backups (backups.s3) are failing, so backups are kept on this server only: the storage provider is failing or throttling requests. What to do: usually temporary; the request is retried.
```

- The alert is sent once per outage. A re-check, a restart of Mooring, another volume or a backup
  interval does not send it again.
- The text is the first reason of the outage. When the reason changes, the Backups page, the
  Security logs page and the log show the current one.
- The alert is resolved once, when an upload works or a check's write test works. A check that
  fails, or a failed upload, resolves nothing. The recovery messages are
  `The S3 bucket for backups (backups.s3) works again.` and
  `The S3 bucket for the security-log archive (security_logs.archive.s3) works again.`
- While the check fails, it runs again every 10 minutes. A bucket whose uploads fail is not
  checked again: the next working upload resolves the alert. The Mooring-state upload is retried
  every hour, a segment upload within 30 minutes.
- A failed upload that does not raise the alert (the first or second in a row) shows on the
  Backups page: [The status line](./backup-and-recovery.md#the-status-line-on-the-backups-page).
- A key that can write and can't list, read (backups) or delete is not alerted. See
  [The bucket check at start](./backup-and-recovery.md#the-bucket-check-at-start).
- An alert row is deleted 7 days after it was sent. The running Mooring does not send the alert
  again for an outage longer than that, and still sends the recovery message. A Mooring restarted
  after those 7 days sends the alert once more while the outage lasts.
- A block removed from `config.yaml` resolves its alert at the next start: `backups.s3 is no
  longer set.` or `security_logs.archive.s3 is no longer set.`
- The sentences and what to do for each:
  [S3 problems](./backup-and-recovery.md#s3-problems-and-what-to-do).

Alerts for causes on the server, and for one upload among others that work, are separate. Each is
sent once per outage and resolved when what it names works again. None waits for the bucket's
alert, and none delays it.

| Alert | Raised when |
|---|---|
| `Backup failed: <app> volume <volume>: <error>` | The volume's backup could not be made. |
| `Backup off-box upload failed: <app> volume <volume> kept locally: <error>` | The backup's file could not be opened for the upload. |
| `Backup off-box upload failed: <app> volume <volume> kept locally: the backup is larger than 5 GiB, the most one S3 upload can hold. …` | The backup is over the single-upload limit. No request is sent. |
| `Backup off-box upload keeps failing: <app> volume <volume>: its last 3 uploads failed while other uploads to the bucket work. Last reason: …` | The volume's upload failed in 3 backups in a row, and the bucket's alert is not open. While the bucket's alert is open it is not raised; when that alert resolves and the volume still fails, it is raised at the volume's next failed upload. |
| `Mooring state backup upload failed: …` | The state backup could not be made or read, or is over 5 GiB. |
| `Mooring state backup upload keeps failing: Its last 3 uploads failed while other uploads to the bucket work. Last reason: …` | The same rule as for a volume, for the hourly retries of the state upload. |
| `Security logs can't be uploaded to S3 for a reason on this server, so the off-host copy is behind: …` | See the `security_log_archive_failed` rows above. |

- An alert of a volume or an app that no longer exists is closed at the next backup run that
  lists every app's volumes. No recovery message is sent for it.
- At start Mooring closes, without a message, alerts that nothing raises any more: the
  per-upload alerts of earlier versions (`Backup off-box upload failed` for a refused request,
  `Mooring state backup upload failed` for a refused request), the upload alerts when `backups.s3`
  is not set or not usable, and the volume alerts when scheduled backups are off.

A block that is set and can't be used raises the same alert once, with one of these reasons and
`What to do: run mooring config check, fix what it reports, then restart Mooring.`:

| Block | Reason |
|---|---|
| `backups.s3` | `backups.s3 in config.yaml is incomplete or not valid, so nothing is uploaded.` |
| `backups.s3` | `backups can't be encrypted on this server (encryption_key is not a usable key), so nothing is uploaded to backups.s3.` |
| `security_logs.archive.s3` | `security_logs.archive.s3 in config.yaml is incomplete or not valid, so nothing is archived.` |

## Custom rules

A rule watches one condition and alerts when it has held for a set time. Needs the `deployer` or
`owner` role.

1. Open **Alerts**, then **Rules**.
2. Click **+ Add a rule**.
3. Fill in the form (tables below) and click **Save rule**.

| Kind | Condition | Threshold |
|---|---|---|
| `container_down` | A service's container is not running. | None. |
| `host_cpu` | Server CPU use is above the threshold. | Percent. |
| `host_mem` | Server memory use is above the threshold. | Percent. |
| `host_disk` | Server disk use is above the threshold. | Percent. |
| `dep_down` | A dependency an app reports through its [ops endpoint](./app-ops-interface.md) is `down`. | None. |
| `restart_storm` | A container's restart count is at or above the threshold. | A count. |

| Field | Meaning |
|---|---|
| **Name** | A label for the rule. |
| **Scope** | Empty for every app, or one app's slug. Not used by the `host_` kinds. |
| **For seconds** | How long the condition must hold before the alert is sent. |
| **Level** | `warning` or `critical`. |
| **Channel** | One channel, or **All enabled channels**. |
| **Defer when the app self-alerts** | See below. |
| **Enabled** | Unticked rules are not evaluated. |

- Rules are evaluated every `alerting.eval_interval` (30 seconds).
- A rule's alert resolves by itself when the condition ends, with a recovery message.
- An app alerts by itself when its ops endpoint lists the capability `alerting`. For such an app a
  rule with **Defer when the app self-alerts** ticked is not evaluated while the ops endpoint
  answers.
- While that app's ops endpoint does not answer, only `container_down` rules are evaluated for it,
  whether deferred or not.
- **delete** removes a rule.

## Quiet hours

```yaml
alerting:
  enabled: true
  quiet_start_hour: 22
  quiet_end_hour: 7
```

| Key | Default | Meaning |
|---|---|---|
| `quiet_start_hour` | `-1` | Hour (0–23, server local time) at which quiet hours start. `-1` means no quiet hours. |
| `quiet_end_hour` | `-1` | Hour (0–23) at which they end. |

- The window runs from the start of the start hour to the start of the end hour. A start later
  than the end wraps past midnight: `22` and `7` cover 22:00–06:59.
- The same hour for both, or both keys left out, means no quiet hours.
- Any other value turns quiet hours off, and Mooring logs a `config:` warning at start.
- Critical alerts are sent at once, inside the window too.
- Every other alert is held while the window lasts, then sent when it ends, oldest first.

## Intervals and the heartbeat

```yaml
alerting:
  enabled: true
  eval_interval: 30s
  notify_min_interval: 5s
  dead_mans_url: "https://hc-ping.com/your-uuid"
  dead_mans_interval: 5m
```

| Key | Default | Meaning |
|---|---|---|
| `eval_interval` | `30s` | How often custom rules are evaluated. At most `1h`. |
| `notify_min_interval` | `5s` | Shortest time between two messages. At most `1h`. |
| `dead_mans_url` | none | URL Mooring requests as a heartbeat: `http://` or `https://` in printable ASCII characters (an international domain name in its `xn--` form), without a user name or password. Empty means no heartbeat. |
| `dead_mans_interval` | `5m` | Time between two heartbeat requests. At most `24h`. |

The heartbeat is a `GET` request to `dead_mans_url` at start and then every `dead_mans_interval`,
while the alert engine runs: with `alerting.enabled: true`, and after a start that found the stored
[dashboard settings](./settings.md#integrity-check) failing their integrity check. Point it at a service that alerts when the requests stop (for
example a check at [healthchecks.io](https://healthchecks.io)). That service then reports when
Mooring or the server is down.

## How notifications are sent

- Critical alerts are sent before any other pending alert.
- All pending notifications of one alert are sent as one message. It reports the alert's latest
  state and ends with a line such as `Fired and recovered 14 times since 23:04.`, or
  `Recovered at 23:00, then fired once.` when the first of them is a recovery.
- One alert is one rule on one target, or one built-in alert (for example the self-healing alert
  of one service).
- A combined message is critical when any notification in it is critical. It is sent at once,
  inside quiet hours too, when it holds a critical notification that was not sent yet.
- A critical raised for a service whose warning is being held sends one message that includes the
  warning. The warning is not sent again when quiet hours end.
- A self-healing alert's recovery is sent at the highest level the alert reached. A held warning
  that recovers during quiet hours is reported once when they end, with its recovery.
- A failed send is retried on the channels that failed only. After a restart of Mooring it is
  retried on every channel.
- A message that is not critical is tried 3 times, on the following send cycles. Mooring sends
  every 15 seconds and when an alert is raised.
- A critical message is retried 15 seconds after the first failure, then with the wait doubling up
  to one hour, until its notifications are 24 hours old.
- A message that still fails is dropped. Its notifications are reported with the alert's next
  message.
- Notifications still unsent 48 hours after they were raised are dropped, also while
  `alerting.enabled` is `false`. Sent and dropped notifications are kept for 7 days.
- When Mooring cannot record a self-healing alert (for example the disk is full), it tries again on
  every check. Only the service's latest state is recorded.

## Acknowledge and silence

The **Alerts** page lists the open alerts of custom rules under **Open alerts**. Open problems are
also on the **Incidents** page.

| Action | What it does |
|---|---|
| **ack** | Marks the alert as seen. |
| **silence 1h** | Drops the alert's notifications that are waiting to be sent and every notification it raises in the next hour, also when it resolves and fires again in that hour. |

Needs the `deployer` or `owner` role.

## When an app is deleted

[Deleting an app](./gitops.md#delete-an-app) removes its alerts, sent or not:

- The rules whose **Scope** is the app, with their alerts.
- The alerts of the other rules on the app's services (target `<app>/<service>`).
- The built-in alerts about one of its services (target `<app>/<service>`): self-healing,
  `scale_refused_no_capacity`, `route_error_rate`, `image_update_available`, and the
  `security_detection` alerts of a service's [ops alerts](./app-ops-interface.md#alerts).
- The built-in alerts about the app (target `<app>`): `deploy_problems`, `edge_unroutable`,
  `edge_route_not_served`, `cert_binding_not_copied`, `scheduled_task`, `scheduled_task_skipped`,
  `image_vulnerabilities`, and the `security_detection` alerts of the app-level ops alerts.

Every other built-in alert is kept, also when its target is the app's name. An app named
`backups`, `settings`, `security-logs`, `blocklist`, `respond`, `caddy`, `nginx-l4`, `disk`,
`mooring` or `host` is deleted without Mooring's alerts of that target. An app named `host` is
deleted without the alerts of the `host_` rules.
