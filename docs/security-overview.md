# Security monitoring

Mooring collects the logs of your apps, the edge, Mooring itself and the server into one security
log, removes secrets and personal data, and keeps the result searchable on the server. Detection
rules run over every event; related detections are grouped into incidents and sent to your alert
channels. Mooring can also block an attacking address at the edge. This page shows how the parts
fit together, how to check that they work, and which page documents each part.

Only a user with the **owner** role can open the security pages.

---

## How the parts fit together

```
app output        ─┐
edge access log   ─┤                        ┌─> stored on the server ─> S3 archive
Mooring audit log ─┼─> parse, redact, enrich┼─> detection rules ─> detections ─> incidents ─> alerts
host logs         ─┘                        │                          └─> responses ─> edge block list
                                            └─> log patterns ─> detections
```

| Stage | What happens | Page |
|---|---|---|
| Collection | App output, one event per edge request, Mooring's audit events, and `sshd`, `sudo`, `su`, account changes and Fail2Ban from the host logs. | [Security logs](./security-logs.md#what-is-collected) |
| Redaction | Secrets are replaced with `[redacted]`; emails, phone numbers and device IDs are stored as keyed hashes; coordinates are dropped. | [Security logs](./security-logs.md#redaction) |
| Enrichment | Country, city, network and threat-intelligence lists are added for each event's IP address. | [Security logs](./security-logs.md#enrichment) |
| Store | Hourly compressed files under the data directory, searchable for 14 days. | [Security logs](./security-logs.md#storage-on-the-server) |
| S3 archive | Each hour is uploaded encrypted to your bucket and kept for 365 days. | [Security logs](./security-logs.md#s3-archive) |
| Detection | 50 built-in rules and your own rules run over every event. A rule that fires records a detection. | [Security detections](./security-detections.md) |
| Incidents | Detections of the same account or address within 24 hours become one incident with a timeline, a state and one alert. | [Security incidents](./security-incidents.md) |
| Log patterns | Log lines are grouped into templates; a new template or a spike of a known one is a detection. | [Log patterns](./security-patterns.md) |
| Response | A rule can block an address at the edge or sign a Mooring account out, as a recommendation or automatically. | [Automated response](./security-responses.md) |
| Block list | The addresses the edge answers with `403`, placed by a response or by hand. | [Automated response](./security-responses.md#the-block-list) |

## What is on by default

| Part | Default | Turned on or off with |
|---|---|---|
| Collection, redaction, the store | on | `security_logs.enabled` |
| Host logs | on | `security_logs.host_logs.enabled` |
| GeoIP, Spamhaus and Tor feeds | on | `security_logs.feeds.geoip`, `security_logs.feeds.spamhaus`, `security_logs.feeds.tor` |
| DShield feed | off | `security_logs.feeds.dshield_contact` (an email address turns it on) |
| S3 archive | off | `security_logs.archive.s3` |
| Detection rules and incidents | on | `security_logs.detection.enabled` |
| Log patterns | on | `security_logs.detection.patterns.enabled` |
| Automated response | `block`: automatic blocks at the edge; sign-outs wait as recommendations | `security_logs.response.mode` (`off`, `recommend`, `block` or `enforce`) |
| Path guard: the edge answers `404` for hidden files, dumps and key files | on | `path_guard` and `path_guard_allow` on a route in `mooring.yaml` ([Path guard](./edge-and-tls.md#path-guard)) |
| Manual blocks on the block list | available | always; needs `edge.mode: managed` |
| Blocking on L4 listeners | off | `security_logs.blocking.l4` |

Detection needs collection, log patterns and automated response need detection. Alerts go to the
channels configured in [Alerts](./alerting.md); without a channel, detections and incidents are on
the dashboard only.

## Check that it works

Security monitoring runs after installation without any configuration.

1. Run `sudo mooring doctor`. The lines `adm group`, `journal` and `memory max` report whether the
   service can read the host logs and has its memory limit. Each failing line prints its fix.
2. Sign in to the dashboard as an owner and open **Security logs** in the sidebar.
3. Scroll to **Collection**. Each of `app`, `edge`, `mooring` and `host` shows **Collecting** in
   the State column; the Last event column shows `No events yet` until its first event. Your
   sign-in is already an event: search `kind:mooring.login`.
4. Open the **Detections**, **Incidents**, **Patterns**, **Responses** and **Rules** tabs. A page
   that shows **Detection is off** or **Log patterns are off** names the key to set.

When it does not work:

| What you see | Do this |
|---|---|
| **Security logs are off** | Set `security_logs.enabled: true` (step below) and restart Mooring. |
| A source shows **Not collecting** with a reason | Follow the reason. For `permission denied`, see [Host log access](./security-logs.md#host-log-access). |
| The banner **Collection problem** | Read the row it names under **Collection**. |
| A `security_logs_not_running` alert | Collection is on but did not start. Run `sudo mooring doctor`, fix the cause and restart Mooring. |

To change a setting:

1. Run `sudo mooring config edit` and edit the `security_logs` block.

   ```yaml
   security_logs:
     enabled: true
   ```

2. Save and close the editor. Mooring checks the file and prints what applies the change. Every
   `security_logs` key is listed under `restart`.
3. Run `sudo systemctl restart mooring`. A reload does not apply `security_logs` keys.

Next steps: [add the S3 archive](./security-logs.md#set-up-the-archive),
[log security events from your app](./security-logs.md#log-security-events-from-your-app), and
[choose the response mode](./security-responses.md#the-response-mode).

## Resource use

| Resource | Use | Reduce it with |
|---|---|---|
| Memory | The systemd unit caps Mooring and the processes it runs at `MemoryMax=1G`, with `GOMEMLIMIT=600MiB`. | |
| Collector queue | 8,192 events and 64 MiB of line text. Lines past that are dropped and counted. | |
| CPU, log patterns | At most 5% of one CPU core. | `security_logs.detection.patterns.max_cpu_percent` (1–25), or `security_logs.detection.patterns.enabled: false` |
| Disk, events | At most 10,240 MB for 14 days of events. | `security_logs.hot_max_disk_mb` (256 and up), `security_logs.hot_retention` (1d–90d) |
| Disk, detections | `detect.db` holds at most 512 MiB of data. | |
| Disk, feeds | About 140 MB, almost all of it the two GeoIP databases. | `security_logs.feeds.geoip: false` |
| Full disk | At `server.disk_gc_threshold` (default 75%) uploaded hours are removed first; then new events are not stored until usage falls. | |
| Network | Feed downloads once a day (Tor: every 6 hours); one archive upload per hour. | `security_logs.feeds.*` |
| Edge reloads | The edge reloads its config when the block list changes, at most once a minute. | `security_logs.response.mode` |

Details: [Resource use](./security-logs.md#resource-use), [CPU budget](./security-patterns.md#cpu-budget),
[Storage and retention](./security-detections.md#storage-and-retention).

## Where the data is

| Data | Location | Readable by |
|---|---|---|
| Events (hourly segments, the index) | `<data_dir>/security-logs/segments/`, `<data_dir>/security-logs/security.db` | `root` and the `mooring` user (directory mode `0700`) |
| Detections, incidents, risk scores, what rules learned, log patterns | `<data_dir>/security-logs/detect.db` (mode `0600`) | `root` and the `mooring` user |
| GeoIP databases and threat-intelligence lists | `<data_dir>/security-logs/feeds/` | `root` and the `mooring` user |
| Rule settings, custom rules, mutes, responses, the block list | Mooring's database (`mooring.db`), included in the [Mooring-state backup](./backup-and-recovery.md) | `root` and the `mooring` user |
| The archive | `<prefix>v1/YYYY/MM/DD/HH/` in your bucket, encrypted with `encryption_key` | Whoever can read the bucket and has `encryption_key` |

`<data_dir>` is `/var/lib/mooring` by default. On the dashboard, only owners can open the security
pages; every search, export and change is recorded in Mooring's audit log.

## Find the right page

| I want to | Page |
|---|---|
| Search or export events | [Search](./security-logs.md#search), [Export](./security-logs.md#export) |
| Have my app's sign-ins and admin actions detected | [Log security events from your app](./security-logs.md#log-security-events-from-your-app) |
| Keep logs off the server for a year | [S3 archive](./security-logs.md#s3-archive) |
| Download and check archived logs | [Read the archive](./security-logs.md#read-the-archive) |
| Keep a field out of the logs, or keep one in | [Redaction](./security-logs.md#redaction) |
| Fix a host log that is not read | [Host log access](./security-logs.md#host-log-access) |
| See what was detected | [Detections](./security-detections.md#review-a-detection) |
| Stop a noisy rule, or change its threshold | [Tune a built-in rule](./security-detections.md#tune-a-built-in-rule) |
| Write my own rule | [Add a custom rule](./security-detections.md#add-a-custom-rule) |
| Work through an incident | [Handle an incident](./security-incidents.md#handle-an-incident) |
| Stop alerts for a known-good account or address | [Mark a false positive](./security-incidents.md#mark-a-false-positive) |
| See new or spiking log lines | [Log patterns](./security-patterns.md) |
| Block an address now | [Block an address by hand](./security-responses.md#block-an-address-by-hand) |
| Have attackers blocked automatically, or not | [The response mode](./security-responses.md#the-response-mode) |
| Unblock an address | [Remove a block](./security-responses.md#remove-a-block) |
| Run Fail2Ban on the same server | [Fail2Ban](./security-responses.md#fail2ban) |

## Configuration blocks

All keys are under `security_logs` in `/etc/mooring/config.yaml`. Every one is read at startup.

| Block | Sets | Documented in |
|---|---|---|
| `security_logs.enabled` | Collection, and everything that depends on it. | [Security logs](./security-logs.md#configuration) |
| `security_logs.hot_retention`, `security_logs.hot_max_disk_mb` | How long and how much is kept on the server. | [Security logs](./security-logs.md#configuration) |
| `security_logs.archive` | The S3 archive and its retention. | [Security logs](./security-logs.md#s3-archive) |
| `security_logs.pii` | Field names to hash, drop or keep. | [Security logs](./security-logs.md#redaction) |
| `security_logs.host_logs` | Which host logs are read. | [Security logs](./security-logs.md#host-log-access) |
| `security_logs.feeds` | The GeoIP and threat-intelligence downloads. | [Security logs](./security-logs.md#enrichment) |
| `security_logs.detection` | Detection rules on or off. | [Security detections](./security-detections.md#configuration) |
| `security_logs.detection.patterns` | Log patterns: on or off, CPU budget, excluded apps. | [Log patterns](./security-patterns.md#configuration) |
| `security_logs.response` | The response mode and the hourly caps. | [Automated response](./security-responses.md#configuration) |
| `security_logs.blocking` | Block list limits, L4 blocking, addresses never blocked. | [Automated response](./security-responses.md#configuration) |

## Turn everything off

1. Run `sudo mooring config edit` and set `security_logs.enabled` to `false`.
2. Run `sudo systemctl restart mooring`.

Collection, the feeds, detection, incidents, log patterns and automated response stop, and the
automatic blocks in force are removed at that start. Files under `<data_dir>/security-logs/` and
objects in the bucket are left as they are. The block list keeps working for manual blocks.

To turn off one part only, use its key from [What is on by default](#what-is-on-by-default).
