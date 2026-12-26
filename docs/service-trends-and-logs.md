# Service trends and logs

Each service has its own page (open an app, then a service). Alongside its status and controls, the
page shows trend charts and a searchable log history.

See also: [Errors](./errors.md) · [Scaling and self-healing](./scaling-and-self-healing.md) · [Server tab](./server-tab.md)

---

## Trend charts

The **Trends** section shows five charts for the last hour, 24 hours or 7 days. Pick the range in the
**Range** list; the page address keeps it (`?range=1h`, `24h` or `7d`). Each chart has at most 240
points.

| Chart | Shows | One point covers (1h / 24h / 7d) |
|---|---|---|
| **CPU** | CPU use (%) | 20 seconds / 6 minutes / 42 minutes |
| **Memory** | Memory use | 20 seconds / 6 minutes / 42 minutes |
| **Requests/s** | Requests per second at the managed edge | 1 / 6 / 42 minutes |
| **p95 latency** | 95th-percentile request time at the edge (ms) | 1 / 6 / 42 minutes |
| **Edge errors/min** | 4xx and 5xx responses the edge returned, per minute | 1 / 6 / 42 minutes |

A CPU and memory point covers at least two `monitor.poll_interval`s. Hover a chart to read the value
at a point in time. The number above a chart is its newest point. The charts refresh every 10 seconds
(1h), every minute (24h) or every 5 minutes (7d). They do not refresh while the browser tab is hidden
or the browser window is not focused, and refresh at once when it is focused again.

Requests/s and edge errors per minute count only the point's measured minutes (below), so the newest
point, which is still filling, and a point with unmeasured minutes read at the same scale as a complete
one. p95 latency and the request and error counts include every minute. A rate under 0.01/s is shown
with two significant digits (`0.0042/s`).

A minute is written a few seconds after it ends. On every range (1h, 24h and 7d), when the newest
point of a request chart has no measured minute, the number above the chart shows the point before it;
if that point has none either, it shows `—`. On the 1h range this happens for a few seconds after each
minute, until the minute that just ended is written.

Data sources:

- **CPU and memory** come from the per-container metrics Mooring records for the Overview. For a
  scaled service they are the average across its running copies. A point with no sample from a
  running copy is a gap.
- **Requests, p95 latency and edge errors** are counted per minute from the managed edge's access
  log and stored in Mooring's database. Request history starts with Mooring 0.40.0.
- WebSocket and event-stream (`text/event-stream`) requests are counted when the connection closes
  and are not included in latency. A point with only such requests has no p95 and reads
  **counted, not timed**.
- Requests through a [catch-all route](./edge-certificates.md#catch-all-routes) count for the
  route's service while the edge serves the route (its base domain has `dns01` and
  `catch_all: true`).
- The edge's own `http://` to `https://` redirects, the `403` answers to
  [blocked addresses](./edge-and-tls.md#requests-from-blocked-addresses) and the `404` answers of
  the [path guard](./edge-and-tls.md#path-guard) (with Caddy 2.8.0 or later) are not counted.
- Mooring checks the access log when it starts and 2 seconds after each minute. A minute is measured
  only when a check at or before the minute's start found the log on, every check from then until the
  first check that started after the minute ended found it on, and no two checks in a row were more
  than 75 seconds apart. Other minutes are gaps:
  - minutes when Mooring was not running or the access log was off;
  - the minutes in which Mooring started or stopped or the access log was turned on or off. After the
    log is turned on, the first measured minute can start up to 2 minutes later;
  - minutes between two checks more than 75 seconds apart, for example while Mooring was paused or
    short of CPU, or after the system clock was set forward;
  - after the system clock is set back: a minute that holds requests from before and after the
    change, and every minute until the clock is past the time of the last check before the change.
    The first measured minute after that can start up to 2 minutes later. A change of less than a
    second is not always noticed.
- Both are kept for `monitor.metrics_retention` (default 7 days).

When the service's requests are not being recorded, the page says why above the charts. The request
charts still show the minutes recorded before, for example before the access log was turned off or a
route was removed.

| Message | When |
|---|---|
| Request history needs Mooring's managed edge: … | `edge.mode: external`, or Mooring could not take over the edge on this server (the reason follows). |
| This service has no enabled HTTP route on the edge. | The service has no enabled route. A catch-all route counts only while the edge serves it (its base domain has `dns01` and `catch_all: true`). A route the edge does not serve also doesn't count: one on the dashboard hostname, or one whose `ca` is not in `edge.cas`. Traffic through an L4 port is not logged. |
| The edge access log is off, so requests are not recorded. | `server.route_error_log_enabled: false`, security logs are not collecting, and no scaling policy uses `source: edge`. While the scaling policies can't be read from the database, the access log keeps the setting it had. |

No configuration is required; the charts appear on every service page.

## Log history and search

**View logs** live-tails a service's output and retains nothing. **Log history** searches captured
output.

When log capture is enabled, Mooring records each running service's stdout/stderr into a searchable
history. The Log history page supports:

- **text filter** — a line must contain every word entered;
- **time range** — 15 minutes, 1 hour, 6 hours, 24 hours, 7 days, 30 days, or all retained (only the
  ranges within the service's retention are listed);
- **copy filter** — one replica of a scaled service, or all merged (the default).

The page shows at most 2000 matching lines at a time; narrow the filter or range to see older matches.

One search reads at most 64 MiB of captured output and runs for at most 5 seconds, waiting for a free
search slot included (at most 4 searches run at once). A search that reaches either limit, or whose
page is closed, stops: the page shows the most recent matches found so far and asks you to narrow the
filter or range.

Each line is shown on a single row. Click a line to open its full content in a dialog.

Lines are color-coded by severity, detected from the line's level keyword (`error`, `warn`, `debug`,
…) or a status field (`statusCode` / `status` = a 5xx/4xx value): error / 5xx in red, warning / 4xx in
amber, debug dimmed, everything else normal. Only a status **field** counts — a bare number elsewhere
(a response time, a byte count) is not mistaken for a status. The live **View logs** tail uses the
same coloring.

The text filter is word-AND: a line must contain every word, in any order — so `statusCode 502`
matches a line containing both `statusCode` and `502`, even when they aren't adjacent.

Each 4xx/5xx entry on the [Errors](./errors.md) page has an **app logs** link that opens the service's
logs around that entry's timestamp.

The list updates live (every few seconds) unless you opened it from an Errors entry, which shows a
fixed window around that request's time instead.

Capture begins when a service starts running. When a copy restarts, or Mooring itself is stopped and
started again, capture resumes after the copy's last captured line: output written in between is read
back, at most the copy's last 1000 lines. A copy not seen running for 24 hours starts over from the
time Mooring started. All copies of a service share one history. A service accepts up to 200 lines per
second, lines read back included; lines beyond that are dropped and replaced with a
`… N line(s) dropped` marker. Lines longer than 8 KiB are cut.

For comparison, the live **View logs** tail shows roughly the last 300 lines from Docker and then
streams new ones, but retains nothing — close it and it's gone. Log history is the retained,
searchable copy.

The live log stream sends a `: ping` comment after 20 seconds without output.

## Retention

By default each service keeps the last **48 hours**, up to its most recent **2000 lines** — whichever
is reached first. The Log history page shows the service's current window and line cap.

A service can keep more (or less) with `logs:` in its `mooring.yaml` (see
[the definition file](./definition-file.md)):

```yaml
spec:
  compose:
    services:
      api:
        logs:
          retain: 30d        # duration: 72h, 30d, …
          max_lines: 200000
```

Omit a field for the default. Each value is capped by the server's limits in
`/etc/mooring/config.yaml`; PR previews always use the default.

If the app's deployed definition can't be read, a service keeps the last retention Mooring read for it.
A service whose retention has not been read since Mooring started gets the default (48 hours, 2000
lines) from the first maintenance pass (within 30 seconds of the start) until the definition can be
read again.

| Key (`server:`) | Default | Range | Meaning |
|---|---|---|---|
| `service_log_max_retain` | `30d` | `1h`–`365d` | longest `logs.retain` any service gets |
| `service_log_max_lines` | `200000` | `100`–`10000000` | most `logs.max_lines` any service gets |
| `service_log_max_disk_mb` | `2048` | `64`–`102400` | disk space for all captured logs together |

Storage:

- Captured lines are stored under `<data_dir>/service-logs/<app>/<service>/` as JSONL files, separate
  from Mooring's database. Lines are written to disk every 30 seconds, or sooner for a busy service.
- Each copy's position (the time of its last captured line) is kept in `<data_dir>/log-cursors.json`,
  written within 10 seconds of a change and at shutdown. If Mooring stops without writing it, up to
  10 seconds of output can be captured twice.
- Old lines are removed a file at a time, so a service can briefly hold somewhat more than its limits
  on disk; search never shows lines outside the service's window or line cap.
- When all captured logs together exceed `service_log_max_disk_mb`, the oldest files are removed
  first, whichever service they belong to.
- When the filesystem holding the data directory is at or above `server.disk_gc_threshold` (default
  75%), capture pauses: new lines are dropped, and every service's history is cut back to the default
  (48 hours, 2000 lines). The Log history page shows a notice while this lasts. Capture resumes
  once usage drops below the threshold, and a `… N line(s) dropped` marker records the gap.

Retention changes in `mooring.yaml` apply within a minute of the deploy. The `server:` keys are read
at start-up: restart Mooring after changing them.

## Configuration

Log capture is **on by default**. Captured files are `0600` in `0700` directories inside Mooring's
data directory, and are readable only by an authenticated operator. Capture writes the app's own
output to disk, so it can contain any secrets the app prints.

To disable it, set in `/etc/mooring/config.yaml` and restart Mooring:

```yaml
server:
  service_log_enabled: false
```

When disabled, Mooring removes all captured logs on the next start. Only output produced while
capture is enabled is retained. Deleting an app removes its captured logs at once. Output for an app
of the same name is not captured for 2 minutes after the delete.
