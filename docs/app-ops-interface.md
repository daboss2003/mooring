# The app ops interface

A service can expose a small HTTP ops endpoint. Mooring reads it and shows the service's dependency
health, queues and metrics on the service's page. The same values can drive
[auto-scaling](./scaling-and-self-healing.md#signals-and-thresholds) and [alerts](#alerts). It is
off until a service sets `ops_interface.enabled: true`.

See also: [`mooring.yaml` reference](./definition-file.md#ops-interface) ·
[Secrets and config files](./config-files-and-secrets.md)

---

## Turn it on for a service

1. Implement the endpoints below in the service.
2. Declare a secret and the `ops_interface` block in `mooring.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: shop
   spec:
     secrets:
       - name: OPS_SECRET
     compose:
       services:
         api:
           image: ghcr.io/example/shop-api:1.4.0
           ports:
             - internal: 8080
           ops_interface:
             enabled: true
             base_url: http://api:8080
             base_path: /ops
             secret_header: X-Ops-Secret
             secret: OPS_SECRET
             mode: auto
             adapter: ops.v1
   ```

3. Set the value of `OPS_SECRET` on the app's **Environment** page.
4. Deploy the app.
5. Open the app, then click the service's name. The page shows a **RICH** badge with one tile per
   dependency, one card per metric group, and the queues.

| Key | Meaning |
|---|---|
| `base_url` | `http://<service>:<port>` of the service inside the app. Not `localhost` or a loopback address. |
| `base_path` | Optional prefix of the endpoints below. |
| `secret_header` | Header in which Mooring sends the secret on every request. |
| `secret` | Name of a `spec.secrets` entry. Its value is the secret. |
| `mode` | `auto`, `rich` or `basic`. See [Modes](#modes). |

- Each service is probed separately and has its own ops view.
- A service without an ops endpoint, or one whose answer does not match, shows its container
  status only.
- Have the service refuse requests that do not carry the secret in `secret_header`.

### The app-level form

`spec.ops_interface` (one block for the whole app) takes the same keys. Use the per-service form
for new apps. The app-level form can also be set in the dashboard:

1. Open the app and click **ops config**.
2. Tick **Enable ops probing for this app** and fill in **Base URL**, **Mode**, **Base path** and
   **Secret header name**.
3. Enter the **Shared secret** (at least 16 characters). Leave it empty to keep the stored one;
   tick **Clear the stored secret** to remove it.
4. Click **Save ops config**.

The secret is stored encrypted and is not shown again. Saving needs the `deployer` or `owner` role.
The ops settings of a protected project (Mooring's own projects and
[`protected_projects`](./host-file.md)) can't be changed. Its **Ops config** page shows them
without a form. A save sent anyway answers `403` with `protected project`, and an
`ops_config_set` audit entry with outcome `deny` is written.

The saved settings, without the secret's value, are also written into the app's stored
`mooring.yaml`, when it has one. When another dashboard save or a deploy stores the app's
`mooring.yaml` while the save runs, they are written into that newest version once more, with the
ops settings as stored at that moment. When another save or deploy comes in between again, the
settings apply but are not written there, and Mooring's log has
`ops write-back: could not save canonical (ops config applied)`.

## What the service implements

All paths are under `base_path`. Mooring treats every answer as untrusted: its size, its form and
the number of its elements are limited, and a part that does not match is left out.

### Discovery

`GET /.well-known/ops`, used with `mode: auto`:

```json
{ "opsInterfaceVersion": "1.0", "capabilities": ["health", "queues", "metrics"], "basePath": "/ops" }
```

Mooring reads major version 1. List only the capabilities the service implements.

### Health

`GET {basePath}/health/live`, capability `health`. Each entry of `details` is one tile:

```json
{
  "status": "ok",
  "details": {
    "postgres": { "status": "up", "message": "" },
    "redis":    { "status": "degraded", "message": "high latency" }
  }
}
```

A `status` of `up`, `down` or `degraded` is shown as such; any other value is shown as `unknown`.

### Metrics

`GET {basePath}/metrics`, capability `metrics`. Each group is one card. `value` is a string or a
number; `unit` and `status` are optional.

```json
{
  "groups": [
    { "title": "Database", "items": [
      { "label": "Connections", "value": 12, "status": "up" },
      { "label": "Slow queries (1m)", "value": 3, "unit": "/min", "status": "degraded" },
      { "label": "Pool wait p95", "value": 4.1, "unit": "ms" }
    ]},
    { "title": "Cache", "items": [
      { "label": "Hit rate", "value": 94.2, "unit": "%" },
      { "label": "Keys", "value": 18234 }
    ]}
  ]
}
```

At most 64 groups with 64 items each are read. Longer strings are cut.

### Queues

`GET {basePath}/queues`, capability `queues`:

```json
{ "queues": [ { "name": "default", "isPaused": false, "counts": { "waiting": 3, "active": 1, "failed": 0 } } ] }
```

At most 64 counts per queue are read. Any answer may be wrapped as
`{ "status": ..., "data": ... }`; Mooring reads `data`.

### Queue actions

When the service also accepts `POST {basePath}/queues/{queue}/{action}` with `action` one of
`pause`, `resume` and `retry-failed`, the service's page shows these three buttons next to each
queue.

- Mooring sends the request to the same service, with `secret_header`. Answer `2xx` on success.
- Each action writes an `ops_queue_<action>` entry to the audit log.
- The buttons need the `deployer` or `owner` role. Mooring's own projects have none.

## Modes

| Mode | Behaviour |
|---|---|
| `auto` | Reads `/.well-known/ops` and uses the capabilities it lists. |
| `rich` | Skips discovery and reads `health/live`, `queues` and `metrics` directly. |
| `basic` | Does not probe. The service shows its container status only. |

## Alerts

`alerts` in an `ops_interface` block (per service or app-level) declares conditions on the values that endpoint reports. Mooring reads the values in the background and records a [detection](./security-detections.md) when a condition holds.

Example for a DNS resolver:

```yaml
ops_interface:
  enabled: true
  base_url: http://resolver:8081
  base_path: /ops
  secret_header: X-Ops-Secret
  secret: OPS_SECRET
  alerts:
    - { name: ratelimit-drops, metric: { group: Limiter, label: Ratelimit drops }, when: increases, window: 5m }
    - { name: qps-spike, metric: { queue: dns, count: qps }, when: above_usual, factor: 5, min: 200, window: 2m }
    - { name: allowlist-refusals, metric: { group: Limiter, label: Refused (allowlist) }, when: increases, value: 100, window: 5m, severity: medium }
    - { name: empty-questions, metric: { group: Limiter, label: Empty questions }, when: increases, value: 100, window: 5m, severity: medium }
```

### Keys

| Key | Value | Default |
|---|---|---|
| `name` | `[a-z0-9][a-z0-9-]{0,47}`, unique within the `ops_interface` | required |
| `metric` | `{ group, label }` or `{ queue, count }` (see below) | required |
| `when` | `increases` \| `above` \| `above_usual` | required |
| `value` | number. `increases`: the rise that fires, `>= 0`. `above`: the limit, required and not `0` | `0` (`increases`) |
| `factor` | number, `1.5`–`1000` (`above_usual` only) | `5` |
| `min` | number, `>= 0` (`above_usual` only) | `0` |
| `window` | duration, `30s`–`24h`; `above_usual` at most `23h` | `5m` (`increases`), `1m` (`above`, `above_usual`) |
| `severity` | `low` \| `medium` \| `high` \| `critical` | `high` |

An `ops_interface` has at most 16 alerts, and alerts need `enabled: true`. An app declares alerts on at most 8 `ops_interface` blocks, the app-level one and the services' together. `value` is refused on `above_usual`; `factor` and `min` are refused on `increases` and `above`. With `mode: basic` Mooring doesn't probe the endpoint, so its alerts don't run.

While the app-level `spec.ops_interface` declares alerts, the dashboard's ops settings refuse to turn the ops interface off. Remove the alerts from `mooring.yaml` and deploy first.

### Metric references

- `{ group: <title>, label: <label> }` — one item of `GET {basePath}/metrics`: the group's `title` and the item's `label`. The item's `value` must be a number or a numeric string; any other value is skipped.
- `{ queue: <name>, count: <key> }` — one count of `GET {basePath}/queues`: the queue's `name` and a key of its `counts`.

Names are matched exactly, case included. Each is 1–128 bytes, with no control characters and no leading or trailing space. A reading that doesn't include the value, and a failed probe, add nothing to the history.

### Conditions

- **`increases`** — the value rose by more than `value` over the last `window`, counted from the last reading at or before `window` ago. That reading must be at most 1 minute older than `window` (one missed reading); after a longer gap in the readings the alert can't fire until the readings reach back `window` again. The rise is added up reading by reading. A reading lower than the one before it is a counter reset (the app restarted): the rise to that reading counts from 0, so a restart is never a negative rise. The alert can't fire until the history reaches back `window`. Use it for counters.
- **`above`** — the value stayed above `value` for the whole `window`: every reading in the last `window`, and the last reading before it, is above `value`, and no two of those readings are more than 1 minute apart. A reading equal to `value` is not above it.
- **`above_usual`** — the value stayed above `max(factor × usual, min)` for the whole `window`, read the same way as `above`. `usual` is the median of the readings from the last 24 hours, leaving out the last `window`. The alert can't fire until the history reaches back one hour more than `window`. Use `min` to ignore spikes from a low usual level (a usual level of 0 makes `min` the limit).

The history covers 24 hours and is kept in memory only: it starts again when Mooring restarts, when an alert's `metric` changes, and when the container Mooring reads the values from changes.

### Polling and detections

- Mooring evaluates the alerts every 30 seconds. Each `ops_interface` with alerts is probed for this in the background, one at a time, with a 6-second timeout, the same way the service page probes it. The app-level `spec.ops_interface` is probed with the dashboard's ops settings (its base URL, secret header and secret).
- When `base_url` names a service, Mooring reads one running copy of it: the copy it read last while that copy runs, otherwise the copy the service page reads. After 3 failed probes of that copy in a row, while another copy runs, Mooring reads the running copy with the lowest address among the others. When the copy changes (a scale-down removed it, a deploy recreated it, its probes kept failing), the history of that `ops_interface`'s alerts starts again; values of two copies are never compared.
- No probe starts later than 20 seconds into a round; the `ops_interface` blocks left out are probed first in the next round. Each app gets an equal share of a round's time: the next probe is always of the app whose probes have taken the least time so far in that round.
- A failed probe adds nothing to the history and is logged at most every 15 minutes. An endpoint whose probes keep failing is tried 1, 2, 4, 8 … rounds apart, at least every 10 minutes; the first good probe ends the wait.
- Mooring evaluates at most 256 alerts across all apps, in app-name order; the `ops_interface` blocks beyond that are skipped and logged.
- An app whose stored definition can't be read (it fails its integrity check or no longer validates) is skipped and logged; the other apps' alerts keep running, and the skipped app's history is kept.
- A firing records a detection with rule ID `ops:<app>/<service>/<name>` (`-` in place of the service for the app-level `ops_interface`) and a one-line summary, for example `Limiter / Ratelimit drops rose by 1243 in 5m (now 98123)`, `queue dns qps 2140 for 2m, usual 180 (×11.9)` or `Upstream / Errors above 50 for 1m (now 75)`.
- While the condition keeps holding, Mooring records it again at most once per `window` or 15 minutes, whichever is longer. A record within an hour of the detection's last one adds 1 to that detection's count; a later one starts a new detection. When the detection engine's queue is full, a record is lost and the next one follows after the same interval.
- `severity: high` also sends a warning alert and `severity: critical` a critical alert to the alert channels; `low` and `medium` are shown on the Detections page only. See [Security detections](./security-detections.md).
- Alerts run only while detection is on.
