# Scaling and self-healing

How to run several copies of a service, by load (auto-scaling) or as a fixed number, and how
Mooring restarts services that fail (self-healing). Auto-scaling is off until a service has an
enabled policy. Self-healing is always on.

See also: [`mooring.yaml` reference](./definition-file.md#scaling) ·
[Write a `mooring.yaml`](./app-guide.md#scaling-and-fixed-copies) · [Alerts](./alerting.md) ·
[Deploy from Git](./gitops.md)

---

## Which services can be auto-scaled

A service can be auto-scaled when all of these hold:

| Rule | Checked by Mooring |
|---|---|
| It is reached through an [edge route](./definition-file.md#edge-routes) or an [L4 route](./definition-file.md#l4-routes). | No. You confirm it. |
| It publishes no host port (`publish: true` under `ports`). | By `mooring validate`, by a deploy and when the policy is saved in the dashboard. |
| It keeps no state of its own between requests and can be stopped at any time. | No. You confirm it. |
| It has no writable volume. | By `mooring validate`, by a deploy, when the policy is saved in the dashboard, and every check of the scaler. |
| Its image is not a database, cache, broker or store (`postgres`, `redis`, `rabbitmq`, `minio`, `prometheus` and similar). | By `mooring validate`, by a deploy, when the policy is saved in the dashboard, and every check of the scaler. |
| It has no `replicas`, is not a scheduled-task service and is not the target of a `forward: kernel` L4 route. | When `mooring.yaml` is read. |

A service that stops meeting a checked rule is scaled back to `min` and left at that count.

The checks by `mooring validate`, a deploy and the dashboard apply to an enabled policy that allows
more than one copy (`max`, or `min` when it is larger, above 1). The messages are listed under
[`spec.scaling`](./definition-file.md#scaling); the dashboard answers `422`
`scaling policy rejected: <message>`. An app deployed before v0.38.0 with such a policy keeps
running, and its next deploy is refused until `mooring.yaml` changes.

The dashboard checks the service in the app's stored `mooring.yaml`. Without a readable one:

| App | Policy saved in the dashboard |
|---|---|
| Its stored `mooring.yaml` can't be read, for example it fails its integrity check | Refused. |
| Created before `mooring.yaml` (a provisioned app) | Checked against the service in its stored spec, with the same messages. |
| Any other app without a stored `mooring.yaml` | Refused. |

The refusals, each after `scaling policy rejected: `:

- `app "<slug>" has no stored mooring.yaml yet — deploy it once, then set scaling`
- `app "<slug>"'s stored mooring.yaml can't be read — deploy it again, then set scaling`
- `app "<slug>"'s stored spec can't be read`
- `service "<service>" is not in app "<slug>"'s stored spec`

A policy that is turned off, or allows one copy, is saved without this check.

A stream service (DNS, MQTT) can be auto-scaled behind an L4 route. This needs the
[L4 load balancer](./edge-proxies-and-load-balancing.md#the-l4-load-balancer).

## Turn on auto-scaling for a service

1. Check the service against the rules above.
2. Add an entry for it under `spec.scaling` in `mooring.yaml`:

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
           healthcheck:
             test: [wget, -qO-, "http://127.0.0.1:3000/healthz"]
             interval: 10s
             start_period: 30s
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

3. Deploy the app.
4. Open the service's page. **Desired replicas** shows the number of copies the scaler is keeping.

- `per_replica_mem_mib` and `per_replica_cpu_milli` are required for an enabled policy. Without
  them the deploy fails before the build with
  `apply scaling for "api": scaling requires non-zero per-replica memory and cpu reservations`,
  and the app's state is `update_blocked`. So does a policy whose thresholds the scaler refuses
  (`apply scaling for "api": scaling policy invalid: …`).
- Set `mem_limit` on the service. The memory signal is measured against it; a copy without
  `mem_limit` gives no memory reading.
- All keys and defaults: [`spec.scaling`](./definition-file.md#scaling).

### From the dashboard

1. Open the service's page and find the **Auto-scaling** panel.
2. Set **Min**, **Max**, **Per-replica memory (MiB)**, **Per-replica CPU (milli)** and the four
   thresholds.
3. Tick **I confirm this service is stateless and edge-fronted, with no fixed host port and no
   read-write volume**.
4. Tick **Enable auto-scaling for this service** and click **Save scaling policy**.

The policy applies at once, without a deploy. Saving needs the `deployer` or `owner` role.

A refused save answers `422` `scaling policy rejected: <message>` and stores nothing. Besides the
[rules above](#which-services-can-be-auto-scaled), the save is refused when a scaling entry, a route
or the `ops_interface` block of the app's stored `mooring.yaml` would be refused at a deploy, for
example:

```text
scaling policy rejected: apply scaling for "web": scaling policy invalid: cpu up/down thresholds must differ by >= 20 points (dead band)
scaling policy rejected: apply scaling for "web": scaling requires non-zero per-replica memory and cpu reservations
scaling policy rejected: apply ops_interface: shared secret must be at least 16 characters
```

When another dashboard save or a deploy stores the app's `mooring.yaml` between the save's read of
it and its write, the save stores nothing and answers `422`
`scaling policy rejected: mooring.yaml changed meanwhile (another save or a deploy) — reload the page and try again`.
Save the policy again.

- A deploy applies the `spec.scaling` entries in `mooring.yaml`. A service without an entry keeps
  the policy it has.
- Custom signals (`metrics`) are set in `mooring.yaml` only; the panel lists them.
- To copy a policy set in the dashboard into the repository, open
  `https://<dashboard>/apps/<slug>/definition.yaml` while signed in. It returns the app's stored
  definition as YAML, with the `spec.scaling` entries. Copy them into `mooring.yaml`.

## Signals and thresholds

| Signal | Value compared | Adds a copy when | Allows removing a copy when |
|---|---|---|---|
| CPU | CPU percentage of the running copies, averaged | at or above `up_cpu_pct` (`80`) | below `down_cpu_pct` (`40`) |
| Memory | Highest memory use of one copy ÷ its `mem_limit` | at or above `up_mem_pct` (`80`) | below `down_mem_pct` (`40`) |
| `source: ops` | Queue counts from the service's [ops endpoint](./app-ops-interface.md), ÷ running copies | at or above `up` | below `down` |
| `source: edge`, `p95_latency_ms` | 95th-percentile request time at the edge over the last 30 seconds | at or above `up` | below `down` |
| `source: edge`, `req_per_sec` | Requests per second at the edge over the last 30 seconds, ÷ running copies | at or above `up` | below `down` |

- **Scale-up** needs one signal at or above its up threshold.
- **Scale-down** needs every signal below its down threshold, and every copy running and healthy.
- `up_cpu_pct` must be at least 20 above `down_cpu_pct`, and the same for memory. A custom signal
  needs `up` above `down`.
- `scale_on_cpu_mem: false` (the **Scale on CPU & memory** checkbox, unticked) turns the CPU and
  memory signals off. The service then moves only on its custom signals. Without custom signals it
  stays at its current count. `min`, `max`, the capacity limit and **+1 replica** / **−1 replica**
  still apply.

Timing:

| Key | Default | Meaning |
|---|---|---|
| `breach_for_secs` | `60` | A signal must stay at or above its up threshold this long before a copy is added. |
| `cooldown_up_secs` | `60` | Shortest time between a change and the next scale-up. |
| `cooldown_down_secs` | `300` | Shortest time between a change and the next scale-down. Not below `cooldown_up_secs`. |

Custom signals:

```yaml
  scaling:
    - service: api
      enabled: true
      min: 1
      max: 4
      per_replica_mem_mib: 512
      per_replica_cpu_milli: 500
      scale_on_cpu_mem: false
      metrics:
        - name: latency
          source: edge
          select: p95_latency_ms
          up: 400
          down: 150
    - service: worker
      enabled: true
      min: 1
      max: 3
      per_replica_mem_mib: 256
      per_replica_cpu_milli: 250
      metrics:
        - name: backlog
          source: ops
          up: 100
          down: 10
```

`source: ops`:

- With no `select`, the value is the sum of every queue's counts, leaving out the counts named
  `completed`, `failed`, `done`, `processed`, `total`, `errored`, `succeeded`, `dead` and
  `prioritized_completed`. With `select`, it is the sum of the counts of the queue with that name
  and of the counts with that name.
- A `select` that matches nothing reads as `0`.
- While the ops endpoint cannot be read, the signal adds no copy and blocks scale-down.

`source: edge`:

- Needs `edge.mode: managed`. With an external edge the signal is ignored.
- Requests served through a [catch-all route](./edge-certificates.md#catch-all-routes) count for its
  service: any one-label name under the apex that no exact route, cert binding or the dashboard host
  claims.
- WebSocket (status `101`, or `CONNECT` with a 2xx status over HTTP/2 and HTTP/3) and event-stream
  (`text/event-stream`) responses count toward `req_per_sec` when the connection closes, and are left
  out of `p95_latency_ms`. A service that only serves streams reads a p95 of `0`.
- A service with no requests in the last 30 seconds reads as `0` while the edge is serving other
  requests. While the edge has logged no request at all in that time, the signal adds no copy and
  blocks scale-down.
- `http://` requests the edge answers with the redirect to `https://` are not counted, nor are
  the `404` answers of the [path guard](./edge-and-tls.md#path-guard) (with Caddy 2.8.0 or
  later).
- The signal is read from the edge's access log, which is on while an enabled policy uses
  `source: edge`. While Mooring can't read the policies from its database, the access log keeps its
  last setting. The log has
  `scale: the scaling policies can't be read; the edge access log keeps its last setting`, at most
  once every 5 minutes.

## What the scaler does on each check

The scaler runs every `monitor.poll_interval` (10 seconds). For each service with an enabled
policy it:

1. Skips the service when it is [skipped](#when-the-scaler-skips-a-service). A service that
   self-healing gave up on only has copies removed: see
   [Services self-healing gave up on](#services-self-healing-gave-up-on).
2. Checks the two [rules it can check](#which-services-can-be-auto-scaled). A service that fails
   one is scaled back to `min`.
3. Removes a copy that was stopped with **Stop this copy**.
4. Works out `effective_max`, the most copies the server has room for (below).
5. Applies **+1 replica** or **−1 replica**, when one was clicked.
6. Removes copies above `effective_max`.
7. Adds copies up to `min`, when fewer are wanted.
8. Compares the signals with the thresholds and adds or removes one copy.
9. Starts a missing copy when fewer copies are running than wanted.

Adding copies:

- Every scale-up starts one copy. The next copy starts only when every copy is running and
  healthy (without a healthcheck: past its start-up, see [Start pacing](#start-pacing)), no copy is
  stopped, self-healing is not working on the service and the start gate admits the start.
- Raising `min`, or clicking **+1 replica** several times, raises the wanted count at once. The
  copies are then started one at a time.
- A scale-up by load waits while earlier copies are still being added, and does not happen while
  the server's CPU is busy.
- A scale call that fails is tried again after 1 minute, then 2, 4 and 8, then every 10 minutes.
  A start that [the start check](./security.md#the-start-check) refuses (`not started: …`) is a
  failed call.
- Removing copies does not wait for these checks. A copy is taken out of the edge before it is
  removed.
- After the scaler or self-healing removes copies of a service, the scaler's next removal of copies
  of that service by id (**Stop this copy**, a scale-down while a copy is stopped, the copies above
  `max` of a service self-healing gave up on) waits for a container list taken after the previous
  removal ended. A scale-down through `docker compose up --scale` does not wait.
- While a copy is stopped, a scale-down removes copies by id, in the order given in
  [Services self-healing gave up on](#services-self-healing-gave-up-on), with `docker rm -f`. A
  healthy copy removed this way gets no stop grace period. This scale-down waits while the
  container list is incomplete (more than 500 containers).
- A **Stop this copy** clicked before the container list became incomplete (more than 500
  containers) waits: nothing is removed, and the copy is removed once a complete list shows it
  running. A **+1 replica** or **−1 replica** clicked before the list became incomplete is kept as
  well, and applied once the list is complete. A click while the list is incomplete is refused
  ([Change the number of copies by hand](#change-the-number-of-copies-by-hand)).
- When a check applies a **Stop this copy**, or waits for a newer container list to apply it, a
  **+1 replica** or **−1 replica** clicked at the same time is applied on a later check.

When every container of an auto-scaled service is gone while the rest of its app runs, the service
is started again one copy at a time. This happens only when the deployed `mooring.yaml` still
declares it as a long-running service.

### Capacity and effective max

`effective_max` is the lowest of `max`, the memory limit and the CPU limit:

| Limit | Copies allowed |
|---|---|
| Memory, by reservation | (server memory − 384 MiB − what other auto-scaled services reserve) ÷ `per_replica_mem_mib` |
| Memory, measured | current copies + (free memory − 256 MiB) ÷ `per_replica_mem_mib` |
| CPU | (CPU count × 1000 − 500 − what other auto-scaled services reserve) ÷ `per_replica_cpu_milli` |

- The lower of the two memory figures counts.
- With less than 256 MiB of memory free, `effective_max` is 1.
- `per_replica_mem_mib` below 16 keeps the service at its current count.
- `effective_max` is never below 1.

When a scale-up is wanted and `effective_max` does not allow it, or `min` cannot be reached,
nothing is started and Mooring raises the `scale_refused_no_capacity` alert (level `warning`) once.
It resolves when the service scales up or no longer needs to. See [alerts](./alerting.md).

### When the scaler skips a service

| Condition | Until |
|---|---|
| The service was stopped from the dashboard (held) | **Start**, **Restart**, **Redeploy** or a deploy |
| Self-healing gave up on the service | The [gave-up state](#when-self-healing-gives-up) ends |
| A deploy or a start, stop, restart or redeploy of its app is running | The action ends |
| Mooring cannot run Docker commands, or the container list and the `docker` CLI reach different daemons | The condition ends |
| Mooring cannot read from its database the scaling policies, which services are held, which ones self-healing gave up on, or which apps run a deploy or action | The database can be read again |

A skipped service is not scaled. A held service, or a service whose app is busy, has no memory or
CPU reserved. A service self-healing gave up on keeps a reservation for its running copies. On an
incomplete container list (more than 500 containers), it keeps a reservation for at least its
wanted count.

While the database cannot be read, no service is scaled and no copy is removed. The log has
`scale: nothing scaled: the scaling policies can't be read` or
`scale: nothing scaled: the self-healing state can't be read`, at most once every 5 minutes.

- A **Stop this copy** click waits until the database can be read.
- **+1 replica** and **−1 replica** answer `503` (`the scaling policy can't be read; try again later`)
  while the service's policy can't be read, and change nothing.
- A **−1 replica** clicked while the policy can be read, but the self-healing state can't, waits
  until the state can be read.

While the container list is incomplete (more than 500 containers), no service is scaled and no copy
is removed, and the log has
`scale: nothing scaled: the host runs more containers than one poll lists (500), so copies can be missing from the list`,
at most once every 5 minutes. **Stop this copy**, **+1 replica** and **−1 replica** answer `409` meanwhile
and change nothing.

The scaler checks for a deploy or action of the app again when it is about to run its `docker`
command. A deploy that began in between stops the call: the log has
`scale: not run (the app is being deployed or restarted)`, and the call is tried again on the next
check. This applies to removals too: a waiting **Stop this copy** or **−1 replica** is kept. When the
database can't be read at that moment, the call is not run either; the log first has
`scale: not run: the app's expected_down lease can't be read`.

### Services self-healing gave up on

When self-healing [gave up](#when-self-healing-gives-up) on a service that is not held and whose app
is not busy:

- No copy is started, and `min`, `effective_max` and the signals are not applied.
- Copies above `max` are removed, in this order: not running, failing the healthcheck, starting,
  then healthy copies, newest first.
- **Stop this copy** and **−1 replica** are applied. **+1 replica** is refused.
- At most one removal runs per check. Copies are taken out of the edge, then removed with
  `docker rm -f`.
- Nothing is removed while the container list is incomplete (more than 500 containers). A
  **Stop this copy** clicked before the list became incomplete waits for a complete list.
- Nothing is removed while Mooring cannot run Docker commands, or while a deploy or action of the
  app runs.
- A failed removal of the copies above `max` is tried again after 1 minute, then 2, 4 and 8, then
  every 10 minutes. A **Stop this copy** or **−1 replica** whose removal fails is not tried again.
- Log lines on **Activity**: `scale: removed copies of a service self-healing gave up on`,
  `scale: removing copies of a service self-healing gave up on failed`.
- Its running copies stay reserved in memory and CPU.

Once the circuit closes, the scaler applies `min` and starts missing copies again.

## Change the number of copies by hand

The service's page shows these controls for an auto-scaled service:

| Control | What it does |
|---|---|
| **+1 replica** | Adds one copy. Never above `max` or `effective_max`. Refused while self-healing has given up on the service, while the container list is incomplete (more than 500 containers), and while Mooring cannot read the service's scaling policy or the self-healing state from its database. |
| **−1 replica** | Removes one copy. Never below `min`. Refused while the container list is incomplete (more than 500 containers), and while Mooring cannot read the service's scaling policy from its database. |
| **Stop this copy** | Removes the selected copy and lowers the wanted count by one. Shown when the service has more than one copy. On the last running copy it stops the service as **Stop service** does, which holds the service. Refused when the selected copy is not running, and while the container list is incomplete (more than 500 containers). |
| **Restart this copy** | Restarts the selected copy. The other copies keep running. |
| **Restart service**, **Stop service** | Act on every copy. **Stop service** holds the service. |

These refusals answer `409` and change nothing:

| Answer | When |
|---|---|
| `this copy is no longer running; reload the page` | **Stop this copy** on a copy that has stopped, or is no longer listed, since the page was loaded. |
| `this host runs more containers than Mooring lists (500), so the copies of this service can't all be seen; nothing was changed` | **Stop this copy**, **+1 replica** or **−1 replica** while the container list is incomplete. |

A count changed by hand is not fixed: after `cooldown_down_secs` the scaler removes a copy again
when every signal is below its down threshold, and adds one under load. **Stop this copy** at `min`
is followed by a new copy.

A **Stop this copy** or **−1 replica** whose `docker` command fails is not tried again. The log has
`scale: per-replica stop failed` or
`scale: manual scale-down dropped after its scale call failed`.

## Fixed copies

Set `replicas` (1–20) on a service to run a fixed number of copies:

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: shop
spec:
  compose:
    services:
      api:
        image: ghcr.io/example/api:1.4
        replicas: 3
```

| Topic | Behaviour |
|---|---|
| Deploy | Starts that many copies. A changed service has all its copies replaced together, in its one step of the [paced start](./gitops.md#paced-starts), which waits for every new copy to be healthy. |
| Changing `replicas` | A deploy that changes only `replicas` starts the service with the new count. Removing `replicas` from a service that is not auto-scaled runs it as one copy. |
| Traffic | The edge and the L4 load balancer send traffic to every running copy. |
| Dashboard | The service's page shows **Fixed: N copies**. **Restart this copy** is available. There is no **Stop this copy** and no ±1 replica. |
| With auto-scaling | Not allowed for the same service. Deploying `replicas` for a service with an enabled policy disables that policy. |
| Refused | More than one copy of a stateful image, of a service with a writable volume, or of a service that publishes a host port. |
| PR previews | One copy. |

Self-healing keeps the count; see [Services with several copies](#services-with-several-copies).

## Self-healing

Mooring checks every service every `monitor.poll_interval` (10 seconds). A service is failing when
a copy is not running or fails its healthcheck. Mooring's own containers are not touched.

For a failing service it tries these steps in order, each at most once per window:

| Step | Action |
|---|---|
| Restart | `docker restart` of the failing copy. |
| Recreate | `docker compose up --force-recreate --no-deps` for the service. Its config files are written again and its certificates synced. |
| Redeploy | A redeploy of the app. Only with `redeploy_enabled: true`. |

Defaults (set per app with [`spec.self_healing`](./definition-file.md#self-healing)):

| Key | Default | Meaning |
|---|---|---|
| `sustain_ticks` | `2` | Failing checks in a row before the first step. |
| `backoff_base_secs` | `30` | Wait before the next step. Doubles each time. |
| `backoff_max_secs` | `600` | Longest wait between steps. |
| `attempt_cap` | `3` | Steps per window before Mooring gives up. |
| `window_seconds` | `1800` | Length of the window. |
| `stabilize_ticks` | `3` | Healthy checks in a row before the service counts as recovered. |
| `oom_strike_cap` | `2` | Checks that find the service killed for memory before Mooring gives up. |
| `redeploy_enabled` | `false` | Allow the redeploy step. |

Limits on every step:

- One container is restarted or started at a time, paced by the [start gate](#start-pacing).
- With less than 256 MiB of server memory free, nothing is restarted. Mooring raises the
  `low_headroom` alert once per failure.
- A service killed for memory `oom_strike_cap` times is not restarted again. Raise its `mem_limit`
  or add memory to the server.
- Nothing is restarted while Mooring cannot run Docker commands.
- Every restart, recreate and start goes through [the start check](./security.md#the-start-check).
  A refused step counts towards `attempt_cap`; the log has `selfheal: remediation failed` with
  `err="not started: …"`.
- Nothing is restarted while a deploy or a start, stop, restart or redeploy of the app runs.
  Self-healing checks this again when it is about to run its `docker` command. A step that a
  deploy began just before is not run and does not count towards `attempt_cap`; the log has
  `selfheal: remediation not run (the app is being deployed or restarted)`. The same applies when
  the database can't be read at that moment; the log first has
  `selfheal: not run: the app's expected_down lease can't be read`.
- While Mooring can't read from its database which services are held or which apps run a deploy
  or an action, self-healing skips the whole check: nothing is restarted, no alert is raised or
  resolved, and no step counts towards `attempt_cap`. The log has
  `selfheal: nothing checked: the held services or the apps being deployed can't be read`, at most
  once every 5 minutes. The next check that can read them continues from the state each service had.
- When Mooring starts and can't read its saved self-healing state from the database, self-healing
  checks nothing until it can: nothing is restarted, no alert is raised or resolved, and a
  **clear & retry** or **Clear self-heal circuit** waits. Every check tries the read again; the log has
  `selfheal: nothing checked: the saved self-healing state can't be read`, at most once every 5
  minutes. The first check that reads it continues from the state each service had.
- The recreate step, the restore of missing copies and a restart of a whole service need the
  app's compose file. For an app Mooring can't start they are refused; the restart of one copy
  (`docker restart` by id) still runs. See
  [apps Mooring can't start or deploy again](./installation.md#apps-mooring-cant-start-or-deploy-again).

### When self-healing gives up

After `attempt_cap` steps in one window, or when no step is left, Mooring stops trying:

- The service's page shows **circuit open — needs attention**, and the service is listed under
  **Self-healing gave up** on the **Incidents** page.
- A `critical` alert is raised: `crashloop_capped`, `unhealthy_capped`, `copies_missing` or
  `oom_killed_repeated`. See [alerts](./alerting.md).
- The scaler only removes copies of the service (see
  [Services self-healing gave up on](#services-self-healing-gave-up-on)).

Fix the cause, then click **clear & retry** on the **Incidents** page or **Clear self-heal
circuit** on the service's page. The state also ends when the service becomes healthy by itself,
and with a deploy or a **Start**, **Stop**, **Restart** or **Redeploy** of the service or app.

### Stopped services

**Stop** on a service or an app holds what it stops: self-healing does not restart it and the
scaler skips it. The service's page shows **held — stopped by operator, won't auto-restart**.

- Stopping an app holds every service it has containers for and every long-running service in its
  `mooring.yaml`.
- **Start**, **Restart**, **Redeploy** and a git deploy release the hold.
- A hold has no time limit.
- While a deploy of the app runs, **Start**, **Restart** and **Redeploy** are refused with HTTP
  `409` (`<action> blocked: a deploy of this app is running; try again when it ends`), and a paced
  one stops before its next start. While the app is being deleted they are refused the same way,
  with `<action> blocked: this app is being deleted`. **Stop** always works.

See [Start, stop and restart services](./gitops.md#start-stop-and-restart-services).

### Services with several copies

A service with several copies is failing when any copy is down or fails its healthcheck.

| Step | Auto-scaled service | Service with `replicas` |
|---|---|---|
| Restart | One failing copy is restarted. The others keep running. Every other failing copy follows, one per check. | The same. |
| Recreate, some copies healthy | The failing copies are removed. The scaler starts new ones, one at a time. | The failing copies are removed and one new copy is started. The others follow, one per check. |
| Recreate, no copy healthy | The service is recreated. | The service is recreated. |

- Only the first restart of a run counts towards `attempt_cap`. After a reboot that left several
  copies stopped, they come back one at a time.
- The count of steps is not reset while the service keeps running with several copies, until the
  window ends. A copy that keeps failing ends in the gave-up state.

A service with `replicas` of 2 or more also keeps its count:

- When fewer copies exist than `replicas`, one missing copy is started per check with
  `docker compose up --no-recreate --scale <service>=<n>`. Each start goes through the start gate.
- The first such start counts as a step. A later one counts only when the start before it did not
  add its copy.
- A service with no container is started again, one copy per check, while another service of its
  app is running.
- When the missing copies cannot be started, self-healing gives up with `copies_missing`.

A service with `replicas: 1` is handled like a service without `replicas`.

### Dependencies

A failing service is not restarted while a service it depends on (`depends_on`) is failing or
still recovering. Its page shows **waiting on a dependency**. The dependency is handled first.

- A dependency counts as recovering until it has been running and healthy for 60 seconds, or for
  two of the dependent's healthcheck intervals when that is longer.
- Dependencies are followed through `depends_on` chains, read from the deployed `mooring.yaml`.
- After 10 minutes of waiting Mooring raises the `dependency_wait` alert (level `warning`) and
  takes the service through the normal steps.

### Reporting instead of restarting

A service with [`self_healing.on_unhealthy: notify`](./definition-file.md#services) is not
restarted for a failing healthcheck. Its page shows **failing its healthcheck**, and Mooring raises
the `unhealthy_reported` alert (level `warning`). The alert resolves when the healthcheck passes.
A copy that exits is still restarted.

## Start pacing

The start gate makes Mooring's automatic starts wait. It applies to auto-scaling, self-healing and
[scheduled tasks](./scheduled-tasks.md). A start waits while:

- Another container started recently is still starting: until its healthcheck passes, or, without
  a healthcheck, for at least `settle_grace` and until its CPU use is below `cpu_settle_pct` of one
  core. One start holds others back for at most `max_settle`. A container whose restart count
  keeps rising holds nothing back.
- The server's CPU, averaged over the last three samples, is at or above `cpu_busy_pct`.

Exceptions:

- A start that has waited `max_wait` starts anyway.
- Starting a service that has no running copy never waits for CPU.
- When self-healing restarts a service, that service's own containers are left out of both checks.

Deploys, rollbacks, **Start**, **Restart**, **Redeploy** and certificate renewals also start
services one at a time, with their own limits: `deploy_wait`, `service_settle` and
`rollout_budget`. See [Paced starts](./gitops.md#paced-starts). The containers they start are
recorded, so automatic starts wait for them.

Set the keys under `server.start_gate` in `config.yaml`, or on the dashboard's
[Settings page](./settings.md#keys). A change to `enabled`, `max_settle`, `deploy_wait`,
`service_settle` or `rollout_budget` applies when it is saved on the Settings page, or on
`sudo systemctl reload mooring`. A change to the other keys applies at the next restart.

| Key | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | `true` | | `false` turns pacing off. |
| `cpu_busy_pct` | `85` | 10–100 | Server CPU percentage at which starts wait. |
| `settle_grace` | `30s` | 0s–10m | Shortest start-up time of a container without a healthcheck. |
| `cpu_settle_pct` | `50` | 1–1000 | Percentage of one core below which a container has settled. |
| `max_settle` | `3m` | 10s–30m | Longest one start holds others back. |
| `max_wait` | `10m` | 1m–2h | Longest an automatic start waits. |
| `deploy_wait` | `2m` | 0s–30m | Deploys and dashboard actions: total wait for CPU or other starts. |
| `service_settle` | `15m` | 30s–1h | Deploys and dashboard actions: longest wait for one service to be healthy. |
| `rollout_budget` | `45m` | 1m–3h | Deploys and dashboard actions: total pacing. The remaining services then start without waiting. |

A service that starts slowly needs a [`healthcheck`](./definition-file.md#healthcheck) with a
`start_period`. Mooring then waits for the healthcheck.
