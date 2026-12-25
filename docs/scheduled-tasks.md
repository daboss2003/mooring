# Scheduled tasks

A scheduled task runs a service's command on an interval, in a new container each time. This page
covers how to declare one, when it runs, and the **Scheduled tasks** tab that shows running tasks
and the run history.

See also: [`scheduled_tasks` reference](./definition-file.md#scheduled-tasks) · [App guide](./app-guide.md#scheduled-tasks) · [Activity](./activity.md) · [Alerting](./alerting.md)

---

## Declare a task

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: shop
spec:
  compose:
    services:
      web:
        image: ghcr.io/example/shop-web:1.4.0
        ports:
          - internal: 8080
      cleanup:
        image: ghcr.io/example/shop-web:1.4.0
        command: [python, manage.py, cleanup]
  scheduled_tasks:
    - name: nightly-cleanup
      service: cleanup
      every: 24h
      timeout: 1h
```

| Key | Default | Meaning |
|---|---|---|
| `name` | required | The task's name, unique within the app. |
| `service` | required | The service whose `command` is the job. |
| `every` | required | Time between runs (`15m`, `24h`, `1h30m`). Values under `1m` run every minute. |
| `timeout` | `30m` | Longest one run may take. At most `24h`. Values under `1m` count as `1m`. |

The service named by a task runs only as that task. It is not started with the app, and the
dashboard's start, restart and redeploy actions refuse it. It can't have `ports`, `replicas`, a
`spec.scaling` entry, an edge or L4 route, or be listed in another service's `depends_on`.

## How a run works

- Mooring checks once a minute which tasks are due.
- A due task runs as `docker compose run --rm --no-deps <service>`: a new container that is removed
  when the command ends. Nothing is executed inside a running container.
- Before each run the app's compose file is checked as a deploy checks it. When the file is
  missing, the check refuses it, or the app's [`.env`](./config-files-and-secrets.md#the-env-file-in-the-apps-directory)
  is refused, no container is started and the run is recorded as failed with the reason.
- The run's container goes through [the start check](./security.md#the-start-check). A run the
  check refuses is recorded as failed with `not run: <message>` and exit code `-1`, raises the
  alert, and waits its interval. The log line is `scheduled task not run` with `reason=`.
- When the start check can't read the app's containers, the run is skipped instead (see below).
- The container has the service's env, secrets, volumes and network, so it reaches the app's other
  services by name.
- A new task first runs at the first check after the deploy that added it. The next run is due
  `every` after the previous run started.
- Tasks run one at a time on the server.
- A run that reaches `timeout` is stopped and recorded as failed.
- The time of the last run is stored. A restart of Mooring does not run every task again.

## When a task waits

A due task stays due and starts at a later check when:

- a deploy, a certificate renewal or an app delete is running on the server;
- its own app is in the middle of a deploy or of a start, stop or restart action;
- another task, or self-healing, is using Docker at that moment;
- the [start gate](./scaling-and-self-healing.md#start-pacing) holds it back while other
  containers are still starting or the server's CPU is busy. It waits for this at most `max_wait`
  (10 minutes by default);
- Mooring can't read from its database whether a deploy or an action on its app is running. The
  log has `scheduled task not started: the app's expected_down lease can't be read`;
- its app has no compose file, and Mooring can't read the app's repository settings to tell
  whether the app was deployed. The read waits at most a minute. The log has
  `scheduled task not started: the app's repository settings can't be read`.

The last two record nothing in the run history.

A deploy that starts while a task is running waits for the task to end.

A due task that can't start is skipped, with a row marked **skipped** in the run history:

| Reason | When |
|---|---|
| `skipped: the app is being deployed or restarted; the task stays due and runs when that ends` | The app's deploy or restart began just as the task was about to start. |
| `skipped: Mooring can't read this app's containers right now, so it can't check what the task would mount; the task stays due and runs once they can be read` | The start check can't read the app's containers. |

- Nothing ran: the time of the last run is not changed and nothing is written to the audit log. The
  task stays due and is tried at every check.
- Skips in a row with the same reason share one row. Its time is the latest attempt, and the row
  shows `skipped at each check from <time>` for the first. A 45-minute deploy leaves one row.

A skip because Mooring can't read the app's containers raises the warning alert
`scheduled_task_skipped` once it has lasted longer than the task's `every`, counted from the first
skipped attempt:

```text
scheduled task "nightly-cleanup" for shop has not run since 2026-11-26 14:05 UTC: Mooring can't read the app's containers
```

- The time is the first skipped attempt.
- It is sent once per outage. Later attempts and a restart of Mooring do not send it again.
- The next run resolves it, ok or failed: `scheduled task "nightly-cleanup" for shop ran again`.
- A run [the start check](./security.md#the-start-check) refuses for a conflict or a link resolves
  it too:
  `scheduled task "nightly-cleanup" for shop is no longer skipped: Mooring can read the app's containers again, and the start check refused the run`.
  That run raises its own `scheduled_task` alert.
- A run refused before the start check does not resolve it: the compose file is missing or
  refused, or the app's `.env` or env file is refused.
- A task removed from `mooring.yaml` has its alert closed without a message.
- The recovery message is sent only while the alert's row is still stored: it is deleted 7 days
  after the alert was sent.
- A skip during a deploy or restart of the app raises no alert, however long it lasts.

## Which code a run uses

A run uses the service's image as of the last deploy. Every deploy builds all `build` services,
scheduled ones included, and its log shows one line per image, so a run after a deploy uses the
deployed commit.

## The Scheduled tasks tab

### Running now

A task that is running is listed with its app, its name and service, how long it has been running,
and its CPU and memory use. The list refreshes by itself.

### Run history

One row per run, newest first:

| Column | Content |
|---|---|
| When | The start time. For a skip, the latest attempt. |
| App | The app's slug. |
| Task | The task's name and its service. |
| Result | `ok`, `failed` with the exit code, `skipped`, or `running…`, and a one-line reason for a run that failed or was skipped. |
| Duration | How long the run took. `—` for a skipped run. |
| logs | A link to the run's output. |

The output page shows the last 64 KB the run printed. For a skipped run it shows **First attempt**,
**Last attempt** when the row covers more than one, and `The task was skipped, so there is no
output.` A run and its output are deleted 7 days after the run ended; a skip, 7 days after its last
attempt.

### Failure reasons

| Reason shown | Meaning |
|---|---|
| the run's last output line | The run failed, or reached its `timeout`, after printing output. Cut at 300 characters. |
| `timed out after <timeout>` | The run reached its `timeout` and printed nothing. Raise `timeout` for a long job. |
| `interrupted — Mooring restarted mid-run` | Mooring stopped or restarted during the run. |
| `run failed` | The command failed and printed nothing. |
| `not run: this app has no compose file yet: this version of Mooring has not deployed it. Deploy it (every deploy writes the file); stop still works` | The app's compose file is missing. Deploy the app. |
| `not run: this app's deployed mooring.yaml breaks a rule this version of Mooring enforces, …` | Fix `mooring.yaml` and deploy ([Apps Mooring can't start or deploy again](./installation.md#apps-mooring-cant-start-or-deploy-again)). |
| `not run: this app can't be started or restarted: <reason>. …` | The app has no usable compose file. Deploy the app. |
| `not run: <finding>` | The compose file failed the compose validator. Deploy the app again. |
| `not run: .env in the app directory is …` | The app has no stored env values and its `.env` is refused. See [the `.env` file](./config-files-and-secrets.md#the-env-file-in-the-apps-directory). |
| `not run: the .env value … is larger than 1 MiB …`, `not run: the .env value … can be larger than 1 MiB as docker compose reads the file …`, `not run: the .env values come to more than 4 MiB …`, `not run: the .env values can come to more than 4 MiB …`, `not run: the app's compose file can come to more than 16 MiB …` | A `.env` value is too large ([value limits](./config-files-and-secrets.md#value-limits)). |
| `not run: <start check message>` | [The start check](./security.md#the-start-check) refused the run's container, for example `not run: container web-1 of this app can write data, …`. |
| `skipped: …` | Nothing ran ([when a task waits](#when-a-task-waits)). A skip because Mooring can't read the app's containers raises `scheduled_task_skipped` once it lasts longer than `every`. |

A failed run also raises a warning alert of kind `scheduled_task` and is written to the audit log
with the same reason. A run that was not run raises
`scheduled task "<task>" for <app> was not run: <reason>`, and its audit row is a deny.

## Refusals

```text
mooring.yaml:14:16: scheduled_task "nightly-cleanup": service "web" publishes ports (it's a server) — a scheduled one-shot can't serve; use a separate service for the job
```

Other messages from `mooring validate`:

| Message | Cause |
|---|---|
| `targets unknown service "…"` | `service` is not under `spec.compose.services`. |
| `is an auto-scaling target and cannot also be a scheduled one-shot` | The service has a `spec.scaling` entry. |
| `is an edge/L4 route target (a server)` | A route points at the service. |
| `is a depends_on target` | Another service depends on it. |
| `every "…" is not a valid positive duration (e.g. 24h, 15m)` | `every` is missing or not a duration. |
| `timeout "…" exceeds the 24h ceiling` | `timeout` is over 24 hours. |
