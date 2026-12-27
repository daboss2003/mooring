# Deploy from Git

How to connect a Git repository to Mooring, deploy a commit, turn on auto-deploy, roll back, read
deploy logs, run a preview per pull request and delete an app.

See also: [Write a `mooring.yaml`](./app-guide.md) · [`mooring.yaml` reference](./definition-file.md)
· [The HTTP API](./api.md) · [Security](./security.md)

---

## Before you start

- The repository has a `mooring.yaml` at its root. See [the app guide](./app-guide.md).
- Connecting a repository, changing its connection, the webhook, previews, deleting a deploy and
  deleting an app need the `owner` role. Fetching, deploying and rolling back need `deployer` or
  `owner`.
- For a private repository you need a deploy key or an access token, or the GitHub connection
  below.

Mooring only fetches from the repository. It never pushes to it.

## Set up Connect with GitHub

Optional. With it, the dashboard lists your GitHub repositories and installs a read-only deploy key
on the one you pick. Without it, connect a repository by URL.

1. In GitHub, open **Settings → Developer settings → OAuth Apps → New OAuth App** and fill in:

   | Field | Value |
   |---|---|
   | **Application name** | Any name, for example `Mooring`. |
   | **Homepage URL** | The URL you open the dashboard at. GitHub requires a URL; Mooring does not read it. |
   | **Authorization callback URL** | See the next table. It must match exactly. |
   | **Enable Device Flow** | Leave unchecked. Mooring does not use it. |

   | How you reach the dashboard | Callback URL |
   |---|---|
   | A dashboard hostname (`admin.hostname` is set) | `https://<admin.hostname>/github/callback` |
   | An SSH tunnel to the server (no `admin.hostname`) | `http://localhost:9000/github/callback` |

2. Add the credentials to `config.yaml` with `sudo mooring config edit`:

   ```yaml
   github:
     client_id: "<from the OAuth App>"
     client_secret: "<from the OAuth App>"
   ```

3. Restart Mooring. A reload does not apply these keys.

   ```bash
   sudo systemctl restart mooring
   ```

4. Open **New app (connect a repo)**. The page shows **Connect with GitHub**.

- An OAuth App has one callback URL. When `admin.hostname` is set, Mooring always uses
  `https://<admin.hostname>/github/callback`, also when you reach the dashboard through the tunnel.
  After setting `admin.hostname`, change the callback URL in the OAuth App.
- A wrong callback URL makes GitHub answer with a redirect URI mismatch.
- The server must reach `github.com` and `api.github.com`.
- **Disconnect** on the repository list removes the GitHub sign-in. Connected repositories keep
  working: each has its own deploy key.

## Connect a repository

1. Open **New app (connect a repo)**.
2. Choose one:
   - **Connect with GitHub**: authorize, then pick a repository. When the repository has more than
     one branch, pick the branch. Mooring installs a read-only deploy key on the repository.
   - **By URL**: enter the **Repository URL** (`https://` or `ssh://`, without credentials in it)
     and the **Ref**. For a private repository choose **HTTPS token (PAT)** or **SSH deploy key**
     and paste it. For SSH also paste the host's **Known hosts** line.
3. Click **Connect repository**. When the repository has more than one mooring file, pick one (see
   [Several apps from one repo](#several-apps-from-one-repo)).
4. Set the app's secret values on its **Environment** page. See
   [secrets and config files](./config-files-and-secrets.md).
5. Deploy it: see [Deploy a commit](#deploy-a-commit).

Success: the app's **Repository** page shows the fetched commit under **Staged commit**.

- The app's slug comes from `metadata.slug` in the file. It is fixed when the repository is
  connected; changing `metadata.slug` later does not rename the app.
- Only `mooring.yaml` and `mooring.<variant>.yaml` at the repository root are read. A repository
  whose only mooring file is in a subfolder fails to deploy.
- Credentials are stored encrypted and are not shown again.
- Leading and trailing spaces in the URL are removed. A URL that starts with `-` is refused
  (`repo URL must not start with "-"`), and so is one with a space or another whitespace or control
  character inside it:
  - an `https://` or `ssh://` URL gets
    `repo URL must not contain spaces or control characters (write a space in the path as %20)`.
    Write a space in the path as `%20`.
  - a URL in the scp form (`git@git.example.com:path`) gets
    `repo URL must not contain spaces or control characters (for a path with a space, write it as ssh://user@host/path with the space as %20)`.
    Git sends an scp-form path as written, `%20` included. On a plain SSH or git-shell server an
    scp-form path without a leading `/` is relative to the SSH user's home folder, and an `ssh://`
    path is absolute: `git@git.example.com:My Project/repo.git` becomes
    `ssh://git@git.example.com/~/My%20Project/repo.git`. On GitHub, GitLab and Azure DevOps both
    forms name the same path, without `~`: `ssh://git@git.example.com/My%20Project/repo.git`.
- A percent-encoded control character (`%00` to `%1F`, or `%7F`, in either case) anywhere in the
  URL, in every form, is refused:
  `repo URL must not contain a percent-encoded control character (%00 to %1F, or %7F)`.
- In an `https://` or `ssh://` URL, a user or host that starts with `-` once its `%XX` escapes are
  decoded is refused:
  `repo URL user or host must not start with "-" (also when percent-encoded as %2D)`. The part
  between `://` and the next `/` is checked at its start and after every `@` in it (a `%40`
  included), also inside brackets (`[-`).
- The URL's host must be a DNS name (an international name in its `xn--` form) or an IP address.
  An IPv6 address goes in brackets, in any form: `ssh://git@[2001:db8::1]/owner/repo.git`,
  `git@[2001:db8::1]:owner/repo.git` or `[2001:db8::1]:owner/repo.git`. Brackets must hold an IPv6
  address (`repo URL host in brackets must be an IPv6 address, as in git@[2001:db8::1]:owner/repo.git`),
  and a zone (`%eth0`) is refused in every form (`repo URL host must not name an IPv6 zone (%…)`).
  Before every fetch Mooring resolves the host and refuses one with a loopback, link-local,
  multicast or unspecified address. The fetch then connects only to the checked addresses, at
  most 8, in the order the resolver returned them
  ([Git and webhooks](./security.md#git-and-webhooks)):
  - HTTPS: Mooring passes the addresses to git on every fetch. Git 2.37 or later tries them in
    order; older git ignores them, and curl resolves the name itself.
  - SSH tries up to 4 of them in order, each with a 20-second connect timeout. It moves to the next
    address only when ssh's own log ends with its failure to connect to that address; git's output,
    which carries the server's messages, is not read for this. A host key, authentication or
    repository error ends the fetch. When no address connects, the fetch fails with
    `git: network error reaching the remote`.
- A fetch or checkout that reaches its deadline or is cancelled stops git and the programs git
  started, and returns within about 5 seconds. The fetch fails with `git: fetch timed out` or
  `git: fetch cancelled`, also when the deadline or the cancel comes while the host's name is
  being resolved.
- When git's own output says a lock file in Mooring's copy of the repository is in the way (an
  earlier git command was killed), Mooring removes the copy's `*.lock` files and fetches once
  more. When the second fetch finds a lock too, the fetch fails with
  `git: a previous git operation was interrupted and left a stale lock in the local clone (Mooring clears it and retries automatically)`.
  ssh's own log is not read for this; git's output also carries the server's messages.
- When a fetch fails, the **Repository** page shows the reason under **Last fetch error**, and
  Mooring's log has `git fetch failed` (**Fetch now**, a webhook or a queued fetch),
  `git poll fetch failed` or `git api fetch failed` with the reason in `err`. A fetch that stopped
  because Mooring's database did not answer leaves **Last fetch error** unchanged; only the log has
  the reason. The log's `git_stderr` field holds git's own output; over SSH, ssh's messages follow
  it. For a GitHub connection, **Reinstall deploy key** replaces the key when the fetch fails with
  `repository or ref not found` although the repository and branch exist. It is offered for a repo
  URL on `github.com`; a trailing `.git` in the URL, in any case, is ignored.

### Several apps from one repo

A repository can hold several mooring files: `mooring.yaml` and variants such as
`mooring.staging.yaml` and `mooring.prod.yaml`. Each file is its own app.

1. Give each file a different `metadata.slug`.
2. Connect the repository. The **Choose a configuration** page lists the files; pick one.
3. Connect the repository again to add the next file.

A file whose slug is already connected shows **Open** and opens that app; it is never overwritten.
When Mooring can't read whether the slug is already an app, the connect saves nothing and shows
`could not check whether "shop" is already an app (Mooring's database could not be read); nothing was saved — try again`
(HTTP `503` from **Connect with GitHub** before **Choose a configuration**). With several mooring
files, one failed read refuses the whole connect. The same applies to the app name entered for a
repository without a mooring file, to **Add as app**, and to the **Repository** page of an app
(HTTP `503`).
A file whose slug is already an app deployed without `mooring.yaml` is listed under **Skipped** with
`"shop" is already an app deployed without mooring.yaml — delete it first, or give this file another metadata.slug`,
and the other files are offered. When no file is left to offer (the repository's only mooring file,
or every file is skipped), the connect is refused: nothing is saved, no deploy key is installed, and
the page shows, for the first such file,
`"shop" is already an app deployed without mooring.yaml; nothing was saved — delete it first, or connect the repository under another name`
(HTTP `409` from **Connect with GitHub** before **Choose a configuration**). The same refusal applies
to the app name entered for a repository without a mooring file, the name **Connect with GitHub**
takes from the repository, **Add as app**, and **Connect repository** on the **Repository** page of
an app deployed without `mooring.yaml` (HTTP `409`).
Files without a valid, distinct slug are also listed under **Skipped**.

### A repository without a mooring file

When the repository has no mooring file, the connect form asks for an **App name**. Each deploy then
uses a generated definition: one service named `app`, built from the repository with the language
Mooring detects from the files at the repository root. The deploy log shows
`no mooring file in the repo — using a generated default`.

The generated definition has no routes, secrets or volumes. Add a `mooring.yaml` to the repository
to set them. A deploy fails when no language can be detected.

## Fetch, deploy and auto-deploy

| Action | What it does | Started by |
|---|---|---|
| Fetch | Downloads new commits and shows them as **Pending update**. Runs nothing from the repository. | The background check, **Fetch now**, a webhook call, an API deploy request. |
| Deploy | Builds and starts one commit. | **Deploy**, **Roll back to this**, the API, a webhook call with auto-deploy on. |
| Auto-deploy | Deploys a fetched commit without a click. | A webhook call, when **Auto-deploy on webhook** is on and the update is a fast-forward. |

- The background check fetches every connected repository every 2 minutes. Set `git.poll_interval`
  in `config.yaml` or on the [Settings page](./settings.md) to change it, at most `24h`; `0` turns
  it off. The background check never deploys.
- A fetch that finds the deployed commit is no longer in the branch's history (a force-push) shows
  **History was rewritten on the remote**. It can be deployed from the dashboard only.
- Setup scripts (`spec.setup`) never run during a deploy. An owner runs one from the app's
  **Setup script** page, after typing the app's slug to confirm.

## Deploy a commit

1. Open the app, then **Repository**.
2. Click **Fetch now**, or wait for the background check.
3. Read **Pending update**: the commits and the changed files.
4. Click **Deploy**. Tick **all at once** to start every service together without waiting.
5. Follow the log on the page.

Success: the log ends with `deployed <commit>` and **Deployed commit** shows that commit. A deploy
in which some services did not become healthy ends with `[done — deployed with problems]`.
The output stays readable after the page is closed, in the app's [deploy logs](#deploy-logs).

These records of a fetch or a deploy each wait at most a minute for Mooring's database: the app's
state, the fetch result or the fetch error, the `git_fetch` audit entry of **Fetch now**, the start
and end of the deploy in Mooring's record of deploys, the extensions of the time self-healing, the
scaler and scheduled tasks leave the app alone made before the build, after the build and after
the release job, the deployed commit, and after a rollback the pause of auto-deploy and its
`auto_deploy_paused` audit entry. Past that the record is not written and the fetch or deploy goes
on. A deploy's other writes wait as follows:

- The stored `mooring.yaml`, generated secrets, cert bindings, routes, and the start of the time
  self-healing, the scaler and scheduled tasks leave the app alone: as long as the deploy may run.
- The extension of that time every 5 minutes, its end, and the `git_deploy` audit entry: at most 5
  seconds.

The reads of the app's repository settings and credentials during a fetch or a deploy wait at most
a minute too. Past that the fetch or deploy stops with an error. A fetch stopped this way leaves
**Last fetch error** unchanged, and Mooring's log has `git fetch failed` (or `git poll fetch failed`,
`git api fetch failed`) with
`err="could not read the repository settings: Mooring's database did not answer in time (…)"`, or the
same with `could not read the credentials`.

When the deployed commit is not written, the log has this line once the new version runs, before
the edge check and its route lines:

```
warning: could not record the deployed commit: Mooring's database did not answer in time; the repository page shows the previous one until the next deploy
```

`deployed <commit>` follows when the edge check passes. When it fails, the log ends with
`[failed: edge verification failed: …]` and has no `deployed` line. A write the database refuses at
once (database locked, disk full) gives the same warning, with the database's error in place of
`Mooring's database did not answer in time`. Until a deploy records a commit:

- **Deployed commit** on the repository page shows the previous commit, or
  `— (never deployed)`.
- The app's state stays `deploying` until the next fetch or deploy. After a failed edge check it is
  `update_blocked`, unless the database did not take that write either.
- Certificate renewal recreates the app's services with the `.env` file of the previous commit. An
  app with no recorded commit is skipped: renewed certificates are not copied into it.
- At Mooring's next start, the ignore files of the app's builds are rewritten from the previous
  commit, or not at all when there is none.
- An app with no recorded commit has no
  [can't-start record](./installation.md#apps-mooring-cant-start-or-deploy-again).

The output streams into the page:

- After 20 seconds without output it shows `… still working (<time>)`.
- When the page can't keep up, the output shows `… <n> lines not shown here (the deploy log has them) …`
  in place of the lines it missed.
- If the connection drops, the page shows `[connection lost — reconnecting…]` and follows the
  deploy's saved log from the line it reached until the result. Lines after `[reconnected …]` come
  from the saved log, with secrets masked ([what is masked](#what-is-masked)). Reconnecting needs the
  `deploy` permission. The page waits 1, 2, 4, 8 and 16 seconds before its first five attempts and
  30 seconds before each later one; a line that arrives starts the count again. After 20 attempts in
  a row without a line it shows `[could not reconnect — open Deploy logs to see this deploy]`.
- After a reconnect, a few lines can be repeated or missing where the saved log has a different number
  of lines than the output: a masked value of several lines (a private key), and a message of several
  lines longer than 64 KiB. The result line is always the deploy's.
- While the deploy runs, the saved log can be followed only to the end of its first 2 MiB
  ([files](#files)). A page that reconnects after the deploy wrote more than that shows
  `[reconnected …]` and then nothing until the deploy ends, then the rest of the saved log and the
  result.
- **Deploy** clicked while a deploy of the same app runs shows `a deploy is already in progress — …`,
  then `[following the running deploy of this app]` and that deploy's saved log from its first line.
- A deploy whose log could not be started can't be followed. When its connection drops, the page shows
  `[connection lost — the deploy keeps running on the server; reload the app to see its result]`.

The deploy goes on when the page is closed or the connection drops.

The deploy uses the commit shown as **Staged commit**. The log lines of each step are listed in
[What happens on a deploy](./app-guide.md#what-happens-on-a-deploy).

### What a deploy does

A deploy stops at the first step that fails.

Before step 1 it reads the commit's `mooring.yaml` and checks it. It fails here when the file is
refused, or when a route, a cert binding, an L4 route, a `spec.scaling` entry or the
`ops_interface` block would be refused when applied, for example
`hostname "…" is already in use by app "…" — pick a different one`,
`apply scaling for "web": scaling policy invalid: …` or
`apply ops_interface: shared secret must be at least 16 characters`. No container is stopped and
nothing is written; the app's state is `update_blocked`, and **Deploy history** gets no entry. The messages are listed in
[the deploy log](./troubleshooting.md#the-deploy-button-and-the-deploy-log).

1. Checks the Docker daemon: the container list must be current, and it and the `docker` CLI must
   reach the same daemon. Otherwise the deploy is refused; run `sudo mooring doctor`.
2. Stops each running container of the app whose bind mounts conflict with the new release: it
   can write a parent folder of a volume `source` the new release mounts, or it mounts a folder
   inside a `source` the new release can write. The log has one line for each:

   ```text
   stopped shop-web-1 before writing the new release: it can write data, which contains data/sub that this release mounts (started again if the deploy ends before the new release starts, else replaced or removed)
   ```

   A conflicting container that is stopped but has a restart policy other than `no` is not stopped
   again. Docker can start it by itself, so it is removed once the new release has started:

   ```text
   shop-web-1 is stopped, but Docker starts it again by itself (restart policy always): it can write data, which contains data/sub that this release mounts (removed once the new release has started)
   ```

3. Checks out the commit's files into the app's directory. One commit's files can be at most 1 GiB
   (`the commit's files are larger than 1 GiB`). `export-ignore` and `export-subst` in the
   commit's `.gitattributes` have no effect: no file is left out and no `$Format:…$` is filled
   in. `docker-compose.yml`, `.dockerignore` and `.mooring` at the root, and anything under them,
   are left out. Mooring writes the root `.dockerignore` itself
   ([files and modes](./config-files-and-secrets.md#files-and-modes)). A symbolic link in the app's
   directory on the path of a file fails the deploy. For a `static` service without a build step,
   the log warns about the `.env` files, SQL dumps and private keys it serves
   ([Static files served as committed](./app-guide.md#static-files-served-as-committed)).
4. Builds every service that has a `build` block, [scheduled services](./scheduled-tasks.md)
   included. The log has one line per image: its id, when it was created, and whether this deploy
   built it or it was unchanged. On a server with 2 CPUs or fewer, images are built one at a time;
   `server.build_concurrency` (`serial` or `parallel`) overrides this.
5. Runs the [release command](./app-guide.md#release-commands), if `spec.release` is set. Its
   output is in the log, each line prefixed `release: ` and cut to 4 KiB; a long output shows its
   first 200 and last 300 lines.
6. Removes the containers of services no longer in `mooring.yaml`, then starts the services one at
   a time, dependencies (`depends_on`) first. See [Paced starts](#paced-starts). A running service
   whose configuration and image did not change is left running. When the deploy ends, each
   container from step 2 that still exists and is not running is removed.
7. Stores the `mooring.yaml`, applies its routes, scaling, self-healing and ops settings, and
   checks each route: it must be served, and by this app's running containers only. The log has one `✓` or `✗` line per route. See
   [Routes without a running container](./edge-and-tls.md#routes-without-a-running-container).

Rollbacks, PR preview deploys, webhook and API deploys run the same steps. Every container start
goes through [the start check](./security.md#the-start-check).

Self-healing, the scaler and scheduled tasks leave the app alone from just before the deploy writes
the app's new compose file (after step 3), or from step 2 when it stops a container, until the
deploy ends, however long it takes. **Start**, **Restart** and **Redeploy** of the app are
refused from step 2 until the deploy ends; **Stop** works
([start, stop and restart services](#start-stop-and-restart-services)).

### Paced starts

For each service it starts, a deploy:

1. Waits while the server's CPU is busy or another app's container is still starting. These waits
   total at most `deploy_wait` (2 minutes) for the whole deploy. The service's own old containers
   never delay it.
2. Starts the service (`docker compose up -d --no-deps --no-build -- <service>`, with
   `--force-recreate` when its config files, secrets or certificates changed).
3. Waits until it is healthy: up to
   `start_period + (interval + timeout) × (retries + 1) + 60s` of its healthcheck, never longer
   than `service_settle` (15 minutes). Without a healthcheck it waits until the start-up CPU
   settles, at most about 3½ minutes.

The log shows each step and a progress line every 15 seconds while it waits.

- After `rollout_budget` (45 minutes) of pacing, the remaining services are started without
  waiting. Their health is not checked, so the deploy ends with problems.
- A deploy starts services that were stopped from the dashboard and releases their holds.
- An auto-scaled service that the deploy changes restarts as one new copy; the scaler adds the
  other copies one at a time. An auto-scaled service the deploy does not change keeps its copies.
- **all at once** starts every service in one `docker compose up`, without waiting. Webhook and
  API deploys are always paced.

The three limits are keys of `server.start_gate`; see
[Start pacing](./scaling-and-self-healing.md#start-pacing).

### When a deploy fails

There is no automatic rollback of a whole app. To go back, see [Roll back](#roll-back).

| Failure | Result |
|---|---|
| The `.env` is over a [value limit](./config-files-and-secrets.md#value-limits) or a [work limit](./config-files-and-secrets.md#work-limits), as Mooring or Docker Compose reads it | The deploy fails before step 2. No container is stopped, the commit is not checked out and nothing is written into the app's directory. The `.env` checked is the commit's, or, when the commit has none, the one in the app's directory. |
| The commit's `.env` is a symbolic link or larger than 1 MiB | The deploy fails after step 3 with `could not render env file: …`. |
| The file is refused, or a build fails | Nothing that is running is replaced. Containers stopped in step 2 are started again, or removed when they can't start next to what runs (below). |
| The release command exits non-zero or reaches its timeout | No running service is replaced or removed. Dependencies the command started keep running the new version. |
| A build or the release command fails, and `spec.release` is set | Each build service's image is put back to the one it had before the build. |
| A service fails to start, exits, reports unhealthy or is still starting when its time is up | It is listed with `⚠`. The other services still start. The deploy is recorded as deployed. |
| No service started | The deploy failed. A deploy whose time ran out before any service started fails with `the deploy stopped before any service was started: …`. |
| A route check fails (step 7) | The deploy failed. The containers it started keep running. |
| The app's cert binding registrations can't be read (after step 3, for every app) | The deploy fails before step 4: `could not read the app's cert binding records: <error> — the deploy stopped before building anything; deploy again once Mooring's database can be read`. Nothing is registered. |
| A cert binding's registration can't be written (after step 3) | The deploy fails before step 4: `cert_binding "<host>" (service "<service>") could not be registered: <error> — the deploy stopped before building anything; deploy again once Mooring's database accepts writes`. The registrations it wrote are put back as they were, none is removed and no certificate is copied. When one can't be put back, the log has `warning: the cert binding records this deploy wrote before the failure could not all be put back as they were: <host>: <error>`. |
| Mooring can't record that the deploy registered the app's cert bindings (after step 3, for every app) | The deploy fails before step 4: `could not record that this deploy registered the app's cert bindings: <error> — the deploy stopped before building anything; deploy again once Mooring's database accepts writes`. The registrations it wrote are put back as they were, none is removed and no certificate is copied, with the same warning when one can't be put back. The record ends the [cert binding registration of the upgrade to v0.38.0](./installation.md#keep-mooring-up-to-date) for the app. |
| The deploy fails after it registered its cert bindings (after step 3), before a container of the new version may run (below) | Each cert binding the stored `mooring.yaml` does not have is removed, with the certificate and key copied for it: `removed the cert binding for <host> (the deploy failed, and the deployed mooring.yaml doesn't have it)`. A binding that had a registration before the deploy is kept. On a first deploy, every binding without an earlier registration is removed ([Hostnames a cert binding may name](./edge-certificates.md#hostnames-a-cert-binding-may-name)). Each binding that stays and had a registration before the deploy gets the values of that registration back, for example a `ca` the deploy changed: `put back the cert binding for <host> as it was before this deploy (the deploy failed)`. This happens also when the stored `mooring.yaml` can't be read; then nothing is removed. The edge is then updated. When a registration can't be put back, the log has `warning: the cert binding records this deploy changed could not all be put back as they were: <host>: <error>`. |
| The deploy fails once a container of the new version may run | The cert bindings it registered stay, with their certificates and keys. |

A container of the new version may run once the release command (step 5) succeeded or started a
dependency, once step 6 started a service, or once an **all at once** `up` ran Docker Compose,
also when it failed. An **all at once** `up` that the start check refused, or that failed because
the write plane is disabled ([the memory gate](./architecture.md#the-memory-gate)), did not run
Docker Compose. A dependency of the release command whose start failed counts as started when it
has a container afterwards whose state is `running`, `restarting` or `paused` and that was not in one
of those states just before the start (any such container counts when Mooring could not read them
then), or when Mooring can't read the app's containers. A dependency start that the start check
refused counts as not started.
Mooring reads them from Docker at that moment, not from the dashboard's container view.

A paced start in step 6 in which every service it tried to start failed, and the start check
refused each start before Docker Compose ran it, started nothing: the compose file the deploy
replaced goes back, and the containers stopped in step 2 are started again. One in which a failed
start left a container of the new release (Docker Compose creates the container before it starts
it) is handled like a failed **all at once** `up`: a container of the new version may run. The new compose
file and the new release's cert bindings stay, and the containers stopped in step 2 are removed,
not started again. To tell, Mooring reads the app's containers from Docker before the paced start
and again after the failed starts, not from the dashboard's container view. When it can't read
them, the new compose file and the new release's cert bindings stay too, but the containers
stopped in step 2 are started again through the start check, which refuses while it can't read the
app's containers (below). The deploy still fails. The log has one of:

| Line | Meaning |
|---|---|
| `kept the new compose file: a container of the new release of <service>[, <service>] exists although its start failed` | The app has a container of each listed service, in any state, that was not there before the paced start. |
| `kept the new compose file: this app's containers could not be read to tell whether a failed start left a container of the new release` | Mooring could not read the app's containers before or after the paced start, for example because the socket proxy does not answer. Mooring's log has `deploy: could not tell whether a failed start left a container of the new release` (level `WARN`, with `project`, `reason` and `err`). |

The app's compose file:

| The deploy | The compose file |
|---|---|
| Fails before step 6 starts the new release's services | Is put back exactly as it was before the deploy. A first deploy removes the file it wrote, so a failed first deploy leaves no compose file. When the previous file can't be put back, the deploy's file is removed and the app has none. |
| Starts nothing in step 6: every service of a paced start fails, the start check refuses the `up`, or the deploy's time runs out before any service started | The same, except after a release command: then the new file stays. It stays too when a failed paced start left a container of the new release, or the app's containers can't be read (above) and the start check did not refuse every start. |
| Fails after step 6 started a service | Stays. It is the file of what runs. |

| Line | Meaning |
|---|---|
| `put back the app's compose file as it was before this deploy` | The previous file is back. |
| `removed the compose file this deploy wrote: the app had none before it` | A failed first deploy. |
| `warning: could not put back the app's compose file as it was before this deploy (…); removed the compose file this deploy wrote instead: every compose call for the app but a stop fails until a deploy writes it again`, or the same starting `warning: the app's compose file was not put back as it was before this deploy (…)` | The previous file could not be written (a full disk, or another Docker command of Mooring did not end in time), so the deploy's file was removed. The app has no compose file: only **Stop** works. Deploy again. |
| `warning: …; the compose file this deploy wrote could not be removed either (…): it stays in place`, or `warning: could not remove the compose file this deploy wrote (the app had none before it): …` | Neither could be done. The app keeps this deploy's file. Deploy again. |
| `write generated compose: the current compose file can't be kept for a failed deploy to put back: …` | The deploy fails before it writes the new file: the current file can't be read. |

After a failed release command the same lines start with `release: `.

Containers stopped in step 2:

| The deploy | Those containers |
|---|---|
| Ends before step 6 starts the new release's services, a failed release command included, or starts nothing in step 6 (as above) and does not log `kept the new compose file: a container of the new release of …` | Each is started again, one at a time, through the start check. A stopped container with a restart policy is not started. Then each one that is still stopped is removed when the start check would refuse its start next to the app's running containers: it conflicts with one of them, its own bind sources are inside one another, or a bind source goes through a symbolic link. The others stay stopped. Containers this deploy stopped are not counted against each other: two that nest both stay stopped. |
| Started the new release's services in step 6, whatever the outcome, or logs `kept the new compose file: a container of the new release of … exists although its start failed` (above) | Each one that still exists and is not running is removed. One that the new release replaced gets no line. |

The log has one line for each. When the deploy ended before it started the new release, `<ended>`
is `the deploy ended before it started the new release`, or, when a release command started
dependencies, `the deploy ended before it started the new release, except db, which it started for the release job`:

| Line | Meaning |
|---|---|
| `started shop-web-1 again: <ended>` | It runs again. |
| `shop-web-1 was not started again: it is running already` | It runs (or is `restarting` or `paused`) already. |
| `shop-web-1 (<id>) was not started again: that container no longer exists (it was removed or replaced while the deploy ran)` | A release command's dependencies may have replaced it. |
| `removed shop-web-1 rather than leave it stopped: <why>; <ended>` | It can't start next to what runs. `<why>` is below. |
| `shop-web-1 was not removed and stays stopped (<why>): docker rm: … (…)` | `docker rm` failed. The last line of its output is in brackets. Remove it: `sudo docker rm shop-web-1`. |
| `shop-web-1 stays stopped: not started: …` | The start check refused it, and nothing that runs conflicts with it. |
| `shop-web-1 was left as it was (stopped): <ended>` | A stopped container with a restart policy that nothing that runs conflicts with. |
| One of the two lines above, followed by ` (not checked against this app's other containers: …)` | Mooring could not read the app's containers. The container stays stopped. |
| `shop-web-1 stays stopped: it was not started again (not checked against this app's other containers: the docker slot stayed busy for 15m0s: another docker action held it all that time)`, or `shop-web-1 was left as it was (stopped): <ended> (not checked against this app's other containers: the docker slot stayed busy for 15m0s: …)` | Another Docker command of Mooring held the slot for 15 minutes ([below](#the-docker-slot-at-the-end-of-a-deploy)). |
| `shop-web-1 (<id>) no longer exists` | It was removed meanwhile. |
| `shop-web-1 was left as it is: it is running` | It was started meanwhile (or is `restarting` or `paused`). |
| `shop-web-1 was left alone: its inspect no longer shows a container of this app` | The id now belongs to something else. Nothing is removed. |

| `<why>` | Meaning |
|---|---|
| `it can write data, which contains data/sub that container shop-db-1 of this app mounts` | It can write a parent folder of a running container's bind source. |
| `container shop-db-1 of this app can write data, which contains data/sub that it mounts` | A running container can write a parent folder of its bind source. |
| `it can write data, which contains data/sub that it mounts too` | Its own bind sources are inside one another. |
| `the bind source data/sub of this app is a symbolic link`, or `… goes through the symbolic link …` | A link in the app's directory on the path of its bind source. |

When the deploy started the new release:

| Line | Meaning |
|---|---|
| `removed shop-web-1: it was stopped before writing the new release, and this release replaces it` | The deploy started the new release. |
| `removed shop-web-1: it was stopped before writing the new release, and the deploy had started the new release when it failed` | The deploy failed after step 6 began. |
| `shop-web-1 was not removed and stays stopped: docker rm: … (…)` | `docker rm` failed. Remove it: `sudo docker rm shop-web-1`. |
| `shop-web-1 was not removed: it is running` | It was started again meanwhile, or is `restarting` or `paused`. |
| `shop-web-1 was not removed: its inspect no longer shows a container of this app` | The id now belongs to something else. Nothing is removed. |
| `shop-web-1 was not removed and stays stopped: the docker slot stayed busy for 15m0s: another docker action held it all that time` | Another Docker command of Mooring held the slot for 15 minutes ([below](#the-docker-slot-at-the-end-of-a-deploy)). Remove it: `sudo docker rm shop-web-1`. |

#### The docker slot at the end of a deploy

Mooring runs one Docker command at a time. To start again, check or remove the containers it
stopped in step 2, the end of a deploy waits up to 15 minutes for that slot, then holds it until
the last one is done. Each `docker start` and `docker rm` has 3 minutes. When the slot stays busy
for 15 minutes, the containers are left as they are, the log has the lines above, and Mooring's
log has the warning
`deploy: the containers its mount stop step stopped were left as they are, unchecked against the app's other containers`
with `containers=` and `reason=`. Start them with **Start** on the app's page, which goes through
the start check, or remove them with `sudo docker rm <name>`.

- A deploy with problems raises the `deploy_problems` alert, which names the services. The next
  deploy without problems resolves it. See [alerts](./alerting.md).
- The routes of a service with a problem are listed with `✗`; this alone does not fail the deploy.
- Until a deploy succeeds, the **Repository** page shows the update as blocked and auto-deploy
  waits.

### Time limits

| Limit | Value |
|---|---|
| One fetch | 90 seconds |
| Build | 45 minutes |
| Release command | `spec.release.timeout`: `10m` by default, at most `1h` |
| Whole deploy | Build limit + `rollout_budget` + 10 minutes + 1 hour: 2 hours 40 minutes with the defaults |

A step that reaches its limit is stopped and the deploy fails. A build stopped this way, or killed
because the server ran out of memory, shows `signal: killed` in the log.

### Container name conflicts

A deploy interrupted while it recreates a container can leave a container holding a service's name.
The next deploy then fails with `the container name "…" is already in use`. Mooring removes that
container when its labels show it belongs to this app and service, logs
`reclaimed stuck container <name> … — retrying the deploy`, and retries once.

A container Mooring cannot attribute to the app is left in place. Remove it with
`docker rm -f <name>`, then deploy again.

## Turn on auto-deploy and the webhook

With auto-deploy on, a signed webhook call deploys the fetched commit. Without the webhook call, a
push is only fetched by the background check.

Before you start:

- The dashboard needs its own hostname
  ([Put the dashboard on its own hostname](./edge-and-tls.md#put-the-dashboard-on-its-own-hostname)).
  Without one, **Automation** shows the URLs with `https://<dashboard hostname>` in place of the
  host, and the notice "The dashboard has no hostname of its own, so CI and GitHub can't reach the
  webhook. Set `admin.hostname` in `/etc/mooring/config.yaml`; the webhook URL then works as it
  is, without rotating."
- A `POST` to exactly `/webhook/<token>` on that hostname reaches the dashboard from any address.
  The sender's address does not need to be in `ip_allowlist`.
- Use the URL exactly as **Automation** shows it: no query string, no trailing slash, nothing
  after the token. A CI tool that appends `?ref=…` gets `404`.
- Use the `https://` URL. An `http://` request gets a `308` redirect.

1. Open the app's **Repository** page, then **Connection**. Tick **Auto-deploy on webhook** and
   click **Save**.
2. Open **Automation** and click **Create webhook** (**Rotate webhook** when the app already has
   one; it asks for confirmation). Owner role only.
3. Copy the **Webhook URL** and the **Signing secret**. The page shows them once; a reload does not
   show them again. A webhook created before the page showed the secret needs one rotate.
4. Store both as secrets of your CI system: the signing secret as `MOORING_WEBHOOK_SECRET` and the
   webhook URL as `MOORING_WEBHOOK_URL`. The token in the URL is a credential too.
5. In your CI job, after the push, send:

   ```bash
   ts=$(date +%s)
   nonce=$(openssl rand -hex 16)
   sig=$(printf '%s.%s' "$ts" "$nonce" | openssl dgst -sha256 -hmac "$MOORING_WEBHOOK_SECRET" -hex | sed 's/^.* //')
   curl -sS -X POST "$MOORING_WEBHOOK_URL" \
     -H "X-Mooring-Timestamp: $ts" \
     -H "X-Mooring-Nonce: $nonce" \
     -H "X-Mooring-Signature: $sig"
   ```

6. Test it from a shell. Set the two values, then run the same lines with `-i` on `curl` to see
   the answer:

   ```bash
   export MOORING_WEBHOOK_SECRET='<signing secret>'
   export MOORING_WEBHOOK_URL='https://admin.example.com/webhook/<token>'
   ts=$(date +%s)
   nonce=$(openssl rand -hex 16)
   sig=$(printf '%s.%s' "$ts" "$nonce" | openssl dgst -sha256 -hmac "$MOORING_WEBHOOK_SECRET" -hex | sed 's/^.* //')
   curl -sS -i -X POST "$MOORING_WEBHOOK_URL" \
     -H "X-Mooring-Timestamp: $ts" \
     -H "X-Mooring-Nonce: $nonce" \
     -H "X-Mooring-Signature: $sig"
   ```

Success: the call answers `202` with `accepted`, and the deploy appears in **Deploy history**.

| Answer | Meaning |
|---|---|
| `202 accepted` | The fetch started. |
| `202 queued` | Another fetch, deploy or certificate renewal is running. The call runs when it finishes. |
| `401` | The signature is wrong, the timestamp is more than 5 minutes old or more than 60 seconds ahead, or the call was signed before Mooring last started. |
| `403 protected project` | The app's name is a protected project (one of Mooring's own, or listed in [`protected_projects`](./host-file.md)). Nothing is fetched or queued. Mooring's log has `webhook: not fetched: protected project`. |
| `404` | Unknown token, a method other than `POST`, or a path that is not exactly `/webhook/<token>` in lowercase: a query string, a trailing slash, a further segment or a percent-encoded character. |
| `409` | This nonce was already used. |
| `429` | More than 30 correctly signed calls in a minute for this token, or more than 300 requests in a minute from the sender's address (an IPv6 sender outside `ip_allowlist` is counted by its `/48`). |
| `500 internal error` | Mooring could not read the app's repository settings. Mooring's log has `webhook: the repository settings could not be read`. Nothing was fetched or queued, and the nonce is used. Mooring does not retry the call: sign and send a new one. |

- The signature is the lowercase hex HMAC-SHA256 of `<timestamp>.<nonce>` under the signing secret,
  with no prefix. The timestamp is Unix seconds. The
  request body is not signed and not read. The nonce is at most 128 characters and is accepted
  once; used nonces are kept in memory.
- After Mooring restarts, a call signed before the restart answers `401`, also inside the 5
  minutes. Sign a new call with a new timestamp and nonce.
- The signature and the nonce are checked before the limit of 30: `401` and `409` come before
  `429`, and such calls do not count toward the 30. A call answered `429` does not use up its
  nonce; retry it with the same timestamp and nonce while the timestamp is valid, unless Mooring
  restarted in between: sign a new call.
- A call deploys only when auto-deploy is on and the update is a fast-forward of the deployed
  commit. Otherwise it only fetches.
- An app has at most one queued call; it deploys the newest commit when it runs. Queued calls are
  kept in memory and are dropped when Mooring restarts; the background check then fetches the
  commit.
- **Rotate webhook** issues a new URL and secret. The old ones stop working. The secret is stored
  encrypted and no page or command shows it again.
- A rollback turns auto-deploy off. Tick **Auto-deploy on webhook** again to resume.
- The call goes to the dashboard. On a dashboard hostname the
  [allowlist at the edge](./edge-and-tls.md#the-allowlist-at-the-edge) applies to it.

To deploy from CI with a token instead, see [Deploying from CI](./api.md#deploying-from-ci).

## Roll back

1. Open the app's **Repository** page, then **Deploy history**. It lists every deploy, newest
   first, 20 to a page.
2. Find the deploy to return to and click **Roll back to this**.
3. Follow the log on the page.

Success: the log ends with `deployed <commit>` and that entry is marked **(current)**.

- A rollback's output reconnects the same way as a deploy's ([deploy a commit](#deploy-a-commit)).
- A rollback runs the same steps as a deploy, for the older commit, the
  [stop of conflicting containers](#what-a-deploy-does) included. Build services are built again
  from that commit; image services reuse their image.
- A rollback reads the older commit's `mooring.yaml` as new input and checks it as a deploy does.
  A version that breaks a [volume rule](./definition-file.md#volumes), has a YAML tag
  ([File rules](./definition-file.md#file-rules)) or a refused `build.dir` or `build.output`
  ([Build paths](./definition-file.md#build-paths)) is refused, and the app is marked
  `update_blocked`:

  ```text
  $ rollback shop → a3d910b93122
  mooring.yaml:2:7: YAML tags (!custom) are not allowed in a definition: write the plain value instead
    1 | apiVersion: mooring/v1
    2 | kind: !custom App
      |       ^

  [failed: mooring.yaml:2:7: YAML tags (!custom) are not allowed in a definition: write the plain value instead]
  ```
- Only git deploys can be rolled back to. A dashboard change such as a scaling edit is listed but
  has no commit.
- A rollback turns auto-deploy off for the app and pauses API deploys; see
  [After a rollback](./api.md#after-a-rollback). When the log says
  `warning: could not pause auto-deploy: Mooring's database did not answer in time — turn it off on the repo page`,
  or the same line with the database's error (a write refused at once: database locked, disk full),
  auto-deploy is still on: untick **Auto-deploy on webhook**.
- A rollback does not restore data volumes. See [backup and recovery](./backup-and-recovery.md).

## Delete a deploy from the history

1. Open **Deploy history**.
2. Click **delete** on the entry.

The current deploy cannot be deleted. Deleting an entry frees no disk space; old build images are
removed on the [Server tab](./server-tab.md#reclaiming-disk).

## Deploy logs

Mooring saves the output of each git deploy to a file on the server, the deploy log, and keeps the
last 5 of each app. A deploy removes the app's oldest logs beyond 5.

Saved: **Deploy**, **Roll back to this**, auto-deploys from the webhook, API deploys and PR preview
deploys. A preview is an app of its own (`<app>-pr<n>`) with its own 5 logs. Not saved: **Start**,
**Stop**, **Restart** and **Redeploy**.

### Read a deploy log

1. Open the app's **Repository** page, then **Deploy logs**, next to **Deploy history**. The
   **Repository & updates** section of the app's page links to it too.
2. Click **View** to read a log on the page, or **Download** to get it as
   `<app>-deploy-<id>.log`.

The list shows each log's ID, start time (UTC), trigger, user, commit, result, duration and size.
The result is `deployed`, `deployed with problems`, `failed`, or `unfinished` while the deploy runs,
when Mooring stopped during it, and when the end of the deploy could not be recorded
([files](#files)). Without logs the tab shows
`No deploy logs yet. Mooring keeps the last 5 deploys of this app.`

- The tab, the link, **View** and **Download** need the `deploy` permission: roles `owner` and
  `deployer`. A `viewer` does not see the tab or the link, and gets `403` when opening a log's URL.
- Each view and download is an audit event: `deploy_log_view` or `deploy_log_download`, target
  `<app>#<id>`.
- On the server, `sudo mooring deploy-logs <app>` lists the logs and
  `sudo mooring deploy-logs <app> <id>` prints one ([`mooring deploy-logs`](./cli.md#mooring-deploy-logs)).

### Follow a deploy log

The page uses this to reconnect to a deploy ([deploy a commit](#deploy-a-commit)).

`GET /apps/<app>/git/deploy-logs/<id>/follow?from=<n>` sends the log as server-sent events
(`text/event-stream`) from line `n+1`, as it is written, until the deploy ends. `from` is a number
from `0` to `2147483647`, `0` by default.

| Event | Form |
|---|---|
| A line | `id: <n>` and `data: <line>`. Line 1 is the log's first line, which stands for the page's `$ deploy …` line; line 2 is the deploy's first line. The `… <n> lines left out …` line has the number of the last line it stands for. When `from` is inside those lines, it is sent as `… <k> lines left out …` for the `<k>` lines after `from`. |
| Keepalive | `: ping`, after 20 seconds without a line. |
| End | `event: end` and `data: {"outcome":"<outcome>"}`, last. The log's `result:` line is not sent. |

| Outcome | Meaning |
|---|---|
| `ok` | Deployed. |
| `problems` | Deployed with problems. |
| `failed` | Failed. The data has `"error":"<error>"`, masked. |
| `unfinished` | The log ends and its deploy doesn't run: Mooring stopped during it, or the end of the deploy could not be recorded ([files](#files)). |
| `running` | The deploy still runs when the follow has run for the [whole-deploy limit](#time-limits) plus 1 minute. The time counts from the start of the follow, not of the deploy. |
| `error` | The log could not be read. |

- Needs the `deploy` permission: roles `owner` and `deployer`. A `viewer` gets `403`.
- `404` for an unknown app or log, `400` (`invalid from`) for a bad `from`, `503` when deploy logs are
  unavailable.
- At most 8 follows run at once; another gets `429`.
- Each follow that starts is an audit event: `deploy_log_follow`, target `<app>#<id>`. A refused
  follow (`400`, `404`, `429`) is not.
- Dashboard deploy and rollback responses, and their `409` while a deploy of the same app runs, carry
  the log's path in the `X-Mooring-Deploy-Log` header: `/apps/<app>/git/deploy-logs/<id>`. A `409`
  while another app's deploy or a fetch runs has no header.

### Files

| Item | Detail |
|---|---|
| Folder | `<data_dir>/deploy-logs/<app>/`, by default `/var/lib/mooring/deploy-logs/<app>/`. |
| Files | `<id>.log`, the output, and `<id>.json`: trigger, user, commit, start and end time, result. IDs count up from 1 for each app. |
| Modes | Folders `0700`, files `0600`, owned by `mooring`. |
| Written | Line by line while the deploy runs, from its first line. A deploy that fails before its first step has a log too. |
| Size | The first 2 MiB and the last 2 MiB of the output. The lines between them are replaced by one line, `… <n> lines left out …`. The last 2 MiB are written when the deploy ends, so an unfinished log longer than 2 MiB holds only its first 2 MiB. A line longer than 16 KiB is cut and ends in `…`. |
| Characters | A line that holds line breaks is written as several lines. A carriage return is written as a space. Every other control character except a tab is written as `?`. In a terminal escape sequence only the control character is replaced: `ESC[31m` is written as `?[31m`. In the error of a failed deploy, on the result line and in `<id>.json`, a line break is written as a space. |
| Unfinished | A log is listed as `unfinished` when Mooring stopped during the deploy, and when the end of the deploy could not be written to `<id>.json` (the disk was full). The lines written so far are kept. When Mooring stopped, the log has no result line. |
| Removed | With the app ([Delete an app](#delete-an-app)), and with a PR preview when the preview is removed. |

When the log can't be started (`<data_dir>/deploy-logs` can't be written, or the disk is full), the
deploy goes on without one and its output has `warning: this deploy's log is not saved: <error>`.

The first and the last line of a log:

```text
deploy shop @ 1a2b3c4d5e6f (manual, by operator), started 2026-12-22T15:03:10Z
…
result: failed: docker compose build failed: exit status 1, finished 2026-12-22T15:06:15Z after 3m5s
```

| Line | Form |
|---|---|
| First | `deploy <app> @ <commit> (<trigger>, by <user>[, all at once]), started <time>`. `<commit>` is its first 12 characters. `<trigger>` is `manual`, `rollback`, `webhook`, `api` or `preview`. `<user>` is the dashboard user, `webhook` for an auto-deploy and a PR preview, `api:<token id>` for an API deploy. `all at once` follows when **all at once** was ticked. |
| Last | `result: deployed`, `result: deployed with problems` or `result: failed: <error>`, followed by `, finished <time> after <duration>`. |

Times are UTC, in RFC 3339.

### What is masked

Each line is masked before it is written. These are replaced with `[redacted]`:

- The values of the app's secrets, and its plain env values that look like a secret
  ([pasted secrets](./config-files-and-secrets.md#pasted-secrets)). A value is also masked
  percent-encoded, and a value of several lines, such as a generated keypair, line by line.
  Secrets the deploy itself creates (`generate:`) are masked too. The values masked are the ones the
  deploy read for the env file, the secret files and the config files, and the values stored when
  the deploy started.
- Text shaped like a credential, as in the messages of the
  [security logs](./security-logs.md#secrets): JSON Web Tokens, `Bearer` and `Basic` credentials,
  PEM and PGP private keys, AWS access key IDs, GitHub, Slack and Stripe live keys, the password in a URL,
  and the value of a `key=value`, `key: value` or `"key":"value"` pair whose key is a secret name.

The value of a pair whose key names personal data is replaced too: by its hash (`h:` and 16 hex
characters) for a key such as `email`, `phone` or `device_id`, and by `[redacted]` for a key such
as `location`, `latitude`, `coordinates` or `gps`. The names are the built-in lists of the
[security logs](./security-logs.md#personal-data); the `security_logs.pii` lists do not apply to
deploy logs.

- A secret or env value shorter than 6 characters is not masked.
- A value longer than 64 KiB is not masked; for a value of several lines, a line longer than
  64 KiB. A stored file (base64) whose content is not text is masked only in its base64 form.
- Docker's output lines reach Mooring cut at 8 KiB, before masking. A secret that the cut splits
  keeps its start in the log.
- The error on the result line is masked the same way. The first line is not masked.
- The output the **Repository** page shows while a deploy runs is not masked, except the release
  command's lines (below). The lines it shows after `[reconnected …]` come from the saved log and are
  masked.
- The lines that webhook, API and PR preview deploys write to Mooring's log
  (`sudo journalctl -u mooring`), and the error of a failed PR preview deploy there, are masked the
  same way.
- The error or `deployed with problems` text of a git deploy is masked the same way in the audit
  log, in the `finished with problems` lines of Mooring's log, and in the summary of the
  `deploy_problems` alert, with the values the deploy read and the values stored when it ends. The
  text is masked whole before it is shortened. When reading the app's stored values takes longer
  than 5 seconds, that text is replaced with `[redacted]` whole.
- A line of the release command's output is masked whole before it is cut to 4 KiB. When reading
  the app's stored values takes longer than 5 seconds, each such line is `release: [redacted]`.
  These lines are masked in the output the **Repository** page shows while the deploy runs too.

## Start, stop and restart services

The app's page has **Start**, **Stop**, **Restart** and **Redeploy** for the whole app. A service's
page has **Start**, **Stop** and **Restart** for that service.

| Action | What it does |
|---|---|
| **Stop** | Stops the service, or every service of the app, and holds it: self-healing and the scaler leave it stopped. Never paced. |
| **Start** | Starts the stopped copies and releases the hold. |
| **Restart** | Restarts every copy and releases the hold. |
| **Redeploy** | Recreates each service (`docker compose up -d --no-deps --force-recreate -- <service>`) and releases the holds. |

- Start, Restart and Redeploy are paced like a deploy: one service at a time in dependency order,
  and one copy at a time for a service with several copies. Tick **all at once** to run the action
  in one `docker compose` call.
- Waits for another docker action show `… still working (<time>)`. Closing the page doesn't stop the
  action.
- When the page can't keep up with the output, it shows `… <n> lines not shown here …` in place of
  the lines it missed. The result (`[done]`, `[done — with problems]` and its `⚠` lines,
  `[failed: …]`) comes after all of it and is never left out.
- A git deploy also releases the holds.
- A service that stops by itself is not held; self-healing restarts it. See
  [scaling and self-healing](./scaling-and-self-healing.md#stopped-services).
- **Stop** is never refused. It always stops the containers by project name
  (`docker compose -p <app> --env-file /dev/null stop`), without reading the compose file or any
  [`.env`](./config-files-and-secrets.md#the-env-file-in-the-apps-directory). Each container keeps
  the stop timeout it was created with. For an app with no compose file the output starts with
  `this app has no compose file: stopping its containers by project name`.
- **Start**, **Restart** and **Redeploy** are refused while the app has no compose file or its
  `.env` is refused (`<action> blocked: …`), while its compose file fails the compose check (HTTP
  `422`, `<action> blocked by the compose validator:`), and when
  [the start check](./security.md#the-start-check) refuses a container (`not started: …`).
  `compose_validation.mode: review` does not waive the limits on filling in variables
  ([review mode](./security.md#review-mode)). See
  [the deploy log messages](./troubleshooting.md#the-deploy-button-and-the-deploy-log).
- **Start**, **Restart** and **Redeploy** are refused with HTTP `409` while a deploy of the app
  runs, from step 2 of [what a deploy does](#what-a-deploy-does) to its end, and while the app is
  [being deleted](#delete-an-app). This covers the app, a service and one copy, paced or
  **all at once**. **Stop** works.

  | Running | Message |
  |---|---|
  | A deploy | `<action> blocked: a deploy of this app is running; try again when it ends` |
  | An app delete | `<action> blocked: this app is being deleted` |

- An action that was already waiting for Docker when a deploy or a delete began does not start.
  **all at once** ends with `[failed: <action> blocked: …]`. A paced action checks again before
  each start and stops there. It ends with `[done — with problems]` and one line for each service
  it did not start, `⚠ web: not started: this app is being deleted`, or with
  `[failed: web: not started: …]` when it started none.
- A **Start**, **Restart** or **Redeploy** of the app or a service that works checks the app's
  [can't-start record](./installation.md#apps-mooring-cant-start-or-deploy-again) again, and
  removes it when the cause is fixed, for example a `.env` put right.

## Images: built or pulled

A service with `image` is pulled. A service with `build` is built on the server from a Dockerfile
Mooring generates. Every deploy builds all build services. A build that changes nothing keeps the
same image, and a service whose image and configuration are unchanged is not recreated.

## PR previews

With previews on, each pull request of the repository gets its own copy of the app, named
`<app>-pr<n>`, at its own hostname. It is deployed again on every push to the pull request and
removed when the pull request is closed or merged.

Requirements: the base app is deployed, and it uses a base domain (`edge.base_domain` or a named
entry). The dashboard has its own hostname, and the webhook URL is the `https://` one: GitHub does
not follow the redirect from `http://`. GitHub's addresses do not need to be in `ip_allowlist`. With `dns01` on that base domain the preview uses the wildcard certificate. See
[Hostnames of PR previews](./edge-certificates.md#hostnames-of-pr-previews).

1. Open the base app's **Repository** page, then **Automation**.
2. Click **Enable previews**.
3. Click **Create webhook** (or **Rotate webhook**). Copy the **PR preview URL** and the
   **Signing secret**. The page shows them once. A rotate also replaces the URL and secret of the
   [push webhook](#turn-on-auto-deploy-and-the-webhook).
4. In the GitHub repository, open **Settings → Webhooks → Add webhook**:

   | Field | Value |
   |---|---|
   | **Payload URL** | The PR preview URL, `https://admin.example.com/webhook/pr/<token>` |
   | **Content type** | `application/json` |
   | **Secret** | The signing secret |
   | **Events** | **Let me select individual events**, then **Pull requests** only |

5. Click **Add webhook**. GitHub sends a `ping`; under **Recent Deliveries** it shows the answer
   `204`. An answer `401` means the secret does not match, and `404` means the URL is wrong or
   previews are off.
6. Open a pull request.

Success: the app `<app>-pr<n>` appears under **Apps** and its hostname answers.

What a preview gets:

| Item | In a preview |
|---|---|
| Code | The pull request's head (`refs/pull/<n>/head`), forks included. |
| Env values that are not secrets | Copied from the base app at each push. See [previews](./config-files-and-secrets.md#previews). |
| Secrets with `generate` | Created for each preview at its first deploy, and kept across its pushes while the pull request's `mooring.yaml` declares them. |
| Other secrets | Not copied. An env value `{secret: NAME}` without a value is empty, and the deploy log has a warning. A secret set on the preview's own **Environment** page is kept across pushes while the pull request's `mooring.yaml` declares or uses it. |
| Env history | The last 3 versions. |
| Routes | Rewritten to the preview's own hostnames under the base app's base domain. |
| Cert bindings, L4 routes, published host ports | Removed. |
| Volumes | Its own. |
| Copies | One per service. |
| Release command | Runs only when the base app's deployed file sets `release.previews: true`. |

- The webhook is checked with GitHub's `X-Hub-Signature-256` over the request body. A call with a
  wrong signature answers `401`. Events other than `pull_request` answer `204`.
- A `pull_request` event is then checked in this order. Each refusal is a `git_webhook` entry with
  outcome `deny` in the audit log, with the reason:

  | Check | Answer | Audit reason |
  |---|---|---|
  | `pull_request.updated_at` is at most 5 minutes old, at most 60 seconds ahead of the server's clock, and after Mooring last started. Not checked for `closed`. | `401` | `stale: the pull request was last updated more than 5 minutes ago (a redelivery of an old event)`, `stale: the pull request's updated_at is more than 60 seconds ahead of this server's clock`, `stale: the pull request was last updated before this Mooring process started`, or `stale: the event has no readable pull_request.updated_at` |
  | `repository.full_name` and the pull request's base repository are the `owner/name` of the app's repo URL (case and a trailing `.git` in the URL are ignored; a pull request from a fork is accepted) | `422` `the pull request is not for this app's repository — if the repository was renamed or transferred, update the app's repo URL in Mooring`, or `the app's repo URL has no GitHub owner/name — update it in Mooring` when the repo URL has no `owner/name` | `event for repository "<repo>" (base "<base>"), not the app's repository <owner>/<name> — if the repository was renamed or transferred, update the app's repo URL in Mooring`, or `the app's repo URL has no owner/name to compare the event's repository with` |
  | The same signed body was not accepted before | `409` `replay rejected` | `replayed delivery (the same signed body again)` |
  | The base app is not a [protected project](./host-file.md#top-level-keys). Checked for `opened`, `reopened`, `synchronize` and `ready_for_review`. | `403` `protected project` | `protected project` |

- For actions other than `closed`, GitHub's **Redeliver** button works only within 5 minutes of
  the pull request's last update, and not for an event from before Mooring last started. A push to
  the pull request sends a new event.
- A `closed` event is accepted at any time, also after a restart, so a late or redelivered
  `closed` removes the preview. A copy of it within 6 minutes of the accepted one answers `409`.
- After the repository is renamed or moved to another owner, previews stop with `422` until the
  app's repo URL is changed to the new name.
- A preview is deployed on the `pull_request` actions `opened`, `reopened`, `synchronize` and
  `ready_for_review`, and removed on `closed`. These and every other action answer `202` when the
  checks above pass.
- An unknown token, previews turned off, or a path that is not exactly `/webhook/pr/<token>`
  answers `404`. More than 30 correctly signed calls in a minute for the token answer `429`. A
  wrong signature answers `401` before the limit is counted.
- The webhook removes only apps that are previews of its own base app.
- A protected project (one of Mooring's own, or listed in `protected_projects`) gets no previews. An
  opened or updated pull request answers `403 protected project`, and Mooring's log has
  `preview webhook: not deployed: protected project`. Its **Automation** page offers no
  **Enable previews**, and a request to turn previews on answers `403 protected project`;
  **Disable previews** still works. A closed pull request still removes its
  preview.
- An app has at most 10 previews. A preview with no deploy for 14 days is removed.
- At each push, the preview's secrets that the pull request's `mooring.yaml` neither declares nor
  uses are removed, and the log has
  `removed 2 secret(s) from the preview's environment that the pull request's mooring.yaml neither declares nor uses`.
  What counts: [previews](./config-files-and-secrets.md#previews).
- A pull request whose preview name (`<app>-pr<number>`) is already an app deployed without
  `mooring.yaml` gets no preview. The log has `preview deploy failed` with
  `err="preview: \"shop-pr7\" is already a provisioned app, so pull request #7 gets no preview"`.
- A preview is not deployed when the base app's or the preview's env values can't be read, or
  can't be copied to it. The log has `preview deploy failed` with `err="preview: read the env of …"`
  or `… copy the env of …`.
- A preview builds and runs the pull request's code on the server.

## Delete an app

Deleting an app cannot be undone.

1. Open the app's page and scroll to **Danger zone**.
2. Enter your password under **Confirm your password to delete**. With two-factor sign-in set up
   for your account, also enter the **2FA code**.
3. Click **Delete `<app>` permanently** and confirm.

What is removed:

- The app's containers, networks and data volumes (`docker compose down --volumes`).
- Its run directory, its compose file (`<data_dir>/compose/<slug>/`) and Mooring's local copy of
  the repository.
- Its stored settings and records: env values and secrets, config files, cert bindings, setup
  scripts and their runs, stored `mooring.yaml` versions, routes, scaling, held services,
  self-healing and ops settings, scheduled-task records, alert rules for the app and its alerts ([When an app is deleted](./alerting.md#when-an-app-is-deleted)), vulnerability scan
  and image-update records, deploy history, and its monitor and request history.
- Its [deploy logs](#deploy-logs) (`<data_dir>/deploy-logs/<slug>/`).
- The scope `deploy:write:<app>` from every API token. A token left without scopes is revoked.

What is kept: the repository at its remote, the GitHub connection, Mooring's backups, the audit log,
and security incidents and detections. A backup holds the whole of Mooring's state, not one app.

- A wrong password or code answers `password or 2FA code incorrect — app not deleted` and counts
  towards the sign-in lockout. While the lockout holds, or for an attempt counted past its limit, delete answers `429` with
  `too many attempts — try again later`. A 2FA code this session just used in a re-authentication refused
  after the check answers `This 2FA code was already used. Enter the next code. App not deleted.`
  and is not counted.
- The check that the app exists and the password check each have a minute. Past it, delete
  answers `503` and deletes nothing. The records the password check writes after the check (the
  sign-in lockout, its audit entry) wait up to a minute each before that answer:
  - `could not check whether "shop" is an app (Mooring's database could not be read) — nothing was deleted; try again`
    when the existence check got no answer in that minute, or the database refused it, and the
    app has no containers. An app with containers goes on to the password check.
  - `Mooring's database did not answer in time — app not deleted; try again` when the password
    check did not end in that minute.
- When Mooring's database refuses the read of the sign-in lockout or the write of the attempt,
  delete answers `503` with `Mooring's database could not be read or written — app not deleted; try again`
  without checking the password. It gives the same answer, without counting the attempt, when the
  password and 2FA code are right and the use of the code can't be recorded.
- When two password checks are already running and delete waits 2 seconds for one of them to end,
  it answers `503` with `server busy — app not deleted; try again` without checking the password,
  and the attempt is not counted toward the lockout.
- Delete is unavailable while Mooring cannot run Docker commands; the page says why.
- Delete waits up to 45 seconds for a fetch, deploy or certificate renewal that is running. Then
  it answers `409` with
  `another git/deploy operation is in progress, so "shop"'s containers could not be stopped — nothing was deleted; try again in a moment`.
  A failed `docker compose down` answers `409` with
  `could not stop and remove "shop"'s containers/volumes — nothing was deleted: …`.
- A [setup run](./security.md#setup-scripts) of the app that is saving what its script produced
  finishes first; delete waits up to 2 minutes for it. If it is still saving after that, delete
  answers `409` with
  `a setup run of "shop" is still saving what its script produced — nothing was deleted; try again in a moment`.
  What a setup run captures never outlives the delete: a run that reaches that step after the
  delete has begun stopping the app saves nothing, a run that was waiting for another docker
  action when the delete began runs nothing (`[refused: the app is being deleted; nothing was run]`),
  and a new setup run of the app, or an upload of its setup script, answers `409` until the delete
  ends. An upload that is saving the setup script when the delete begins finishes first.
- While the delete runs, **Start**, **Restart** and **Redeploy** of the app answer `409` with
  `<action> blocked: this app is being deleted`. An action already waiting for Docker does not
  start ([start, stop and restart services](#start-stop-and-restart-services)). **Stop** works.
- Mooring's own projects cannot be deleted.
- An app with no compose file is removed by project name. Delete, and the removal of a PR preview,
  do not read the `.env` file in the app's directory.
- An app whose run directory does not exist is removed by project name only when none of its
  containers, running or stopped, mounts a file or folder from that directory. Otherwise delete
  answers `409` and removes nothing:
  - `the app's run folder is missing (/var/lib/mooring-apps/shop), but its containers mount files from it — nothing was deleted; check that the disk holding /var/lib/mooring-apps is mounted, then delete again`
  - `the app's run folder is missing (/var/lib/mooring-apps/shop), and its containers can't be checked for files they mount from it (…) — nothing was deleted; delete again once Mooring can read the app's containers`
    when Mooring can't read the app's containers.

  The removal of a PR preview follows the same rule. A refused removal keeps the preview, and the
  log has `preview teardown failed` or `preview reap: could not tear down` with the message.

### Apps deployed without `mooring.yaml`

Apps created with the retired **New app** form are listed under **Provisioned apps** on the home
page. Deleting one needs the `owner` role and cannot be undone.

1. Click **delete** in the app's row.
2. Enter your password. With two-factor sign-in set up for your account, also enter the
   **2FA code**.
3. Click **Delete `<app>`** and confirm.

What is removed: everything [Delete an app](#delete-an-app) removes, except the data volumes.

- The app's containers and networks (`docker compose down --remove-orphans`). Its data volumes are
  kept.
- Its run directory and its compose file (`<data_dir>/compose/<slug>/`).
- Its stored settings and records, as for [Delete an app](#delete-an-app): env values and secrets,
  config files, cert bindings, setup scripts and their runs, scaling, held services, self-healing
  and ops settings, alert rules for the app and its alerts ([When an app is deleted](./alerting.md#when-an-app-is-deleted)), deploy history, and its monitor history.
- The scope `deploy:write:<app>` from every API token. A token left without scopes is revoked.
- Its registry entry.

A later app with the same name that declares a volume of the same name mounts the kept volume.

- The password check is the one of [Delete an app](#delete-an-app). A wrong password or code
  answers `403` with `password or 2FA code incorrect — app not deleted` and counts towards the
  sign-in lockout. While the lockout holds, or for an attempt counted past its limit, delete answers `429` with
  `too many attempts — try again later`. A 2FA code this session just used in a re-authentication
  refused after the check answers `422` with
  `This 2FA code was already used. Enter the next code. App not deleted.` and is not counted.
- The password check has a minute. Past it, delete answers `503` with
  `Mooring's database did not answer in time — app not deleted; try again` and deletes nothing;
  the records the check writes after the password (the sign-in lockout, its audit entry) wait up
  to a minute each before that answer. When the database refuses the read of the sign-in lockout or the write of the attempt,
  or the use of a right 2FA code can't be recorded, delete answers `503` with
  `Mooring's database could not be read or written — app not deleted; try again`.
- When two password checks are already running and delete waits 2 seconds for one of them to end,
  it answers `503` with `server busy — app not deleted; try again` without checking the password,
  and the attempt is not counted toward the lockout.
- Nothing is removed unless `docker compose down` succeeds. A failed `down`, or one that waited 5
  minutes for another Docker command, answers `409` with
  `could not stop and remove "shop"'s containers — nothing was deleted: …`.
- When a repository app has the same name (older versions could connect a repository under the
  name of an app deployed without `mooring.yaml`), delete answers `409` with
  `"shop" is also a repository app — nothing was deleted; delete it from its app page`.
  [Delete an app](#delete-an-app) on the app's page removes both, data volumes included.
- While a fetch, deploy or certificate renewal runs, delete answers `409` with
  `a deploy is in progress; delete the app when it has finished`.
- A setup run of the app that is saving what its script produced finishes first, as for
  [Delete an app](#delete-an-app).
- Delete is unavailable while Mooring cannot run Docker commands: it answers `403` with the reason.
- The check that the app exists and the check that it is not also a repository app each wait at
  most a minute for Mooring's database. Past that, or when the database refuses the read, delete
  answers `503` with
  `could not check whether "shop" is an app (Mooring's database could not be read) — nothing was deleted; try again`.
- A protected project (one of Mooring's own, or listed in `protected_projects`) answers `403` with
  `protected project` and has a `provision_delete` audit entry (`deny`, with `protected project`).
- Each `409` has a `provision_delete` audit entry (`deny`, with `aborted before teardown: <message>`).
  A delete in which a removal after the `down` failed has an `error` entry that names the first
  one.
- An app with no compose file is stopped by project name. An app whose run directory does not
  exist is stopped by project name only when none of its containers mounts a file or folder from
  that directory; otherwise delete answers `409` with
  `the app's run folder is missing (…), …`, as for [Delete an app](#delete-an-app).
