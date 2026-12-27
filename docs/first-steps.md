# Deploy your first app

How to put one app on the server and open it over HTTPS. You need a running Mooring you can sign in
to ([Install Mooring](./installation.md)), a Git repository for the app, and a domain whose DNS
records you can edit.

Previous: [Install Mooring](./installation.md) · When a step fails:
[Troubleshooting](./troubleshooting.md)

---

## The steps

1. [Write `mooring.yaml`](#write-the-app-file)
2. [Point a DNS record at the server](#point-a-dns-record-at-the-server)
3. [Connect the repository](#connect-the-repository)
4. [Set environment values and secrets](#set-environment-values-and-secrets)
5. [Deploy](#deploy)
6. [Check the app](#check-the-app)
7. [What to do next](#what-to-do-next)

An app is one `mooring.yaml` (the definition file) at the root of a Git repository. It names the
containers to run (services) and the hostnames that reach them (routes). Mooring generates the
Docker Compose file and the Dockerfiles from it. A `docker-compose.yml` or `Dockerfile` in the
repository is not used.

## Write the app file

On your own computer, in the app's repository.

1. Create `mooring.yaml` at the root of the repository. This file runs the public `nginx` image
   and serves it at one hostname:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: hello
   spec:
     compose:
       services:
         web:
           image: nginx:1.27
           ports:
             - internal: 80
           restart: unless-stopped
     edge:
       routes:
         - hostname: hello.example.com
           service: web
           port: 80
   ```

2. Replace `hello.example.com` with a hostname on your domain.
3. Commit the file and push it.

| Key | Meaning |
|---|---|
| `metadata.slug` | The app's name on the server: 2 to 31 lowercase letters, digits and `-`, starting with a letter. It cannot be changed after you connect the repository. |
| `services.web.image` | The image to run. It must have a tag (`nginx:1.27`, not `nginx`). |
| `ports[].internal` | A port the container listens on. It is reachable from the edge and the app's other services, not from the internet. |
| `edge.routes[]` | Sends `https://<hostname>` to `port` of `service`. |

To run your own code, replace `image` with a `build` block
([Build from source](./app-guide.md#build-from-source)).

Check the file with `mooring validate`. The binary is on the server; copy the file there, or check
out the repository there:

```console
$ scp mooring.yaml <you>@<server>:/tmp/mooring.yaml
$ ssh <you>@<server> mooring validate --from /tmp/mooring.yaml
OK: hello (kind=App, compose.source=) is valid
```

A refused file names the line:

```text
/tmp/mooring.yaml:10:9: unknown key "port" in spec.compose.services.web
   9 |         image: nginx:1.27
  10 |         port: 80
     |         ^
   hint: did you mean ports?
```

The deploy runs the same check and shows the same message in its log. Every key is in the
[`mooring.yaml` reference](./definition-file.md); more examples are in the
[app guide](./app-guide.md).

## Point a DNS record at the server

At your DNS provider.

1. Create a record for the route's hostname that points at the server's public IP address:
   `hello.example.com  A  203.0.113.5`. Add an `AAAA` record when the server has an IPv6 address.
2. Check it from your own computer:

   ```console
   $ dig +short hello.example.com
   203.0.113.5
   ```

Success: `dig` prints the server's address. The edge gets the hostname's HTTPS certificate from
Let's Encrypt, which connects to the hostname on port 80. Do this step before the deploy.

Behind a CDN, read [Behind a CDN or another proxy](./edge-proxies-and-load-balancing.md#behind-a-cdn-or-another-proxy)
first. If it fails: [Domains and certificates](./troubleshooting.md#domains-and-certificates).

## Connect the repository

In the dashboard, signed in as the owner.

1. In the sidebar, open **New app (connect a repo)**. The page is **Connect a repository**.
2. Fill the **Repository** form:

   | Field | Value |
   |---|---|
   | **Repository URL** | `https://github.com/<org>/<repo>.git`, or `git@github.com:<org>/<repo>.git` with an SSH key. |
   | **Ref** | The branch, fully qualified: `refs/heads/main`. |
   | **App name** | Leave empty. It is used only for a repository without a `mooring.yaml`. |
   | **Auto-deploy on webhook** | Leave unchecked. |
   | **Kind** under **Credentials** | `none (public repo)` for a public repository. |

3. Press **Connect repository**.

Success: the page **Repository — hello** opens, with a **Status** table that shows
`Deployed commit — (never deployed)`.

For a private repository, choose one of these under **Credentials**:

| **Kind** | **Repository URL** | **Token / private key** | **Known hosts** |
|---|---|---|---|
| `HTTPS token (PAT)` | An `https://` URL. | A token with read access to this repository. | Empty. |
| `SSH deploy key` | An SSH URL (`git@host:org/repo.git`). | The private key, without a passphrase. Add its public half to the repository's deploy keys. | Empty for `github.com`. For another host, the output of `ssh-keyscan <host>`. |

- Mooring only reads from the repository. A read-only key or token is enough.
- When the repository has several `mooring*.yaml` files, the page **Choose a configuration** lists
  them. Press **Create `<slug>`** for the one to deploy.
- With `github.client_id` and `github.client_secret` in `config.yaml`, the page also has
  **Connect with GitHub**: you pick the repository from a list and Mooring installs a read-only
  deploy key. Set-up is in [Deploy from Git](./gitops.md).

If it fails: the form is shown again with the reason above it, for example
`could not read the repository: git: authentication failed`. See
[Deploys](./troubleshooting.md#deploys).

## Set environment values and secrets

The `hello` example needs none. Skip to [Deploy](#deploy).

A value the app reads from its environment goes in one of two places:

| Value | Where |
|---|---|
| Not secret (`LOG_LEVEL: info`) | In `mooring.yaml`, under the service's `env`. |
| Secret (a password, an API key) | The name in `mooring.yaml`, the value in the dashboard. |

To give `web` a secret named `API_KEY`:

1. Declare it in `mooring.yaml`, commit and push:

   ```yaml
       services:
         web:
           image: nginx:1.27
           env:
             LOG_LEVEL: info
             API_KEY: { secret: API_KEY }
     secrets:
       - name: API_KEY
   ```

2. On the app's repository page, press **Environment & secrets →**. The page is
   **Environment — hello**.
3. Under **Secrets**, enter the **Key** `API_KEY` and its **Value**, and press **Set secret**.

Success: `API_KEY` is listed under **Secrets** with its value masked. Values are applied by the
next deploy. Set them before the first deploy.

A deploy with a secret that has no value stops with
`service "web" env API_KEY: secret "API_KEY" has no value`. More:
[Env vars and secrets](./app-guide.md#env-vars-and-secrets).

## Deploy

In the dashboard, on the page **Repository — hello**.

1. Press **Fetch now**. Mooring downloads the branch's newest commit.

   Success: **State** shows `update_available`, **Staged commit** shows the commit, and a
   **Pending update** panel lists it. On a failure the table has a **Last fetch error** row.
2. Press **Deploy `<commit>`** and confirm. The deploy log appears on the page.
3. Read the log to its last lines:

   ```text
   $ deploy hello @ 4c1e9a7b2d10
   extracting 4c1e9a7b2d10 → run dir
   …
   starting 1 service(s) one at a time: web
   …
   ✓ hello.example.com → 172.18.0.2:80 (container 3f2a9c1d4b7e)
   deployed 4c1e9a7b2d10

   [done]
   ```

Success: one `✓` line for each route, then `deployed <commit>` and `[done]`.

| The log ends with | Meaning |
|---|---|
| `[done]` | Every service started and every route is served. |
| `[done — deployed with problems]` | The commit is deployed. A service did not start or become healthy: its line starts with `⚠`. |
| `[failed: …]` | The deploy stopped. The text after `failed:` is the cause. |

- A deploy keeps running when you leave the page. **Deploy history** on the same page lists the
  result.
- A deploy that fails before its services start replaces nothing that is running.
- There is no automatic rollback. To go back to an earlier deploy, use **Deploy history**
  ([Deploy from Git](./gitops.md)).
- The steps of a deploy are listed in
  [What happens on a deploy](./app-guide.md#what-happens-on-a-deploy).

If it fails: [Deploys](./troubleshooting.md#deploys).

## Check the app

On your own computer.

```console
$ curl -I https://hello.example.com
HTTP/2 200
```

Success: a status line from the app (`200` for the `nginx` example), and the page opens in a
browser without a certificate warning.

- The first request can fail with a TLS error for up to a minute while the edge gets the
  certificate. Try again.
- A request to `http://hello.example.com` is redirected to `https://`.
- In the dashboard, **Apps** lists `hello` with its services, and **Edge & TLS** lists the route.

If the TLS error stays, or the answer is `404`, `502` or `503`:
[Domains and certificates](./troubleshooting.md#domains-and-certificates).

## What to do next

To change the app, edit `mooring.yaml`, push, then press **Fetch now** and **Deploy `<commit>`**
again.

| To | Read |
|---|---|
| Build from your own code, add a database, run a release command | [App guide](./app-guide.md) |
| Deploy on every push, roll back, preview pull requests | [Deploy from Git](./gitops.md) |
| Use subdomains of one base domain, or a wildcard certificate | [Domains and HTTPS](./edge-and-tls.md), [Edge certificates](./edge-certificates.md) |
| Store secrets and render config files | [Config files and secrets](./config-files-and-secrets.md), [Import a `.env` file](./env-import.md) |
| Run more copies under load, restart crashed services | [Scaling and self-healing](./scaling-and-self-healing.md) |
| Back up app data and Mooring's state | [Backup and recovery](./backup-and-recovery.md) |
| Get notified when something breaks | [Alerts](./alerting.md) |
| Watch sign-ins and attacks | [Security monitoring](./security-overview.md) |
| Look up a term | [Glossary](./glossary.md) |
