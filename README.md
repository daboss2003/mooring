<p align="center">
  <img src="docs/assets/logo.svg" width="96" height="96" alt="Mooring">
</p>

<h1 align="center">Mooring</h1>

<p align="center">
  <a href="https://daboss2003.github.io/mooring/"><strong>Website</strong></a>
  &nbsp;·&nbsp;
  <a href="https://daboss2003.github.io/mooring/docs/"><strong>Documentation</strong></a>
  &nbsp;·&nbsp;
  <a href="https://daboss2003.github.io/mooring/docs/#/installation"><strong>Install</strong></a>
</p>

Mooring is a self-hosted platform (PaaS) for running Docker apps on one Linux server. You install
one binary, connect a Git repository that holds a `mooring.yaml`, and Mooring builds and runs the
app, serves it over HTTPS with certificates it obtains and renews, and shows its state in a
dashboard. It is for a developer or a small team with one server and no infrastructure
specialist. It does not use Docker Swarm or Kubernetes.

```
mooring.yaml in your repo  →  Mooring  →  Docker on your server
```

Mooring generates the Docker Compose file and the Dockerfiles from `mooring.yaml`. You do not
write them, a proxy configuration or a certificate job.

## What it needs

| | |
|---|---|
| Server | One Linux server with `systemd`, `amd64` or `arm64`. The install guide is written for Ubuntu and Debian. |
| Docker | Docker Engine with the Compose v2 and Buildx plugins. |
| Memory | 900 MiB of RAM and swap together to deploy and build. Below that, monitoring, the dashboard and HTTPS run, and deploys are disabled. |
| Network | Ports 80/tcp and 443/tcp open to the internet (443/udp for HTTP/3), and a domain whose DNS records you can edit. |

## Install

On the server, with Docker installed:

```bash
curl -fsSL https://daboss2003.github.io/mooring/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/mooring.gpg
echo "deb [signed-by=/usr/share/keyrings/mooring.gpg] https://daboss2003.github.io/mooring stable main" | sudo tee /etc/apt/sources.list.d/mooring.list
sudo apt update && sudo apt install -y mooring

sudo mooring setup --yes               # installs Caddy, prepares the server
sudo mooring config init               # asks a few questions, writes /etc/mooring/config.yaml
sudo mooring doctor                    # checks the server
sudo systemctl enable --now mooring
```

Then open the dashboard through an SSH tunnel. On your own computer:

```bash
ssh -L 9000:127.0.0.1:9000 <you>@<server>     # then open http://127.0.0.1:9000
```

Each step, with what success looks like and what to do when it fails, is in the
[install guide](./docs/installation.md). `.deb` and `.rpm` packages and a tarball with the binary
are on every [release](https://github.com/daboss2003/mooring/releases).

## Deploy an app

1. Put a `mooring.yaml` at the root of the app's repository:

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
     edge:
       routes:
         - hostname: hello.example.com
           service: web
           port: 80
   ```

2. Point the DNS record of the hostname at the server.
3. In the dashboard, connect the repository, press **Fetch now**, then **Deploy**.

The full walk-through is [Deploy your first app](./docs/first-steps.md).

## What it does

- Builds and runs multi-service apps from one `mooring.yaml` per app, from a Git repository.
- Serves each route over HTTPS and obtains and renews its certificate, including wildcard
  certificates through DNS-01.
- Shows every app, service and the server in a dashboard: state, CPU, memory, disk, logs,
  start, stop, restart, deploy and deploy history.
- Stores secrets encrypted and passes them to the app at deploy.
- Optional: auto-scaling and self-healing, scheduled tasks, pull-request previews, alerts,
  encrypted backups to disk or S3, vulnerability scans, security logs.

The list with a link for each feature is in the [introduction](./docs/introduction.md).

## Comparison

| | Mooring | CapRover | Coolify | Dokploy |
|---|:--:|:--:|:--:|:--:|
| Runs without Docker Swarm | ✅ | ❌ | ✅ | ✅ |
| Runs without Kubernetes | ✅ | ✅ | ✅ | ✅ |
| Multi-service app from one file | ✅ | ⚠️ limited | ✅ | ✅ |
| Generates the Compose file and Dockerfiles from its own file | ✅ | ❌ | ❌ | ❌ |
| Obtains and renews HTTPS certificates | ✅ | ✅ | ✅ | ✅ |
| Alerts with an outbound heartbeat (dead-man's switch) | ✅ | ⚠️ basic | ⚠️ partial | ⚠️ partial |
| Published threat model ([docs/security.md](./docs/security.md)) | ✅ | ⚠️ partial | ⚠️ partial | ⚠️ partial |
| One binary with an embedded database (SQLite) | ✅ | ❌ | ❌ | ❌ |

The Mooring column is checked against the code. The other columns are from each project's public
documentation as of 2026; corrections by pull request are welcome.

## Command line

Day-to-day work is in the dashboard. The commands, as `mooring help` lists them:

| Command | What it does |
|---|---|
| `mooring serve` | Runs the dashboard and the edge. The systemd service runs this. |
| `mooring doctor` | Checks the server and prints the fix for anything missing. `--l4` adds the L4 load balancer checks. |
| `mooring setup` | Prints a plan to prepare the server; `--yes` applies it (root; packages with `apt`). |
| `mooring config init` | Writes a first `config.yaml` by asking a few questions. Refuses when the file exists. |
| `mooring config check` | Checks `config.yaml` as the service does at start. Exit status `0` valid, `78` refused. |
| `mooring config edit` | Opens `config.yaml` in your editor and installs it only when it is valid. |
| `mooring config schema` | Prints the JSON Schema of `config.yaml`, `mooring.yaml` or the Host file. |
| `mooring validate` | Checks a `mooring.yaml`. Needs no server. |
| `mooring init` | Writes a starter `mooring.yaml`. |
| `mooring secret import` | Imports a `.env` file into an app's encrypted store. |
| `mooring restore` | Restores Mooring's database from an encrypted backup. |
| `mooring restore-volume` | Restores one app volume from its encrypted backup. |
| `mooring security-logs` | Fetches, decrypts and verifies archived security-log segments. |
| `mooring token mint` · `list` · `revoke` | Manages API tokens. |
| `mooring gen-key` · `hash-password` · `gen-totp` · `verify-key` | Generates the master key, a password hash and a two-factor secret; checks the key against the database. |
| `mooring version` · `help` | Prints the version, or the command list. |

Reference: [docs/cli.md](./docs/cli.md).

## Security

- The dashboard listens on a loopback address. It is reached through an SSH tunnel, or at its own
  hostname from the addresses in `ip_allowlist`.
- Secrets are stored encrypted with the master key in `config.yaml`.
- The service runs as an unprivileged user and does not start with a config file it refuses.
- A deploy is started by an operator, unless auto-deploy is turned on for the app.
- The edge answers `404` for hidden files, database dumps, backups and key files on every app
  route, before the app sees the request.
- An address that probes for such files, or scans for other paths, is blocked at the edge by
  default (`security_logs.response.mode: block`).
- A deploy warns when a static site serves `.env` files, SQL dumps or private keys from the
  repository.

The threat model and its limits are in [docs/security.md](./docs/security.md). Report a
vulnerability privately, as described in [CONTRIBUTING.md](./CONTRIBUTING.md), not in a public
issue.

## Documentation

Start with [Introduction](./docs/introduction.md), [Install Mooring](./docs/installation.md) and
[Deploy your first app](./docs/first-steps.md). When something fails:
[Troubleshooting](./docs/troubleshooting.md). Every page is listed in the
[docs index](./docs/README.md).

## License and contributing

- License: [Apache License 2.0](./LICENSE) (see also [NOTICE](./NOTICE)).
- Contributing: [CONTRIBUTING.md](./CONTRIBUTING.md).
