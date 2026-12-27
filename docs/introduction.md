<p align="center"><img src="./assets/logo.svg" width="80" height="80" alt="Mooring"></p>

# Introduction

Mooring is a self-hosted platform for running Docker apps on one Linux server. You install it on
the server, connect a Git repository for each app, and manage the apps from a dashboard in your
browser. Mooring builds and runs each app and serves it over HTTPS with certificates it obtains and
renews. It is for a developer or a small team with one server and no infrastructure specialist.

Next: [Install Mooring](./installation.md)

---

## How it fits together

| Part | What it is |
|---|---|
| The server | One Linux server with Docker. Mooring runs on it as the systemd service `mooring`. |
| `config.yaml` | Mooring's own settings, in `/etc/mooring/config.yaml`: the master key, your sign-in, who may open the dashboard, the edge's settings. You create it once at install. |
| The dashboard | The web page you manage apps from: connect a repository, set secrets, deploy, read logs. It is reached through an SSH tunnel or at its own hostname. |
| An app | A Git repository with a `mooring.yaml` (the definition file) at its root. The file names the app's services (containers), their ports and environment, and its routes. |
| The edge | The web server Mooring runs on ports 80 and 443 (Caddy). It serves each route's hostname over HTTPS and sends the requests to the app's containers. |

A deploy reads `mooring.yaml` from the repository at one commit, generates the Docker Compose file
and the Dockerfiles from it, builds the images, starts the services and updates the edge. You do
not write a Compose file, a Dockerfile or a proxy configuration. To change an app, edit
`mooring.yaml`, push and deploy again.

The smallest app with a public address:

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

Mooring runs on one server. It does not use Docker Swarm or Kubernetes and does not manage a
cluster.

## Features

| Feature | Page |
|---|---|
| Apps of several services from one `mooring.yaml`; images pulled or built from the repository | [App guide](./app-guide.md), [`mooring.yaml` reference](./definition-file.md) |
| Deploys from Git: fetch, review the commits, deploy, deploy history and rollback, optional auto-deploy and pull-request previews | [Deploy from Git](./gitops.md) |
| HTTPS for every route, with certificates obtained and renewed by the edge; wildcard certificates through DNS-01 | [Domains and HTTPS](./edge-and-tls.md), [Edge certificates](./edge-certificates.md) |
| A `404` from the edge for hidden files, database dumps, backups and key files on every route | [Path guard](./edge-and-tls.md#path-guard) |
| Load balancing over copies of a service; TCP and UDP services through the L4 load balancer | [Proxies and load balancing](./edge-proxies-and-load-balancing.md) |
| Secrets stored encrypted and referenced by name; config files rendered at deploy | [Config files and secrets](./config-files-and-secrets.md), [Import a `.env` file](./env-import.md) |
| Auto-scaling of stateless services and restarts of failed ones | [Scaling and self-healing](./scaling-and-self-healing.md) |
| Scheduled tasks | [Scheduled tasks](./scheduled-tasks.md) |
| Alerts by email, webhook, Slack, Discord, Telegram and ntfy, with quiet hours and an outbound heartbeat. Off by default | [Alerts](./alerting.md) |
| Encrypted backups of app data and of Mooring's state, on the server and in S3 | [Backup and recovery](./backup-and-recovery.md) |
| CPU, memory and disk of the server and of each service, logs, failed requests, recent events | [The Server tab](./server-tab.md), [Service trends and logs](./service-trends-and-logs.md), [Errors](./errors.md), [Activity](./activity.md) |
| Vulnerability scans of app images and of the server's packages | [The Server tab](./server-tab.md) |
| Security logs, detections, incidents and automated responses | [Security monitoring](./security-overview.md) |
| Sign-ins with the roles owner, deployer and viewer; API tokens | [Install Mooring](./installation.md#team-members-and-roles), [API](./api.md) |

## Where to go next

| To | Read |
|---|---|
| Install Mooring on a server | [Install Mooring](./installation.md) |
| Put a first app online | [Deploy your first app](./first-steps.md) |
| Write a `mooring.yaml` | [App guide](./app-guide.md) |
| Fix something that fails | [Troubleshooting](./troubleshooting.md) |
| Look up a term | [Glossary](./glossary.md) |
| See how Mooring is built and what it protects against | [Architecture](./architecture.md), [Security](./security.md) |
