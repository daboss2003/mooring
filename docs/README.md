# Mooring docs

Mooring runs apps from Git repositories on one Linux server with Docker. It builds and deploys
them, serves them over HTTPS, and scales, restarts, backs up and monitors them. These pages are
the reference for installing and running it.

## Start here

Read these three pages in order.

| Step | Page |
|---|---|
| What Mooring is and how its parts fit together | [Introduction](./introduction.md) |
| Install it on a server and open the dashboard | [Install Mooring](./installation.md) |
| Put a first app online over HTTPS | [Deploy your first app](./first-steps.md) |

When something does not work: [Troubleshooting](./troubleshooting.md). For a term you do not
know: [Glossary](./glossary.md).

## Find a page

| I want to… | Page |
|---|---|
| Write the `mooring.yaml` of an app, with examples | [App guide](./app-guide.md) |
| Look up a `mooring.yaml` key | [`mooring.yaml` reference](./definition-file.md) |
| Connect a repository, deploy, roll back, read deploy logs, use PR previews | [Deploy from Git](./gitops.md) |
| Give an app secrets, env values and config files | [Config files and secrets](./config-files-and-secrets.md) |
| Import an existing `.env` file | [Importing a `.env` file](./env-import.md) |
| Run a command on a schedule | [Scheduled tasks](./scheduled-tasks.md) |
| Put an app or the dashboard on a domain | [Domains and HTTPS](./edge-and-tls.md) |
| Use wildcard certificates, DNS-01 or a private CA | [Edge certificates](./edge-certificates.md) |
| Run behind a CDN, balance load, serve TCP or UDP | [Proxies and load balancing](./edge-proxies-and-load-balancing.md) |
| Scale a service or tune automatic restarts | [Scaling and self-healing](./scaling-and-self-healing.md) |
| Back up and restore Mooring and app data | [Backup and recovery](./backup-and-recovery.md) |
| Be notified when something needs attention | [Alerts](./alerting.md) |
| See the server's load, scans and disk use | [The Server tab](./server-tab.md) |
| See what Mooring itself logged | [The Activity page](./activity.md) |
| See which routes return errors | [The Errors page](./errors.md) |
| See a service's CPU, memory and log history | [Service trends and logs](./service-trends-and-logs.md) |
| Show an app's own health, queues and metrics | [The app ops interface](./app-ops-interface.md) |
| Collect security logs, detect attacks and respond | [Security monitoring](./security-overview.md) |

## Security monitoring

| Page | Covers |
|---|---|
| [Overview](./security-overview.md) | How the parts fit together and how to turn them on |
| [Security logs](./security-logs.md) | What is collected, search, redaction, the S3 archive |
| [Security detections](./security-detections.md) | Built-in and custom rules, baselines |
| [Security incidents](./security-incidents.md) | Grouped detections, workflow, risk scores |
| [Log patterns](./security-patterns.md) | Templates of log lines, new patterns and spikes |
| [Automated response and the block list](./security-responses.md) | Blocking addresses, signing accounts out |

## Reference

| Page | Covers |
|---|---|
| [`config.yaml` reference](./host-file.md) | Every key of the server's configuration file |
| [Checking and editing `config.yaml`](./config-editing.md) | `config init`, `config check`, `config edit`, reading errors, reload or restart |
| [Dashboard settings](./settings.md) | The Settings page: the keys it can change, when a change applies, history, `mooring settings` |
| [Command-line reference](./cli.md) | Every `mooring` command and flag |
| [The HTTP API](./api.md) | The token-authenticated `/api/v1` |
| [Architecture](./architecture.md) | Processes, paths, the deploy pipeline, background loops |
| [Security and threat model](./security.md) | The protections in force and their limits |
