# Glossary

The terms these pages use, in alphabetical order. Each entry links to the page that covers it.

| Term | Meaning |
|---|---|
| ACME | The protocol the edge uses to request certificates from a certificate authority such as Let's Encrypt. See [Edge certificates](./edge-certificates.md). |
| Allowlist | The addresses that may reach the dashboard: the `ip_allowlist` key of `config.yaml`. See [`config.yaml` reference](./host-file.md). |
| API token | A credential for the HTTP API, created with `sudo mooring token mint`. It has scopes, an expiry and the addresses it may be used from. See [The HTTP API](./api.md). |
| App | One `mooring.yaml` deployed on the server: one or more services with their routes, secrets and volumes. |
| Auto-deploy | An option of an app. When it is on, a signed call of the app's webhook deploys the new commit. See [Deploy from Git](./gitops.md). |
| Auto-scaling | Mooring changes the number of copies of a service between a minimum and a maximum, by load. See [Scaling and self-healing](./scaling-and-self-healing.md). |
| Base domain | A domain set in `config.yaml` (`edge.base_domain`, `edge.base_domains`) under which apps get subdomains. See [Domains and HTTPS](./edge-and-tls.md). |
| Binding | A value in a config file or env entry that Mooring fills in at deploy: a secret, an env value, another app's address or a certificate. See [Config files and secrets](./config-files-and-secrets.md). |
| Block list | The addresses the edge refuses, set by hand or by an automated response. See [Automated response and the block list](./security-responses.md). |
| Catch-all route | A route with `subdomain: "*"`: every subdomain of a base domain that no other route serves. See [Edge certificates](./edge-certificates.md). |
| Certificate binding | A certificate the edge holds, copied into an app's container as files. See [Edge certificates](./edge-certificates.md). |
| `config.yaml` | The server's configuration file, `/etc/mooring/config.yaml`. See [`config.yaml` reference](./host-file.md). |
| Copy | One running container of a service. A service with `replicas: 3` has three copies. |
| Dashboard | Mooring's web interface. By default it is reached through an SSH tunnel. See [Install Mooring](./installation.md). |
| Dashboard hostname | A hostname at which the edge serves the dashboard over HTTPS, to the addresses in the allowlist (`admin.hostname`). See [Domains and HTTPS](./edge-and-tls.md). |
| Dashboard settings | Values of `config.yaml` keys set on the dashboard's Settings page or with `sudo mooring settings`. A key set in `config.yaml` wins. See [Dashboard settings](./settings.md). |
| Deploy | Building or pulling the images of one commit, starting the services, and switching the routes to them. See [Deploy from Git](./gitops.md). |
| Deploy log | The saved output of one git deploy, masked. Mooring keeps the last 5 of each app. See [Deploy logs](./gitops.md#deploy-logs). |
| Detection | A match of a security rule on the security logs. See [Security detections](./security-detections.md). |
| DNS-01 | A way to prove control of a domain to the certificate authority through a DNS record. It is needed for wildcard certificates. See [Edge certificates](./edge-certificates.md). |
| Doctor | `sudo mooring doctor`: a read-only check of the server and the configuration. See [Command-line reference](./cli.md). |
| Edge | The part of Mooring that listens on ports 80 and 443, holds the certificates and passes requests to app containers. It is a Caddy process that Mooring configures. See [Domains and HTTPS](./edge-and-tls.md). |
| Env value | A setting passed to a container as an environment variable. See [Config files and secrets](./config-files-and-secrets.md). |
| Fetch | Reading the newest commit of an app's branch from its repository, without deploying it. See [Deploy from Git](./gitops.md). |
| Healthcheck | A command or request Mooring uses to decide whether a copy is working. See [`mooring.yaml` reference](./definition-file.md). |
| HTTP-01 | A way to prove control of a hostname to the certificate authority through a request on port 80. It is the default. See [Edge certificates](./edge-certificates.md). |
| Incident | Related detections about one account or address, grouped. See [Security incidents](./security-incidents.md). |
| L4 load balancer | An optional nginx process that passes TCP and UDP connections, such as a database or MQTT port, to app containers. See [Proxies and load balancing](./edge-proxies-and-load-balancing.md). |
| Log pattern | The template a group of similar log lines shares. See [Log patterns](./security-patterns.md). |
| Loopback guard | An nftables rule the package and `mooring setup` load: it drops packets for `127.0.0.0/8` that arrive on an interface other than `lo`. See [Loopback guard](./security.md#loopback-guard). |
| Master key | The `encryption_key` value of `config.yaml`. It encrypts the secrets Mooring stores and its backups. Keep a copy off the server. See [Backup and recovery](./backup-and-recovery.md). |
| `mooring.yaml` | The definition file of an app, in the root of its repository. See [App guide](./app-guide.md) and [`mooring.yaml` reference](./definition-file.md). |
| Path guard | The edge's `404`, before the app, for requests for hidden files, database dumps, backups, key files and definition files on every route, for paths with a `.` or `..` segment followed by `;` or `\`, a segment that starts with `;`, or a `.` or `..` segment after a `\`, and for request targets that don't start with `/`. See [Path guard](./edge-and-tls.md#path-guard). |
| PR preview | A temporary deploy of a pull request at its own hostname. See [Deploy from Git](./gitops.md). |
| Release command | A command Mooring runs once before a deploy starts the services, for example a database migration (`spec.release`). See [App guide](./app-guide.md). |
| Reload | `sudo systemctl reload mooring`: applies the keys of `config.yaml` that do not need a restart, after checking the file. See [Checking and editing `config.yaml`](./config-editing.md). |
| Role | What a dashboard user may do: `owner`, `deployer` or `viewer`. See [Install Mooring](./installation.md). |
| Rollback | Deploying an earlier commit of an app again from its deploy history. See [Deploy from Git](./gitops.md). |
| Route | A hostname, with an optional path, that the edge passes to a service of an app. See [Domains and HTTPS](./edge-and-tls.md). |
| Scheduled task | A command of an app that runs on a schedule. See [Scheduled tasks](./scheduled-tasks.md). |
| Secret | A value Mooring stores encrypted and gives to a container at deploy. It is never written in `mooring.yaml`. See [Config files and secrets](./config-files-and-secrets.md). |
| Security logs | The security events of apps, the edge, Mooring and the server, collected in one searchable log. See [Security logs](./security-logs.md). |
| Self-healing | Mooring restarts copies that crash or fail their healthcheck, with limits. See [Scaling and self-healing](./scaling-and-self-healing.md). |
| Service | One container image of an app, with its settings. An app has one or more services. |
| Setup | `sudo mooring setup`: prints what the server still needs, and installs it with `--yes`. See [Command-line reference](./cli.md). |
| Start check | The check Mooring runs before it creates or starts any container of an app: no running container of the app may be able to write a parent folder of a folder the new container mounts, and no folder on the path may be a symbolic link. See [Security and threat model](./security.md#the-start-check). |
| Two-factor sign-in | A six-digit code from an authenticator app, asked for after the password (`auth.totp_secret`). See [Install Mooring](./installation.md). |
| Webhook | A URL of an app that a CI job or GitHub calls, with a signature, to report a new commit or a pull request. See [Deploy from Git](./gitops.md). |
| Write plane | The part of Mooring that changes containers: deploys, builds, restarts. By default it is disabled when the server has less than 900 MiB of RAM and swap together. See [Architecture](./architecture.md). |
