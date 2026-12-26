# Install Mooring

How to take a fresh Ubuntu or Debian server to a running Mooring with a dashboard you can sign in
to. Every command says where to run it: on the server (over SSH) or on your own computer.

Previous: [Introduction](./introduction.md) · Next: [Deploy your first app](./first-steps.md) ·
When a step fails: [Troubleshooting](./troubleshooting.md)

---

## Before you start

| You need | Detail |
|---|---|
| A Linux server with `systemd` | Ubuntu or Debian for the commands on this page. 64-bit x86 (`amd64`) or ARM (`arm64`). |
| Memory | 900 MiB of RAM and swap together, or deploys are disabled. Under 2 GiB, add swap: [Small servers](#small-servers). |
| SSH access with `sudo` | Every server command on this page is run over SSH. |
| A domain whose DNS records you can edit | For the app hostnames, and for the dashboard when it gets its own hostname. |
| An authenticator app on your phone | For two-factor sign-in. Optional. |

On another distribution, follow [Other Linux: install the raw binary](#other-linux-install-the-raw-binary).

The service runs as the unprivileged user `mooring`. It cannot install packages or change the
server's DNS, so the steps that need root are commands you run here.

### How you will reach the dashboard

The dashboard is the web page you manage apps from. It listens on `127.0.0.1:9000` on the server
and is not reachable from the internet. Choose one of two ways to open it. You can add the second
later.

| Way | What it needs | Use it when |
|---|---|---|
| SSH tunnel (default) | Nothing more than SSH. | You are the only operator, or you are starting out. |
| Its own hostname over HTTPS | A DNS record, and the public IP addresses you will open it from. | Several people use it, or you want to open it without SSH. |

### DNS records

A hostname reaches the server only after its DNS record points at the server's public IP address.
Create the records at your DNS provider. A new record can take a few minutes to appear.

| Record | When |
|---|---|
| `mooring.example.com  A  203.0.113.5` | The dashboard's hostname, when you choose that way. |
| `app.example.com  A  203.0.113.5` | One per app hostname. You create these when you deploy an app. |

Add an `AAAA` record when the server has an IPv6 address. With a CDN (a proxy service in front of
the server, such as proxied Cloudflare records), set the dashboard's record to DNS only (not
proxied): the dashboard checks the address of the connection, and behind a CDN that is the CDN's
address.

Check a record from your own computer:

```console
$ dig +short app.example.com
203.0.113.5
```

### Firewall

Open these ports to the internet in your provider's firewall, and in the server's own firewall
when it has one.

| Port | Used for |
|---|---|
| 22/tcp | SSH. |
| 80/tcp | Certificate validation, and the redirect from `http://` to `https://`. |
| 443/tcp | HTTPS. |
| 443/udp | HTTP/3. Without it browsers use HTTP/2 over 443/tcp. |

With `ufw` on the server, allow SSH first:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 443/udp
sudo ufw enable
```

Check: `sudo ufw status` lists the four rules. Open no other port. The dashboard port 9000 stays
closed.

Mooring adds one nftables rule of its own, the [loopback guard](./security.md#loopback-guard), in
its own table. The package loads it at install, and `mooring setup` when the package could not. It
opens and closes no port.

---

## The steps

Do them in this order. Each section ends with a check.

1. [Install Docker](#install-docker)
2. [Install the Mooring package](#install-the-mooring-package)
3. [Run setup](#run-setup)
4. [Create the config file](#create-the-config-file)
5. [Check the server](#check-the-server)
6. [Start Mooring](#start-mooring)
7. [Open the dashboard](#open-the-dashboard)

## Install Docker

Run on the server. Install Docker before Mooring: the Mooring package adds its service user to the
`docker` group, and the group must exist.

1. Follow Docker's instructions for the engine with the Compose and Buildx plugins:
   <https://docs.docker.com/engine/install/ubuntu/> or
   <https://docs.docker.com/engine/install/debian/>. Install the packages `docker-ce`,
   `docker-ce-cli`, `containerd.io`, `docker-buildx-plugin` and `docker-compose-plugin`.
2. Check all three:

   ```console
   $ docker --version
   Docker version 27.3.1, build ce12230
   $ docker compose version
   Docker Compose version v2.29.7
   $ docker buildx version
   github.com/docker/buildx v0.17.1 3b943f4
   ```

Success: the three commands print a version, and `docker compose version` (with a space) says
`v2`. Your version numbers will differ.

If it fails: [Installing and starting](./troubleshooting.md#installing-and-starting).

## Install the Mooring package

Run on the server.

1. Add Mooring's signed APT repository and install the package:

   ```bash
   curl -fsSL https://daboss2003.github.io/mooring/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/mooring.gpg
   echo "deb [signed-by=/usr/share/keyrings/mooring.gpg] https://daboss2003.github.io/mooring stable main" | sudo tee /etc/apt/sources.list.d/mooring.list
   sudo apt update && sudo apt install -y mooring
   ```

2. Read what the installer prints:

   ```text
   Mooring installed. Next steps (over SSH):
     1. Install Caddy:      sudo mooring setup --yes
     2. Write the config:   sudo mooring config init
     3. Check the host:     sudo mooring doctor
     4. Start it:           sudo systemctl enable --now mooring
   ```

   These are the next four sections of this page.

   When the package cannot turn on the [loopback guard](./security.md#loopback-guard), it also
   prints one of these lines. The install succeeds; `mooring setup` in the next section loads the
   guard.

   ```text
   mooring: nftables is not installed; run sudo mooring setup --yes to install it and turn on the loopback guard
   mooring: the loopback guard could not load its rule; see sudo mooring doctor
   ```

   On a server without `apt-get` (an `.rpm` install), the first line is
   `mooring: nftables is not installed; install the nftables package, then run sudo mooring setup --yes to turn on the loopback guard`.

3. Check the install:

   ```console
   $ mooring version
   mooring v0.35.0
   ```

The package creates:

| What | Where |
|---|---|
| The binary | `/usr/local/bin/mooring` |
| The service user and group `mooring`, added to the groups `docker` and `adm` | |
| The config directory (`root:mooring`, mode `0750`) | `/etc/mooring` |
| The state directories (owned by `mooring`, mode `0700`) | `/var/lib/mooring`, `/var/lib/mooring-apps`, `/var/lib/caddy` |
| The systemd unit, not enabled and not started | `/usr/lib/systemd/system/mooring.service` |
| The loopback guard unit, enabled and started when `nft` is installed (otherwise setup does it) | `/usr/lib/systemd/system/mooring-loopback-guard.service` |
| The example config file, the JSON Schemas and the loopback guard rules (`loopback-guard.nft`) | `/usr/share/mooring/` |

The `adm` group lets Mooring read the server's sign-in logs for
[security monitoring](./security-overview.md).

To install without the repository, download `mooring_<version>_linux_amd64.deb` (or `_arm64.deb`)
from the [latest release](https://github.com/daboss2003/mooring/releases/latest) into `/tmp` and
run `sudo apt install ./mooring_<version>_linux_amd64.deb`. The same release has `.rpm` packages.

If it fails: [Installing and starting](./troubleshooting.md#installing-and-starting).

## Run setup

Run on the server. `mooring setup` prepares the server for the edge: the web server (Caddy) that
Mooring runs to serve your apps over HTTPS.

1. Print the plan. Nothing changes:

   ```bash
   sudo mooring setup
   ```

2. Apply it:

   ```bash
   sudo mooring setup --yes
   ```

   On a fresh server where the package loaded the loopback guard, the plan is:

   ```text
   Plan — 7 step(s):
     1. add the Caddy apt repo + signing key
     2. apt-get update
     3. install caddy
     4. disable the distro caddy.service (Mooring supervises its own child)
     5. cap Docker container logs (json-file max-size=10m) in /etc/docker/daemon.json
     6. restart docker to apply the log cap — BOUNCES running containers (run setup before deploying apps)
     7. enable the mooring service (start on boot)
   ```

   When the guard is not loaded, the plan has
   `load the loopback guard: drop packets for 127.0.0.0/8 that arrive on an interface other than lo (mooring-loopback-guard.service, at every boot)`
   before the Docker log cap, and on a server without `/usr/sbin/nft` that has
   `mooring-loopback-guard.service` installed,
   `install nftables (the loopback guard loads its rule with nft)` before that. After the loopback
   guard step setup prints `loaded: table ip mooring_loopback_guard`. It ends with `Done.`

| Setup does | Detail |
|---|---|
| Installs Caddy | From Caddy's own APT repository. A Caddy older than 2.11 (the Ubuntu and Debian package is 2.6.2) is upgraded from that repository. |
| Stops and disables `caddy.service` | Mooring starts its own Caddy process. The packaged service would hold ports 80 and 443. |
| Loads the loopback guard | When the package did not: enables and starts `mooring-loopback-guard.service`. It loads an nftables rule that drops packets for `127.0.0.0/8` arriving on an interface other than `lo`, at every boot, before Docker starts. Installs `nftables` when `nft` is missing and the unit is installed. See [Loopback guard](./security.md#loopback-guard). |
| Caps Docker's container logs | Adds `max-size: 10m` and `max-file: 3` to `/etc/docker/daemon.json` (the old file is kept as `daemon.json.mooring.bak`) and restarts Docker. Running containers restart. |
| Enables `mooring.service` | The service starts at boot. Setup does not start it now. |
| Adds `mooring` to the `adm` group | Only when the user is not in it. |

- `sudo mooring setup --l4 --yes` also installs nginx with its stream module and disables
  `nginx.service`. You need it only for [the L4 load balancer](#the-l4-load-balancer).
- Setup never changes the server's DNS settings. The only firewall rule it adds is the loopback
  guard, in its own nftables table (`ip mooring_loopback_guard`).
- A masked `mooring-loopback-guard.service` stays off. The plan lists
  `load the loopback guard (mooring-loopback-guard.service is masked, so setup leaves it off)`,
  and applying it prints
  `skipped: mooring-loopback-guard is masked (turned off by the operator); unmask it to turn it on`.
- When the loopback guard can't be loaded (no unit, no `nft`, the rule does not load, or the
  `nftables` install fails), setup prints a warning, leaves the unit disabled and runs the next
  step:

  ```text
         $ systemctl disable --now mooring-loopback-guard.service
         WARNING: the rule isn't loaded after starting mooring-loopback-guard.service
         The loopback guard stays off (not enabled at boot); the rest of setup goes on. Its log: sudo journalctl -u mooring-loopback-guard; its state: sudo mooring doctor
  ```

  The reasons are listed under [`mooring setup`](./cli.md#mooring-setup). Without the unit, setup
  does not install `nftables`; the warning is
  `mooring-loopback-guard.service isn't installed: …`.
- Setup installs packages with `apt-get`. On a server without it, setup prints a message and only
  loads the loopback guard. Install `nftables` first. There a guard that can't be loaded makes
  setup exit with status `1`: `mooring setup: the loopback guard isn't loaded: <reason>`. When
  there is nothing to load, setup prints
  `The loopback guard is in place — nothing to do.`, or, when systemd is not running,
  `The loopback guard needs systemd, which isn't running here, so setup can't load it. sudo mooring doctor says whether this host needs the rule and how to load it by hand.`
- When systemd runs but `systemctl` can't read the guard unit's state, the plan still has the
  loopback guard step. Applying it runs `systemctl enable` and `systemctl reload-or-restart` and
  reports their failure or a rule that is not loaded.
- With `edge.mode: external` the plan has no Caddy or nginx step. It still loads the loopback guard.
- When the Caddy upgrade cannot run (another `apt` process holds the lock), setup prints a
  `WARNING`, keeps the current Caddy and continues. Run it again later.

Check:

```console
$ caddy version
v2.11.0 h1:…
$ systemctl is-enabled caddy
disabled
$ systemctl is-enabled mooring
enabled
$ systemctl is-enabled mooring-loopback-guard
enabled
```

If it fails: [Installing and starting](./troubleshooting.md#installing-and-starting).

## Create the config file

Run on the server. `/etc/mooring/config.yaml` holds Mooring's own settings: the master key, your
sign-in, who may open the dashboard, and the edge's settings. `mooring config init` asks a few
questions and writes it.

```bash
sudo mooring config init
```

It asks, in this order:

| Question | What to answer |
|---|---|
| `Owner username [operator]:` | The name you sign in with. Enter keeps `operator`. |
| `Password (at least 12 characters; it is not shown):` then `Confirm password:` | Your dashboard password. Only its hash is stored. |
| `Two-factor sign-in with an authenticator app? (Y/n):` | Enter for yes. It shows a QR code: scan it with the app, then type the 6-digit code at `Code from the app (6 digits):`. |
| `Email address for the certificate authority's account (Let's Encrypt):` | An address you read. Let's Encrypt issues the HTTPS certificates. |
| `Choice [1]:` under `How the dashboard is opened:` | `1` for the SSH tunnel, `2` for a hostname. With `2` it asks for the hostname and the IP addresses allowed to open it. |
| `Base domain for the apps' subdomains, for example apps.example.com (blank: none):` | Enter for none. See [base domains](./edge-and-tls.md#use-a-base-domain-and-subdomains). |

A run that chooses the SSH tunnel:

```text
$ sudo mooring config init
This writes /etc/mooring/config.yaml: a new encryption key, the owner's sign-in and the edge's settings.
Nothing is written before the last answer. Ctrl-C stops without writing.

Owner username [operator]:
Password (at least 12 characters; it is not shown):
Confirm password:
Two-factor sign-in with an authenticator app? (Y/n):

The secret below is shown once, here. Anyone who sees it can make your codes: add it to the app now.
Scan this with your authenticator app:
[QR code]

Or add it manually:
otpauth://totp/Mooring:operator?secret=<SECRET>&issuer=Mooring&algorithm=SHA1&digits=6&period=30

Code from the app (6 digits): 123456
  Code accepted.
Email address for the certificate authority's account (Let's Encrypt): you@example.com

How the dashboard is opened:
  1  through an SSH tunnel; it is not reachable from the internet
  2  at its own hostname over HTTPS, from the IP addresses you list (the SSH tunnel works too)
Choice [1]:
Base domain for the apps' subdomains, for example apps.example.com (blank: none):
/etc/mooring/config.yaml created (uid 0, gid 998, mode 0640)

Back up the encryption key now: the encryption_key line of /etc/mooring/config.yaml (readable by root).
Keep a copy off this server. Without it the secrets Mooring stores and its backups cannot be read.
It is not printed here.

Next:
  sudo mooring doctor
  sudo systemctl enable --now mooring

The dashboard: on your own computer run
  ssh -L 9000:127.0.0.1:9000 <you>@<server>
then open http://127.0.0.1:9000 and sign in with the username and password you chose.
```

The file it writes (secrets replaced here):

```yaml
# yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/config.schema.json
encryption_key: "<generated master key>"

ip_allowlist:
  - "127.0.0.1/32"
  - "::1/128"

auth:
  username: "operator"
  password_hash: "<hash of your password>"
  totp_secret: "<generated two-factor secret>"

edge:
  acme_email: "you@example.com"
  acme_ca: "https://acme-v02.api.letsencrypt.org/directory"
```

- `encryption_key` is the master key. It encrypts the secrets Mooring stores and its backups.
- `ip_allowlist` lists the addresses that may open the dashboard. The two entries are the
  server's own (loopback) addresses, `127.0.0.1` and `::1`: an SSH tunnel arrives from them.
- A setting that is not in the file uses its default. Every setting is in the
  [`config.yaml` reference](./host-file.md).

With choice `2` the wizard prints `This session comes from <address>.` and offers that address for
`ip_allowlist`. It writes the addresses you give after the two loopback entries, and an `admin`
block with the hostname.

Rules of the wizard:

- It needs root and a terminal. It takes no answers from arguments, the environment or a pipe.
- It never overwrites. When the file exists it stops with
  `/etc/mooring/config.yaml already exists: edit it with sudo mooring config edit`.
- It writes nothing before the last answer. Ctrl-C stops it and creates no file.
- The file is created as `root:mooring`, mode `0640`. The service reads it through the `mooring`
  group.
- After a wrong code it offers `skip` to continue without two-factor sign-in.
- On a server with under 2 GiB of RAM and swap together it adds the lines described in
  [Small servers](#small-servers) and prints the commands that add a swap file.

**Back up the master key now.** Show it, and store the value outside this server, for example in a
password manager:

```bash
sudo grep '^encryption_key' /etc/mooring/config.yaml
```

Without the key, stored secrets and backups cannot be read, on this server or on a new one.

Check:

```console
$ sudo mooring config check
OK: /etc/mooring/config.yaml is valid
warning: security_logs: no archive.s3 configured — security logs are kept only on this host (14 days)
```

The warning is expected until you set up [S3 buckets](#s3-buckets-for-backups-and-security-logs).

To change the file later, use `sudo mooring config edit`
([Checking and editing `config.yaml`](./config-editing.md)). To write it without the wizard, see
[Write the config file by hand](#write-the-config-file-by-hand).

If it fails: [Config file problems](./troubleshooting.md#config-file-problems).

## Check the server

Run on the server. `mooring doctor` checks what Mooring needs and changes nothing.

```bash
sudo mooring doctor
```

Each line starts with a mark:

| Mark | Meaning | What to do |
|---|---|---|
| `✓` | The check passed. | Nothing. |
| `!` | A warning. Mooring starts and runs. | Read it. The line below it, after `→`, is the fix. |
| `✗` | A failure. | Fix it before you start Mooring. The line after `→` is the command. |
| `-` | The check was skipped. | Nothing. The line says why. |

Before the first start the output looks like this (trimmed):

```text
  ✓ caddy            found at /usr/bin/caddy — v2.11.0, managed HTTPS edge (:80/:443 + ACME)
  ✓ caddy conflict   no conflicting distro caddy.service
  ✓ docker           found at /usr/bin/docker — container read/write plane
  ✓ docker logs      container log rotation is configured
  ✓ loopback guard   loaded: packets for 127.0.0.0/8 that arrive on an interface other than lo are dropped; no interface has route_localnet=1 now
  ✓ dns              host name resolution works
  ✓ state dirs       state dirs exist, mooring-owned, in ReadWritePaths
  ✓ 2fa (totp)       two-factor auth is enabled in the config
  ! service          mooring.service is not running
      → sudo systemctl enable --now mooring
  - edge ports       not checked: mooring.service is not running
  ✓ memory           3912 MiB of RAM and 0 MiB of swap
  ! backups          backups are off: app data volumes and Mooring's own state are not backed up
      → set backups.enabled: true and backups.s3 in /etc/mooring/config.yaml, then sudo systemctl restart mooring (docs/backup-and-recovery.md)
  ✓ boot-enabled     mooring is enabled — it will start automatically after a reboot
  ✓ run dir          /run/mooring is created by systemd when the service starts (RuntimeDirectory=)
  ! socket-proxy     not answering on 127.0.0.1:2375 — the read plane (container view) is unavailable
```

A server where Mooring installed its own Caddy build (see
[Edge certificates](./edge-certificates.md#the-caddy-build-with-the-dns-plugin)) also has the line
`✓ caddy build      the Caddy build Mooring installed is a recorded build`.

Before the first start these lines are expected:

- `! service`, `! socket-proxy` and `! daemon match`: Mooring is not running yet.
- `! backups` and `! security archive`: no S3 bucket is set. Both are optional.

Fix every other `✗` line before you start Mooring. With a `✗` line doctor ends with
``Run `sudo mooring setup` to review a fix plan, then `sudo mooring setup --yes` to apply it.``
and exits with status `1`. Without one it ends with `Required prerequisites are present.`

The lines that tell you whether the server is ready:

| Line | What it reports |
|---|---|
| `config` | Only when `config.yaml` is missing (`!`) or refused (`✗`, with the lines to fix). |
| `settings` | What the [dashboard settings](./settings.md) add to `config.yaml`. `✗` when the newest stored version fails its integrity check or is refused, or when `encryption_key` does not open the database. The service does not start with a refused version or with that key. See [The settings line](./cli.md#the-settings-line). |
| `service` | Whether `mooring.service` runs. `✗` when it restarts in a loop or stopped on a refused config. |
| `hostnames` | The hostnames `config.yaml` makes the edge request certificates for. |
| `dns record` | Whether the dashboard hostname resolves to this server. `!` when it does not resolve, points elsewhere, or is proxied by a CDN. |
| `edge ports` | Whether something accepts connections on ports 80 and 443 of this server. `✗` when Mooring runs and nothing does. |
| `dashboard` | With a dashboard hostname: whether the edge answers for it with a valid certificate. `-` with `not checked: mooring.service is not running` while the service is not running. |
| `loopback guard` | Whether the loopback guard rule is loaded and enabled at boot, and which interfaces have `route_localnet=1`. `✗` when the rule is not loaded, with the reason: the unit or `nft` is not installed, the unit failed or is off, or the table was removed. While no interface has `route_localnet=1` such a line is `!` instead, ending `no interface has route_localnet=1, so nothing is exposed now`. `!` when the unit is masked, and when the rule is loaded but the unit is not enabled or failed. Reading the rule needs root. `✓` needs the drop rule as the first rule of a chain on the `prerouting` hook at priority `raw - 1`; a table changed by hand otherwise counts as not loaded. When systemd runs but the unit's state can't be read (`couldn't be read: systemctl failed`): `-` without root (it needs D-Bus); as root doctor reads the rule, `✓` when it is loaded and `!` otherwise. Without systemd (no `/run/systemd/system`): `-` while no interface has `route_localnet=1`; otherwise `!` with the command that loads the rule by hand (`sudo nft -f /usr/share/mooring/loopback-guard.nft`, after installing the `nftables` package when `nft` is missing), or `✓` as root when the rule is loaded. |
| `memory` | RAM and swap. `!` under 900 MiB (deploys disabled), and under 2 GiB without swap or serial builds. |
| `fail2ban` | `!` when Fail2Ban is installed: keep its jails away from ports 80 and 443. |
| `backups` | Whether app data is backed up and whether a copy leaves the server. |
| `backups bucket`, `archive bucket` | With an S3 block: whether the bucket exists and the key can list, write, read and delete. `✗` when the provider refuses the list or the write, and for the archive the read. |

Behind a provider's NAT the server's public address is on none of its network interfaces. The
`dns record` line then warns for a correct record and says so.

Run doctor again after Mooring has started. More on its output:
[Run doctor first](./troubleshooting.md#run-doctor-first).

## Start Mooring

Run on the server.

1. Start the service and enable it at boot:

   ```bash
   sudo systemctl enable --now mooring
   ```

2. Check that it runs:

   ```console
   $ systemctl is-active mooring
   active
   $ sudo journalctl -u mooring -n 30 --no-pager | grep -e 'mooring serving' -e 'managed edge started'
   … level=INFO msg="managed edge started" admin=unix//run/mooring/caddy-admin.sock
   … level=INFO msg="mooring serving" bind=127.0.0.1:9000 edge_mode=managed db=/var/lib/mooring/mooring.db
   ```

3. Run `sudo mooring doctor` again. These lines are now `✓`:

   ```text
     ✓ service          mooring.service is running
     ✓ edge ports       127.0.0.1:80 and 127.0.0.1:443 accept connections (the edge's ports)
     ✓ run dir          /run/mooring present for the admin socket
     ✓ socket-proxy     managed socket-proxy answering on 127.0.0.1:2375
   ```

   The first start pulls the image of the Docker socket proxy, the container Mooring reads
   Docker's state through. `socket-proxy` can stay `!` for a minute.

Success: `active`, the two log lines, and no `✗` line in doctor.

If `systemctl is-active` prints `failed` or `activating`, read the service's last lines:

```bash
sudo journalctl -u mooring -n 50 --no-pager
```

The cause is one line with `level=ERROR`. Its `msg` is listed in
[Installing and starting](./troubleshooting.md#installing-and-starting).

## Open the dashboard

### Through an SSH tunnel

An SSH tunnel makes a port of the server reachable on your own computer through your SSH
connection.

1. On your own computer, open the tunnel and leave the terminal open:

   ```bash
   ssh -L 9000:127.0.0.1:9000 <you>@<server>
   ```

   `<you>` and `<server>` are the user and address you use for SSH.
2. In your browser, open <http://127.0.0.1:9000>.

Success: the sign-in page (`Sign in to the ops dashboard.`). The tunnel works from any address, also after
you add a hostname.

If it fails: [Reaching the dashboard](./troubleshooting.md#reaching-the-dashboard).

### At its own hostname

Skip this when the tunnel is enough. When you chose `2` in the wizard, steps 2 and 3 are done.

1. At your DNS provider, create the record for the hostname, pointing at the server
   ([DNS records](#dns-records)).
2. Find the public IP address you will open the dashboard from. On the server, without `sudo`, this
   prints the address your SSH session comes from as its first field:

   ```console
   $ echo $SSH_CLIENT
   203.0.113.10 51234 22
   ```

3. On the server, run `sudo mooring config edit`. Add that address to `ip_allowlist` and add the
   `admin` block:

   ```yaml
   ip_allowlist:
     - "127.0.0.1/32"
     - "::1/128"
     - "203.0.113.10"

   admin:
     hostname: "mooring.example.com"
   ```

   Save and close the editor. The command installs the file only when it is valid.
4. Check the file:

   ```console
   $ sudo mooring config check
   OK: /etc/mooring/config.yaml is valid
   Certificates are requested for (plus one per app route with its own hostname):
     mooring.example.com  the dashboard (admin.hostname)
   ```

5. Restart Mooring: `sudo systemctl restart mooring`. Your apps keep running.
6. Run `sudo mooring doctor` and read the `dns record` and `dashboard` lines:

   ```text
     ✓ dns record       mooring.example.com resolves to 203.0.113.5 (this server)
     ✓ dashboard        https://mooring.example.com/healthz answers through the edge (certificate from E7, valid until 2027-02-23)
   ```

7. Open `https://mooring.example.com`.

Success: the sign-in page over HTTPS. The certificate can take a minute after the restart. A
request to `http://mooring.example.com` is redirected to `https://`.

- A request from an address that is not in `ip_allowlist` gets a plain `404`.
- `ip_allowlist` cannot hold an entry that admits every address (`0.0.0.0/0`, `::/0`) while a
  dashboard hostname is set.
- The hostname cannot be a base domain (`edge.base_domain`) itself.
- To change `ip_allowlist` later: `sudo mooring config edit`, then `sudo systemctl reload mooring`.
  A change to `admin` needs a restart.
- Turn on two-factor sign-in for a dashboard with a hostname: its sign-in page is reachable from
  every address in the list.
- `POST` requests under `/webhook/` on this hostname reach the dashboard from any address
  ([webhooks](./gitops.md#turn-on-auto-deploy-and-the-webhook)).

More: [Put the dashboard on its own hostname](./edge-and-tls.md#put-the-dashboard-on-its-own-hostname).
If it fails: [Reaching the dashboard](./troubleshooting.md#reaching-the-dashboard).

### Sign in

1. Enter **Username** and **Password**.
2. With two-factor sign-in, enter the current 6-digit code from the authenticator app in **TOTP**.
3. Press **Sign in**.

Success: the **Overview** page with the server's CPU, memory and disk.

To add two-factor sign-in later, run `mooring gen-totp` on the server, scan the QR code, put the
printed `totp_secret` under `auth:` with `sudo mooring config edit`, and run
`sudo systemctl reload mooring`. Every session is signed out.

Next: [Deploy your first app](./first-steps.md).

---

## Write the config file by hand

The alternative to `mooring config init`. Run on the server.

1. Generate the three values. Each command prints one line to paste:

   ```console
   $ mooring gen-key
   encryption_key: "<44 characters>"
   $ mooring hash-password
   New password:
   Confirm password:
   password_hash: "$argon2id$v=19$…"
   $ mooring gen-totp
   totp_secret: "<32 characters>"
   ```

   `gen-totp` also prints a QR code to scan with the authenticator app. It is optional.
2. Run `sudo mooring config edit`. The file does not exist, so it asks
   `Start from /usr/share/mooring/config.example.yaml? (y)es / (n)o:`. Answer `y`.
3. In the editor, replace the placeholders so the file reads:

   ```yaml
   bind_addr: "127.0.0.1:9000"

   encryption_key: "<from mooring gen-key>"

   ip_allowlist:
     - "127.0.0.1/32"
     - "::1/128"

   auth:
     username: "operator"
     password_hash: "<from mooring hash-password>"
     totp_secret: "<from mooring gen-totp>"

   edge:
     mode: "managed"
     acme_email: "you@example.com"
     acme_ca: "https://acme-v02.api.letsencrypt.org/directory"

   data_dir: "/var/lib/mooring"
   ```

4. Save and close the editor. A mistake is shown with its line and a hint, and you can edit again.
   The file is created only when it is valid, as `root:mooring`, mode `0640`.
5. Check: `sudo mooring config check` prints `OK: /etc/mooring/config.yaml is valid`.

| Key | Value |
|---|---|
| `bind_addr` | Keep `127.0.0.1:9000`. It must be a loopback address. |
| `encryption_key` | The master key. Back it up outside the server. |
| `ip_allowlist` | At least one entry. Keep both loopback entries for the SSH tunnel. |
| `auth.username`, `auth.password_hash` | Required. |
| `auth.totp_secret` | Optional. Leave the line out for password-only sign-in. |
| `edge.mode` | `managed`: Mooring runs the edge. `external` is for a server with its own proxy ([managed and external mode](./edge-and-tls.md#managed-and-external-mode)). |
| `edge.acme_email`, `edge.acme_ca` | Required with `managed`. For test certificates without rate limits use `https://acme-staging-v02.api.letsencrypt.org/directory`; browsers do not trust them. |
| `data_dir` | Keep `/var/lib/mooring`. |

Then continue at [Check the server](#check-the-server).

## Small servers

Deploys run `docker compose`, and a service with `build:` is built on the server. Both need memory.

| RAM and swap together | What happens |
|---|---|
| Under 900 MiB | Deploys and builds are disabled. Monitoring, the dashboard and the edge run. The journal has `write plane disabled`, and the repository page shows `Write plane unavailable: … Deploy is disabled.` |
| 900 MiB to 2 GiB | Deploys run. An image build can run out of memory. `mooring doctor` warns on its `memory` line. |
| 2 GiB or more | No warning. |

Add a 2 GiB swap file. Run on the server:

```bash
sudo fallocate -l 2G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
sudo systemctl restart mooring
```

Check: `sudo mooring doctor` shows `✓ memory` with the new amount of swap.

On a server under 2 GiB, `mooring config init` writes these lines and turns no scan off:

```yaml
server:
  # A deploy builds its services one at a time.
  build_concurrency: serial
  # The vulnerability scans run on this server. Uncomment a line to turn that scan off.
  # image_scan_enabled: false
  # host_scan_enabled: false
```

Options, with what each costs. Apply a change with `sudo systemctl restart mooring`.

| Setting | Effect | Cost |
|---|---|---|
| Swap file (above) | More memory for builds. | Disk space; builds that swap are slow. |
| `server.build_concurrency: serial` | A deploy builds one service at a time. The default `auto` does this with 1 or 2 CPUs. | A deploy with several built services takes longer. |
| `server.image_scan_enabled: false` | No vulnerability scan of app images. | Known vulnerabilities in app images are not reported. |
| `server.host_scan_enabled: false` | No vulnerability scan of the server's packages. | Known vulnerabilities in the server's packages are not reported. |
| `docker.write_plane_min_mb: <MiB>` | Lowers the 900 MiB limit. | Builds and deploys can be killed for lack of memory. |

The scans are described in [The Server tab](./server-tab.md). Symptoms of a server that is out of
memory: [Small servers](./troubleshooting.md#small-servers).

## S3 buckets for backups and security logs

Two settings store data in an S3-compatible bucket. Both are optional.

| Block in `config.yaml` | What is uploaded | Page |
|---|---|---|
| `backups.s3` | A daily encrypted backup of Mooring's own state, and with `backups.enabled: true` the backups of app data volumes. | [Backup and recovery](./backup-and-recovery.md) |
| `security_logs.archive.s3` | Encrypted hourly segments of the security logs. | [Security logs](./security-logs.md#s3-archive) |

Mooring never creates a bucket. Create it first.

1. At your S3 provider, create the bucket. Use one bucket per block, or one bucket with a different
   `prefix` for each.
2. Create an access key that may do only this on the bucket: `s3:PutObject`, `s3:GetObject`,
   `s3:ListBucket` and `s3:DeleteObject`. `backups.s3` uses `s3:GetObject` only to restore;
   `security_logs.archive.s3` needs it for every upload.
3. On the server, run `sudo mooring config edit` and add the block. Replace the bucket name, the
   endpoint, the region and the two key values with your own:

   ```yaml
   backups:
     enabled: true
     s3:
       bucket: "example-mooring-backups"
       endpoint: "s3.eu-west-1.amazonaws.com"
       region: "eu-west-1"
       access_key_id: "<access key id>"
       secret_access_key: "<secret access key>"
       prefix: "mooring/"

   security_logs:
     archive:
       s3:
         bucket: "example-mooring-security-logs"
         endpoint: "s3.eu-west-1.amazonaws.com"
         region: "eu-west-1"
         access_key_id: "<access key id>"
         secret_access_key: "<secret access key>"
         prefix: "mooring/"
   ```

4. Check the bucket before the restart:

   ```console
   $ sudo mooring doctor
     ✓ backups bucket   bucket example-mooring-backups at s3.eu-west-1.amazonaws.com is reachable and writable
     ✓ archive bucket   bucket example-mooring-security-logs at s3.eu-west-1.amazonaws.com is reachable and writable
   ```

5. Restart: `sudo systemctl restart mooring`.

What checks the bucket:

| Check | When | What it does on a problem |
|---|---|---|
| `mooring doctor` | When you run it. | `✗` for a missing bucket or a refused key, `!` when the endpoint cannot be reached or the key cannot delete. The line after `→` is the fix. |
| Mooring at start | About 15 seconds after start, then every 10 minutes while the check fails. | Logs `s3 check: the bucket can't be used` with `problem` and `hint`, and raises one alert. The **Backups** and **Security logs** pages show the problem. |

- Both checks list the bucket, then write the empty object `<prefix>mooring-check/write-test`,
  read it back and delete it. The delete is sent also when the read fails.
- A key that cannot read: `!` for `backups.s3` (uploads work, a restore from S3 does not), `✗`
  for `security_logs.archive.s3` (the bucket is failing).
- On a bucket with versioning each write test that works leaves one noncurrent version. When the
  service writes the test object:
  [The bucket check at start](./backup-and-recovery.md#the-bucket-check-at-start).
- A bucket that works logs `s3 check: the bucket is usable`. An alert ends when a later check or
  upload works.
- While the backups bucket fails, backups are kept on the server only. While the archive bucket
  fails, security logs are kept on the server only.
- A missing bucket reads `bucket example-mooring-backups doesn't exist in eu-west-1`, with the fix
  `create the bucket, or fix the name in config.yaml`.

Every message and its fix: [Backups and S3](./troubleshooting.md#backups-and-s3).

## The L4 load balancer

Needed only for a service that does not speak HTTP on a public TCP or UDP port (DNS, MQTT, a
database port). It is off by default.

1. `sudo mooring setup --l4 --yes` installs nginx with its stream module and disables
   `nginx.service`.
2. `sudo mooring doctor --l4` adds the lines `nginx`, `nginx conflict`, `nginx stream` and
   `port 53`. Fix every `✗`.
3. Set `edge.l4_enabled: true` with `sudo mooring config edit`.
4. `sudo systemctl restart mooring`. The journal has `managed L4 LB started`.
5. Open each L4 route's `listen` port in the firewall.

It runs only with `edge.mode: managed`. Routes, port 53 and keeping the client address are in
[The L4 load balancer](./edge-proxies-and-load-balancing.md#the-l4-load-balancer).

## Team members and roles

`auth` is the owner. Add other sign-ins as a `users` list with `sudo mooring config edit`. Make
each `password_hash` with `mooring hash-password` and each optional `totp_secret` with
`mooring gen-totp`.

```yaml
users:
  - username: "alice"
    password_hash: "<from mooring hash-password>"
    totp_secret: "<from mooring gen-totp>"
    role: deployer
```

| `role` | May |
|---|---|
| `owner` | Everything, including connecting and deleting apps. |
| `deployer` | Fetch, deploy, roll back, start, stop, restart and scale; edit an app's environment and config files; manage alert channels and rules. |
| `viewer` | Read pages. No changes. |

Apply with `sudo systemctl reload mooring`. A change to `auth` or `users` signs every session out.

## Editor support for the config file

`mooring config init` and the example file put this comment on the first line of `config.yaml`:

```yaml
# yaml-language-server: $schema=https://daboss2003.github.io/mooring/schema/config.schema.json
```

An editor with the YAML language server uses it to complete key names and mark unknown keys.

- `mooring config schema` prints the JSON Schema of `config.yaml`. `mooring config schema mooring`
  prints the one for `mooring.yaml`, and `mooring config schema host` the one for the Host file.
- The packages install the three schemas in `/usr/share/mooring/schema/`.
- The schema is an editor aid. `sudo mooring config check` decides whether the file is valid.

## Keep Mooring up to date

Run on the server:

```bash
sudo apt-get update && sudo apt-get install --only-upgrade mooring
```

Check: `mooring version` prints the new version and `systemctl is-active mooring` prints `active`.

What the upgrade does:

- The service stays enabled. The installer restarts it on the new version. Apps keep running.
- Before the restart the new version checks `/etc/mooring/config.yaml` and its keys
  ([Keys and the database](./config-editing.md#keys-and-the-database)). When it refuses them,
  the service is not restarted and the installer prints
  `mooring: NOT restarted. This version refuses /etc/mooring/config.yaml:` with what to fix. A
  service that was running keeps running on the previous version.
- After fixing the file: `sudo mooring config check`, then `sudo systemctl restart mooring`.
- Until the service has started on the new version, `sudo mooring doctor` replaces its edge
  database lines with one `edge hosts` skip line,
  `<data_dir>/mooring.db is from an older version of Mooring (schema version N; this version's is M): the service upgrades it when it starts, and these checks need it`,
  with the fix `start the service (sudo systemctl restart mooring), then run doctor again`
  ([The edge host and api deploy lines](./cli.md#the-edge-host-and-api-deploy-lines)).
- The package installs `/etc/needrestart/conf.d/mooring.conf`. needrestart lists `mooring.service`
  and does not restart it.
- `sudo apt upgrade` also upgrades Docker when an update is available. That restarts Docker and
  every container on the server.
- After a package upgrade replaces Caddy or nginx, Mooring restarts its own Caddy or nginx process
  on the new files within a few minutes.
- The installer turns on `mooring-loopback-guard.service` and loads the new package's rule file
  (`systemctl enable`, then `systemctl reload-or-restart`) when `nft` is installed. A masked unit
  stays off. Without `nft`, an enabled unit is disabled (`systemctl disable --now`). It prints the
  same lines as at install when it can't load the rule
  ([Install the Mooring package](#install-the-mooring-package)); the upgrade itself succeeds.

Upgrading from a version before v0.42.0:

- The edge's [path guard](./edge-and-tls.md#path-guard) is on for every route after the upgrade,
  without a deploy. Requests for hidden files and folders (except `/.well-known/`), database dumps
  and backups, editor leftovers, private key names and Mooring or Compose definition files get
  `404` from the edge, before the app. So do paths with a `..` segment, a `.` segment followed by `;` or `\`, a segment that starts with `;`, or a `.` segment after a `\` (`/x/..;/y`), and request targets that don't start with `/` (`GET x:dump.sql`), on every
  route, `path_guard: false` included, and on every other hostname, the dashboard hostname
  included, for every address
  ([Dot segments](./edge-and-tls.md#dot-segments),
  [Targets without a leading slash](./edge-and-tls.md#targets-without-a-leading-slash)).
  Check the apps that must serve such paths: a `/.nojekyll`,
  an `/export.sql` download, a code host that shows repository files (`.github/`, `.gitignore`),
  a file store, or Anubis (`/.within.website/`). Add the paths to `path_guard_allow` on the route
  that serves them, or set `path_guard: false` on it, and deploy the app
  ([Turn the guard off or let paths through](./edge-and-tls.md#turn-the-guard-off-or-let-paths-through)).
- At the first start of v0.42.0 with `edge.mode: managed`, Mooring reads the last 14 days of the
  security logs once, in the background, 1 minute after the start. It looks for requests an app
  served on a path the guard now answers `404` for, on the route that serves the path. A request
  counts when the app answered it with a `2xx` status other than `204` and its method is not
  `HEAD`. Redirects (`3xx`), such as the edge's own `http://` to `https://` redirects and an app's
  sign-in redirects, don't count.
  - It reads the 14 days in 9 parts, newest first: the newest hour, then the 2 hours before, then
    the 4, 8, 16, 32, 64 and 128 hours before those, then the remaining 81 hours. Within a part it
    reads the oldest requests first.
  - A path is counted as the edge compares it: decoded, `.` and `..` segments resolved, repeated
    slashes merged, letter case ignored. Each path counts once per route, whatever its spelling
    and whichever hostname of a catch-all asked for it; the cleaned path is the one shown. A
    target that doesn't start with `/` (`GET x:dump.sql`) is shown as the app received it
    (`dump.sql`), and the alert names it as `<host> dump.sql`. A path that only the
    [dot-segment rule](./edge-and-tls.md#dot-segments) refuses is shown as sent
    (`/x/../index.html`); a `..` spelling of a guarded name counts as that name (`/x/../.env` is
    `/.env`).
  - A hostname with a route of its own, a hostname of a cert binding and the dashboard hostname
    are never counted for a catch-all route.
  - Each hostname and path found is logged at level `WARN`, with `host`, `path`, `app`,
    `requests` and `other_hosts` (the other hostnames of a catch-all the app served it to, at most
    20):
    `path guard: an app served this path in the last 14 days and the edge now answers 404 for it; if the app must serve it, add it to path_guard_allow on the route in mooring.yaml and redeploy`.
    At most 20 such lines; one more line gives the count of the rest.
  - One `warning` alert, `edge_guard_served`, names up to 10 of them
    ([Alerts](./alerting.md)). A path asked for on several hostnames of a catch-all is named once,
    with `(and 1 other host)`, `(and <n> other hosts)` or `(and 20 or more other hosts)`
    (`a.t.example.com/export.sql (and 1 other host)`). The hostname named is that of the first
    request that put the path on the list; for a path that was left out first, that is the
    request answered with a new size.
  - The other hosts are every other hostname of the catch-all that the app served the path to
    (`2xx` other than `204`, not `HEAD`), also those that asked before the path was put on the
    list, such as while its only answers had the size of the app's start page. Each hostname
    counts once, the named hostname never, and the count stops at 20. `/export.sql` answered with
    the start page on `b.t.example.com`, then with a size of its own on `a.t.example.com`, is
    named `a.t.example.com/export.sql (and 1 other host)`.
  - A path is left out when every size above 0 it was answered with is one that the answers to 3
    or more other guarded paths on its route had too, as with an app that answers every path with
    one page. Answers of 0 bytes and answers without a size are not compared, and a path with only
    such answers is never left out; a file of exactly the shared size is. Up to 4 sizes are kept
    for a path; a path answered with more different sizes is never left out. A catch-all route
    counts as one route across its hostnames. The log has one `INFO` line with `count` and
    `routes`:
    `path guard: left out paths whose every answer had the same size as the answers to 3 or more other guarded paths on their route (an app answering every path with one page)`,
    and the alert adds
    `1 other path is left out: every answer to it had the same size as the answers to 3 or more other guarded paths on its route (an app answering every path with one page).`
    or
    `<n> other paths are left out: every answer to them had the same size as the answers to 3 or more other guarded paths on their route (an app answering every path with one page).`
  - When every path found is left out, there is no alert.
  - When nothing is found in the whole 14 days, the log has
    `path guard: no app served a path in the last 14 days that the edge now answers 404 for`
    (level `INFO`), and there is no alert.
  - Bounds: 2,000,000 requests and 10 minutes for the whole scan, and 4 GiB for the read of one
    part. The first bound met ends the scan: the parts before it were read in full, and of the
    part it stopped in, the oldest requests.
    The log then has, at level `WARN`, also when nothing was found,
    `path guard: the scan of the security logs stopped early, so there may be more paths apps served that the edge now answers 404 for`,
    with `why`, `read` and `requests_examined`, and the alert adds
    `The scan stopped early (<why>) after it read <read>, so there may be more; the start log lists what it found.`
    The scan is recorded as run. `why` is `it examines at most 2000000 requests`,
    `it runs for at most 10 minutes`, `one read of the security logs stops at 4 GiB` or
    `security-log files were removed while it read them`. `read` is `part of the newest hour`,
    `the newest hour in full and part of the 2 hours before`,
    `the newest 3 hours in full and part of the 4 hours before`,
    `the newest 7 hours in full and part of the 8 hours before`,
    `the newest 15 hours in full and part of the 16 hours before`,
    `the newest 31 hours in full and part of the 32 hours before`,
    `the newest 63 hours in full and part of the 64 hours before`,
    `the newest 127 hours in full and part of the 128 hours before` or
    `the newest 255 hours in full and part of the 81 hours before`.
  - When a bound stops it before it has read any request, the log has, at level `WARN`, with
    `why`,
    `path guard: the scan stopped at its bounds before it could read any request from the security logs, so the paths apps served that the edge now answers 404 for are not known; it doesn't run again`,
    and the scan is recorded as run.
  - When security-log files are removed before it has read any request, the log has
    `path guard: the scan for paths apps served that the edge now answers 404 for didn't finish; it runs again at the next start`
    (level `WARN`, with `err`), no row is written, and the scan runs at the next start.
  - The settings row `guard_scan` in `mooring.db` records that it ran: the time, then
    `found <n>`, with `, left out <m>` and `, capped` when so (`found 0, left out <m>` when every
    path was left out), or `skipped: security logs off` when security logs are off at that
    start. With the row in place it does not run again. When
    security logs are on but don't start, or the scan doesn't finish, no row is written and the
    scan runs at the next start.
- An unset `security_logs.response.mode` is `block`: automated response places automatic blocks
  at the edge for the rules that have a block response (`edge.scan`, `edge.guarded_path`,
  `edge.spamhaus_ip`, `edge.dshield_ip` by default) and records sign-outs as recommendations
  ([The response mode](./security-responses.md#the-response-mode)). To keep the behaviour of
  earlier versions, set `security_logs.response.mode: off` with `sudo mooring config edit` and
  restart Mooring. `recommend` records every response for an owner to apply. A mode written empty
  (`mode:`, `mode: ~`) counts as not set.
- Behind a reverse proxy or a CDN other than Cloudflare without `edge.trusted_proxies`, the edge
  rules see the proxy as the client of every request, and the default `block` mode blocks the
  proxy: every visitor gets `403` for up to 24 hours. Set `edge.trusted_proxies` for the proxy
  before the upgrade, or set the mode to `recommend`
  ([Behind a CDN or proxy](./security-responses.md#behind-a-cdn-or-proxy)).
- With `0.0.0.0/0` or `::/0` in `ip_allowlist`, the start log, `config check` and `doctor` now
  warn for the default mode too:
  `ip_allowlist contains 0.0.0.0/0: every address is protected, so no automatic block can be placed`.
- With the mode unset and a Caddy older than 2.11, automatic blocks are refused (`old_caddy`).
  `sudo mooring doctor` warns without failing:
  `! caddy  v<version> at <path> is older than 2.11.0 — automatic blocks are refused until the edge runs Caddy 2.11.0 or newer (security_logs.response.mode is block by default)`.
  `sudo mooring setup --yes` upgrades the system Caddy and, when it is still older than 2.11,
  installs a current build as `<data_dir>/bin/caddy`
  ([Early data and the Caddy version](./security-responses.md#early-data-and-the-caddy-version)).
  Restart Mooring afterwards. Automatic blocks follow the Caddy that runs, read at every start of
  the Caddy process: they stop while a fallback older than 2.11 runs and start again without a
  restart.
- With a Caddy older than 2.8.0, the guard still answers `404`, but its answers are not marked in
  the access log and the `edge.guarded_path` rule sees none. The journal has
  `edge: path-guard answers are not marked in the access log, so the edge.guarded_path rule can't see them; the guard still answers 404`.
- There are 50 built-in detection rules: `edge.guarded_path` is new
  ([Built-in rules](./security-detections.md#built-in-rules)).
- A deploy of a `static` service without a build step warns about `.env` files, SQL dumps and
  private keys it serves
  ([Static files served as committed](./app-guide.md#static-files-served-as-committed)). When
  the folder in `build.dir` (the whole repository when it is not set or has a wildcard in its
  first segment) has more than 5000 files, every such deploy warns that the check is incomplete.
- `mooring.yaml` and `kind: Host` files refuse an explicit YAML tag other than `!!str`
  (`YAML tags (!!binary) are not allowed in a definition: write the plain value instead`), and
  `build.dir` and `build.output` refuse white space, `$`, `\` and quotes, and `build.dir` a
  leading `--` ([Build paths](./definition-file.md#build-paths)). An app already deployed keeps
  running. Its next deploy is refused until the file is fixed, and so is a rollback to a commit
  whose file breaks these rules.
- On Caddy 2.7 to 2.10, a request with a query full of `{…}` placeholders no longer uses up the
  edge's memory (one such request could, from v0.35.0).
- Over `http://`, a request target that doesn't start with `/` was copied into the `https://`
  redirect's `Location`: `GET x:.evil.example/` to `admin.example.com` got
  `Location: https://admin.example.com.evil.example/`. It now gets `404`.
- The upgrade changes the database. An older version does not start on it
  (`… (downgrade refused)`). To go back, restore the
  [backup](./backup-and-recovery.md#back-up-moorings-state) made before the upgrade.

Upgrading from a version before v0.38.0:

- The upgrade turns on the [loopback guard](./security.md#loopback-guard) when `nft` is installed.
  On a server without `nft` the installer prints
  `mooring: nftables is not installed; run sudo mooring setup --yes to install it and turn on the loopback guard`:
  run `sudo mooring setup --yes` once. Without `apt-get` (an `.rpm` install) it prints
  `mooring: nftables is not installed; install the nftables package, then run sudo mooring setup --yes to turn on the loopback guard`.
  Until then `sudo mooring doctor` shows
  `✗ loopback guard  /usr/sbin/nft isn't installed, so the unit can't load the rule`, or the same
  line with `!` while no interface has `route_localnet=1`.
- A stored repo URL whose host breaks the host rule added in v0.38.0 is no longer fetched. Each
  fetch fails with
  `repo URL host must be a DNS name (letters, digits and hyphens, dot-separated) or an IP address`;
  the app keeps running. Refused hosts:
  - numeric forms such as `127.1`, `2130706433`, `0x7f000001` or `0177.0.0.1`, and any host whose
    last label starts with a digit (`git.example.123`, a single label such as `9git`);
  - an underscore, a label that starts or ends with `-`, an empty label (`a..b`), a trailing dot,
    a label over 63 characters or a host over 253;
  - a name that is not ASCII (its `xn--` form is accepted).

  A stored repo URL with an IPv6 zone (`ssh://git@[2001:db8::1%25eth0]/owner/repo.git`) is no longer
  fetched either: `repo URL host must not name an IPv6 zone (%…)`. Nor is one with a space, a tab or
  another whitespace or control character inside it (`https://git.example.com/My Project/_git/repo`):
  `repo URL must not contain spaces or control characters (write a space in the path as %20)`, or,
  in the scp form (`git@git.example.com:My Project/repo.git`),
  `repo URL must not contain spaces or control characters (for a path with a space, write it as ssh://user@host/path with the space as %20)`.
  Nor one with a percent-encoded control character (`%00` to `%1F`, or `%7F`):
  `repo URL must not contain a percent-encoded control character (%00 to %1F, or %7F)`. Nor an
  `https://` or `ssh://` URL whose user or host starts with `-` once `%XX` is decoded:
  `repo URL user or host must not start with "-" (also when percent-encoded as %2D)`.
  Change the **Repository URL** on the app's **Repository** page, under **Connection**, writing a
  space in the path as `%20` (an scp-form URL as `ssh://`)
  ([connect a repository](./gitops.md#connect-a-repository)).
- Each app's containers are recreated once, at the app's next deploy: the generated compose file now
  has `cap_drop: [NET_RAW]` for every service without `net_raw: true`
  ([services](./definition-file.md#services)).
- The socket proxy container is recreated once, at the first start of the new version.
- A route or cert binding whose `ca` names a CA that is no longer in `config.yaml` `edge.cas` is not
  served after the upgrade (it was served by the default CA before). `sudo mooring doctor` of the
  new version lists each such hostname on an `✗ edge host` line with the fix. The package restarts
  Mooring during the upgrade; with the raw binary, run doctor before you restart.
- The address ranges of active API tokens with a `deploy:write` scope can now reach
  `POST /api/v1/apps/<app>/deploy` through the dashboard hostname, without being in `ip_allowlist`
  ([deploying from CI](./api.md#deploying-from-ci)). `sudo mooring doctor` lists them on its `api deploy` line.
- An app with `spec.scaling` above one copy on a service with a writable volume, a published port or
  a stateful image (a database, broker or store) keeps running. Its next deploy is refused until
  `mooring.yaml` changes ([which services can be auto-scaled](./scaling-and-self-healing.md#which-services-can-be-auto-scaled)).
- GitHub's Redeliver button for a pull request event works only within 5 minutes of the pull
  request's last update, and not for an event from before the last start of Mooring. A `closed`
  event is accepted at any time ([PR previews](./gitops.md#pr-previews)).
- An app whose stored `mooring.yaml` declares an edge route twice (the same hostname and
  `path_prefix`) keeps running. Its next deploy, a rollback to that version, and every dashboard
  save of its definition are refused until `mooring.yaml` keeps one
  ([edge routes](./definition-file.md#edge-routes)). The app is listed as
  [can't be deployed again](#apps-mooring-cant-start-or-deploy-again).
- The cert bindings of `mooring.yaml` services get new internal names
  (`<service>_AT_<hostname>`) at the app's next deploy or a dashboard save of the binding. Only
  legacy config files that name a binding (`cert:<name>.crt`) see the names; the old names keep
  working there ([the dashboard page](./config-files-and-secrets.md#the-dashboard-page)).
- On the first start of v0.38.0, Mooring registers every cert binding of each app's stored
  `mooring.yaml` that has no registration: a binding whose registration an older release gave to
  another binding of the app under the same name, and a binding added on the dashboard that no
  deploy has registered yet. It copies no certificate or key and recreates no container. The log
  has `cert bindings: registered a cert binding an older release left without a record` (level
  `INFO`, with `app`, `service` and `hostname`) for each one.
  - A binding a deploy would refuse (a `ca` not in `edge.cas`, the dashboard hostname, or a
    hostname another app uses), or whose registration Mooring's store refuses (a binding name that
    is not a simple identifier, an empty hostname, or a certificate folder outside the app
    directory), is not registered. The log has
    `cert bindings: a cert binding of the stored mooring.yaml was not registered` (level `WARN`,
    with the reason), the other bindings are registered, and the hourly copy refuses the binding
    (next item). Any other error writing a registration stops the registration (below).
  - An app whose stored `mooring.yaml` fails its integrity check is skipped and listed:
    `cert bindings: the stored mooring.yaml could not be read, so its cert bindings were not registered (tried again at every start until it reads)`
    (level `WARN`, with `app` and `err`). At each later start, Mooring looks at the listed apps
    only. The first start at which an app's stored `mooring.yaml` reads registers its bindings
    without a registration, as above, and the app leaves the list. An app that still can't be read
    stays listed and logs the line again. Deleting an app takes it off the list.
  - When the edge can't be refreshed afterwards, the log has
    `cert bindings: edge not reconciled after the registration (it picks the records up later)`
    (level `WARN`).
  - It runs once per database. A database error stops it with
    `cert bindings: the one-time registration of the records older releases left out did not finish; it runs again at the next start`
    (level `ERROR`, with `err`), also at a later start for the listed apps, and it runs again at
    the next start. `err` names what failed, for example
    `record the apps still to register: …`, `read the list of apps still to register: …`,
    `record the apps a deploy registered: …` or `read the list of apps a deploy registered: …`.
  - Once a deploy on v0.38.0 has registered an app's cert bindings (an app without any included),
    this ends for the app, also when the deploy fails later: no later start registers its bindings,
    also when the first start's registration has not finished, and a listed app leaves the list.
    When the deploy can't record this, it fails before it builds:
    `could not record that this deploy registered the app's cert bindings: <error> — the deploy stopped before building anything; deploy again once Mooring's database accepts writes`.
- A cert binding on the dashboard hostname, on a hostname another app routes or has a cert binding
  for, or on a hostname another app's catch-all route serves and its own app does not route, is
  refused. The app keeps running. At the next hourly copy Mooring removes the certificate and key
  it copied into the app and raises the `critical` `cert_binding_not_copied` alert; the app's next
  deploy fails until the binding is changed
  ([Hostnames a cert binding may name](./edge-certificates.md#hostnames-a-cert-binding-may-name)).
- To go back to v0.37.x after deploying on v0.38.0: v0.37.x refuses the generated compose files of
  apps deployed on v0.38.0 (`cap_drop`). Deploy each app again on v0.37.x.
- New password hashes are made with 19 MiB instead of 8 MiB. Existing hashes keep working. When the
  owner's hash was made with 8 MiB, hash a user added to `config.yaml` with
  `sudo mooring hash-password --memory-mib 8`.

Upgrading from a version before v0.35.0:

- `http://` requests to apps are redirected to `https://` after the upgrade, without a deploy. To
  keep plain HTTP on a route, set `redirect_http: false` on it in `mooring.yaml` and deploy
  ([HTTP and HTTPS](./edge-and-tls.md#http-and-https)).
- The upgrade changes the database. An older version does not start on it and logs
  `database schema version … is newer than this binary's highest migration … (downgrade refused)`.
  To go back to the older version, restore the
  [backup](./backup-and-recovery.md#back-up-moorings-state) made before the upgrade.
- On the first start, each deployed app's compose file is generated again from its stored
  `mooring.yaml` and written to `/var/lib/mooring/compose/<slug>/docker-compose.yml`. The old
  `docker-compose.yml` in the app's directory is removed. No container is stopped, started or
  recreated. The log has `compose file moved out of the app directory, …` for each app.
- An app whose stored `mooring.yaml` breaks a rule added in v0.35.0, or whose compose file can't be
  generated again, keeps running. See
  [apps Mooring can't start or deploy again](#apps-mooring-cant-start-or-deploy-again).
- At every start, Mooring writes the `.dockerignore` files of each app with a `build` service again
  from its deployed commit ([files and modes](./config-files-and-secrets.md#files-and-modes)).
- An app with more than 1024 `generate` secrets, or more than 64 keypairs, keeps running. A deploy
  of that file is refused ([secrets](./definition-file.md#secrets)).
- An app's stored values can take at most 16 MiB. Values saved larger before the upgrade stay in
  use up to 32 MiB and accept only changes that make them smaller; over 32 MiB they can't be read
  ([size limit](./config-files-and-secrets.md#size-limit)).
- An app with no stored values whose `.env` is refused, for example over a
  [value limit](./config-files-and-secrets.md#value-limits) as Docker Compose reads the file, keeps
  running and is listed as an app Mooring can't start (below), with the reason
  `its .env is refused: …`.
- The systemd unit has `OOMPolicy=continue`: when the kernel kills a child process for lack of
  memory, Mooring and the edge keep running ([the systemd unit](./security.md#the-systemd-unit)).

To upgrade from a `.deb` file, download the newer release and run `sudo apt install ./<file>.deb`.

If it fails: [Upgrades](./troubleshooting.md#upgrades).

### Apps Mooring can't start or deploy again

At every start and after every deploy, Mooring checks each deployed app: its stored `mooring.yaml`
against the rules this version enforces, and its compose file. An app with a problem keeps
running, in one of three states:

| State | Cause | Refused |
|---|---|---|
| Blocked by a rule | The stored `mooring.yaml` breaks a rule, and the compose file is missing or fails the compose check. | Start, restart, scaling, self-healing restarts, recreates and restores, scheduled tasks, certificate renewals and redeploys. |
| Can't be deployed again | The compose file passes, and the stored `mooring.yaml` breaks a rule a deploy checks. | A deploy of this commit, or a rollback to it. With a rule on `spec.setup.produces`, a setup run fails when it captures that file. |
| No compose file | No rule is broken, and the app has no usable compose file, or its env can't be passed to compose (a refused `.env`, stored values Mooring can't read). | The same as for **Blocked by a rule**. |

- **Stop** works in every state. It stops the containers by project name, without the compose file or `.env`.
- A per-copy **Start** or **Restart** of a service with several copies, and self-healing's restart
  of one copy, work in every state. They act on one container by id, without the compose file.
- v0.35.0 added these rules: a volume `source` can't be the app's directory (`.`), `.mooring` or a
  path in it, or inside another `source`; no `$` in mount paths; a volume `name` has at least two
  characters; server port `9001` can't be published; a setup `produces` file can't be one of
  Mooring's files. See [volumes](./definition-file.md#volumes).

The reasons an app has no usable compose file:

| Reason | Fix |
|---|---|
| `its stored definition fails its integrity check (it is not signed with encryption_key)` | After a change of `encryption_key`, set `encryption_key_previous` to the old key and restart: the start signs the stored definitions again. Otherwise deploy the app. See [the master key and key rotation](./backup-and-recovery.md#the-master-key-and-key-rotation). |
| `its stored definition can't be read by this version of Mooring` | Deploy the app. |
| `there is no stored definition of its deployed version` | Deploy the app. |
| `something in its app directory (a link, or a file where a directory goes, that a container may have left) is in the way of one of its mounts` | Remove it from `/var/lib/mooring-apps/<slug>/`, then deploy. A deploy names the path. |
| `its compose file is missing` | Deploy the app. |
| `its compose file can't be read: …`, `its compose file can't be written: …` | Fix the path under `/var/lib/mooring/compose/<slug>/` that the message names, then deploy. |
| `its stored spec (from before mooring.yaml) can't be read`, `its stored spec (from before mooring.yaml) names another app` | An app created before `mooring.yaml`: connect its repository and deploy it. |
| `its .env is refused: <message>` | The compose file is fine, and the app's `.env` is refused ([the `.env` file](./config-files-and-secrets.md#the-env-file-in-the-apps-directory)): over a value limit as Mooring reads it, or, for an app with no stored values, as Docker Compose reads it or as a file Mooring can't copy. Fix `/var/lib/mooring-apps/<slug>/.env` as the message says, or add the app's variables on the **Environment** page. A deploy alone does not fix it. |
| `its stored environment can't be read: <message>` | The app's stored values are too large to read ([when the stored values can't be read](./config-files-and-secrets.md#when-the-stored-values-cant-be-read)). Roll them back to an earlier, smaller version on the **Environment** page. |
| `its stored environment can't be read: a database or decryption error (the reason is in Mooring's log)` | Mooring can't read the app's stored values. Roll them back on the **Environment** page, or check the database and the master key (`encryption_key`). The reason is in Mooring's log: `sudo journalctl -u mooring \| grep 'env store'`. |
| `its env file can't be written: <message>` | The env file for compose can't be made, for example a value with a NUL byte. Fix what the message names, in `.env` or on the **Environment** page. |

When the record is checked again:

- When Mooring starts, and at the end of each deploy of the app.
- After a save or a rollback on the app's **Environment** page.
- For **Blocked by a rule** and **No compose file**: after a **Start**, **Restart** or **Redeploy**
  of the app or a service that works, paced or **all at once**. A per-copy action does not check it.
- The last two checks are skipped while a deploy, a fetch or another app change is running on the
  server. A deploy checks the record when it ends.

For the last four reasons above, a deploy alone does not fix the app: fix `.env` or the
**Environment** page.

Where it shows:

| Where | Blocked by a rule | Can't be deployed again | No compose file |
|---|---|---|---|
| Log at start | `level=ERROR msg="app can't be started or restarted: its deployed mooring.yaml breaks a rule this version of Mooring enforces; …"` | `level=WARN msg="app's deployed version can't be deployed again: …"` | `level=ERROR msg="app can't be started or restarted: <reason>; …"`, ending `are refused until it is deployed again`, `… until its .env is fixed`, `… until Mooring can read its stored environment` or `… until its variables are fixed` |
| App page | **This app can't be started or restarted.** and each rule | **This version of the app can't be deployed again.**, the commit and each rule | **This app can't be started or restarted: <reason>.** |
| `sudo mooring doctor` | `! app rules  app <slug> can't be started or restarted: …` | `! app rules  app <slug>'s deployed version can't be deployed again: …` | `! app rules  app <slug> can't be started or restarted: <reason>` |

- A rule line in the log has `app`, `rule`, `where` (the line and key in `mooring.yaml`) and, with
  several rules, `problems`. A no-compose-file line has `app`, and `detail` when the compose file
  could not be generated again at start.
- Doctor reads the record Mooring keeps in `<data_dir>/compose/<slug>/problems.json`. See
  [the app rules lines](./cli.md#the-app-rules-lines).
- For a refused `.env` or an env file that can't be written, the app page, doctor and a refused
  action say to fix `.env` or the **Environment** page instead of deploying again.
- For stored values Mooring can't read, the app page and doctor say to roll them back on the
  **Environment** page: `… are refused until Mooring can read the app's stored environment: roll it back to an earlier, smaller version on its Environment page`,
  or, after a database or decryption error,
  `… roll it back to an earlier version on its Environment page, or check the database and the master key (encryption_key); the reason is in Mooring's log`.
  A refused action says `<action> blocked: could not write the env file: <message>`.
- A refused action says, for example:

  ```text
  this app's deployed mooring.yaml breaks a rule this version of Mooring enforces, at mooring.yaml line 16 (spec.compose.services.web.volumes[1].source): <rule>. Fix mooring.yaml and deploy it; stop still works
  this app can't be started or restarted: its compose file is missing. Deploy it again (a deploy writes its compose file); stop still works
  ```

To fix a rule: change that line in `mooring.yaml`, push, then deploy the app. A deploy of a commit
that fixes the file clears the state.

Containers created before v0.35.0 from a `source` of `.`, `.mooring`, or a folder inside another
`source`:

- A start or restart of the app's containers can be refused by
  [the start check](./security.md#the-start-check) with `not started: …` until the app is deployed
  from the fixed `mooring.yaml`. The deploy stops such containers before it writes the new release,
  and removes them once the new release has started.
- A stopped container with a restart policy other than `no` counts as live for the start check.
  Docker's own restart of a container (`restart:` in `mooring.yaml`) is not checked. Fix and deploy
  such apps soon after the upgrade.

## Other Linux: install the raw binary

For a distribution without `.deb` or `.rpm` packages. The release tarball holds the binary and the
systemd unit. Run on the server:

```bash
ARCH=amd64     # or arm64
TAG=$(curl -fsSL https://api.github.com/repos/daboss2003/mooring/releases/latest | grep -oP '"tag_name":\s*"\K[^"]+')
cd /tmp
curl -fsSLO "https://github.com/daboss2003/mooring/releases/download/${TAG}/mooring_${TAG#v}_linux_${ARCH}.tar.gz"
tar -xzf "mooring_${TAG#v}_linux_${ARCH}.tar.gz" mooring deploy/systemd/mooring.service \
  deploy/systemd/mooring-loopback-guard.service deploy/systemd/mooring-loopback-guard.nft
curl -fsSLO "https://raw.githubusercontent.com/daboss2003/mooring/${TAG}/deploy/nfpm/config.example.yaml"
sudo install -m 0755 mooring /usr/local/bin/mooring

sudo groupadd --system mooring
sudo useradd --system --no-create-home --shell /usr/sbin/nologin --gid mooring mooring
sudo usermod -aG docker mooring
sudo usermod -aG adm mooring
sudo install -d -o root    -g mooring -m 0750 /etc/mooring
sudo install -d -o mooring -g mooring -m 0700 /var/lib/mooring
sudo install -d -o mooring -g mooring -m 0700 /var/lib/mooring-apps
sudo install -d -o mooring -g mooring -m 0700 /var/lib/caddy
sudo install -m 0644 deploy/systemd/mooring.service /etc/systemd/system/mooring.service
sudo install -D -m 0644 deploy/systemd/mooring-loopback-guard.service /usr/local/lib/systemd/system/mooring-loopback-guard.service
sudo install -D -m 0644 deploy/systemd/mooring-loopback-guard.nft /usr/share/mooring/loopback-guard.nft
sudo install -m 0644 config.example.yaml /etc/mooring/config.example.yaml
sudo systemctl daemon-reload
```

Then:

1. Install Caddy 2.11 or later from <https://caddyserver.com/docs/install>, and stop its service:
   `sudo systemctl disable --now caddy`. Without `apt-get`, `mooring setup` installs no package.
2. Install your distribution's `nftables` package (it provides `/usr/sbin/nft`), then load the
   [loopback guard](./security.md#loopback-guard): `sudo mooring setup --yes`. Check:
   `systemctl is-enabled mooring-loopback-guard` prints `enabled`.
3. Continue at [Create the config file](#create-the-config-file).

Install the loopback guard unit in `/usr/local/lib/systemd/system`, not `/etc/systemd/system`:
`systemctl mask` refuses a unit whose file is in `/etc/systemd/system`.

When you upgrade the binary, install the release's `deploy/systemd/mooring.service`,
`deploy/systemd/mooring-loopback-guard.service` and `deploy/systemd/mooring-loopback-guard.nft` to
the same places again, run `sudo systemctl daemon-reload`, then
`sudo systemctl reload-or-restart mooring-loopback-guard`.

A guard unit at `/etc/systemd/system/mooring-loopback-guard.service` overrides the one in
`/usr/local/lib/systemd/system`, and `mask` refuses while it is there. Move it:

```bash
sudo systemctl disable mooring-loopback-guard
sudo rm /etc/systemd/system/mooring-loopback-guard.service
sudo install -D -m 0644 deploy/systemd/mooring-loopback-guard.service /usr/local/lib/systemd/system/mooring-loopback-guard.service
sudo systemctl daemon-reload
sudo mooring setup --yes
```

## Uninstall

Run on the server.

1. Delete each app in the dashboard, or its containers and volumes stay on the server.
2. Remove the Docker socket proxy container Mooring started:

   ```bash
   sudo docker compose -f /var/lib/mooring/socket-proxy/docker-compose.yml down
   ```

3. Remove the package. This stops and disables the service and the loopback guard, and deletes the
   guard's nftables table (not inside a chroot, where systemd does not run):

   ```bash
   sudo apt remove mooring
   ```

   With the raw binary: `sudo systemctl disable --now mooring mooring-loopback-guard`.

4. The package leaves the config and the data in place. To delete them, with the master key, every
   stored secret and the local backups:

   ```bash
   sudo rm -rf /etc/mooring /var/lib/mooring /var/lib/mooring-apps /var/lib/caddy
   ```

5. Optional: remove the repository and its key:

   ```bash
   sudo rm /etc/apt/sources.list.d/mooring.list /usr/share/keyrings/mooring.gpg
   ```

Caddy, Docker and the `mooring` user are not removed.
