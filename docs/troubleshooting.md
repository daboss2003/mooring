# Troubleshooting

What you see, why, and the command or setting that fixes it, grouped by stage. Messages are quoted
as Mooring prints them; `…` stands for text that differs per server.

See also: [Install Mooring](./installation.md) · [Deploy your first app](./first-steps.md) ·
[Checking and editing `config.yaml`](./config-editing.md) · [Domains and HTTPS](./edge-and-tls.md)

---

## Run doctor first

Run on the server:

```bash
sudo mooring doctor
```

It changes nothing. Each line starts with a mark, and a line that is not `✓` is followed by `→`
and the fix:

```text
  ✗ caddy conflict   distro caddy.service is active/enabled — it squats :80/:443 (edge) and crash-loops Mooring's supervised child
      → sudo systemctl disable --now caddy   (or: sudo mooring setup --yes)
```

| Mark | Meaning |
|---|---|
| `✓` | The check passed. |
| `!` | A warning. Mooring runs; the line says what is missing. |
| `✗` | A failure. Fix it: the command is on the `→` line. |
| `-` | Skipped. The line says why. |

- Doctor exits with status `1` when a line is `✗`, and `0` otherwise.
- `sudo mooring doctor --l4` adds the checks for the L4 load balancer.
- While the service is stopped, `! service`, `! socket-proxy` and `! daemon match` are expected ([Check the server](./installation.md#check-the-server)).
- Without `sudo`, doctor may not be able to read `config.yaml`. It then prints `! config` and uses
  the defaults. The `loopback guard` line reads the rule only with `sudo`.

The other places to look:

| What | Command or page |
|---|---|
| The service's log | `sudo journalctl -u mooring -n 50 --no-pager` |
| Only errors and warnings | `sudo journalctl -u mooring --since "1 hour ago" \| grep -e level=ERROR -e level=WARN` |
| Is the config file valid | `sudo mooring config check` |
| Recent warnings and errors in the dashboard | **Activity** |
| Failed requests per route | **Errors** |
| An app's own output | The app's page, then a service, then its logs |

---

## Installing and starting

| You see | Cause | Fix |
|---|---|---|
| `docker compose version` fails, or prints `v1` | The Compose plugin is missing. `docker-compose` (with a hyphen) is the old tool. | Install `docker-compose-plugin` and `docker-buildx-plugin` from Docker's repository. |
| `N: Download is performed unsandboxed as root …` from `apt install ./mooring….deb` | apt's own user cannot read the directory of the file. The install worked. | None. Download into `/tmp` to avoid it. |
| `Could not get lock /var/lib/dpkg/lock-frontend` | Another `apt` run (unattended-upgrades) is installing. | Wait for it, then run the command again. |
| `mooring setup: applying changes needs root — run: sudo mooring setup --yes` | Setup was run without `sudo`. | `sudo mooring setup --yes` |
| Setup prints `WARNING:` and `the host keeps its current Caddy; retry …` | The Caddy upgrade could not run. The other steps ran. | `sudo mooring setup --yes` again later. |
| Setup prints `WARNING: <reason>` and `The loopback guard stays off (not enabled at boot); the rest of setup goes on. …` | The loopback guard could not be loaded ([the reasons](./cli.md#mooring-setup)). The other steps ran. | Fix what the reason names, then `sudo mooring setup --yes` again. `sudo journalctl -u mooring-loopback-guard` has the unit's log. |
| `mooring setup: the loopback guard isn't loaded: <reason>`, exit status `1` | The same, on a server without `apt-get`. | The same. Install your distribution's `nftables` package when `nft` is missing. |
| `The loopback guard needs systemd, which isn't running here, so setup can't load it. …` | A server without `apt-get` and without systemd (no `/run/systemd/system`), for example a container. | `sudo mooring doctor` says whether the server needs the rule and gives the `nft` command that loads it by hand. |
| `✗ docker  MISSING — container read/write plane` | Docker is not installed. | [Install Docker](./installation.md#install-docker) |
| `✗ caddy  MISSING — managed HTTPS edge (:80/:443 + ACME)` | Caddy is not installed. | `sudo mooring setup --yes` |
| `✗ caddy conflict  distro caddy.service is …` | The packaged Caddy service holds ports 80 and 443. | `sudo systemctl disable --now caddy` |
| `✗ dns  name resolution is broken (…)` | The server cannot resolve hostnames. | Put a working nameserver in `/etc/resolv.conf`; check with `getent hosts github.com`. |
| `✗ boot-enabled  mooring is disabled — it will NOT start after a reboot …` | The service was started and not enabled. | `sudo systemctl enable mooring` |
| `✗ state dirs  writable-dir problem: …` | A state directory is missing or not owned by `mooring`. | `sudo install -d -o mooring -g mooring -m0700 <dir>` |
| `! socket-proxy  not answering on 127.0.0.1:2375 …` after the first minute | Docker could not pull or start the socket proxy container. | Check `getent hosts ghcr.io` and Docker's state, then `sudo systemctl restart mooring`. |
| Deploys cannot reach Docker (`permission denied … docker.sock`) | Docker was installed after Mooring, so `mooring` is not in the `docker` group. | `sudo usermod -aG docker mooring && sudo systemctl restart mooring` |

### The service does not start

Read the last lines of the log and find the line with `level=ERROR`:

```bash
sudo systemctl status mooring --no-pager
sudo journalctl -u mooring -n 50 --no-pager
```

```text
level=ERROR msg="config.yaml is not valid; not starting" file=/etc/mooring/config.yaml line=3 problems=1 detail="…" hint="run: sudo mooring config check"
```

The exit status decides what systemd does:

| Exit status | systemd | `systemctl status` shows | After the fix |
|---|---|---|---|
| `78` | Does not restart the service. | `failed` | `sudo systemctl start mooring` |
| `1` | Starts it again every 2 seconds. | `activating (auto-restart)` | Nothing. The next start picks the fix up. |

| `msg` of the `ERROR` line | Exit | Cause | Fix |
|---|---|---|---|
| `config.yaml is not valid; not starting` | `78` | The file is refused. | `sudo mooring config check` shows the line; fix it with `sudo mooring config edit`. |
| `config.yaml not found; not starting` | `1` | The file does not exist. | `sudo mooring config init` |
| `config.yaml can't be read; not starting` | `78` | The `mooring` user may not read the file. | `sudo chown root:mooring /etc/mooring/config.yaml && sudo chmod 0640 /etc/mooring/config.yaml` |
| `config.yaml belongs to another group than the service's; not starting` | `78` | The file's group is not `mooring`. | The same `chown` and `chmod`. |
| `a required directory is missing or not writable; not starting` | `1` | `data_dir`, `<data_dir>-apps` or `/var/lib/caddy` is missing or not writable. | Make it writable by `mooring`. A non-default `data_dir` must be in the unit's `ReadWritePaths`. |
| `encryption_key does not match the database; not starting` | `78` | Neither `encryption_key` nor `encryption_key_previous` opens the database's key check. After a key change without `encryption_key_previous`, or with it removed before the start log said it is no longer needed, the key check is still under the old key. | After a key change, set `encryption_key_previous` to the old key and restart ([change the key](./backup-and-recovery.md#change-the-key)). Otherwise put back the key the database was created with, or restore the database that belongs to this key. |
| `a change of encryption_key has not finished; not starting` | `78` | A key change is recorded as `moving` and `encryption_key_previous` is not set. `detail` says which key `encryption_key` is. | Set `encryption_key` to the new key and `encryption_key_previous` to the old key, or the other way round to go back to the old key, then restart ([go back to the old key](./backup-and-recovery.md#go-back-to-the-old-key)). |
| `encryption_key and encryption_key_previous are not the two keys of the unfinished key change; not starting` | `78` | A key change is recorded as `moving`, and the configured pair is not its two keys: a second change was started before the first finished. `detail` says which configured key is the change's old or new key. | Configure the unfinished change's two keys and restart. Start the next change after the start log says the move is complete. |
| `setup.enabled is set but this host has no working sandbox; not starting` | `78` | `setup.enabled: true` without a working sandbox. | Set `setup.enabled: false`, or install what the sandbox needs. |
| `config.yaml with the dashboard settings is not valid; not starting` | `78` | `config.yaml` together with the stored [dashboard settings](./settings.md) is refused, for example after a change of `config.yaml`. `detail` names a key set in the dashboard settings with `(<key> is set in the dashboard settings)`. | `sudo mooring config check` shows the problems. Change the key in `config.yaml` (it wins), or the dashboard value with `sudo mooring settings set` or `unset`, then `sudo systemctl start mooring`. |
| `the stored dashboard settings are refused; not starting` | `78` | The newest stored settings hold a key or a value that this version of Mooring does not take. | `sudo mooring settings history`, then `sudo mooring settings restore <id>` of an earlier version, or `sudo mooring settings reset`; then `sudo systemctl start mooring`. |
| `the stored dashboard settings fail their integrity check, and config.yaml alone is not valid; not starting` | `78` | The newest stored settings fail their integrity check, and `config.yaml` without them is refused. | See [Settings fail their integrity check](#settings-fail-their-integrity-check). |
| `the dashboard settings can't be read; not starting` | `1` | A database error. | Read `detail`. systemd retries every 2 seconds. |

Doctor reports the same two states:

| Doctor line | Meaning |
|---|---|
| `✗ service  stopped: config.yaml was refused (exit 78)` | Exit status `78`. |
| `✗ service  restarting every 2 seconds: the service exits (status 1) and systemd starts it again, … times so far` | Exit status `1`, in a loop. |
| `! service  stopped after a failure (result …, exit status …)` | It failed for another reason. Read the log. |
| `! service  mooring.service is not running` | It was never started, or was stopped. `sudo systemctl enable --now mooring` |

Every `ERROR` line and its `hint`: [Start](./config-editing.md#start).

### The service runs and the edge does not

| You see | Cause | Fix |
|---|---|---|
| Log: `managed edge not owned on this host` | No `caddy` was found when Mooring started. | `sudo mooring setup --yes`, then `sudo systemctl restart mooring` |
| Log: `edge child exited`, with `address already in use` | Another process holds port 80 or 443, usually `caddy.service` or `nginx.service`. | `sudo systemctl disable --now caddy nginx`; find others with `sudo ss -tlpn 'sport = :443'`. |
| `✗ edge ports  mooring.service is running, but nothing accepts connections on 127.0.0.1:80 or 127.0.0.1:443: the edge is not running` | One of the two rows above, or the bind capability is missing. | The `caddy`, `caddy conflict` and `net-bind cap` lines of doctor name the cause. |
| `✗ net-bind cap  CAP_NET_BIND_SERVICE not active — …` | The loaded unit is not the shipped one. | `sudo systemctl daemon-reload && sudo systemctl restart mooring` |
| `✗ run dir  /run/mooring is missing — …` while the service runs | The unit has no `RuntimeDirectory=mooring`. | Install the shipped unit, then `sudo systemctl daemon-reload && sudo systemctl restart mooring`. |
| `✗ egress  IPAddressDeny=any with only loopback allowed — …` | The unit blocks outbound connections. | Remove `IPAddressDeny` from the unit or its drop-in, or allow the Docker subnet and the internet. |

---

## Config file problems

`sudo mooring config check` prints each problem with its line, and exits with status `78` for a
refused file:

```text
/etc/mooring/config.yaml:14:1: edge.acme_ca: required in managed mode (pin a single ACME issuer) (set it in config.yaml or in the dashboard settings)
  13 |
  14 | edge:
     | ^

/etc/mooring/config.yaml is refused: mooring will not start or reload with it.
```

Values from the file are never printed; a value shows as `…`. How to read the output, and every
message: [Reading the errors](./config-editing.md#reading-the-errors).

| You see | Cause | Fix |
|---|---|---|
| `unknown key on this line`, with `hint: did you mean …?` | A misspelled or misplaced key. | Use the key from the hint. |
| `edge.acme_ca: required in managed mode (pin a single ACME issuer) (set it in config.yaml or in the dashboard settings)` | `edge.acme_ca` is missing in `config.yaml` and in the dashboard settings. | Add `acme_ca: "https://acme-v02.api.letsencrypt.org/directory"` under `edge`. |
| `edge.acme_email: required in managed mode (ACME contact); fail-closed (set it in config.yaml or in the dashboard settings)` | `edge.acme_email` is missing in `config.yaml` and in the dashboard settings. | Add your email address under `edge`. |
| `… (<key> is set in the dashboard settings)` | A value stored in the [dashboard settings](./settings.md) makes the configuration invalid together with `config.yaml`. | Change the key in `config.yaml`, which wins, or the dashboard value: `sudo mooring settings set <key> <value>` or `sudo mooring settings unset <key>`. |
| `config.yaml is refused together with the dashboard settings (version N)` | The same, at the end of `config check`. | The same. |
| `ip_allowlist: empty (this is deny-all and would lock you out); set at least one CIDR` | The list has no entry. | Add `"127.0.0.1/32"` and `"::1/128"`. |
| `bind_addr: must bind loopback only (127.0.0.1 / [::1]); the edge fronts the public ports` | `bind_addr` is a public address. | Set `bind_addr: "127.0.0.1:9000"`, or remove the line. |
| `monitor.poll_interval: must be a positive duration, such as 30s (leave it out for the default)` (also `alerting.eval_interval`, `alerting.notify_min_interval`, `alerting.dead_mans_interval`) | The interval is negative. | Set a positive duration, or remove the line for the default. |
| `backups.helper_image: must be an image reference such as busybox:1.36 (a digest such as busybox@sha256:… pins it)` | The value is not an image name, for example it starts with `-`. | Set an image reference, or remove the line for the default, `busybox:1.36` pinned by digest. |
| `config: … must not be world-accessible; got 0644` | The file's mode lets everyone read it. | `sudo chmod 0640 /etc/mooring/config.yaml` |
| `config: … must not be group-writable/executable …` or `must be owned by root (uid 0) …` | Wrong owner or mode. | `sudo chown root:mooring /etc/mooring/config.yaml && sudo chmod 0640 /etc/mooring/config.yaml` |

When the content is valid and the service still cannot use the file, a check run with `sudo`
prints one of these and exits with status `78`:

| Message | Fix |
|---|---|
| `… is readable by root only (mode 0600): the service (user mooring) can't read it` | `sudo chown root:mooring /etc/mooring/config.yaml && sudo chmod 0640 /etc/mooring/config.yaml` |
| `… belongs to group id N, not to the service's group mooring (id M): …` | The same command. |
| `… can't be used by the service (user mooring): …` | The `mooring` user cannot enter the directory: `sudo chown root:mooring /etc/mooring && sudo chmod 0750 /etc/mooring` |

| You see | Cause | Fix |
|---|---|---|
| `can't judge /etc/mooring/config.yaml as this user (the file belongs to another group): run sudo mooring config check` | The check was run without `sudo`. | `sudo mooring config check` |
| `config init needs root and a terminal …` | The wizard was run without `sudo`, or with its input from a pipe. | `sudo mooring config init` in an SSH session. |
| `/etc/mooring/config.yaml already exists: edit it with sudo mooring config edit` | The wizard never overwrites. | `sudo mooring config edit` |
| `systemctl reload mooring` fails | The file is refused. The running service keeps its settings. | `sudo mooring config check`, fix the file, reload again. |
| `systemctl reload mooring` fails, and `config check` prints `the dashboard settings can't be read (<reason>): … was not checked with them, and mooring will not start or reload until they can be` (exit status `2`) | `mooring.db` can't be read, for a reason other than a permission. | Fix what `<reason>` names, then `sudo mooring settings verify`. |
| `WARN config: <key>: must be …; using …` or `WARN config: <key>: must be …; the value in config.yaml is used as it is` at start, or the same as a `warning:` of `config check` and doctor | A value in `config.yaml` breaks a [limit added in v0.37.0](./host-file.md#limits-added-in-v0370). A duration is used at the nearest limit, an email address or URL as it is. | Set a value the rule allows. |
| A change has no effect after a reload | The setting needs a restart. | `sudo systemctl restart mooring` ([reload or restart](./config-editing.md#apply-a-change-reload-or-restart)) |
| A change has no effect after a reload, and the log has `config reload rejected; keeping previous: the newest stored dashboard settings fail their integrity check` | No reload is applied while the stored settings fail their check. | See [Settings fail their integrity check](#settings-fail-their-integrity-check). |
| The last edit broke something | `config edit` keeps the previous file. | `sudo cp /etc/mooring/config.yaml.last-good /etc/mooring/config.yaml`, then `sudo mooring config check` and restart. |

---

## Reaching the dashboard

### Through the SSH tunnel

| You see | Cause | Fix |
|---|---|---|
| The browser cannot connect to `http://127.0.0.1:9000` | The tunnel is not open, or Mooring is not running. | Keep the `ssh -L 9000:127.0.0.1:9000 <you>@<server>` terminal open; on the server check `systemctl is-active mooring`. |
| `ssh` prints `bind [127.0.0.1]:9000: Address already in use` | Another program on your computer uses port 9000. | Close it, or close an older tunnel. |
| A plain `404` at `http://127.0.0.1:9000` | The loopback addresses are not in `ip_allowlist`. | Add `"127.0.0.1/32"` and `"::1/128"` with `sudo mooring config edit`, then `sudo systemctl reload mooring`. |

### At the dashboard hostname

Run `sudo mooring doctor` and read its `dns record`, `edge ports` and `dashboard` lines.

| You see | Cause | Fix |
|---|---|---|
| The page times out | Port 443 is closed in the firewall, or the DNS record does not point at this server. | Open 443/tcp; compare `dig +short <hostname>` with the server's public address. |
| A plain `404` | Your address is not in `ip_allowlist`. Your public address may have changed. | Add it with `sudo mooring config edit`, then `sudo systemctl reload mooring`. |
| A plain `404`, and the address is in the list | The DNS record is proxied by a CDN, so the edge sees the CDN's address. | Set the record to DNS only (not proxied). |
| A certificate error | The certificate is not issued: port 80 is closed, or the record does not point here. | Open 80/tcp, fix the record, wait a minute. [When a certificate is not issued](./edge-certificates.md#when-a-certificate-is-not-issued) |
| A webhook sender gets `404` | A method other than `POST`, a query string or trailing slash on the URL, a path that is not exactly the one shown, or an unknown token. | Send a `POST` to the `https://` webhook URL exactly as shown on the **Repository** page. Webhooks need a dashboard hostname (`admin.hostname`). |
| A webhook sender gets `308` | The URL starts with `http://`. | Use the `https://` URL. |
| A CI job's `POST /api/v1/apps/<app>/deploy` gets `404` from an address outside `ip_allowlist` | No active token with a `deploy:write` scope has a range that holds the address of the connection to the edge (behind a CDN or proxy, that is the proxy's address), or the URL starts with `http://`, has a query string or another path. | Mint the token with `--cidrs` that hold that address, then `sudo systemctl reload mooring`. `sudo mooring doctor` lists the ranges on its `api deploy` line. [Deploying from CI](./api.md#deploying-from-ci) |
| Still `404` after a reload | The edge did not take the new list. | Look for `config reload: the edge serves the reloaded ip_allowlist for the dashboard hostname` in the log; otherwise [`ip_allowlist` at the edge](./config-editing.md#ip_allowlist-at-the-edge). |
| `! dns record  … does not resolve` | No DNS record, or it has not appeared yet. | Create the `A` record; wait a few minutes. |
| `! dns record  … proxied through a CDN (Cloudflare)` | The record is proxied. | Set it to DNS only. |
| `- dashboard  not checked: mooring.service is not running` | `mooring.service` is installed and stopped. Nothing on port 443 is asked. The same skip appears on the `edge ports` line. When the unit is not installed (Mooring runs under another unit name or by hand), both are probed. | `sudo systemctl start mooring`, then run doctor again. |
| `✗ dashboard  the TLS handshake for … failed at the edge (…)` | The edge has no certificate for the hostname yet. | Check the `dns record` line; `sudo journalctl -u mooring --since "10 min ago" \| grep -i obtain` |
| `✗ dashboard  the edge has no dashboard route for …` | `admin.hostname` was added and Mooring was not restarted. | `sudo systemctl restart mooring` |
| `! dashboard  … is not trusted by this server's root certificates (issuer …)` | `edge.acme_ca` is a staging or private CA. | Expected with such a CA. For trusted certificates set Let's Encrypt's production directory and restart. |

The SSH tunnel works when the hostname does not. Use it to get back in.

### Signing in

| You see | Cause | Fix |
|---|---|---|
| `Invalid credentials.` | Wrong username, password or code. The message is the same for each. | Check the username in `config.yaml` (`auth.username`). For a wrong code, check the phone's clock and the server's (`timedatectl`). |
| `Too many attempts. Try again later.` | Too many failed sign-ins: the [sign-in lockout](./security.md#sign-in) holds, or the attempt was counted past its limit. The password was not checked. | Wait, then sign in again. |
| `Sign-in is unavailable right now. Try again in a moment.`, HTTP `503` | Mooring's database refused the read of the sign-in lockout or the write of the attempt (for example, the disk is full): the password was not checked. Or, with the right password and 2FA code, it refused the record of the code's use: the attempt was not counted. The log has `sign-in refused: the lockout could not be read or the attempt counted` or `sign-in refused: the 2FA code's use could not be recorded`, with `err`. | `sudo journalctl -u mooring`: fix what the error names (free disk space), then sign in again. |
| `server busy, try again`, HTTP `503` | Two password checks (sign-ins, or the password checks of a delete, a settings save or Restart Mooring) were already running for 2 seconds. The password was not checked and the attempt was not counted toward the sign-in lockout. | Sign in again. |
| The password is lost | Only its hash is stored. | `mooring hash-password`, put the new `password_hash` under `auth` with `sudo mooring config edit`, `sudo systemctl reload mooring`. With `users` entries, give `--memory-mib` the cost of their hashes (`m=8192` is `--memory-mib 8`), or hash every account again. |
| `users[N].password_hash: argon2 cost must match the auth owner's (m=8 MiB): hash it with …` | The user's hash was made with another memory cost than the owner's, for example with the 19 MiB default for an owner hashed with 8 MiB before v0.38.0. | Run the command in the message and replace the user's `password_hash`. |
| The phone with the authenticator app is lost | The secret is in `config.yaml`. | `mooring gen-totp`, replace `auth.totp_secret` (or remove the line), `sudo systemctl reload mooring`. |
| Everyone was signed out | A reload or restart with a changed `auth` or `users` ends every session. | Sign in again. |
| The dashboard is not reachable after a change of the base domain on the Settings page | The restart moved the dashboard to `<admin.subdomain>.<new base domain>`, and that hostname does not work yet. | Open the dashboard through the SSH tunnel. Or on the server: `sudo mooring settings unset edge.base_domain`, then `sudo systemctl restart mooring` ([Moving the dashboard's base domain](./settings.md#moving-the-dashboards-base-domain)). |

---

## Dashboard settings

The Settings page and `sudo mooring settings` ([Dashboard settings](./settings.md)).

### A setting can't be changed on the page

| You see | Cause | Fix |
|---|---|---|
| `Set in config.yaml, line N. Change it there.` | `config.yaml` sets the key, and it wins. | Change it with `sudo mooring config edit`, or delete it there so the dashboard value applies. |
| `Read-only: settings_lock: security in config.yaml.` | `settings_lock: security` in `config.yaml`. | Change the key in `config.yaml`, or `sudo mooring settings set`. |
| `settings_lock: all is set in config.yaml, so the dashboard can't change settings.` | `settings_lock: all` in `config.yaml`. | The same. |
| `Set up two-factor sign-in to change security settings. Nothing was saved.` | The key is a security key and the owner has no 2FA. | `mooring gen-totp`, set `auth.totp_secret`, `sudo systemctl reload mooring`. |
| `The password or 2FA code is incorrect. Nothing was saved.` | A security key needs the password and a 2FA code at each save. | Enter both again. |
| `Mooring could not check the sign-in lockout. Try again in a moment. Nothing was saved.` (or `… Mooring was not restarted.`), HTTP `503` | Mooring's database refused the read of the sign-in lockout or the write of the attempt: the password and code were not checked. Or, with the right password and code, it refused the record of the code's use: the attempt was not counted. The log has `re-auth refused: the sign-in lockout could not be read or the attempt counted` or `re-auth refused: the 2FA code's use could not be recorded`, with `err`. | `sudo journalctl -u mooring`: fix what the error names (free disk space), then send the form again with the next code. |
| `The server is busy. Try again in a moment. Nothing was saved.` (or `… Mooring was not restarted.`), HTTP `503` | Two password checks were already running for 2 seconds. The password and code were not checked and the attempt was not counted toward the sign-in lockout. | Send the form again. |
| `This 2FA code was already used. Enter the next code. Nothing was saved.` (or `… Mooring was not restarted.`, or `… App not deleted.` from an app delete) | The form was sent again with the code this session just used, after a refusal past the password check. Not counted toward the sign-in lockout. | Wait for the next code and send the form again. |
| `The settings changed since you opened the page, so nothing was saved. Reload the page and make your change again.` | Someone else saved first. | Reload the page. |
| `Nothing was saved: with this change the configuration is not valid.` | The change, together with `config.yaml`, does not pass the start checks. The field says why. | Fix the value, or the key in `config.yaml` the message names. |
| `Add a credential under edge.dns01_credentials in config.yaml (name, provider, api_token) to choose it here.` | No DNS-01 credential is named in `config.yaml`. | Add one ([DNS-01 credentials](./settings.md#dns-01-credentials)), then restart. |
| `config.yaml sets edge.client_ip_header, so set edge.trusted_proxies there too.`, or `config.yaml sets edge.client_ip_header, so Behind Cloudflare can't be changed here. Nothing was saved.` | **Behind Cloudflare** is offered only when `config.yaml` sets neither key. While `config.yaml` sets `edge.client_ip_header` and not `edge.trusted_proxies`, a save or restore that changes it is refused. | Set `edge.trusted_proxies` in `config.yaml`. |
| `<key>: must be at most … (<key> is set in the dashboard settings)` at a field | The value is outside the key's [limits](./settings.md#limits). | Enter a value inside them. |
| `<key>: … (<key> is set in the dashboard settings; config.yaml overrides it)` | A dashboard value that `config.yaml` overrides breaks the key's rules, or a rule with a key only `config.yaml` sets; the message then starts with that key, for example `edge.client_ip_header is set but edge.trusted_proxies is empty`. | Remove it with **Remove the dashboard value**, or `sudo mooring settings unset <key>`. |
| Log: `settings: a dashboard value config.yaml overrides breaks a rule; it is not in force, so Mooring starts, but reloads and dashboard saves other than removals are refused until it is removed` | The same, at start: the service runs without that value. | `sudo mooring settings unset <key>` (the `fix` in the line). |
| `<host> does not resolve to an address. …` | A change of `edge.base_domain` moves the dashboard to `<host>`, which has no DNS record. | Add an `A` or `AAAA` record that points at this server. Wait for the next 2FA code, then save again. |
| `<host> resolves to <addresses>, and every address it resolves to must be an address of this server (this server: …; not this server: …). …` | An address of `<host>` is not this server's. | Point every record of `<host>` at this server. Wait for the next 2FA code, then save again ([Moving the dashboard's base domain](./settings.md#moving-the-dashboards-base-domain)). |
| A key is not on the page | It is set in `config.yaml` only. | [What stays in `config.yaml`](./settings.md#what-stays-in-configyaml). |

### Settings fail their integrity check

| You see | Cause |
|---|---|
| Alert `settings_tampered`, or the banner `The stored settings fail their integrity check. Mooring runs on config.yaml and the defaults. …` on the Settings page | The newest stored version does not verify under `encryption_key` or `encryption_key_previous`. Someone with write access to `mooring.db` may have changed it. |
| Log: `the newest stored dashboard settings fail their integrity check; running on config.yaml and the defaults alone` | The same, at start. |
| `✗ settings  the stored settings fail their integrity check (version N); …` in doctor | The same. |
| Audit events, old scheduled app backups and old security logs are not deleted; alerts are sent while `alerting.enabled` is off and `config.yaml` does not set it | The service started while the stored settings failed their check ([Integrity check](./settings.md#integrity-check)). |
| The notice `Mooring started while the stored settings failed their integrity check. …` on the Settings page | The newest version verifies now; the service still runs on what it started with. |

Mooring ignores the stored settings, refuses saves, restores and reloads, and runs on `config.yaml`
and the defaults. On the server:

```bash
sudo mooring settings verify          # which versions fail
sudo mooring settings restore <id>    # a version that verifies, or:
sudo mooring settings reset           # no dashboard settings
sudo systemctl restart mooring
```

`restore` or `reset` resolves the alert once the newest version verifies. The restart applies every
setting and ends the pauses. When `config.yaml` alone is not valid, `reset` is refused: restore a
version, or set the keys `verify` names in `config.yaml`.

| You see | Cause | Fix |
|---|---|---|
| `✗ settings  the configured encryption_key does not open this database's key check, so the stored settings (version N) can't be checked with it; the service will not start with this key` in doctor, or the same `warning:` from `config check` | `encryption_key` was changed without `encryption_key_previous`, or belongs to another server. | Put back the key the database was created with; to change the key, set `encryption_key_previous` to the old one ([Change the key](./backup-and-recovery.md#change-the-key)). Check with `sudo mooring verify-key`. |

### Restart Mooring is refused

| You see | Cause | Fix |
|---|---|---|
| `Mooring was not restarted: a deploy of <app> is running. Try again when it ends.` (or another operation) | Work runs that a restart would cut short. | Wait for it to end. |
| `Mooring was not restarted: a setup run of <app> is running. Try again when it ends.` | A setup run of the app is in progress, its script or its save. | Wait for the run to end. |
| `Mooring was not restarted: the service would not start with config.yaml and the dashboard settings: <problem>` | The service would refuse to start. | Fix the key the problem names, in `config.yaml` or on the page, then restart. |
| `Mooring was not restarted: the service would not start: the stored dashboard settings fail their integrity check, and config.yaml alone is not valid: <problem>` | See [Settings fail their integrity check](#settings-fail-their-integrity-check). | — |
| `Mooring was not restarted: encryption_key in config.yaml does not open this database, …` or `neither encryption_key nor encryption_key_previous in config.yaml opens this database, …` | `config.yaml` has a key the database was not created with. | Put back the key; to change it, set `encryption_key_previous` to the old key ([Change the key](./backup-and-recovery.md#change-the-key)). |
| `Mooring was not restarted: a change of encryption_key has not finished: …` or `… are not the two keys of the unfinished key change: …` | A key change is unfinished and `config.yaml` does not hold its two keys. | Set `encryption_key` to the new key and `encryption_key_previous` to the old key. |
| `Mooring was not restarted: setup.enabled is set but this host has no working sandbox (…)` | `setup.enabled: true` without a working sandbox. | Install what the sandbox needs, or set `setup.enabled: false`. |
| `Mooring was not restarted: config.yaml changed while it was checked; try again` | `config.yaml` was written during the check. | Try again. |
| `Mooring was not restarted: the dashboard settings can't be read, so the service might not start: …` | A database error. | Read the error; `sudo mooring settings verify`. |
| `Set up two-factor sign-in to restart Mooring from the dashboard, or run sudo systemctl restart mooring on the server.` | The owner has no 2FA. | `sudo systemctl restart mooring` |

---

## Deploys

### Connecting and fetching

The reason is shown above the connect form, or in the **Last fetch error** row of the repository
page. The exact text git printed is in the log:

```bash
sudo journalctl -u mooring | grep git_stderr
```

| You see | Cause | Fix |
|---|---|---|
| `could not check whether "shop" is already an app (Mooring's database could not be read); nothing was saved — try again` (HTTP `503` from **Connect with GitHub** before **Choose a configuration** and from an app's **Repository** page; on the connect page otherwise) | Mooring could not read whether an app of that name exists. Nothing was saved, and no deploy key was installed. | Connect again. When it keeps failing: `sudo journalctl -u mooring \| grep 'connect: could not check'`. |
| `"shop" is already an app deployed without mooring.yaml; nothing was saved — delete it first, or connect the repository under another name` (HTTP `409` from **Connect with GitHub** before **Choose a configuration** and from an app's **Repository** page; on the connect page otherwise) | The app name (a mooring file's `metadata.slug` when no other file of the repository can be connected, the name entered for a repository without a mooring file, the GitHub repository's name, or the app whose **Repository** page connects it) is already used by an app deployed without `mooring.yaml`. Nothing was saved, and no deploy key was installed. | Delete that app first, or connect under another name: another `metadata.slug`, or another name in the connect form. |
| `"shop" is already an app deployed without mooring.yaml — delete it first, or give this file another metadata.slug`, under **Skipped** on **Choose a configuration** | The file's `metadata.slug` is already used by an app deployed without `mooring.yaml`. The repository's other files can be connected; this one is not offered. | Delete that app first and connect the repository again, or give the file another `metadata.slug`. |
| `git: authentication failed` | The token or key is refused, or the Git host answered HTTP 403 (`The requested URL returned error: 403` or `RPC failed; HTTP 403` in `git_stderr`). A `403` elsewhere, such as in an address or port on ssh's `Connection closed by …` line, gives `git: network error reaching the remote`. | A token needs read access to this repository. For a key, paste the private key (not `.pub`), without a passphrase, and add its public half to the repository's deploy keys. |
| `git: repository or ref not found — check the repo URL …` | The URL is wrong, the repository moved, or the token or key has no access to it. | Check the URL and the credential. With **Connect with GitHub**, press **Reinstall deploy key**. |
| `git: host key verification failed` | The **Known hosts** line does not match the server. | Paste the output of `ssh-keyscan <host>`. |
| `git: network error reaching the remote` | The server cannot reach the Git host. Over SSH, ssh could not connect to any address it tried (up to 4 of the host's addresses, 20 seconds each). | Check DNS and outbound access: `getent hosts github.com`. |
| `git: command failed` | Another git error, often a branch that does not exist. | Check **Ref** (`refs/heads/<branch>`); read `git_stderr` in the log. Over SSH, ssh's own messages follow git's. |
| `git: fetch timed out`, `git: fetch cancelled` | The fetch reached its deadline (90 seconds), or was cancelled, also while the repo host's name was being resolved. Mooring stopped git and the programs git started. | Check the server's outbound access to the Git host; fetch again. `git_stderr` in the log has what git printed. |
| `git ref must be fully-qualified (e.g. refs/heads/main)` | **Ref** is a bare branch name. | Write `refs/heads/main`. |
| `repo URL host must be a DNS name (letters, digits and hyphens, dot-separated) or an IP address` | The host in the URL is not a DNS name or an IP address, for example a name with non-ASCII letters, an underscore or a trailing dot. A URL stored before v0.38.0 is checked at every fetch. | Write the host as a DNS name, an international name in its `xn--` form, or an IP address (IPv6 in brackets: `git@[2001:db8::1]:owner/repo.git`). |
| `repo URL host in brackets must be an IPv6 address, as in git@[2001:db8::1]:owner/repo.git` | The brackets in the URL hold something other than an IPv6 address, or are not followed by `:` and the path. | Write `git@[2001:db8::1]:owner/repo.git` or `ssh://git@[2001:db8::1]/owner/repo.git`. |
| `repo URL host must not name an IPv6 zone (%…)` | The URL's IPv6 address has a zone (`%eth0`, `%25eth0`). | Remove the zone. |
| `repo URL must not start with "-"` | The URL starts with `-` after leading and trailing spaces are removed. | Write the URL from its scheme (`https://`, `ssh://`) or `git@`. |
| `repo URL must not contain spaces or control characters (write a space in the path as %20)` | The `https://` or `ssh://` URL has a space, a tab, a line break or another whitespace or control character inside it. A URL stored before v0.38.0 is checked at every fetch. | Write a space in the path as `%20` (`https://git.example.com/My%20Project/_git/repo`); remove other such characters. |
| `repo URL must not contain spaces or control characters (for a path with a space, write it as ssh://user@host/path with the space as %20)` | The same, in a URL of the scp form (`git@git.example.com:My Project/repo.git`). Git sends that form's path as written, so `%20` there is no space. | Write it as an `ssh://` URL with `%20`. On a plain SSH or git-shell server, a path without a leading `/` is relative to the SSH user's home folder: `ssh://git@git.example.com/~/My%20Project/repo.git`. On GitHub, GitLab and Azure DevOps: `ssh://git@git.example.com/My%20Project/repo.git`. |
| `repo URL must not contain a percent-encoded control character (%00 to %1F, or %7F)` | The URL has `%00` to `%1F` or `%7F`, in either case, anywhere, in any form. A URL stored before v0.38.0 is checked at every fetch. | Remove the encoded character. |
| `repo URL user or host must not start with "-" (also when percent-encoded as %2D)` | In an `https://` or `ssh://` URL, the user or the host starts with `-` once `%XX` is decoded, for example `ssh://%2Dexample@git.example.com/repo.git`. Also after any `@` before the path (`%40` included) and inside brackets. A URL stored before v0.38.0 is checked at every fetch. | Correct the user and host. |
| `git: a previous git operation was interrupted and left a stale lock in the local clone (Mooring clears it and retries automatically)` | Git reported a lock file in Mooring's copy of the repository, left by a git command that was killed (a restart, a crash, a cancelled fetch). Mooring removed the copy's lock files and fetched once more, and the second fetch found a lock too. Only git's own output is read for this, not ssh's log. | Fetch again. If it persists, read `git_stderr` in the log. |
| `git: the repo host resolves to a loopback address (127.0.0.1); Mooring doesn't fetch from loopback, link-local or metadata addresses` | The host has an address on the server itself, a link-local, multicast or unspecified address. | Use a host Mooring can reach on a public or private network address. |
| `git: could not resolve the repo host — check the repo URL and the server's DNS` | The host name does not resolve on the server. Mooring checks the host before every fetch. | Check the URL; `getent hosts <host>` on the server. |
| `you chose an SSH deploy key, but the repository URL is an https:// URL. …` | The credential kind does not match the URL. | Use `git@host:org/repo.git` with a key, or an `https://` URL with a token. |
| `a git operation is already in progress; try again shortly` | A fetch or deploy of another app is running. | Try again when it has finished. |
| A webhook sender gets `403` with `protected project` | The app's name is a protected project: one of Mooring's own, or listed in `protected_projects`. Mooring never fetches or deploys a protected project. The log has `webhook: not fetched: protected project`. | Remove the webhook from the sender, or connect the repository under a name that is not protected. |
| GitHub's **Recent Deliveries** shows `403` `protected project` for the pull request webhook, or turning previews on answers `403 protected project` | The base app is a protected project: one of Mooring's own, or listed in `protected_projects`. A protected project gets no PR previews. The log has `preview webhook: not deployed: protected project`. A closed pull request still removes its preview. | Remove the pull request webhook from the GitHub repository, or connect the repository under a name that is not protected and turn previews on there. |
| A webhook sender gets `500` with `internal error` | Mooring could not read the app's repository settings. The log has `webhook: the repository settings could not be read` with the database's error. Nothing was fetched or queued, and the call's nonce is used. | Check `sudo journalctl -u mooring` for database errors, then sign and send a new call. |
| A CI job's `POST /api/v1/apps/<app>/deploy` gets `503` with `Mooring's database did not answer in time; try again` | Mooring's database did not answer within a minute when the fetch read the app's repository settings or credentials. Nothing was fetched or deployed. The log has `git api fetch failed` with `Mooring's database did not answer in time`. | Send the request again. Check the server's load and disk if it repeats. |
| **Fetch now**, a webhook or the background check ran, and **Last fetch error** did not change | The fetch stopped because Mooring's database did not answer within a minute when it read the app's repository settings or credentials. Nothing was fetched, and no fetch result was written. The log has `git fetch failed` (or `git poll fetch failed`) with `err="could not read the repository settings: Mooring's database did not answer in time (…)"`, or the same with `could not read the credentials`. | Fetch again. Check the server's load and disk if it repeats. |

### The deploy button and the deploy log

The output of the last 5 deploys of each app is kept: open the app's **Repository** page, then
**Deploy logs**, or run `sudo mooring deploy-logs <app>` on the server
([deploy logs](./gitops.md#deploy-logs)).

| You see | Cause | Fix |
|---|---|---|
| `warning: this deploy's log is not saved: <error>` | Mooring could not start the deploy's log: `<data_dir>/deploy-logs` can't be written, or the disk is full. The deploy itself goes on. | Check that `/var/lib/mooring/deploy-logs` and the folders in it are owned by `mooring` with mode `0700` (`sudo ls -la /var/lib/mooring/deploy-logs`), and free disk space (`df -h /var/lib/mooring`). Each deploy tries again. |
| A deploy that has ended is listed as `unfinished` in **Deploy logs** | Mooring stopped during the deploy, or the disk was full when the deploy ended and its end could not be recorded. The lines written before are kept. | Free disk space (`df -h /var/lib/mooring`). |
| `[connection lost — reconnecting…]` | The connection to the server dropped during a deploy or rollback. The page follows the deploy's saved log from the line it reached ([reconnect](./gitops.md#deploy-a-commit)). The deploy goes on. | None. The lines after `[reconnected …]` come from the saved log, masked. |
| `[could not reconnect — open Deploy logs to see this deploy]` | The page tried 20 times in a row to reach the server. | Open **Deploy logs** when the server is reachable. |
| `[connection lost — the deploy keeps running on the server; reload the app to see its result]` | The connection dropped, and the deploy has no saved log to follow (`warning: this deploy's log is not saved`). | Reload the app's page. |
| `[this deploy did not finish: Mooring stopped during it, or its end could not be saved — open the app to see its state]` | Mooring stopped during the deploy, or the end of the deploy's log couldn't be written (the disk was full). | Open the app to see what runs. Free disk space (`df -h /var/lib/mooring`). |
| `… <n> lines not shown here (the deploy log has them) …` | The page could not keep up with the deploy's output and left out `<n>` lines. The deploy log has the deploy's lines. When the left-out lines are the last ones, they can include the result (`[done]`, `[failed: …]`): the deploy log has it as its `result:` line. | Read them in **Deploy logs**. |
| `[can't follow this deploy (HTTP 404) — open Deploy logs]` | The log was removed (5 newer deploys of the app, or the app was deleted), or the allowlist changed and no longer lets the browser's address in. `HTTP 403`: the user's role can't deploy. | Open **Deploy logs**. |
| `[signed out — sign in and open Deploy logs to see this deploy]` | The session ended during the deploy. | Sign in, then open **Deploy logs**. |
| `[still running — open the deploy log to see more]` | The page followed the deploy's saved log for the [whole-deploy limit](./gitops.md#time-limits) plus 1 minute, counted from when it began to follow, and the deploy still runs. | Open **Deploy logs**. |
| `Write plane unavailable: … Deploy is disabled.` | The server has under 900 MiB of RAM and swap together. | Add swap ([Small servers](./installation.md#small-servers)), then `sudo systemctl restart mooring`. |
| `a deploy is already in progress — …` | One deploy runs at a time on the server. When it is a deploy of the same app, the page then shows `[following the running deploy of this app]` and that deploy's saved log. | Wait for it. **Deploy history** shows the result. |
| A message with `mooring.yaml:<line>:<column>:` and a `hint` | The file is refused. | Fix the line, push, **Fetch now**, deploy again. Check first with `mooring validate`. |
| `image "nginx" must pin an explicit tag (no silent :latest)` | An image without a tag. | Write a tag: `nginx:1.27`. |
| `service "web" volume source "data/${WHERE}" contains $, which docker compose reads as a variable: rename the path` | A `$` (`$$` included) in a volume's `source` or `target`, or in a `config_files` or `cert_bindings` `mount`. | Rename the path without `$`. Push, **Fetch now**, deploy again. |
| `bind source "." is the app directory itself: …` | A volume `source` is the app's directory. | Mount a subfolder such as `data`, and move the files the container needs into it. |
| `bind source "…" is inside .mooring, …` | A volume `source` is `.mooring` or a path in it. | Mount a different folder. |
| `bind source "docker-compose.yml" is named docker-compose.yml, …`, or `… is the .dockerignore Mooring writes …` | A volume `source` is one of these files at the top of the app's directory. | Mount a file with another name or in a subfolder. |
| `bind source "data/cache" is inside bind source "data" of service "web": …` | One volume `source` is inside another of the same app. | Use folders that are not inside each other, or mount only the outer one. |
| `volume name "v" must be at least two characters: …` | A one-letter volume `name`. | Use a longer name. A new name is a new, empty volume. |
| `scaling "web": per_replica_mem_mib must be >= 0` (or `per_replica_cpu_milli`) | A negative reservation in a `scaling` entry. | Set the value to what one copy uses: 0 or more. |
| `bind source is too long (at most 4096 bytes, and 255 per part between slashes)` | A path in a volume or a `mount` is too long. | Shorten it. |
| `port 8080 would publish host port 9001: …`, or `published port 9000 is a reserved control-plane port` | The service publishes a server port Mooring uses. | Publish another port, or remove `publish` and add an edge route. |
| `publishing host port 9100 is not allowed: Mooring listens on it (docker.proxy_addr in /etc/mooring/config.yaml); publish a different host port` | At deploy: the port is that of a listener set in `config.yaml`. The message names the key. Without a key: `… Mooring's own listeners use it …`. | Publish another port. |
| `spec.setup: produces "file:.dockerignore": .dockerignore at the top of the app directory is written by Mooring at each deploy: capture the file to another path` | A setup `produces` entry writes `.mooring`, `.dockerignore` or `docker-compose.yml` at the top of the app's directory, or a path under one of them. | Capture the file to another path. |
| `[failed: generate Dockerfile: read the repository's .dockerignore (Mooring reads a regular file of at most 1 MiB): git: …]` | The commit's `.dockerignore` is a symbolic link, a folder or over 1 MiB. | Make it a regular file of at most 1 MiB, push and deploy. |
| `.env in the app directory is a symbolic link. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. …`, or the same with `is not a regular file` or `is larger than 1 MiB` | The app has no stored env values, so Mooring passes compose a copy of the `.env` file ([the `.env` file](./config-files-and-secrets.md#the-env-file-in-the-apps-directory)). A container that mounts `.env` may have replaced it. | Remove or shrink `/var/lib/mooring-apps/<slug>/.env` (a service that writes it should mount it read-only), or add the app's variables on the **Environment** page. |
| Log: `the app directory's .env is not used: none of its values are passed on` | Mooring could not read `.env` in the app's directory: a link, not a regular file, or over 1 MiB. `reason=` says which. | As above. |
| `the .env value BIG is larger than 1 MiB once its variables are filled in; …`, or `the .env values come to more than 4 MiB together once their variables are filled in (the limit is passed at BIG); …` | A `.env` value is too large once its `${…}` references are filled in ([value limits](./config-files-and-secrets.md#value-limits)). The deploy stopped no container. | Make the value smaller, or make it refer to fewer or smaller variables. Push and deploy. |
| `the .env value BIG can be larger than 1 MiB as docker compose reads the file and fills in its variables; …`, or `the .env values can come to more than 4 MiB together as docker compose reads the file and fills in their variables (the limit is passed at BIG); …` | The app has no stored values, and a `.env` value can be too large as Docker Compose reads the file. Each `$` reference counts as at least 4096 bytes. The deploy stopped no container. | The same. Or add the app's variables on the **Environment** page: `.env` is then not passed to compose. |
| `a .env value can be larger than 1 MiB once its variables are filled in, read line by line …`, or `the .env values can come to more than 4 MiB together once their variables are filled in, read line by line …` | The same, in Mooring's line-by-line reading of the file ([value limits](./config-files-and-secrets.md#value-limits)). No key is named. | The same. Check values in quotes over several lines, and the lines after a line compose refuses. |
| `the .env file's references with a default, an alternative or a check (${NAME:-…}, …) make docker compose read more than 1 MiB of it again, or copy more than 64 MiB, … and each $ that starts a variable, a $$ or a ${, and each escape in a double-quoted value (\n, \0, \\, \$ …), counts 64 bytes too; …` | Too many `${NAME:-…}`-style references on long lines of `.env`, or more than about 16384 `$` that start a variable and `$$` ([work limits](./config-files-and-secrets.md#work-limits)). | Write fewer of them on long lines or before references to large values. Or add the app's variables on the **Environment** page: `.env` is then not passed to compose. |
| `the .env file has more than 16384 comment lines in a row (blank lines between them don't end the run): docker compose reads each one a step deeper; Mooring refuses that many. Remove some, or put a value between them.` | The app has no stored values, and its `.env` has more than 16384 comment lines with only blank lines between them ([value limits](./config-files-and-secrets.md#value-limits)). The deploy stopped no container. | Remove comment lines, or put a value between them. Or add the app's variables on the **Environment** page. |
| `the app's compose file can come to more than 16 MiB once docker compose fills in the .env values it refers to; …`, or `the app's compose file makes docker compose read more than 1 MiB of its text again … and each $ that starts a variable, a $$ or a ${ counts 64 bytes too (mooring.yaml writes each $ of a value as $$); …`, or `… copy more than 64 MiB …` | The `.env` values that `mooring.yaml` refers to (for example in `command`) are used too often or are too large, or `mooring.yaml` has too many `$`. | Make those values smaller, or refer to them fewer times. |
| `the values that hold a variable come to more than 16 MiB together once their variables are filled in, a service's values counted once for each copy of it (scale); the document is refused` | The compose validator: the values with `${…}` in the generated compose file (secret env values, `command` and `healthcheck` arguments) are too large once filled in, counted once per copy ([limits of the compose file](./config-files-and-secrets.md#limits-of-the-compose-file)). | Refer to fewer or smaller values, or lower `replicas`. |
| `the values that hold a variable can come to more than 16 MiB together once docker compose fills in their variables: each reference counts as … at least 4 KiB …, so a document can hold at most about 4096 references …` | The generated compose file has too many `${…}` references, counted once per copy. | Refer to variables fewer times, or lower `replicas`. |
| `filling in the variables costs docker compose more than 1 MiB of text read: the references with a default, an alternative or a check (…) make docker compose read the rest of their line again, once for each of them, and each $ that starts a variable or a $$ counts 64 bytes (mooring.yaml writes each $ of a value as $$); …`, or `the references with a default, … make docker compose copy what the rest of their line fills in to, …` | The compose validator: too many `${NAME:-…}`-style references in one `command` or `healthcheck` argument, or more than about 16384 `$` in the generated compose file. A literal `$` in an `env` value counts: it is written as `$$` ([work limits](./config-files-and-secrets.md#work-limits)). | Write fewer of them in one argument, or put them at its end. Use fewer `$` in `mooring.yaml`, or move long values with `$` to secrets. |
| `compose_validation.mode: review doesn't waive these: they limit the work of filling in variables`, after `generated compose rejected by the compose validator:` | `compose_validation.mode: review` is set, and the generated compose file is over a limit review mode does not waive ([review mode](./security.md#review-mode)). | Fix the findings listed above the line. |
| `service "web" config file: binding "KEY": the values filled into the file come to more than 4 MiB together; Mooring refuses a file that large` | The `{{hm.KEY}}` tokens of one config file fill in more than 4 MiB. | Use fewer tokens or smaller values. |
| `mooring validate: read .env: not a regular file`, or `mooring validate: read .env: larger than 1 MiB, the most Mooring reads of an app's .env` | `validate` reads the `.env` beside the definition file only as a regular file of at most 1 MiB. Exit status `2`. | Replace or shrink that `.env`, or validate from another folder. |
| `stopped shop-web-1 before writing the new release: it can write data, which contains data/sub that this release mounts (started again if the deploy ends before the new release starts, else replaced or removed)` | A running container of the app conflicts with the new release's bind mounts. | None. The lines at the end of the deploy say what became of it ([when a deploy fails](./gitops.md#when-a-deploy-fails)). |
| `shop-web-1 is stopped, but Docker starts it again by itself (restart policy always): … (removed once the new release has started)` | A stopped container of the app with a restart policy conflicts with the new release. | None. |
| `removed shop-web-1: it was stopped before writing the new release, and …` | The deploy started the new release and removed a container it had stopped. | None. |
| `removed shop-web-1 rather than leave it stopped: it can write data, which contains data/sub that container shop-db-1 of this app mounts; the deploy ended before it started the new release` | The deploy failed before the new release started, and a container it had stopped could not start next to what runs ([the lines](./gitops.md#when-a-deploy-fails)). | Fix the failure above it and deploy again. |
| `shop-web-1 was not removed and stays stopped: docker rm: …`, or `shop-web-1 was not removed and stays stopped (…): docker rm: …` | The removal failed. | `sudo docker rm shop-web-1` |
| `… (not checked against this app's other containers: the docker slot stayed busy for 15m0s: another docker action held it all that time)`, or `shop-web-1 was not removed and stays stopped: the docker slot stayed busy for 15m0s: …` | At the end of the deploy, another Docker command of Mooring held the slot for 15 minutes. The containers the deploy stopped are left stopped ([the docker slot at the end of a deploy](./gitops.md#the-docker-slot-at-the-end-of-a-deploy)). | **Start** the app, or `sudo docker rm shop-web-1`. |
| `put back the app's compose file as it was before this deploy`, or `removed the compose file this deploy wrote: the app had none before it` | The deploy failed before it started the new release. | Fix the failure above it and deploy again. |
| `warning: could not put back the app's compose file as it was before this deploy (…); removed the compose file this deploy wrote instead: every compose call for the app but a stop fails until a deploy writes it again` | The old file could not be written back, for example on a full disk. The app has no compose file; its containers keep running. | Free disk space, then deploy again. |
| `the deploy stopped before any service was started: …` | The deploy's time ran out before the paced start started any service. Old containers keep running. | Read the lines above it, then deploy again. |
| `kept the new compose file: a container of the new release of web exists although its start failed` | Every service of the paced start failed to start, but Docker Compose had created a container of the new release for `web`. The deploy failed. The new compose file and the new release's cert bindings stay, and the containers the deploy stopped for mount conflicts are removed, not started again ([When a deploy fails](./gitops.md#when-a-deploy-fails)). | Read the lines above it, fix the failure and deploy again. |
| `kept the new compose file: this app's containers could not be read to tell whether a failed start left a container of the new release` | Every service of the paced start failed to start, not every one because the start check refused it, and Mooring could not read the app's containers before or after the paced start to tell whether one of the new release was left. The deploy failed. The new compose file and the new release's cert bindings stay, and the containers the deploy stopped for mount conflicts are started again through the start check, which refuses while it can't read the app's containers (`… stays stopped: not started: this app's containers can't be checked …`). Mooring's log has `deploy: could not tell whether a failed start left a container of the new release` (`WARN`, with `project`, `reason` and `err`); `reason` is `the app's containers could not be read before the rollout` or `the app's containers could not be read`. | `sudo mooring doctor`: read the `socket-proxy` line. Then read the lines above it, fix the failure and deploy again. |
| `release: the deploy stopped before replacing any service`, followed by what still runs | The release command failed or timed out ([release commands](./app-guide.md#release-commands)). | Read its output above the line, fix it, and deploy again. |
| `not started: container web-1 of this app can write data, which contains data/sub that service worker mounts; deploy the app again (a deploy stops such containers first) or stop web-1` | [The start check](./security.md#the-start-check): a running container can write a parent folder of a folder the start mounts. Often a container created before v0.35.0. | Fix `mooring.yaml` so no `source` is inside another, push and deploy. Or stop the named container. |
| `not started: container web-1 of this app is stopped, but Docker starts it again by itself (restart policy always), and it can write data, …; deploy the app again (a deploy removes such containers once the new release has started) or remove web-1`, or `not started: service worker would be able to write data, …; web-1 is stopped, but Docker starts it again by itself (restart policy …); …` | The same, with a stopped container that has a restart policy other than `no`. | Deploy the app, or `sudo docker rm web-1`. |
| `not started: the dependencies of this app's compose file can't be checked: …`, or `not started: the mounts of this app's compose file can't be checked: …` | The compose file has a form the start check can't read, such as `extends`, `volumes_from` or a top-level `include`. Possible only with `compose_validation.mode: review`. | Deploy the app again. A deploy writes the file. |
| `not started: Mooring is still starting and can't check this app's containers yet` | A start in the first seconds after Mooring starts. | Try again. |
| `not started: the bind source data/sub of this app is a symbolic link`, or `… goes through the symbolic link …` | A link in the app's directory on the path of a volume `source`. A container made it. | Remove the link from `/var/lib/mooring-apps/<slug>/`, and check which container can write that folder. |
| `not started: this app's containers can't be checked (…); Mooring starts no container of an app while it can't see what the others mount` | The socket proxy does not answer. | `sudo mooring doctor`: read the `socket-proxy` line. |
| `<action> blocked by the compose validator:` and `the explicit YAML tag "…" is not allowed: …`, or `key "…" is written twice in one mapping` | The app's compose file under `/var/lib/mooring/compose/<slug>/` was edited by hand. | Deploy the app again. A deploy writes the file. |
| `<action> blocked: this app's deployed mooring.yaml breaks a rule this version of Mooring enforces, at mooring.yaml line 16 (…): <rule>. Fix mooring.yaml and deploy it; stop still works` | The app's deployed file breaks a rule this version checks, and it has no compose file that passes ([Apps Mooring can't start or deploy again](./installation.md#apps-mooring-cant-start-or-deploy-again)). | Change that line, push, deploy. |
| `<action> blocked: this app can't be started or restarted: <reason>. Deploy it again (a deploy writes its compose file); stop still works` | The app has no usable compose file. `<reason>` says why. | Deploy the app. After a change of `encryption_key`, see [the master key](./backup-and-recovery.md#the-master-key-and-key-rotation). |
| `<action> blocked: could not write the env file: the app's environment takes … more than the 32 MiB Mooring reads …`, or `… Mooring could not read the app's environment from its store (the reason is in Mooring's log)` | The app's stored values can't be read. No compose command but a stop runs without them. | Roll back to a smaller version on the **Environment** page, or read the log: `sudo journalctl -u mooring \| grep 'env store'`. |
| `<action> blocked by the compose validator:`, HTTP `422`, and a finding about filling in variables, `scale`, YAML anchors or a second YAML document, with `compose_validation.mode: review` | Review mode does not waive these findings ([review mode](./security.md#review-mode)). | Fix `mooring.yaml` as the finding says, push and deploy. |
| `<action> blocked: a deploy of this app is running; try again when it ends`, HTTP `409`, or `⚠ web: not started: a deploy of this app is running; try again when it ends` | A **Start**, **Restart** or **Redeploy** while a deploy of the app runs ([start, stop and restart services](./gitops.md#start-stop-and-restart-services)). **Stop** works. | Wait for the deploy to end, then try again. |
| `<action> blocked: this app is being deleted`, HTTP `409`, or `⚠ web: not started: this app is being deleted` | A **Start**, **Restart** or **Redeploy** while the app is being deleted ([delete an app](./gitops.md#delete-an-app)). | None. Wait for the delete to end. |
| `[failed: <action> blocked: a deploy of this app is running; …]`, `[failed: <action> blocked: this app is being deleted]`, or `[failed: web: not started: …]` | The action was waiting for Docker when a deploy or a delete of the app began. It started nothing. | Try again when the deploy or the delete ends. |
| `another git/deploy operation is in progress, so "shop"'s containers could not be stopped — nothing was deleted; try again in a moment`, HTTP `409` | An app delete waited 45 seconds for a fetch, deploy or certificate renewal. | Delete again when it ends. |
| `could not stop and remove "shop"'s containers/volumes — nothing was deleted: …`, HTTP `409` | `docker compose down --volumes` failed during an app delete. | Read the message, then delete again. |
| `a setup run of "shop" is still saving what its script produced — nothing was deleted; try again in a moment`, HTTP `409` | An app delete waited 2 minutes for a setup run of the app to finish saving its captured env values and files ([setup scripts](./security.md#setup-scripts)). | Delete again. |
| `could not stop and remove "shop"'s containers — nothing was deleted: …`, HTTP `409` | The delete of an app deployed without `mooring.yaml` ([**Provisioned apps**](./gitops.md#apps-deployed-without-mooringyaml)): `docker compose down` failed, or waited 5 minutes for another Docker command (`… context deadline exceeded`). Nothing was removed. | Read the message, then delete again. |
| `"shop" is also a repository app — nothing was deleted; delete it from its app page`, HTTP `409` | The delete of an app deployed without `mooring.yaml` when a repository app has the same name (older versions could connect a repository under that name). Nothing was removed. | Delete the app from its page ([delete an app](./gitops.md#delete-an-app)). That removes both, data volumes included. |
| `the app's run folder is missing (/var/lib/mooring-apps/shop), but its containers mount files from it — nothing was deleted; check that the disk holding /var/lib/mooring-apps is mounted, then delete again`, HTTP `409` | A delete ([delete an app](./gitops.md#delete-an-app)) found no run directory for the app, while a container of the app, running or stopped, mounts a file or folder from it. Nothing was removed. | Mount the disk that holds the apps folder, check that `/var/lib/mooring-apps/<slug>` is there, then delete again. When the folder is gone for good, remove the app's containers (`docker ps -a --filter label=com.docker.compose.project=<slug>`, then `docker rm -f <container>`) and delete again. |
| `the app's run folder is missing (/var/lib/mooring-apps/shop), and its containers can't be checked for files they mount from it (…) — nothing was deleted; delete again once Mooring can read the app's containers`, HTTP `409` | A delete found no run directory for the app and could not read the app's containers: the socket proxy did not answer, or a container could not be inspected (the reason is in the parentheses). Nothing was removed. | `sudo mooring doctor`: read the `socket-proxy` line. Then delete again. |
| `could not check whether "shop" is an app (Mooring's database could not be read) — nothing was deleted; try again`, HTTP `503` | A delete could not read whether the app exists, or (for an app deployed without `mooring.yaml`) whether it is also a repository app: Mooring's database did not answer within a minute, or refused the read. The log has `app delete: could not read whether the app exists; nothing was deleted`, `provisioned app delete: could not read whether the app exists; nothing was deleted` or `provisioned app delete: could not read whether the app is also a repository app; nothing was deleted`, with `err`. | Delete again. Check the server's load and disk if it repeats. |
| `Mooring's database did not answer in time — app not deleted; try again`, HTTP `503` | The password check of an app delete, or of the delete of an app deployed without `mooring.yaml` ([**Provisioned apps**](./gitops.md#apps-deployed-without-mooringyaml)), waited a minute for Mooring's database. Nothing was deleted. | Delete again. Check the server's load and disk if it repeats. |
| `Mooring's database could not be read or written — app not deleted; try again`, HTTP `503` | The password check of an app delete, or of the delete of an app deployed without `mooring.yaml`, could not read the sign-in lockout or record the attempt: Mooring's database refused it. The password was not checked. Or, with the right password and 2FA code, the database refused the record of the code's use: the attempt was not counted. Nothing was deleted. The log has `re-auth refused: the sign-in lockout could not be read or the attempt counted` or `re-auth refused: the 2FA code's use could not be recorded`, with `err`. | `sudo journalctl -u mooring`: fix what the error names (free disk space), then delete again. |
| `server busy — app not deleted; try again`, HTTP `503` | The password check of an app delete, or of the delete of an app deployed without `mooring.yaml`, waited 2 seconds while two password checks were already running. The password was not checked and the attempt was not counted toward the sign-in lockout. Nothing was deleted. | Delete again. |
| `<action> blocked: this app has no compose file yet: this version of Mooring has not deployed it. Deploy it (every deploy writes the file); stop still works` | The app has no compose file: it was never deployed, or Mooring could not record why. | Deploy the app. |
| `<action> blocked: Mooring didn't deploy this app, so it can't start, restart or redeploy it: there is no compose file Mooring generated for it; stop still works` | A compose project on the server that is not a connected repository. | Connect its repository and deploy it, or manage it with `docker compose` yourself. |
| `checkout: <path> in the app directory is a symbolic link; Mooring does not write through links. Remove it, or stop the container that created it.` | A container made a link where the commit writes a file. With `… is not a regular file` or `… is not a directory`, a FIFO, a device or a file of the wrong kind is in the way. | Remove `/var/lib/mooring-apps/<slug>/<path>` or stop that container, then deploy again. Other apps are not affected. |
| `warning: a file deleted since the last deploy was not removed: …` | A file the commit deleted could not be removed, for example because a link is on its path. The deploy continues. | Remove the file from `/var/lib/mooring-apps/<slug>/` by hand. |
| `removed the old docker-compose.yml from the app directory (Mooring keeps the compose file outside it)` | The first deploy after the upgrade to v0.35.0 removed the old file. | None. |
| `removed the .dockerignore directory an earlier deploy left in the app directory; Mooring writes its own .dockerignore file there` | A deploy of a commit with a `.dockerignore` folder, by a version before v0.35.0, left that folder in the app's directory. | None. |
| `deploy failed: internal error: the deploy stopped (see the Mooring log); nothing further was changed`, or the same after `[failed:` | Mooring hit an internal error during the deploy. The app's state is `update_blocked`. Other apps are not affected. | Read `sudo journalctl -u mooring -n 100`, then deploy again. |
| `service "web" env API_KEY: secret "API_KEY" has no value` | A secret has no stored value. | Set it on the app's **Environment** page, or add `optional: true`. |
| `hostname "app.example.com" is already in use by app "…" — pick a different one` | Another app has a route with this hostname and path. | Use another hostname or `path_prefix`. |
| `route "admin.example.com" is the dashboard hostname — pick a different one` | A route uses the dashboard hostname. The app's state is `update_blocked`. | Use another hostname. |
| `route "app.example.com" is a cert binding of app "…" — pick a different one` | Another app has a cert binding for the route's hostname, and this app did not route it before. The app's state is `update_blocked`. | Use another hostname, or remove the cert binding from the other app and deploy it first. |
| `cert_binding "admin.example.com" is the dashboard hostname — pick a different one` | A cert binding names the dashboard hostname. | Use another hostname. |
| `cert_binding "app.example.com" is used by app "…" — a cert binding can only name this app's own hostnames or one no other app uses` | Another app routes the hostname or has a cert binding for it. | Use a hostname of this app's own routes, or one no other app uses ([Hostnames a cert binding may name](./edge-certificates.md#hostnames-a-cert-binding-may-name)). |
| `cert_binding "app.example.com" is served by app "…"'s catch-all route "*.example.com" — a cert binding can only name this app's own hostnames or one no other app uses` | Another app's catch-all route serves the hostname, and this app has no route on it: at a deploy, in the `mooring.yaml` deployed; in the dashboard form, in the routes the last deploy stored. | Add a route for the hostname to this app (in the same commit works), or use a hostname two labels below the base domain or outside it. |
| `catch-all route "*.example.com" would serve "app.example.com", a cert binding of app "…" — remove that binding first or pick a different namespace` | The catch-all is new to the app, and another app has a cert binding exactly one label below the base domain on a hostname that app does not route. The app's state is `update_blocked`. | Remove the cert binding from the other app and deploy it first, or use another base domain ([Catch-all routes](./edge-certificates.md#catch-all-routes)). |
| `edge route "shop.example.com/api/" is declared twice — keep one` | Two routes of the app have the same hostname and `path_prefix` (trailing slashes ignored), also once a `subdomain` is expanded. | Remove one ([Edge routes](./definition-file.md#edge-routes)). |
| `removed the cert binding for app.example.com (no longer in mooring.yaml)` | The entry was removed from `cert_bindings`. The deploy removed the binding and the certificate and key it had copied into the app. | None. |
| `warning: the cert binding for app.example.com was removed, but the copy already in the app directory could not be removed: …` | `tls.crt` or `tls.key` in `.mooring/certs/<service>/<hostname>/` could not be removed, for example behind a symbolic link, which is not followed. The deploy goes on. | Remove the files from `/var/lib/mooring-apps/<slug>/.mooring/certs/<service>/<hostname>/`. |
| `removed the cert binding for app.example.com (the deploy failed, and the deployed mooring.yaml doesn't have it)` | The deploy failed after it registered its cert bindings, before a container of the new version may run ([When a deploy fails](./gitops.md#when-a-deploy-fails)). It removed the binding it added, with the certificate and key copied for it. | Fix the cause of the failure and deploy again. |
| `could not read the app's cert binding records: … — the deploy stopped before building anything; deploy again once Mooring's database can be read` | Mooring could not read the app's cert binding registrations from its database. Every deploy reads them, also for an app without cert bindings. Nothing was built or registered. The app's state is `update_blocked`. | Check `sudo journalctl -u mooring` for database errors, then deploy again. |
| `cert_binding "app.example.com" (service "web") could not be registered: … — the deploy stopped before building anything; deploy again once Mooring's database accepts writes` | Mooring could not write the binding's registration to its database. Nothing was built and no certificate was copied; the registrations the deploy wrote were put back as they were. The app's state is `update_blocked`. | Check `sudo journalctl -u mooring` for database errors, for example a full disk, then deploy again. |
| `could not record that this deploy registered the app's cert bindings: … — the deploy stopped before building anything; deploy again once Mooring's database accepts writes` | Every deploy records, after it registered the app's cert bindings, that the [one-time cert binding registration of v0.38.0](./installation.md#keep-mooring-up-to-date) is done for the app, also for an app without cert bindings. Mooring could not write that record. Nothing was built and no certificate was copied; the registrations the deploy wrote were put back as they were. The app's state is `update_blocked`. | Check `sudo journalctl -u mooring` for database errors, for example a full disk, then deploy again. |
| `could not record that this deploy registered the app's cert bindings: the settings row <key> in mooring.db is not a list of app names (…): stop Mooring, remove the row with sudo -u mooring sqlite3 <data_dir>/mooring.db "DELETE FROM settings WHERE key = '<key>'", then start Mooring again — the deploy stopped before building anything` | The row `cert_binding_records_pending` or `cert_binding_records_deployed` of the one-time cert binding registration was changed by hand or the database is damaged. Every deploy of every app stops, and so does the registration at start (the same text in its `ERROR` line). | Stop Mooring, delete the row with the command in the message (as the `mooring` user: a `sqlite3` run as root can leave files next to the database that Mooring can't open), and start Mooring again. Without `cert_binding_records_pending`, the apps it listed are not registered at a later start: deploy them. Without `cert_binding_records_deployed`, the registration at the next start also registers the apps deployed since the upgrade to v0.38.0 again, from their stored `mooring.yaml`: deploy them again. |
| `warning: the cert binding records this deploy wrote before the failure could not all be put back as they were: app.example.com: …` | After one of the two errors above, a registration the deploy wrote could not be put back. The Mooring log has `deploy: could not put back the cert binding records a failed registration wrote`. | Deploy again once the database accepts writes. The deploy registers the bindings of its `mooring.yaml` and removes the ones it does not have. |
| `warning: could not remove the cert bindings this deploy added: …`, or `warning: the stored mooring.yaml could not be read, so the cert bindings this deploy added were kept: …` | The same failed deploy, and the bindings it added were not removed. The edge keeps requesting their certificates, and other apps can't use the hostnames. The registrations from before the deploy are still put back. | Deploy again. A deploy removes the bindings its `mooring.yaml` does not have. |
| `put back the cert binding for app.example.com as it was before this deploy (the deploy failed)` | The deploy failed before a container of the new version may run, and had changed a binding registered before it, for example its `ca`. The registration has its earlier values again, and the edge was updated. | Fix the cause of the failure and deploy again. |
| `warning: the cert binding records this deploy changed could not all be put back as they were: app.example.com: …` | The same failed deploy, and a registration keeps the values the deploy wrote, for example its new `ca`. The Mooring log has `deploy: could not put back the cert binding records a failed deploy changed`. | Check `sudo journalctl -u mooring` for database errors, then deploy again. |
| `apply scaling for "web": scaling policy invalid: …`, or `apply scaling for "web": scaling requires non-zero per-replica memory and cpu reservations` | A `spec.scaling` entry has thresholds the scaler refuses, or is enabled without `per_replica_mem_mib` and `per_replica_cpu_milli`. The deploy failed before the build; the app's state is `update_blocked`. | Fix the entry ([`spec.scaling`](./definition-file.md#scaling)). |
| `apply ops_interface: …` | The ops settings refuse the app-level `ops_interface` block, for example a shared secret under 16 characters. The deploy failed before the build; the app's state is `update_blocked`. | Fix the block or the secret ([Ops interface](./definition-file.md#ops-interface)). |
| `service "web" scaling max 3: volume "/data" is writable — copies can't share it (mount it read_only or run one copy)`, or `… port 8080 is published on the host …`, or `… is a stateful image (database, broker or store) — run one copy` | An enabled `spec.scaling` entry allows more than one copy of a service that can't run several. In the dashboard: `scaling policy rejected: …`. | Set `max: 1`, turn the entry off, or remove the volume, the published port or the stateful image from the service ([`spec.scaling`](./definition-file.md#scaling)). |
| `scaling policy rejected: app "shop" has no stored mooring.yaml yet — deploy it once, then set scaling`, or `… stored mooring.yaml can't be read — deploy it again, then set scaling` | A policy above one copy saved in the dashboard for an app without a readable stored `mooring.yaml` ([which services can be auto-scaled](./scaling-and-self-healing.md#which-services-can-be-auto-scaled)). | Deploy the app, then save the policy again. |
| `this copy is no longer running; reload the page`, HTTP `409` | **Stop this copy** on a copy that has stopped, or is no longer listed, since the page was loaded. Nothing was changed. | Reload the service's page. |
| `this host runs more containers than Mooring lists (500), so the copies of this service can't all be seen; nothing was changed`, HTTP `409` | **Stop this copy**, **+1 replica** or **−1 replica** while the server has more than 500 containers ([change the number of copies by hand](./scaling-and-self-healing.md#change-the-number-of-copies-by-hand)). | Remove containers the server no longer needs (`sudo docker ps -a`), then try again. |
| `mooring.yaml changed meanwhile (another save or a deploy) — reload the page and try again`, after `config file rejected: `, `delete rejected: `, `cert binding rejected: `, `scaling policy rejected: ` or `migration rejected (legacy file kept): ` | Another dashboard save or a deploy stored the app's `mooring.yaml` while this save ran. Nothing was stored. | Reload the page and save again. |
| `cap_drop must be [NET_RAW], the form Mooring writes (net_raw: true in mooring.yaml keeps NET_RAW)` | The compose file under `/var/lib/mooring/compose/<slug>/` was edited by hand. | Deploy the app again. A deploy writes the file. |
| `ping: Operation not permitted`, or `tcpdump`, `arping` or `nmap` fail in a container | The service runs without `NET_RAW`. `ping` in a Debian or Ubuntu based image needs it; busybox `ping` (Alpine) does not. | Set `net_raw: true` on the service and deploy ([Services](./definition-file.md#services)). |
| `refusing to deploy: the socket-proxy (read plane) sees Docker daemon … but the docker CLI (write plane) reaches …` | Two Docker installations on the server. | Remove one. The `docker daemons` and `docker installs` lines of doctor name them. |
| `[failed: docker compose build failed: …]` | The image build failed. | The build's own error is in the lines above it. |
| `[failed: docker compose build failed: signal: killed]`, or the same with `up` | The process was killed: the server ran out of memory, or the build passed its 45-minute limit. | [Killed deploys and name conflicts](#killed-deploys-and-name-conflicts) |
| `the edge did not issue the TLS cert for … within 2m30s …` | A cert binding's certificate was not issued. | [Domains and certificates](#domains-and-certificates) |
| `✗ <hostname>: not served: unroutable (no running container for <app>/<service>)` | The service has no running container. | Read the service's logs in the dashboard; fix the app or its image. |
| `✗ <hostname>: not served: is the dashboard hostname`, or `✗ <hostname>: not served: uses CA "…", which is not in config.yaml edge.cas` | The edge leaves the hostname out. | [Hostnames the edge leaves out](./edge-and-tls.md#hostnames-the-edge-leaves-out) |
| `✗ edge config not applied: …` | Caddy is not running, or refused the configuration. | [When Caddy refuses a config](./edge-and-tls.md#when-caddy-refuses-a-config) |
| `[failed: edge verification failed: …]` | A route line above it starts with `✗`. The new containers keep running and the app's state is `update_blocked`. | Fix the `✗` line, then deploy again. |
| `[done — deployed with problems]` and a `⚠ <service>: …` line | A service did not start or become healthy. The other services started. | Read the reason on the `⚠` line and the service's logs. |
| `warning: could not record the deployed commit: Mooring's database did not answer in time; the repository page shows the previous one until the next deploy`, or the same line with the database's error, for example `database or disk is full (13)` | The deploy ran, but the deployed commit was not saved: Mooring's database did not answer within a minute, or refused the write at once (database locked, disk full). Until a deploy records a commit, the repository page shows the previous one, the app's state stays `deploying` (`update_blocked` after a failed edge check) until the next fetch or deploy, certificate renewal uses the previous commit's `.env` file (and skips an app with no recorded commit), Mooring's next start rewrites the app's build ignore files from the previous commit, and an app with no recorded commit has no [can't-start record](./installation.md#apps-mooring-cant-start-or-deploy-again) ([details](./gitops.md#deploy-a-commit)). | Deploy again. Check the server's load and disk if it repeats. |
| `warning: could not pause auto-deploy: Mooring's database did not answer in time — turn it off on the repo page`, or the same line with the database's error | A rollback ran with auto-deploy on, and Mooring's database did not answer within a minute, or refused the write at once (database locked, disk full), when auto-deploy was paused. Auto-deploy stays on, so the next push deploys again. The `auto_deploy_paused` audit entry is an error that says why. After `did not answer in time` that entry is a write to the same database and is usually missing too. | Turn auto-deploy off on the repo page. |
| `[failed: secrets: could not read the repository settings: context deadline exceeded]` | Mooring's database did not answer within a minute when the deploy read the app's repository settings. Nothing was started. | Deploy again. Check the server's load and disk if it repeats. |
| Log: `selfheal: not run: the app is being deployed or restarted`, or `scale: not run: the app is being deployed or restarted` | A deploy or an action on the app began just before self-healing or the scaler ran its step. | None. Self-healing uses no attempt on it. Both act again at a later check. |

### Environment values and setup captures

| You see | Cause | Fix |
|---|---|---|
| `the app's environment would take 16.1 MiB in Mooring's store, more than the 16 MiB it keeps per app (env values and secrets together); …` | A save, an import or a setup capture would take the app's stored values over 16 MiB ([size limit](./config-files-and-secrets.md#size-limit)). | Remove variables or secrets the app no longer uses on the **Environment** page. |
| `secrets: minting 2 new generate: secrets could bring the app's environment to 16.1 MiB in Mooring's store, …` | The same, for the secrets a deploy would create. Nothing was created. | Remove secrets the app no longer uses. A `generate` secret renamed or removed in `mooring.yaml` stays stored until it is removed on the **Environment** page. |
| `the app's environment takes … in Mooring's store, more than the 16 MiB it keeps per app (it was saved before that limit existed), and this change would make it larger; …` | The values were saved larger by an earlier version. Only changes that make them smaller are saved. | Remove values the app no longer uses. |
| `the app's environment takes … in Mooring's store, more than the 32 MiB Mooring reads …` | The values were saved larger than 32 MiB by an earlier version and can't be read. Compose calls of the app but a stop are refused. | Roll back to an earlier, smaller version on the **Environment** page, or delete the app. |
| `secrets: minting stopped before secret "JWT_KEY": the deploy ran out of time; nothing this deploy minted was saved`, or `… the deploy was cancelled; …` | The deploy reached its deadline, or was cancelled, while it created secrets. | Deploy again. |
| `keypair JWT_KEY not minted: JWT_KEY_PUB has a value; JWT_KEY and JWT_KEY_PUB must come from one pair: …` | Only the public half of a `generate` keypair has a value, for example after only `JWT_KEY` was removed to get a new pair ([generated secrets](./config-files-and-secrets.md#generated-secrets)). The deploy continues without the pair. | Remove `JWT_KEY_PUB` too and deploy, or set both halves on the **Environment** page. |
| `minted keypair JWT_KEY not saved: JWT_KEY was given a value while it was minted; …` (or `JWT_KEY_PUB was given …`) | A half of the pair was set on the **Environment** page while the deploy created the pair. Nothing of the pair was saved. | Remove the half the line names and deploy, or set both halves. |
| `rollback failed: that version of the app's environment is not kept; roll back to a version listed under History` | The version is no longer kept: **History** keeps the last 20, 3 for a PR preview ([history and rollback](./config-files-and-secrets.md#history-and-rollback)). | Roll back to a version listed under **History**. |
| **History**: `(rollback to v3; no generated secret kept: the deployed mooring.yaml can't be read)`, or `… the current version can't be read)` | The rollback ran without keeping the current `generate` secrets the old version lacks. The next deploy creates new values for them. | Read the log: `sudo journalctl -u mooring \| grep 'env rollback'`. Set the lost values again, or roll back to the version before the rollback. |
| `rollback failed: Mooring could not roll the app's environment back (the reason is in Mooring's log)` | A database or decryption error. | `sudo journalctl -u mooring \| grep 'env rollback failed'` |
| App page or doctor: `its stored environment can't be read: …` | Mooring can't read the app's stored values. Start, restart, scaling, self-healing restarts, scheduled tasks and redeploys are refused; **Stop** works ([apps Mooring can't start](./installation.md#apps-mooring-cant-start-or-deploy-again)). | Roll the values back on the **Environment** page. After `a database or decryption error`, also check the database and `encryption_key`. |
| `secret "G1025": an app may have at most 1024 generate: secrets, and this file has 1025; …`, or `… at most 64 generate: keypairs (rsa: or ed25519), …` | Too many `generate` entries in `mooring.yaml` ([secrets](./definition-file.md#secrets)). | Remove the ones the app does not use. |
| `secret "K_PUB": a keypair secret "K" already makes K_PUB (its public half); rename one of them`, or `secret "DB" is declared twice; remove one of them` | Two `spec.secrets` entries share a name, or one is named like a keypair's public half ([secrets](./definition-file.md#secrets)). | Rename or remove one of them. |
| `[capture rejected: persist captured env: …]`, or `[capture rejected: read env store: …]` | A setup run's env values could not be saved: over the size limit, or the stored values can't be read. Nothing was saved. | As in the rows above. Then run the setup again. |
| `[capture rejected: persist captured env: the database stayed busy for 1m0s; nothing was saved]` | Mooring's database stayed busy for a minute while a setup run saved the env values it captured. Nothing was saved. The run is then recorded as failed; that record waits at most another minute for the database, and is not written either while the database stays busy. | Run the setup again. |
| `the app is being deleted`, HTTP `409`, when a setup script is run or uploaded | A delete of the app is running. The script did not run, or the upload saved nothing. | None. |
| `[refused: the app is being deleted; nothing was run]` | A delete of the app began while the setup run waited for another docker action. Neither the self-test nor the script ran, and the run is not recorded. | None. When the delete was refused and the app is kept, run the setup again. |
| `the app's repository settings could not be read; try again`, HTTP `503`, when a setup script is uploaded | Mooring could not read the app's repository settings from its database. Nothing was saved. | Upload again. When it keeps failing: `sudo journalctl -u mooring \| grep 'setup upload'`. |
| `Mooring's database stayed busy, so the setup script was not saved; try again`, HTTP `503` | Mooring's database stayed busy for a minute during a setup script upload. Nothing was saved. | Upload again. |
| `app not found`, HTTP `404`, when a setup script is uploaded | No app has that name: no repository app, no app deployed without `mooring.yaml`, and none running. Nothing was saved. | Connect or deploy the app first, then upload the script on its **Setup script** page. |
| `could not check whether the app exists; try again`, HTTP `503`, when a setup script is uploaded | Mooring's database refused the read of whether the app is one deployed without `mooring.yaml`. Nothing was saved. | Upload again. When it keeps failing: `sudo journalctl -u mooring \| grep 'setup upload'`. |
| `[capture refused: the app is being deleted; nothing was saved]` | A delete of the app began while the setup run ran. Nothing the script produced was saved, and the run is recorded as failed. | None. When the delete was refused and the app is kept, run the setup again. |
| Log: `preview deploy failed` with `err="preview: read the env of \"shop\": …"` or `err="preview: copy the env of \"shop\": …"` | A PR preview could not read the base app's values or its own, or could not store the copy. The quoted name is the app whose values failed. The preview is not deployed. | As in the rows above, for that app. |
| Log: `preview deploy failed` with `err="preview: \"shop-pr7\" is already a provisioned app, so pull request #7 gets no preview"` | The preview's name is already taken by an app deployed without `mooring.yaml`. | Rename or delete that app if the pull request needs a preview. |
| Log: `removed 2 secret(s) from the preview's environment that the pull request's mooring.yaml neither declares nor uses` | A push removed secrets of a PR preview, also ones set by hand on its **Environment** page, that the pull request's `mooring.yaml` does not name. `${NAME}` in a `command` does not count ([previews](./config-files-and-secrets.md#previews)). | Declare the secret under `spec.secrets` in the pull request, then set it on the preview again. |

### Scheduled tasks

| You see | Cause | Fix |
|---|---|---|
| Alert: `scheduled task "nightly-cleanup" for shop has not run since 2026-11-26 14:05 UTC: Mooring can't read the app's containers` | The task has been skipped for longer than its `every`: the start check can't read the app's containers ([when a task waits](./scheduled-tasks.md#when-a-task-waits)). | `sudo mooring doctor`: read the `socket-proxy` line. The next run resolves the alert, and so does a run the start check refuses. |
| Log: `scheduled task not started: the app's expected_down lease can't be read`, or `scheduled task not started: the app's repository settings can't be read` | Mooring could not read from its database whether a deploy or an action on the app is running, or, for an app with no compose file, whether the app was deployed ([when a task waits](./scheduled-tasks.md#when-a-task-waits)). The task did not start and stays due. No run or skip is recorded. | Check `sudo journalctl -u mooring` for database errors. The task runs at the first check that can read them. |

### Killed deploys and name conflicts

| You see | Cause | Fix |
|---|---|---|
| `signal: killed`, and `sudo dmesg -T \| grep -iE 'out of memory\|killed process'` prints lines | The kernel killed a process for lack of memory. When that process is a child of Mooring (`docker compose`, `git`), Mooring and the edge keep running ([the systemd unit](./security.md#the-systemd-unit)). | Add swap and set `server.build_concurrency: serial` ([Small servers](./installation.md#small-servers)). |
| `docker compose build failed: signal: killed` about 45 minutes after the `$ docker compose build …` line, and `dmesg` prints nothing | The build passed its 45-minute limit, usually on a server with too little CPU. | Deploy while the server is idle; make the build smaller; use a server with more CPUs. |
| `⚠ a container was OOM-killed (…) — …` | A container of the app passed its memory limit or the server ran out. | Raise the service's `mem_limit`, or add memory. |
| `reclaimed stuck container(s) left by an interrupted recreate: … — retrying the deploy` | An earlier deploy was killed and left a container holding a name. Mooring removed it. | None. The deploy continues. |
| `the name conflict isn't from a reclaimable Mooring container (foreign or unlabeled) — left untouched; …` | A container that is not this app's holds the name (`… is already in use by container "<id>"`). | `sudo docker rm -f <id>` with the id from the line above, then deploy again. |

There is no automatic rollback. To return to an earlier deploy, open **Deploy history** on the
app's repository page ([Deploy from Git](./gitops.md)).

---

## Domains and certificates

First check from your own computer:

```bash
dig +short app.example.com                 # the server's public address
curl -sI https://app.example.com           # the app's answer
```

| You see | Cause | Fix |
|---|---|---|
| A TLS or certificate error in the browser or `curl`, for longer than a minute | The certificate was not issued: the record does not point at the server, or port 80 or 443 is closed. | Fix DNS and the firewall. Caddy retries by itself. Its errors: `sudo journalctl -u mooring \| grep -i -e acme -e obtain` |
| The same, with the record proxied by a CDN | Validation requests reach the CDN, not the server. | [Behind a CDN or another proxy](./edge-proxies-and-load-balancing.md#behind-a-cdn-or-another-proxy) |
| `404` on an app hostname | No deployed route has this hostname, or its `path_prefix` does not match. | Compare with the routes on **Edge & TLS**; deploy the app. |
| `404` on every app hostname | Caddy was restarted and has not loaded the routes, or it refuses the configuration. | Wait 15 seconds. Then look for `edge reconcile failing; the live config is not being updated` in the log: `err` has Caddy's reason. |
| `503 Service Unavailable` | The route's service has no running container. | Start the service or fix why it exits; read its logs. |
| `502` | The container does not accept connections on the route's `port`. | Set `port` to the port the app listens on; the app must listen on `0.0.0.0`, not `127.0.0.1`. |
| `308` on `http://` for an app that was used over `http://` | The edge redirects `http://` requests for a route to `https://`. | Use `https://`, or set `redirect_http: false` on the route and deploy. [HTTP and HTTPS](./edge-and-tls.md#http-and-https) |
| A redirect loop behind a CDN | The CDN connects to the server over HTTP and the edge redirects each request. | Add the CDN to `edge.trusted_proxies` (`cloudflare` for Cloudflare) and restart, or set the CDN to connect over HTTPS. [Behind a CDN or another proxy](./edge-proxies-and-load-balancing.md#behind-a-cdn-or-another-proxy) |
| `403` for one client | The client's address is on the block list. | [Automated responses](./security-responses.md) |
| Log: `edge: route is not being served normally` | A route answers `503`. `reason` says why. After 60 seconds it raises an `edge_unroutable` alert. | As for `503`. |
| Log: `edge child exited` | Caddy exited. Mooring starts it again. | `err` on the line has the cause; for `address already in use` see [The service runs and the edge does not](#the-service-runs-and-the-edge-does-not). |
| `✗ caddy  v… is older than 2.11 — needed by the configured …` | A setting needs Caddy 2.11 or later. | `sudo mooring setup --yes`, then `sudo systemctl restart mooring` |

Wildcard certificates (DNS-01):

| You see | Cause | Fix |
|---|---|---|
| Log: `edge: Caddy DNS plugin install failed …` | The Caddy build with the DNS provider's plugin could not be downloaded. | Allow outbound HTTPS to `caddyserver.com`. Mooring retries by itself. |
| `✗ dns plugin <provider>  … missing …, and caddyserver.com:443 is unreachable …` | The same. | The same, then `sudo systemctl restart mooring`. |
| `✗ dns plugin <provider>  unknown DNS provider "…" — supported: …` | `dns01.provider` is not a supported name. | Use a name from the list on the line. |
| A base domain under **Wildcards refused by Caddy** on **Edge & TLS** | Caddy refused the provider's settings or the token. | Fix `dns01` in `config.yaml`, then restart. |
| An `edge_catchall_dark` alert | A catch-all route has no wildcard certificate. | [Catch-all routes](./edge-certificates.md#catch-all-routes) |
| An `edge_route_not_served` alert, `✗ edge host` in doctor, or a hostname on the **Not served** panel of **Edge & TLS** | The hostname is the dashboard hostname, or its `ca` names a CA that is not in `edge.cas`. | [Hostnames the edge leaves out](./edge-and-tls.md#hostnames-the-edge-leaves-out) |
| A `cert_binding_not_copied` alert | The hourly copy of a cert binding's certificate into the app was refused or failed. | The alert text has the cause and the fix ([Certificates for app containers](./edge-certificates.md#certificates-for-app-containers)). |
| A `critical` `cert_binding_not_copied` alert with `cert_binding "app.example.com" is not registered for this app (a deploy that removed it from mooring.yaml failed, or it could not be registered)` | The binding is in the app's stored `mooring.yaml` but not registered: a deploy of a `mooring.yaml` without it removed it and then failed, a dashboard add could not write its registration, or the first start of v0.38.0 did not register it because a deploy would refuse it or Mooring's store refused its registration ([Keep Mooring up to date](./installation.md#keep-mooring-up-to-date)). Mooring removed the certificate and key it had copied into the app. | Deploy the app, or save the binding again on the dashboard. A deploy of a `mooring.yaml` with the binding registers it again; one without it stores a file without the binding. The alert resolves at the next hourly copy. |
| `cert_binding "app.example.com": could not read the app's cert bindings: …` in a `warning` `cert_binding_not_copied` alert | The hourly copy could not read the app's registrations. Nothing was copied or removed for the app. | Check `sudo journalctl -u mooring` for database errors. The next hourly copy tries again. |
| `edge.caddy_sha256: …`, or `the downloaded build's SHA-256 is …, edge.caddy_sha256 is …; keeping the current Caddy` | The Caddy download is not the build `edge.caddy_sha256` names. | [Pin the download](./edge-certificates.md#pin-the-download) |

The L4 load balancer:

| You see | Cause | Fix |
|---|---|---|
| Log: `managed L4 LB not owned on this host` | `edge.l4_enabled: true` and nginx is not installed. | `sudo mooring setup --l4 --yes`, then `sudo systemctl restart mooring` |
| Deploy log: `warning: edge.l4_routes are not served on this server: the L4 load balancer is off …` | The app has L4 routes and the L4 load balancer is not on. | [The L4 load balancer](./installation.md#the-l4-load-balancer) |
| `! port 53  systemd-resolved holds 127.0.0.53:53 — collides with a DNS l4_route` | The server's own resolver holds port 53. | [Port 53](./edge-proxies-and-load-balancing.md#port-53) |
| `✗ nginx conflict  distro nginx.service is …` | The packaged nginx service holds the ports. | `sudo systemctl disable --now nginx` |

After a package upgrade of Caddy or nginx, an `edge_child_stale` alert means Mooring did not
restart its own process on the new files:
[Package upgrades of Caddy and nginx](./edge-and-tls.md#package-upgrades-of-caddy-and-nginx).

---

## Backups and S3

Mooring never creates a bucket. A bucket problem is reported in four places with the same
sentence:

| Where | Form |
|---|---|
| `sudo mooring doctor` | `✗ backups bucket  <sentence>` or `✗ archive bucket  <sentence>`, with the fix after `→`. |
| The log, 15 seconds after start | `s3 check: the bucket can't be used`, with `block`, `problem` and `hint`. |
| An alert | `The S3 bucket for backups (backups.s3) can't be used, so backups are kept on this server only: <sentence>. What to do: <fix>.` After 3 failed uploads in a row that the provider did not refuse, it starts with `Uploads to the S3 bucket for backups (backups.s3) are failing, …`. |
| The **Backups** page | `New copies stay on this server only until the S3 bucket works. Reason: <sentence>. What to do: <fix>.` After one or two failed uploads: `The last upload failed (<time>): <sentence>. It is tried again at the next backup.` |

| Sentence | Fix |
|---|---|
| `bucket <name> doesn't exist in <region>` | Create the bucket, or correct `bucket` in `config.yaml`. |
| `the access key can't use bucket <name>, or the bucket doesn't exist` | Check the key's policy and the bucket name. Many providers answer the same for a missing bucket. |
| `the key can read bucket <name> but can't write to it` | Allow `s3:PutObject` under the configured prefix. |
| `the key can't delete in bucket <name>: old copies won't be removed` | Allow `s3:DeleteObject` under the prefix. Uploads work; this is a warning. |
| `the key can write to bucket <name> but can't read from it` | Allow `s3:GetObject` under the prefix. A warning for `backups.s3` (needed to restore); a failure for the archive. |
| `the test object written to bucket <name> can't be read back` | Check that the key has `s3:GetObject` under the prefix. |
| `the backup is larger than 5 GiB, the most one S3 upload can hold` | Keep less data in the volume, or split it across volumes. The copy on the server is kept. |
| `the provider doesn't know this access_key_id` | Check `access_key_id` and `endpoint`. |
| `secret_access_key doesn't match the access key` | Check `secret_access_key`. When it is right, switch `path_style` (`true` or `false`). |
| `bucket <name> is in region <r>, but config.yaml says <region>` | Set `region` to `<r>` and `endpoint` to the one for that region. |
| `the region or endpoint doesn't match bucket <name>` | Compare `region` and `endpoint` with the bucket's region. |
| `this server's clock is off` | Fix time sync: `timedatectl`. |
| `can't resolve <endpoint>` | Check `endpoint`, and the server's DNS. |
| `can't connect to <endpoint>` or `<endpoint> didn't answer in time` | Check `endpoint` and its port, and that the server can reach it. |
| `can't verify <endpoint>'s certificate` | Check `endpoint`. `insecure: true` is only for a private store on a trusted network. |
| `<endpoint> didn't answer like an S3 service` | `endpoint` is not an S3 API address, or a proxy or CDN in front of it answered `404`. |
| `<endpoint> speaks plain HTTP, but config.yaml expects HTTPS` | Use the endpoint's HTTPS port, or set `insecure: true` for a private store on a trusted network. |
| `<endpoint> expects HTTPS, but config.yaml has insecure: true` | Remove `insecure`, or use the endpoint's plain-HTTP port. |
| `the storage provider is failing or throttling requests` | Usually temporary. The request is retried. |

- After a change to an S3 block: `sudo systemctl restart mooring`. While the check fails, Mooring
  repeats it every 10 minutes and ends the alert when it works.
- A bucket shown as failing after a refused upload, or after 3 failed uploads in a row, stays so
  until an upload works. The Mooring-state upload is retried every hour.
- A bucket has one alert per outage, with the first reason, however many volumes fail. The page
  and the log have the current reason.
- No alert and `OK` on the Backups page, with `The last upload failed` under it: one or two
  uploads failed and none has worked since. The third in a row raises the alert.
- Doctor shows `!` instead of `✗` when it got no answer from the provider. Its network view can
  differ from the service's: look for the service's own lines with
  `sudo journalctl -u mooring | grep 's3 check'`.

| You see | Cause | Fix |
|---|---|---|
| `! backups  backups are off: app data volumes and Mooring's own state are not backed up` | Neither `backups.enabled` nor `backups.s3` is set. | [S3 buckets](./installation.md#s3-buckets-for-backups-and-security-logs) |
| `! backups  backups are kept only on this server: backups.s3 isn't set` | Backups are on, with no copy off the server. | Add `backups.s3`. |
| `! backups bucket  backups.s3 can't be used: …` | The block's own values are wrong (a malformed `endpoint`, for example). | Correct the block, then restart. |
| Alert: `… backups.s3 in config.yaml is incomplete or not valid, so nothing is uploaded` | The same, seen by the running service. | `sudo mooring config check`, fix what it reports, then restart. |
| Alert: `Backup off-box upload keeps failing: <app> volume <volume>: its last 3 uploads failed while other uploads to the bucket work. Last reason: …` | One volume's upload fails while the others work. | Follow the reason in the alert. The log has the technical error: `sudo journalctl -u mooring \| grep 's3 upload'`. |
| Alert: `Backup off-box upload failed: <app> volume <volume> kept locally: the backup is larger than 5 GiB, …` | The volume's backup is over the size of one S3 upload. | Keep less data in the volume, or split it across volumes. |
| Alert: `Backup failed: <app> volume <volume>: …` | The backup could not be made: the helper container failed, or the backups directory can't be written. | Check `backups.helper_image`, free disk space and `<data_dir>/backups`. |
| `! security archive  security_logs.archive.s3 isn't set — …` | Security logs are kept on the server only. | Optional: [S3 archive](./security-logs.md#s3-archive) |
| A restore fails to decrypt | Neither `encryption_key` nor `encryption_key_previous` is the key the backup was made with. | Set the key the backup was made with as `encryption_key` or `encryption_key_previous`. Without it a backup cannot be read. |
| Log: `level=ERROR msg="key change: moving the data to encryption_key did not finish; encryption_key_previous is still needed, and the next start tries again"` | A step of the key change failed; `err` names it. The service runs and reads with both keys. The change stays recorded as `moving`. | Keep both keys set. Fix what `err` names and restart; the start runs the steps again ([the master key](./backup-and-recovery.md#the-master-key-and-key-rotation)). With `the Caddy build record can't be signed again while the service runs as root`, start the service as its service user. |
| Log: `level=WARN msg="key change: stored values that open with neither encryption_key nor encryption_key_previous are left as they are" env_blobs=2` | Stored values that neither key opens, counted by database table. | Enter those values again where they are configured: an app's environment (`env_blobs`), git connection (`app_git`), ops settings (`app_ops`), config files (`app_config_files`), setup scripts (`setup_scripts`), alert channels (`alert_channels`), the GitHub connection (`github_connection`). |
| Log: `level=WARN msg="key change: stored mooring.yaml versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused"` | `count` stored versions fail their integrity check under both keys. | Deploy each app whose rollback or start is refused. |
| Log: `level=WARN msg="key change: stored dashboard settings versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused"` | `count` stored dashboard settings versions fail their integrity check under both keys. | When the newest is one of them: [Settings fail their integrity check](#settings-fail-their-integrity-check). Older ones can't be restored. |
| `mooring secret import`: `encryption_key_previous is set and the change to encryption_key is not recorded as complete: …` | `encryption_key_previous` is set and the service has not yet completed the key change to `encryption_key`. The import stored nothing. | Start the service, wait for `key change: the move to encryption_key is complete` in its log, then run the import again ([the master key](./backup-and-recovery.md#the-master-key-and-key-rotation)). The same applies to the commands of `mooring settings` that store a version. |

Restoring: [Backup and recovery](./backup-and-recovery.md).

---

## Small servers

| You see | Cause | Fix |
|---|---|---|
| `! memory  deploys and builds are disabled below 900 MiB of RAM+swap: this server has …` | Under 900 MiB of RAM and swap together. | Add swap, then `sudo systemctl restart mooring`. |
| Log: `write plane disabled`; repository page: `Write plane unavailable: … Deploy is disabled.` | The same. | The same. |
| `! memory  … of RAM and … of swap: image builds can run out of memory on this server` | Under 2 GiB, without swap or with parallel builds. | The `→` line: add swap, and set `server.build_concurrency: serial`. |
| A deploy ends with `signal: killed` | Out of memory, or the build's 45-minute limit. | [Killed deploys and name conflicts](#killed-deploys-and-name-conflicts) |
| `! memory max  the unit's MemoryMax is …; the shipped unit sets 1G` | A drop-in or an old unit lowers the service's memory limit. | `sudo systemctl daemon-reload && sudo systemctl restart mooring`; check `systemctl cat mooring`. |
| The server is slow while a vulnerability scan runs | The scans of app images and of the server's packages run on the server. | Options and their cost: [Small servers](./installation.md#small-servers). |
| `! docker logs  json-file driver has no size cap — container logs can fill the disk` | Docker keeps every container's output without a limit. | `sudo mooring setup --yes`. It restarts Docker and every container. |
| The disk is full | Old images and build cache. | The **Server** page, **Reclaiming disk** ([The Server tab](./server-tab.md)). |

The swap commands and the settings: [Small servers](./installation.md#small-servers).

---

## Upgrades

| You see | Cause | Fix |
|---|---|---|
| `mooring: NOT restarted. This version refuses /etc/mooring/config.yaml:` during `apt` | The new version refuses the config file. A running service keeps running on the previous version. | Fix what is printed, `sudo mooring config check`, then `sudo systemctl restart mooring`. |
| `mooring version` shows the new version and the dashboard the old one | The same: the restart was held back. | The same. |
| `✗ deploy env  unit has no HOME — …` | The new unit file is not loaded. | `sudo systemctl daemon-reload && sudo systemctl restart mooring` |
| `! memory max  the unit's MemoryMax is …` | The same, or a copy of the unit in `/etc/systemd/system` overrides the shipped one. | The same; `systemctl cat mooring` shows which file is used. |
| needrestart lists `mooring.service` and does not restart it | The package's `/etc/needrestart/conf.d/mooring.conf`. The package upgrade restarts the service itself. | None. |
| Every container restarted during `sudo apt upgrade` | The upgrade included Docker, and Docker restarted. | To upgrade only Mooring: `sudo apt-get install --only-upgrade mooring`. |
| The log has `database schema version … is newer than this binary's highest migration … (downgrade refused)` and the service does not start | An older version was installed over a newer database. | Install the newer version again, or restore the backup made before the upgrade. |
| The log has `level=ERROR msg="compose file not moved out of the app directory: …"` after an upgrade to v0.35.0 | The app's compose file could not be generated again from its stored `mooring.yaml`; `reason=` says why. Its containers keep running. | Deploy the app. |
| The log has `level=ERROR msg="app can't be started or restarted: its deployed mooring.yaml breaks a rule this version of Mooring enforces; …"`, and doctor `! app rules  app <slug> can't be started or restarted: …` | The app's deployed file breaks a rule; `rule=` and `where=` name it. Its containers keep running and stop works. | Change that line in `mooring.yaml`, push, deploy ([Apps Mooring can't start or deploy again](./installation.md#apps-mooring-cant-start-or-deploy-again)). |
| The log has `level=ERROR msg="app can't be started or restarted: <reason>; …"`, and doctor `! app rules  app <slug> can't be started or restarted: <reason>` | The app has no usable compose file; `<reason>` says why, and `detail=` why it could not be generated again. Its containers keep running and stop works. | Deploy the app. After a change of `encryption_key`, see [the master key](./backup-and-recovery.md#the-master-key-and-key-rotation). |
| The log has `level=ERROR msg="app can't be started or restarted: its .env is refused: …; … until its .env is fixed"`, and doctor `! app rules  app <slug> can't be started or restarted: its .env is refused: …` | The app has no stored values and its `.env` is refused, for example over a [value limit](./config-files-and-secrets.md#value-limits) as Docker Compose reads it. Its containers keep running and stop works. | Fix `/var/lib/mooring-apps/<slug>/.env` as the message says, or add the app's variables on the **Environment** page. A **Start** that works, the next deploy and Mooring's next start check it again. |
| The log has `level=ERROR msg="app can't be started or restarted: its stored environment can't be read: …; … until Mooring can read its stored environment"` | The app's stored values [can't be read](./config-files-and-secrets.md#when-the-stored-values-cant-be-read): over 32 MiB, or a database or decryption error. | Roll back to an earlier, smaller version on the **Environment** page. After `a database or decryption error`, also check the database and `encryption_key`. |
| The log has `level=ERROR msg="app can't be started or restarted: its env file can't be written: …; … until its variables are fixed"` | A value can't be written to the env file, for example one with a NUL byte. | Fix what the message names. |
| The log has `level=WARN msg="app's deployed version can't be deployed again: …"`, and doctor `! app rules  app <slug>'s deployed version can't be deployed again: …` | The app runs, and its deployed `mooring.yaml` breaks a rule a deploy checks. A deploy of that commit, or a rollback to it, is refused. | Deploy a commit that fixes the file. |
| Doctor `! app rules  can't read …/problems.json: it is a symbolic link (not followed)`, or `! app rules  …/compose/<slug> is a symbolic link (not followed): …` | A link in place of the app's record, or of its folder under `<data_dir>/compose/`. | `sudo rm <path>`, as the `→` line says. After removing the folder link, deploy the app. |
| The log has `level=ERROR msg="build ignore files not rewritten from the deployed commit"` | At start, Mooring could not write the app's `.dockerignore` files again from its deployed commit; `err=` says why. A build outside a deploy uses the files the last deploy wrote. | Deploy the app. |
| A container of an app deployed before v0.35.0 does not start: `not started: …` | [The start check](./security.md#the-start-check) refuses a start while another container can write a parent folder of its bind source, or a stopped one with a restart policy can. | Fix `mooring.yaml` and deploy. The deploy stops the conflicting containers first and removes them once the new release has started. |
| An `edge_child_restarted` alert after an upgrade | A package upgrade replaced Caddy or nginx, and Mooring restarted its own process on the new files. | None. |
| After a raw-binary upgrade the service restarts every 2 seconds on a refused config | The unit in `/etc/systemd/system` is from before v0.34.0. | Install the release's `mooring.service` there, then `sudo systemctl daemon-reload`. |
| `mooring: nftables is not installed; run sudo mooring setup --yes to install it and turn on the loopback guard` during `apt`, then `✗ loopback guard  /usr/sbin/nft isn't installed, so the unit can't load the rule` (`!` while no interface has `route_localnet=1`) | The server has no `nft`, so the package could not turn on the guard. An upgrade disables a guard that was enabled. | `sudo mooring setup --yes` ([Loopback guard](./security.md#loopback-guard)). |
| `mooring: nftables is not installed; install the nftables package, then run sudo mooring setup --yes to turn on the loopback guard` during an `.rpm` install or upgrade | The same, on a server without `apt-get`. | Install the distribution's `nftables` package, then `sudo mooring setup --yes`. |
| `mooring: the loopback guard could not load its rule; see sudo mooring doctor` during `apt` | The rule did not load; the package left the unit disabled. | `sudo mooring doctor` names the reason and the fix. |
| `✗ loopback guard  the rule isn't loaded (table ip mooring_loopback_guard), though mooring-loopback-guard.service is active: …` | `nftables.service` was started after the guard and removed its table. Or the table was changed by hand: `sudo nft list table ip mooring_loopback_guard` shows the drop rule, but not as the first rule of a chain on the `prerouting` hook at priority `raw - 1`. | `sudo systemctl restart mooring-loopback-guard`, which loads the table from its file again. |
| `✗ loopback guard  mooring-loopback-guard.service failed, so the rule isn't loaded` | The unit could not load its rule. | `sudo journalctl -u mooring-loopback-guard` shows why; then `sudo mooring setup --yes`. |
| `✗ loopback guard  mooring-loopback-guard.service stopped this boot and is disabled (setup and the package stop it when it can't load its rule; or it was disabled by hand), so the rule isn't loaded` | Setup or the package could not load the rule and disabled the unit, or the operator ran `systemctl disable --now mooring-loopback-guard`. | `sudo journalctl -u mooring-loopback-guard` shows why; then `sudo mooring setup --yes`. |
| `! loopback guard  systemd isn't running here, so mooring-loopback-guard.service can't load the rule (the guard needs systemd); route_localnet=1 on …` | The server does not run systemd (no `/run/systemd/system`; a container, for example), and an interface has `route_localnet=1`. As root, doctor shows `✓` once the rule is loaded. | Install the `nftables` package when `nft` is missing (the `→` line then starts `install the nftables package, then`). `sudo nft -f /usr/share/mooring/loopback-guard.nft` (`deploy/systemd/mooring-loopback-guard.nft` in the release), at every boot. Then `sudo mooring doctor`. |
| `- loopback guard  the state of mooring-loopback-guard.service couldn't be read: systemctl failed (without root it needs D-Bus); …` | Systemd runs, but `systemctl show` failed without root, for example on a host without D-Bus. Doctor did not check the rule. | `sudo mooring doctor` |
| `! loopback guard  the state of mooring-loopback-guard.service couldn't be read: systemctl failed, and the rule isn't loaded; …` | The same, as root, and the rule is not loaded (as root doctor reads the rule itself and shows `✓` when it is loaded). | `sudo systemctl status mooring-loopback-guard` shows why; then `sudo mooring setup --yes`. Without `nft`, install the `nftables` package first. |
| `! loopback guard  …, so the rule isn't loaded; no interface has route_localnet=1, so nothing is exposed now` | The rule is not loaded, and no interface has `route_localnet=1`. Doctor does not fail on it. | The fix on the `→` line. The line turns `✗` once Docker sets `route_localnet=1`. |
| `systemctl mask` fails with `File … already exists` | A raw-binary install has the guard unit in `/etc/systemd/system`. | Move it to `/usr/local/lib/systemd/system` ([Other Linux](./installation.md#other-linux-install-the-raw-binary)). |
| `! loopback guard  mooring-loopback-guard.service is masked (turned off by the operator) …` | The unit is masked. | None, or `sudo systemctl unmask mooring-loopback-guard && sudo mooring setup --yes` to turn the guard on. |
| `repo URL host must be a DNS name (letters, digits and hyphens, dot-separated) or an IP address`, `repo URL host must not name an IPv6 zone (%…)`, `repo URL must not contain spaces or control characters (…)`, `repo URL must not contain a percent-encoded control character (%00 to %1F, or %7F)` or `repo URL user or host must not start with "-" (also when percent-encoded as %2D)`, on fetches of an app that fetched before the upgrade to v0.38.0 | The stored repo URL breaks a rule added in v0.38.0: its host is, for example, `127.1`, has an underscore, a trailing dot or an IPv6 zone, the URL has a space or an encoded control character inside it, or its user or host starts with `-` once decoded (`%2D`). The app keeps running. | Change the **Repository URL** (a space in the path as `%20`, an scp-form URL with a space as `ssh://`) under **Connection** on the app's **Repository** page ([upgrade notes](./installation.md#keep-mooring-up-to-date)). |
| `✗ edge host  <host> (app <app>) is not served: uses CA "…", which is not in config.yaml edge.cas` after an upgrade to v0.38.0 | A route names a CA that is not in `edge.cas`. Before v0.38.0 such a route got a certificate from `edge.acme_ca`. | Add the CA to `edge.cas` and restart, or change the route's `ca` and deploy. |
| Each app's containers are recreated at its first deploy after the upgrade to v0.38.0 | The generated compose file now drops `NET_RAW` ([Services](./definition-file.md#services)). | None. |
| Log at the first start of v0.38.0, or at the later start that registers a listed app (below): `cert bindings: a cert binding of the stored mooring.yaml was not registered` (`WARN`, with `app`, `service`, `hostname` and `reason`) | The binding had no registration, and a deploy would refuse it, or Mooring's store refused its registration: the reason is the deploy's or the store's message (`binding name must be a simple identifier`, `hostname is required` or `sync dir: …`). The hourly copy refuses it with the `critical` `cert_binding_not_copied` alert. | Fix the binding in `mooring.yaml` as the reason says, then deploy ([Hostnames a cert binding may name](./edge-certificates.md#hostnames-a-cert-binding-may-name)). |
| Log at the first start of v0.38.0, and at each later start until the file reads: `cert bindings: the stored mooring.yaml could not be read, so its cert bindings were not registered (tried again at every start until it reads)` (`WARN`, with `app` and `err`) | The app's stored `mooring.yaml` fails its integrity check. Its bindings without a registration are not registered. The app is listed; the first start at which its stored `mooring.yaml` reads registers them. A deploy of the app takes it off the list, and so does deleting it. | Deploy the app. |
| Log: `cert bindings: the one-time registration of the records older releases left out did not finish; it runs again at the next start` (`ERROR`, with `err`) | A database error stopped the registration of the cert bindings older releases left without one, or of the listed apps' bindings. Only a registration Mooring's store refuses is skipped (row above); any other error writing one stops the registration. When it runs again, it skips each app deployed since. `err` can be `record the apps still to register: …`, `read the list of apps still to register: …`, `record the apps a deploy registered: …` or `read the list of apps a deploy registered: …`. | Check the error, then `sudo systemctl restart mooring`. |
| After going back to v0.37.x, `cap_drop` is refused for an app | The app was deployed on v0.38.0. | Deploy the app again on v0.37.x. |

How an upgrade checks the config file: [Package upgrade](./config-editing.md#package-upgrade).
