# Edge certificates

How the edge obtains and renews TLS certificates: the ACME issuer, wildcard certificates over
DNS-01, catch-all routes, private CAs, and certificate files for containers that terminate TLS
themselves. The edge is the Caddy process Mooring runs; see [Domains and HTTPS](./edge-and-tls.md).

See also: [Proxies and load balancing](./edge-proxies-and-load-balancing.md) ·
[`mooring.yaml` reference](./definition-file.md) · [`config.yaml` reference](./host-file.md) ·
[Troubleshooting](./troubleshooting.md)

---

## Which certificates the edge requests

The edge requests a certificate for:

- the dashboard hostname (`admin.hostname` or `admin.subdomain`);
- the hostname of every route in a deployed `mooring.yaml`;
- the hostname of every [cert binding](#certificates-for-app-containers);
- `*.<domain>` for every base domain that sets `dns01`.

No certificate is issued on demand: a hostname without a route or a cert binding gets none.

| Key in `config.yaml` | Default | Meaning |
|---|---|---|
| `edge.acme_email` | none, required | Contact address of the ACME account. |
| `edge.acme_ca` | none, required | ACME directory URL of the issuer, for example `https://acme-v02.api.letsencrypt.org/directory`. Only this issuer is used; there is no second issuer. |

Both keys are required with `edge.mode: managed`, in `config.yaml` or in the
[dashboard settings](./settings.md). `mooring config check` refuses a file without them when the
dashboard settings do not set them either.

A certificate for a single hostname is validated over port 80 or 443 (ACME HTTP-01 or TLS-ALPN-01,
Caddy's defaults), so the hostname's DNS record must point at the server and both ports must be
reachable from the issuer. A wildcard certificate is validated over DNS-01.

Certificates and their private keys are stored under `/var/lib/caddy/caddy/certificates/`, one
directory per issuer and hostname. Caddy renews them before they expire.

`sudo mooring config check` lists the certificates `config.yaml` itself asks for:

```text
Certificates are requested for (plus one per app route with its own hostname):
  admin.example.com      the dashboard (admin.hostname)
  *.apps.example.com     edge.base_domain (DNS-01 wildcard)
```

Changes to `edge.*` are read when Mooring starts. Run `sudo systemctl restart mooring` after
changing any key on this page; `sudo systemctl reload mooring` does not apply them.

## Wildcard certificates with DNS-01

A base domain with `dns01` gets one `*.<domain>` certificate. Every hostname exactly one label
below that domain (`shop.apps.example.com` under `apps.example.com`) is served with it and gets no
certificate of its own. These hostnames keep their own certificate:

- the base domain itself (`apps.example.com`);
- a hostname two or more labels below it (`a.b.apps.example.com`);
- a hostname whose route or cert binding sets `ca`.

Set it up:

1. Point a wildcard DNS record at the server: `*.apps.example.com  A  203.0.113.5`.
2. Add `dns01` to the base domain in `config.yaml` (`sudo mooring config edit`):

   ```yaml
   edge:
     mode: managed
     acme_email: ops@example.com
     acme_ca: https://acme-v02.api.letsencrypt.org/directory
     base_domain: apps.example.com
     dns01:
       provider: cloudflare
       api_token: "<dns-provider-token>"
     base_domains:
       - name: staging
         domain: staging.example.com
         dns01:
           provider: cloudflare
           api_token: "<dns-provider-token>"
   ```

   `edge.dns01` belongs to `edge.base_domain`. Each `edge.base_domains` entry has its own `dns01`;
   an entry without one keeps one certificate per hostname.

   On the Settings page, `dns01` of a base domain names a credential of `config.yaml`
   ([Named credentials](#named-credentials)).
3. Install the Caddy build that has the provider's plugin, then restart:

   ```bash
   sudo mooring setup --yes
   sudo systemctl restart mooring
   ```

   Without the `setup` step Mooring installs the build itself after it starts
   ([The Caddy build with the DNS plugin](#the-caddy-build-with-the-dns-plugin)).
4. Check it:

   ```bash
   sudo mooring doctor
   sudo journalctl -u mooring | grep 'wildcard cert'
   ```

   `doctor` prints `✓ dns plugin cloudflare  dns.providers.cloudflare is in /var/lib/mooring/bin/caddy`.
   The journal has `edge: issuing a *.apps.example.com wildcard cert via ACME DNS-01`. The
   **Edge & TLS** page lists the provider as installed under **DNS-01 plugins**.

When a step fails, see [When a certificate is not issued](#when-a-certificate-is-not-issued).

| Key | Meaning |
|---|---|
| `dns01.provider` | Name of the DNS provider (list below). Lowercase letters, digits, `.`, `_`, `-`. |
| `dns01.api_token` | The provider's API token. Required with `provider`. |
| `dns01.credential` | Instead of `provider` and `api_token`: the `name` of an entry of `edge.dns01_credentials`. Not together with them. |

`edge.dns01` requires `edge.base_domain`.

Providers: `acmedns`, `alidns`, `azure`, `cloudflare`, `cloudns`, `desec`, `digitalocean`,
`dinahosting`, `dnsimple`, `dnspod`, `duckdns`, `gandi`, `gcore`, `godaddy`, `googleclouddns`,
`hetzner`, `hurricane`, `ionos`, `leaseweb`, `linode`, `mailinabox`, `metaname`, `namecheap`,
`namedotcom`, `netlify`, `njalla`, `ovh`, `porkbun`, `powerdns`, `route53`, `scaleway`,
`tencentcloud`, `vercel`, `vultr`.

Mooring passes the token to the provider's Caddy module as its `api_token` setting. A provider
whose module reads `api_token` (Cloudflare, for example) works. A provider whose module needs
other credentials (Route 53 takes access keys), or a token in a format the module does not accept,
is refused by Caddy when the config is applied
([When Caddy refuses a wildcard](#when-caddy-refuses-a-wildcard)).

A base domain with `dns01` requires Caddy 2.11 or later.

### Named credentials

`edge.dns01_credentials` holds DNS provider tokens by name. A `dns01` block names one with
`credential`. Several base domains can share one token this way, and the dashboard's Settings page
can set `dns01` on a base domain without holding the token
([DNS-01 credentials](./settings.md#dns-01-credentials)).

```yaml
edge:
  base_domain: apps.example.com
  dns01:
    credential: cloudflare-main
  base_domains:
    - name: staging
      domain: staging.example.com
      dns01:
        credential: cloudflare-main
  dns01_credentials:
    - name: cloudflare-main
      provider: cloudflare
      api_token: "<your-api-token>"
```

| Key | Meaning |
|---|---|
| `edge.dns01_credentials[].name` | A lowercase letter, then up to 30 lowercase letters, digits or `-`. Unique. |
| `edge.dns01_credentials[].provider` | Name of the DNS provider (list above). Required. |
| `edge.dns01_credentials[].api_token` | The provider's API token. Required. |

The tokens of every entry, used or not, are removed from the Caddy log lines Mooring writes to the
journal. A changed token applies at the next restart.

### The Caddy build with the DNS plugin

DNS-01 needs a Caddy with the provider's module (`dns.providers.<provider>`). Mooring installs one
as `<data_dir>/bin/caddy` (default `/var/lib/mooring/bin/caddy`), owned by the `mooring` user, mode
`0755`, in a `0700` directory. The edge runs this file when it exists and is executable, and the
`caddy` on `PATH` otherwise. The running service never changes the system `caddy`.

`sudo mooring setup --yes`:

- installs `caddy` from Caddy's apt repository when none is installed, and upgrades one older than
  2.11 from that repository;
- installs the build with the plugins as `<data_dir>/bin/caddy` when `config.yaml`, with the
  stored dashboard settings, needs one. Pass `--config <path>` when the file is not
  `/etc/mooring/config.yaml`;
- with `edge.mode: external`, installs, upgrades and disables nothing for Caddy or nginx.

The service, each time it starts:

1. Reads the modules of the Caddy the edge runs.
2. When a configured provider's module is missing, downloads a Caddy with every configured
   provider's module, plus any non-standard plugin the system `caddy` has, from
   `https://caddyserver.com/api/download`. If that build fails, it is retried at once with only the
   DNS provider modules.
3. Checks the download: it runs, it is Caddy 2.x at 2.11 or later, it has every needed module, and
   it accepts the edge's start-up config and the config the edge serves (`caddy validate`). A
   download that fails a check is deleted and the current binary stays in use.
4. Renames the download to `<data_dir>/bin/caddy`. The previous build, if any, is kept as
   `<data_dir>/bin/caddy.bak`.
5. Restarts the edge on the new binary. This briefly interrupts every app on the server. The
   wildcard is added to the edge config once the restarted edge reports the module.

Facts about the install:

- It runs in the background. Mooring and the edge start at once on the binary they have.
- Until it succeeds, hostnames under that base domain get one certificate each over HTTP-01 or
  TLS-ALPN-01, and a [catch-all route](#catch-all-routes) on it has no certificate.
- A failed attempt is logged with the last 20 lines of the command's output and retried after
  1 minute, then after twice the previous wait, up to 6 hours. Restart Mooring to retry at once.
- Nothing is downloaded when no base domain sets `dns01` or every module is already present.
- A binary already on disk with every module (installed by `setup`) is checked with
  `caddy validate` and the edge restarts onto it. If it fails the check, the attempt fails and the
  next attempt downloads a new build.
- It needs outbound HTTPS to `caddyserver.com`. `caddy add-package` is not used.
- If the build server serves a Caddy with a major version other than 2, the download is refused.
- The build needs no file capabilities: the edge binds its ports with the `mooring` unit's
  `CAP_NET_BIND_SERVICE`.
- When `data_dir` is on a filesystem mounted `noexec`, the binary cannot run and the install is
  refused. Move `data_dir` or remount the filesystem without `noexec`.
- When Mooring runs as root instead of the `mooring` user, it installs no build and does not run
  `<data_dir>/bin/caddy`. A missing provider is shown as not installable.
- When a module disappears from the binary the edge runs (a package upgrade replaced a system
  `caddy` that had it), Mooring installs the build again.

While Caddy refuses the current edge config ([When Caddy refuses a config](./edge-and-tls.md#when-caddy-refuses-a-config)),
a download must accept that config where the running Caddy refuses it. A download that fails this
is not repeated while Caddy refuses the same config, for up to 6 hours. Each attempt then fails
with `edge: waiting for Caddy to accept the edge config: …`. The next attempt starts at once when
Caddy accepts a config.

The **Edge & TLS** page lists each provider under **DNS-01 plugins**:

| State | Meaning |
|---|---|
| installed | The Caddy the edge runs has the module. |
| installing | An install attempt is running. |
| install failed | Shown with the error, the number of attempts and the next retry time. |
| not installable | Unknown provider, or Mooring runs as root. Not retried. |
| module check failed | The modules of the running binary cannot be read. Retried. |

### The record of installed builds

Mooring records the SHA-256 of every Caddy build it installs in `<data_dir>/bin/caddy.sums`. The
record is protected by an HMAC keyed from `encryption_key`. Mooring does not run a file at
`<data_dir>/bin/caddy` or `<data_dir>/bin/caddy.bak` whose digest is not in the record.

- A file that is not recorded is not run. The edge uses the previous recorded build, or the system
  `caddy`, and a running Caddy is not stopped. Mooring sends the `caddy_build_refused` alert
  (critical), and `sudo mooring doctor` shows `✗ caddy build`.
- `sudo mooring setup --yes` records the build it installs, and replaces a file at
  `<data_dir>/bin/caddy` that is not a recorded build.
- A build installed before v0.35.0 is recorded once, the first time Mooring starts after the
  upgrade. The log has `edge: recorded the Caddy build installed before this release`.
- After `encryption_key` is rotated with `encryption_key_previous` set, Mooring rewrites the record
  under the new key at its next start.
- The record holds the digest of what was downloaded over TLS. Caddy's download server publishes no
  checksum or signature, so the record does not prove where a build came from.
- The system `caddy` package is not checked by Mooring. It is owned by root and updated by the
  package manager.

### Updating the build

`apt upgrade` does not update `<data_dir>/bin/caddy`.

- When the server's vulnerability scan finds a vulnerability with a fixed version in the build,
  Mooring downloads a current build with the same plugins after that scan, at most once every
  20 hours. The download is checked like an install.
- A download with the same Go version and module versions as the installed build is deleted and
  nothing changes. Otherwise the installed build is kept as `caddy.bak`, the new one takes its
  place and the edge restarts on it.
- Mooring sends a `caddy_build_refreshed` alert (level `warning`) after a swap and
  `caddy_build_refresh_failed` when the download or its check fails.
- The 20 hours count from the start of the last attempt, recorded in
  `<data_dir>/bin/caddy.refresh-attempt`. To allow a download sooner, delete that file and restart
  Mooring: the download follows the first server scan after the start.
- No refresh runs while an install is in progress, or while Caddy refuses the edge config that held
  the last download back.
- When a provider is not shown as installed at the time of the swap, the config applied right after
  the restart has no wildcards. They are added once Mooring has read the new build's modules.
- `mooring doctor` warns when the build is more than 180 days old.

Replace the build with a current one now:

```bash
sudo rm /var/lib/mooring/bin/caddy && sudo mooring setup --yes
sudo systemctl restart mooring
```

### Going back to the previous build

If the edge does not start after an install, put the previous build back, or delete the build to
use the system `caddy`, then restart:

```bash
sudo mv /var/lib/mooring/bin/caddy.bak /var/lib/mooring/bin/caddy   # the previous build
# or: sudo rm /var/lib/mooring/bin/caddy                            # the system caddy
sudo systemctl restart mooring
```

With `dns01` still configured, a deleted build is installed again at the next start. The previous
build is a recorded build, so the edge runs it after the `mv`.

### When Caddy refuses a wildcard

When Caddy refuses a config that has wildcards, Mooring loads the same config without them and
adds them back one at a time. A wildcard Caddy refuses twice is left out:

- every route keeps being served, without that base domain's wildcard;
- other base domains keep their wildcards, including ones on the same provider;
- the base domain is listed under **Wildcards refused by Caddy** on the **Edge & TLS** page with
  Caddy's error;
- the journal has `edge: Caddy rejected the DNS-01 wildcard config; serving every route without this wildcard`;
- it is not tried again until Mooring restarts.

Mooring removes the `dns01` tokens from Caddy's errors and from Caddy's log output before they are
logged or shown.

### Log lines

`sudo journalctl -u mooring | grep 'edge'`

| Line | Meaning |
|---|---|
| `edge: Caddy DNS plugin missing — installing a Mooring-owned Caddy build in the background …` | At start: the providers in `providers=` have no module in the current Caddy. |
| `edge: installing a Caddy build with the DNS plugin(s) for the wildcard certs` | An install attempt started. `missing=` lists the providers, `packages=` the plugins. |
| `edge: the Caddy build with the carried plugins failed; retrying with only the DNS providers` | The build with the system `caddy`'s extra plugins failed. A build without them follows. |
| `edge: Caddy DNS plugin install failed …` | The attempt failed and is retried. `err=` has the cause and the command output. |
| `edge: Caddy DNS plugin(s) installed; restarting the edge on the new binary` | The new build is in place. |
| `edge child restarted` | The edge runs again. `caddy=` is the binary. |
| `edge: issuing a *.<domain> wildcard cert via ACME DNS-01` | At each edge start, once the modules are read: the wildcard is in the edge config. |
| `edge: can't list the running Caddy's modules; its DNS-01 wildcards stay off until a retry succeeds` | `caddy list-modules` failed. Retried after 5 seconds, doubling, up to 2 minutes. |
| `edge: the Caddy binary changed after the edge started; its modules are read at the next start` | A new build replaced the binary before its modules were read. |
| `edge: the running Caddy lacks a DNS plugin it had; reinstalling it` | An install attempt follows. |
| `edge: Caddy rejected the DNS-01 wildcard config; serving every route without this wildcard` | Caddy refused the base domain in `wildcard=`. `err=` has Caddy's error. |
| `edge: refreshing the Mooring-owned Caddy build` | A refresh download started. |
| `edge: the downloaded Caddy build is the same as the installed one; kept` | Nothing was swapped. |
| `edge: Caddy build refresh failed; keeping the current build` | `err=` has the cause. |
| `edge: Caddy build refresh waits for Caddy to accept the edge config; keeping the current build` | Nothing was downloaded: Caddy still refuses the edge config. |
| `edge: refreshed the Mooring-owned Caddy build; restarting the edge on it` | The new build is in place. |
| `edge: can't record the Caddy build refresh attempt; …` | `caddy.refresh-attempt` could not be written. The refresh still runs. |
| `edge: can't read the last Caddy build refresh attempt; not limiting this refresh` | `caddy.refresh-attempt` is not a regular file with a timestamp. The refresh runs and replaces it. |
| `edge: the last Caddy build refresh attempt is recorded in the future (the clock changed); not limiting this refresh` | The refresh runs and records the current time. |

In `edge: Caddy DNS plugin install failed …`, an `err=` that contains
`the Caddy on disk … fails its check` is a binary on disk that failed `caddy validate`.

## Catch-all routes

A catch-all route receives every hostname exactly one label below a base domain that no other
route, cert binding or the dashboard claims. It is served with the base domain's wildcard
certificate.

1. Give the base domain `dns01` and `catch_all: true` in `config.yaml`, then restart Mooring:

   ```yaml
   edge:
     mode: managed
     acme_email: ops@example.com
     acme_ca: https://acme-v02.api.letsencrypt.org/directory
     base_domain: apps.example.com
     catch_all: true
     dns01:
       provider: cloudflare
       api_token: "<dns-provider-token>"
     base_domains:
       - name: shop
         domain: shop.example.com
         catch_all: true
         dns01:
           provider: cloudflare
           api_token: "<dns-provider-token>"
   ```

   `edge.catch_all` is for `edge.base_domain`; `edge.base_domains[].catch_all` is for that entry.
   Both default to `false` and require `dns01` on the same base domain. Both can also be set on the
   Settings page (**Allow a catch-all route on the base domain**, and `catch_all: true` in
   **Named base domains**); they apply at the next restart
   ([Dashboard settings](./settings.md)).
2. Declare the route in the app's `mooring.yaml` with `subdomain: "*"`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: storefront
   spec:
     compose:
       source: generated
       services:
         web:
           image: ghcr.io/example/storefront:3.2.0
           ports: [{ internal: 8080 }]
     edge:
       base_domain: shop
       routes:
         - subdomain: "*"
           service: web
           port: 8080
   ```

3. Deploy. The deploy log has a `✓ *.shop.example.com → …` line.
4. Check it: `curl -sI https://anything.shop.example.com` returns the app's response.

Rules:

- It matches `<label>.<domain>`, never the base domain itself and never `a.b.<domain>`.
- One catch-all per base domain, on the whole server. A second app's is refused at deploy:
  `the catch-all for namespace "…" is already owned by app "…"`.
- A claimed hostname is matched first: the dashboard hostname, every route of every app (PR
  previews included) and every cert binding hostname. A route another app adds later takes its
  hostname at once.
- A claimed hostname is never served by the catch-all. A request to a path its own routes do not
  serve (`api.<domain>/other` when `api` routes only `/v1`) gets `404`.
- `subdomain: "*"` is valid on a route only, not on a cert binding.
- A deploy is refused when the base domain has no `dns01`
  (`… needs dns01 on namespace …`) or no `catch_all: true` (`… needs operator consent: set catch_all: true …`).
- A deploy that adds a catch-all is refused while the wildcard is known to be off (the plugin
  install failed, the provider is unknown, or Caddy refused the wildcard):
  `refusing a new catch-all on namespace …: its wildcard certificate is off — …`. A deploy of an
  app that already has the catch-all, or one made while the plugin's first install is still
  running, goes ahead with a warning in the deploy log:
  `⚠ catch-all *.<domain> has no wildcard certificate yet (…)`.

To remove the permission, set `catch_all: false` in `config.yaml` and run
`sudo systemctl reload mooring`, or turn it off on the Settings page. The stored catch-all stops
being served at the next refresh of the edge, within about 15 seconds, and its hostnames answer
`404`, without a deploy. A restart also removes it. Turning the permission on again needs a
restart.

These changes keep the catch-all served until the next restart: removing its entry from
`edge.base_domains`, and changing the `domain` of its base domain (`edge.base_domain`, or the
entry's `domain`).

### The catch-all certificate check

Every 2 minutes Mooring opens a TLS connection to the edge (`127.0.0.1:443`) for
`mooring-probe-<random>.<domain>`, for each base domain with a catch-all. The certificate must
cover that name and not be expired. The issuer is not checked. The check never causes an issuance.

Mooring sends an `edge_catchall_dark` alert (level `critical`) that names the base domain and the
cause when:

- the wildcard is known to be off (plugin not available, or Caddy refused the wildcard); or
- the check fails 3 times in a row, about 4 to 6 minutes after the certificate stops being served.

While the alert is open, every hostname the catch-all receives fails its TLS handshake, the
**Edge & TLS** page shows a banner, and the journal has
`edge: catch-all serves no certificate; every name it catches fails TLS`. The alert resolves when
the certificate is served again.

## Private and internal CAs

`edge.cas` lists additional ACME issuers. A route or a cert binding selects one by name with `ca`;
everything else uses `edge.acme_ca`.

1. Add the CA to `config.yaml` and restart Mooring:

   ```yaml
   edge:
     mode: managed
     acme_email: ops@example.com
     acme_ca: https://acme-v02.api.letsencrypt.org/directory
     cas:
       - name: internal
         directory_url: https://ca.internal.example.com/acme/acme/directory
         email: pki@example.com
         trusted_root: /etc/mooring/internal-root.pem
   ```

2. Select it on the route (or on a cert binding) in `mooring.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: intranet
   spec:
     compose:
       source: generated
       services:
         web:
           image: ghcr.io/example/intranet:1.0.0
           ports: [{ internal: 8080 }]
     edge:
       routes:
         - hostname: intranet.corp.example.com
           service: web
           port: 8080
           ca: internal
   ```

3. Deploy, then check the issuer:
   `echo | openssl s_client -connect intranet.corp.example.com:443 -servername intranet.corp.example.com 2>/dev/null | openssl x509 -noout -issuer`.

| Key in `edge.cas[]` | Default | Meaning |
|---|---|---|
| `name` | required | Name used in `ca:`. A lowercase letter, then up to 30 lowercase letters, digits or `-`. Unique. |
| `directory_url` | required | The CA's ACME directory URL. Must be `https`. |
| `email` | `edge.acme_email` | ACME contact for this CA. |
| `trusted_root` | system roots | Path of a PEM certificate Caddy trusts for the CA's own HTTPS endpoint. The file must exist and be readable when the config is loaded. |

- A deploy that names a CA missing from `edge.cas` fails:
  `edge route "…" references unknown CA "…" — define it in config.yaml edge.cas`, or
  `cert_binding "…" references unknown CA "…" — define it in config.yaml edge.cas`.
- A hostname with `ca` always gets its own certificate from that CA, also under a base domain with
  `dns01`.
- Routes that share a hostname share one certificate: give them the same `ca`. When they differ,
  the route whose `path_prefix` sorts first decides.
- When a CA is removed from `edge.cas` while a deployed route still names it, the edge requests
  that hostname's certificate from `edge.acme_ca` after the restart.

## Certificates for app containers

A cert binding gives a service the certificate and key of a hostname, for a service that
terminates TLS itself (an MQTT broker on port 8883, a DNS-over-TLS resolver on 853). The edge
obtains and renews the certificate and serves no traffic for the hostname.

1. Point the hostname's DNS record at the server.
2. Declare the binding on the service, and publish the service's port with an
   [L4 route](./edge-proxies-and-load-balancing.md#the-l4-load-balancer):

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: mqtt
   spec:
     compose:
       source: generated
       services:
         broker:
           image: eclipse-mosquitto:2
           ports: [{ internal: 8883 }]
           cert_bindings:
             - hostname: mqtt.example.com
               mount: /mosquitto/certs
     edge:
       l4_routes:
         - listen: 8883
           protocol: tcp
           service: broker
           port: 8883
   ```

3. Point the service's own configuration at `/mosquitto/certs/tls.crt` and
   `/mosquitto/certs/tls.key`.
4. Deploy. The deploy log has `edge issued the TLS cert for mqtt.example.com`.
5. Check it:
   `echo | openssl s_client -connect mqtt.example.com:8883 -servername mqtt.example.com 2>/dev/null | openssl x509 -noout -subject -enddate`.

What Mooring writes:

| Item | Value |
|---|---|
| Files | `tls.crt` (the certificate with its chain) and `tls.key` (the private key). No other file is written. |
| Location on the server | `/var/lib/mooring-apps/<slug>/.mooring/certs/<service>/<hostname>/` |
| Modes | Both files `0644`, the directory `0755`. The app's run directory `/var/lib/mooring-apps/<slug>` is `0700`. |
| In the container | The directory is mounted read-only at `mount`. |

`tls.key` is readable by every user inside the container that mounts it.

A cert binding entry takes `hostname` or `subdomain` (with an optional `base_domain`), `mount` (an
absolute path in the container) and an optional `ca`. The key table is in the
[`mooring.yaml` reference](./definition-file.md).

During a deploy:

- Mooring waits up to 150 seconds for the edge to obtain each certificate. The deploy log shows
  `waiting for the edge to issue the TLS cert for <hostname> via ACME (automatic; up to 2m30s)…` and
  a progress line every 15 seconds.
- After 150 seconds the deploy fails:
  `the edge did not issue the TLS cert for <hostname> within 2m30s — check that the hostname's DNS points at this server and that :80/:443 are reachable from the internet (Let's Encrypt HTTP-01), then re-deploy`.

Renewal:

- Every hour Mooring copies each deployed app's certificates from the edge again. When a
  certificate changed, the services that mount it are recreated, one at a time when deploys use
  [paced starts](./gitops.md#paced-starts).
- A deploy that runs at the same time goes first; the renewal is done at the next hourly check.
- A service the operator stopped is not recreated. A service that only runs scheduled tasks is not
  recreated; it reads the new files at its next run.
- Self-healing does not act on the service while it is recreated.

Limits:

- A cert binding hostname exactly one label below a base domain with `dns01`, without `ca`, gets no
  certificate of its own (the wildcard covers the name), and no files are written for it: the
  deploy fails after the 150 seconds. Use a hostname outside that base domain, a hostname two
  labels below it, or a `ca`.
- Cert bindings need `edge.mode: managed`.
- [PR previews](#hostnames-of-pr-previews) drop every cert binding.

## Hostnames of PR previews

A [preview](./gitops.md#pr-previews) of app `<slug>` for pull
request `<n>` is the app `<slug>-pr<n>`. Its routes are rewritten:

| Routes in the pull request's `mooring.yaml` | Preview hostname |
|---|---|
| One | `<slug>-pr<n>.<domain>` |
| Several | `<slug>-pr<n>-<i>.<domain>`, `<i>` counted from 0 in the order declared |

- `<domain>` is the base domain the deployed base app uses: the one named by its
  `spec.edge.base_domain`, or `edge.base_domain`. A `base_domain` or `hostname` in the pull request
  is ignored.
- When the base domain has `dns01`, the preview is served with the wildcard certificate and no
  certificate is requested. Without `dns01`, each preview hostname gets its own certificate.
- A base app whose routes use more than one base domain needs `spec.edge.base_domain`; otherwise
  the preview is refused.
- A preview has no cert bindings, no L4 routes and no published host ports.

## When a certificate is not issued

Mooring sends no alert when a certificate for a route or the dashboard hostname fails to issue or
renew. `edge_catchall_dark` covers the wildcard of a base domain with a catch-all.

| What you see | Where | What to check |
|---|---|---|
| The browser or `curl` reports a TLS error for a hostname with a route | Client | The DNS record points at the server; ports 80 and 443 are reachable from the internet; then Caddy's lines: `sudo journalctl -u mooring \| grep -i -e acme -e obtain`. |
| `the edge did not issue the TLS cert for … within 2m30s` | Deploy log | The same, for a cert binding hostname. Also the limit on hostnames under a `dns01` base domain above. |
| Provider shows install failed | **Edge & TLS**, **DNS-01 plugins** | The error shown. Outbound HTTPS to `caddyserver.com`; `noexec` on `data_dir`; `sudo mooring doctor`. |
| Base domain listed under **Wildcards refused by Caddy** | **Edge & TLS** | The provider's module does not take `api_token`, or the token's format is wrong. Fix `dns01`, restart Mooring. |
| `edge_catchall_dark` alert | Alerts, **Edge & TLS** banner | The cause in the alert. A token the DNS provider rejects shows in Caddy's lines in the journal. |
| `✗ dns plugin <provider>` or `! dns plugin <provider>` | `sudo mooring doctor` | The fix `doctor` prints (`sudo mooring setup --yes`, or allow outbound HTTPS to `caddyserver.com`). |
| `unknown DNS provider "…"` | `sudo mooring doctor` | Set `dns01.provider` to a name from the provider list. |

Caddy retries a failed issuance by itself. Its log lines are in the journal of the `mooring`
service. More symptoms: [Troubleshooting](./troubleshooting.md).
