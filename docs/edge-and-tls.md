# Domains and HTTPS

How to put an app or the dashboard on a hostname with HTTPS. The edge is the web server Mooring
runs for this: a Caddy process that listens on ports 80 and 443, terminates TLS and proxies each
hostname to the app's containers.

See also: [Edge certificates](./edge-certificates.md) ·
[Proxies and load balancing](./edge-proxies-and-load-balancing.md) ·
[`mooring.yaml` reference](./definition-file.md) · [`config.yaml` reference](./host-file.md) ·
[Troubleshooting](./troubleshooting.md)

---

## How the edge works

- Mooring starts Caddy as a child process of the `mooring` service, on the server itself (not in a
  container), as the same user.
- It listens on TCP 80, TCP 443 and UDP 443 (HTTP/3).
- Mooring writes the whole Caddy configuration from `config.yaml` and the routes of each deployed
  `mooring.yaml` (the definition file), and loads it through Caddy's admin API on the unix socket
  `/run/mooring/caddy-admin.sock` (`admin.listen`). There is no Caddyfile and no Caddy
  configuration to edit.
- The **Edge & TLS** page of the dashboard lists the deployed routes. It is read-only: routes
  change by editing `mooring.yaml` and deploying.
- The edge proxies only to the addresses of an app's running containers. It never proxies to ports
  9000, 2019 or 2375, or to a loopback or link-local address.
- The edge answers `404` itself for hidden files, database dumps, backups and key files on every
  app route ([Path guard](#path-guard)).
- The configuration is written again after every deploy, scaling change, restart of a container and
  certificate renewal, and every 15 seconds. A configuration equal to the one Caddy runs is not
  loaded again.

The binary the edge runs is `<data_dir>/bin/caddy` (default `/var/lib/mooring/bin/caddy`) when that
file is a build Mooring installed and recorded. Otherwise it is the previous recorded build,
`<data_dir>/bin/caddy.bak`, and otherwise the `caddy` on `PATH`. `sudo mooring setup --yes`
installs `caddy`
([The Caddy build with the DNS plugin](./edge-certificates.md#the-caddy-build-with-the-dns-plugin)).

When the Caddy process exits, Mooring starts it again after 1 second, doubling the wait up to
30 seconds while it keeps exiting, and logs `edge child exited`. A Caddy that Mooring has just
started serves only the dashboard hostname (when one is set). The app routes are loaded as soon as
its admin API answers; until then app hostnames answer `404`.

### Managed and external mode

`edge.mode` in `config.yaml` selects who serves ports 80 and 443. It is read when Mooring starts.

| | `managed` (default) | `external` |
|---|---|---|
| Caddy | Started by Mooring. | Not started. |
| L4 load balancer | Started with `edge.l4_enabled: true`. | Not started. |
| Routes in `mooring.yaml` | Served by the edge. | Stored and shown on **Edge & TLS**, not served. |
| Certificates | Obtained by the edge. | None. Cert bindings fail the deploy. |
| Required keys | `edge.acme_email`, `edge.acme_ca` | `trust_proxy: true` and `trusted_proxies` |
| `admin.hostname`, `admin.subdomain`, `edge.trusted_proxies` | Allowed. | Refused by `mooring config check`. |
| `mooring setup` | Installs Caddy, disables `caddy.service`. | Installs, upgrades and disables nothing for Caddy or nginx. |

With `edge.mode: managed` on a server without `caddy`, Mooring starts without the edge. The journal
has `managed edge not owned on this host`, and **Edge & TLS** shows
`Edge not owned on this host: …. Routes apply once the edge is up.`

With `edge.mode: external`:

- Your own proxy serves the public ports. Mooring configures nothing for it.
- The dashboard listens on `bind_addr` (default `127.0.0.1:9000`) only.
- Each `trusted_proxies` entry is an address or a CIDR of `/24` or narrower (IPv4), `/120` or
  narrower (IPv6), and must not overlap `ip_allowlist`.
- A request to the dashboard from a trusted proxy must carry exactly one `X-Forwarded-For` value.
  The dashboard checks that address against `ip_allowlist`. A request with no value, several
  values or an appended list gets `404`. Configure the proxy to replace the header.
- **Edge & TLS** shows `Edge not owned on this host: external edge mode — Mooring does not own the edge`.

## Put an app on a domain

1. Create a DNS record for the hostname that points at the server:
   `app.example.com  A  203.0.113.5` (and `AAAA` for IPv6).
2. Add a route to the app's `mooring.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: my-app
   spec:
     compose:
       source: generated
       services:
         web:
           image: ghcr.io/example/web:1.4.2
           ports: [{ internal: 8080 }]
     edge:
       routes:
         - hostname: app.example.com
           service: web
           port: 8080
   ```

   `service` is a service of this app and `port` the port it listens on in the container (default
   80). Every route key is in the [`mooring.yaml` reference](./definition-file.md).
3. Deploy the app ([Deploying from git](./gitops.md)).
4. Read the end of the deploy log. One line per route:

   ```text
   ✓ app.example.com → 172.20.0.3:8080 (container 3f2a9c1b7d4e)
   ```

5. Check it: `curl -sI https://app.example.com` returns the app's response. The first request can
   fail with a TLS error for a few seconds while the certificate is obtained.

When it fails:

| Deploy log or symptom | Cause | Fix |
|---|---|---|
| `hostname "app.example.com" is already in use by app "…" — pick a different one` | Another app has a route with this hostname and `path_prefix`. | Use another hostname or path. |
| `route "admin.example.com" is the dashboard hostname — pick a different one` | The route uses the dashboard hostname. | Use another hostname. |
| `route "app.example.com" is a cert binding of app "…" — pick a different one` | Another app has a [cert binding](./edge-certificates.md#certificates-for-app-containers) for this hostname, and this app did not route it before. | Use another hostname, or remove the cert binding from the other app and deploy it. |
| `edge route "app.example.com/api" is declared twice — keep one` | Two routes of the app have the same hostname and `path_prefix`. | Remove one. |
| `✗ app.example.com: not served: <reason>` | The edge leaves the hostname out. | [Hostnames the edge leaves out](#hostnames-the-edge-leaves-out). |
| `✗ app.example.com: not served: unroutable (no running container for my-app/web)` | The service has no running container. | Read the service's logs; fix the container. |
| `✗ edge config not applied: …` | Caddy is not running, or it refused the configuration. | [When Caddy refuses a config](#when-caddy-refuses-a-config). |
| `edge verification failed: …` | Last line of a deploy with a `✗` route line. | The `✗` lines above it. |
| TLS error that does not go away | The certificate was not issued. | [When a certificate is not issued](./edge-certificates.md#when-a-certificate-is-not-issued). |

A deploy checks its routes for up to `edge.apply_probe_window` (default `20s`): every route of the
app must be served and must proxy only to running containers of the route's service. A deploy that
fails this check leaves the new containers running and sets the app's state to `update_blocked`.

A route cannot use the dashboard hostname, compared without regard to case, nor a hostname
another app has a cert binding for, compared in any case with one trailing dot ignored. The cert
binding check applies only to hostnames new to the app: a hostname the app's stored routes already
have, on any path, is not checked. When the stored routes can't be read, every hostname counts as
new. Both are checked when routes are saved from the dashboard, at a
rollback, for a PR preview, for the [ntfy hosted by Mooring](./alerting.md#ntfy-hosted-by-mooring), and by a git deploy
before it builds; a refused git deploy sets the app's state to `update_blocked`. A refused
dashboard edit stores nothing. A check that cannot
read the cert bindings refuses the route:
`route "<host>": could not check the other apps' cert bindings: …`. A catch-all route
(`*.example.com`) new to the app is refused while another app has a cert binding exactly one label
below its base domain, on a hostname that app does not route itself
([Catch-all routes](./edge-certificates.md#catch-all-routes)).

An app's routes must differ in hostname or `path_prefix`. A route declared twice, also once a
`subdomain` is expanded, is refused: `edge route "<host><path_prefix>" is declared twice — keep one`
([Edge routes](./definition-file.md#edge-routes)).

## Use a base domain and subdomains

With a base domain in `config.yaml`, a route gives a `subdomain` instead of a full `hostname`, and
one wildcard DNS record serves every app.

1. Create a wildcard DNS record: `*.apps.example.com  A  203.0.113.5`.
2. Set the base domain in `config.yaml` (`sudo mooring config edit`):

   ```yaml
   edge:
     mode: managed
     acme_email: ops@example.com
     acme_ca: https://acme-v02.api.letsencrypt.org/directory
     base_domain: apps.example.com
   ```

3. Restart: `sudo systemctl restart mooring`.

   `edge.base_domain` can also be set on the dashboard's Settings page
   ([Dashboard settings](./settings.md)); it applies at the next restart.
4. Use `subdomain` in the app's `mooring.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: my-app
   spec:
     compose:
       source: generated
       services:
         web:
           image: ghcr.io/example/web:1.4.2
           ports: [{ internal: 8080 }]
     edge:
       routes:
         - subdomain: shop
           service: web
           port: 8080
   ```

5. Deploy. The route's hostname is `shop.apps.example.com`. The deploy log has:

   ```text
   subdomains resolve via one wildcard DNS record: *.apps.example.com  A/AAAA → this server's public IP
     ✓ wildcard *.apps.example.com resolves (203.0.113.5)
   ```

6. Check it: `curl -sI https://shop.apps.example.com`.

- A route sets `hostname` or `subdomain`, not both. `subdomain` is one DNS label: lowercase
  letters, digits and `-`.
- The deploy log line `⚠ the wildcard record for *.apps.example.com isn't resolving yet …` means the
  DNS record is missing. The deploy continues; the certificate cannot be issued until the record
  exists.
- A deploy fails with `subdomain "shop" needs edge.base_domain set in config.yaml or the dashboard settings …`
  when no base domain is set.
- Without `dns01`, each subdomain gets its own certificate. With `dns01`, the base domain gets one
  wildcard certificate ([Wildcard certificates with DNS-01](./edge-certificates.md#wildcard-certificates-with-dns-01)).
- A cert binding takes `subdomain` the same way.

### Named base domains

`edge.base_domains` adds base domains with a name, for example one for production and one for
staging on the same server. `edge.base_domain` stays the default.

```yaml
edge:
  mode: managed
  acme_email: ops@example.com
  acme_ca: https://acme-v02.api.letsencrypt.org/directory
  base_domain: apps.example.com
  base_domains:
    - name: staging
      domain: staging.example.com
```

An app selects one by name with `spec.edge.base_domain`:

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: my-app-staging
spec:
  compose:
    source: generated
    services:
      web:
        image: ghcr.io/example/web:1.4.2
        ports: [{ internal: 8080 }]
  edge:
    base_domain: staging
    routes:
      - subdomain: shop
        service: web
        port: 8080
```

The route's hostname is `shop.staging.example.com`.

- `name` is a lowercase letter followed by up to 30 lowercase letters, digits or `-`, and unique.
- `domain` is a hostname without a wildcard. Two base domains cannot be equal, and one cannot be
  below another.
- A single route or cert binding can select another base domain with its own `base_domain` key,
  which is valid only together with `subdomain`.
- A name that is not in `edge.base_domains` fails the deploy:
  `subdomain "shop" uses base_domain namespace "staging", which is not declared in edge.base_domains (config.yaml or the dashboard settings)`.
- Each entry can have its own `dns01` and `catch_all` ([Edge certificates](./edge-certificates.md)).
- `edge.base_domains` can also be set on the Settings page, as YAML, with `dns01` written as
  `{credential: NAME}` ([Dashboard settings](./settings.md#dns-01-credentials)). A change applies at
  the next restart; a catch-all turned off applies at once.

## Several paths on one hostname

Routes can share a hostname with different `path_prefix` values. A request goes to the route with
the longest matching prefix, in any order of declaration.

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: my-api
spec:
  compose:
    source: generated
    services:
      api:
        image: ghcr.io/example/api:2.0.1
        ports: [{ internal: 3000 }]
      realtime:
        image: ghcr.io/example/realtime:2.0.1
        ports: [{ internal: 3001 }]
  edge:
    routes:
      - hostname: api.example.com
        path_prefix: /
        service: api
        port: 3000
      - hostname: api.example.com
        path_prefix: /socket.io/
        service: realtime
        port: 3001
```

`/socket.io/?EIO=4` goes to `realtime`; every other path goes to `api`.

- A prefix matches the path itself and everything below it: `/v1` matches `/v1` and `/v1/users`,
  not `/v1beta`.
- `/` or no `path_prefix` matches every path.
- The path is passed to the app unchanged.
- Routes on one hostname can belong to different apps, each on its own prefix. A prefix another app
  uses is refused, also in another spelling: `""` and `/` are the same prefix, and so are `/api`
  and `/api/`.
- An HTTPS request to a path no route of the hostname serves gets `404`.

## Put the dashboard on its own hostname

Without `admin.hostname` the edge serves no dashboard: the dashboard is reachable only on
`127.0.0.1:9000`, through an SSH tunnel ([Installation](./installation.md)).

1. Create a DNS record for the hostname that points at the server. Behind a CDN, use a DNS-only
   (not proxied) record.
2. In `config.yaml` (`sudo mooring config edit`), add your own public address to `ip_allowlist` and
   set the hostname:

   ```yaml
   ip_allowlist:
     - "127.0.0.1/32"
     - "::1/128"
     - "203.0.113.10/32"
   admin:
     hostname: admin.example.com
   ```

3. Check the file: `sudo mooring config check`. It prints:

   ```text
   Certificates are requested for (plus one per app route with its own hostname):
     admin.example.com  the dashboard (admin.hostname)
   ```

4. Restart: `sudo systemctl restart mooring`.
5. Open `https://admin.example.com`. The sign-in page loads.

When the page answers `404`, the address the request comes from is not in `ip_allowlist`. Add your
public address and reload (`sudo systemctl reload mooring`).

The dashboard is never served over `http://`: a request from an address in `ip_allowlist` gets a
`308` redirect to `https://`.

Webhooks: on the dashboard hostname the edge forwards, from any address, only `POST` requests
whose target is exactly `/webhook/<token>` or `/webhook/pr/<token>`. The token is 16 to 128
letters, digits, `-` or `_`. A query string, a trailing slash, a further segment, a
percent-encoded character or upper case in the path does not match. Every other request needs an
address in `ip_allowlist`.

The dashboard then checks the signature, the replay window and the rate limit of
the webhook ([Git and webhooks](./security.md#git-and-webhooks)). Without a dashboard hostname a
webhook sender has no URL it can reach.

API deploys: the edge also forwards `POST /api/v1/apps/<app>/deploy` over HTTPS, with no query
string, from the address ranges of active [API tokens](./api.md#deploying-from-ci) with a
`deploy:write` scope. The ranges are compared with the address of the TCP connection. The
dashboard then checks the token. Without such a token the route does not exist.

- With `edge.base_domain` set, `admin.subdomain: admin` is the short form for
  `admin.<base_domain>`. Set `hostname` or `subdomain`, not both.
- With `admin.subdomain`, a change of `edge.base_domain` on the Settings page moves the dashboard
  at the next restart. The page asks for the new hostname to be typed in and checks that it
  resolves to this server ([Moving the dashboard's base domain](./settings.md#moving-the-dashboards-base-domain)).
- The dashboard hostname cannot be a base domain itself (`apps.example.com`); use a hostname below
  it.
- `ip_allowlist` cannot contain an entry that admits every address (`0.0.0.0/0`, `::/0`) while a
  dashboard hostname is set. `mooring config check` refuses the file.
- The edge proxies the dashboard hostname to a second dashboard listener, `admin.edge_listen`
  (default `127.0.0.1:9001`). It must be a loopback address and differ from `bind_addr`. The
  listener answers only connections from a loopback address. Any other gets `404` and an
  `allowlist_deny` entry in the audit log whose detail ends with
  `; request on the edge listener not from loopback`.
- At start the journal has
  `admin dashboard is EXPOSED through the managed edge — internet-reachable, gated by ip_allowlist + password + TOTP`.

### The allowlist at the edge

`ip_allowlist` is checked twice for the dashboard hostname: by the edge, and again by the
dashboard. Both use the address of the TCP connection to the edge, never an address from a request
header. A request from an address outside the list gets `404` from the edge, except a `POST`
to exactly `/webhook/<token>` or `/webhook/pr/<token>`, with no query string, and an API deploy
from a deploy token's address range.

`sudo systemctl reload mooring` applies a changed `ip_allowlist` to the dashboard and to the edge
without a restart:

- While the edge serves the dashboard hostname it refuses a list with an entry that admits every
  address, and keeps the previous list.
- When Caddy refuses the configuration with the new list and accepts it with the previous list,
  the edge keeps the previous list.
- A list the edge does not accept does not fail a deploy or a scaling change that runs at the same
  time: their routes are applied with the previous list.
- A Caddy that Mooring starts again uses the list in force.

The log lines of a reload and what each means:
[`ip_allowlist` at the edge](./config-editing.md#ip_allowlist-at-the-edge).

Other keys under `admin` and `edge` need a restart.

## HTTP and HTTPS

The edge listens on port 80 (HTTP) and port 443 (HTTPS). An `http://` request for an app route or
for the dashboard hostname gets a `308` redirect to `https://` with the same hostname, path and
query string. `redirect_http: false` on a route serves that route's hostname and path over
`http://` too. The default is `true`; a change takes effect at the next deploy.

| Request | Response |
|---|---|
| HTTPS, hostname and path of a route | Proxied to the app. |
| HTTP, hostname and path of a route | `308` redirect to `https://`. |
| HTTP, hostname and path of a route with `redirect_http: false` | Proxied to the app over plain HTTP. |
| HTTP, exactly `/.well-known/acme-challenge/<token>` on a route | Not redirected. The token is letters, digits, `-` and `_`, with no further path and no query string. A token the edge is validating is answered by the edge; another token goes to the app. Anything else under that directory gets `308`, except a `.` or `..` segment followed by `;` or `\`, a segment that starts with `;`, or a `.` or `..` segment after a `\` (`/.well-known/acme-challenge/..;/..;/x`, `..\..\x`, `..%5c..%5cx`), which gets the [path guard](#dot-segments-with-a-semicolon-or-backslash)'s `404` over `http://` and `https://`. |
| HTTP, hostname of a route, path no route serves | `308` redirect to `https://`. |
| HTTPS, hostname of a route, path no route serves | `404`. |
| HTTPS, the dashboard hostname, from an address in `ip_allowlist` | Proxied to the dashboard. |
| HTTPS, the dashboard hostname, `POST` to exactly `/webhook/<token>` or `/webhook/pr/<token>` with no query string, from any address | Proxied to the dashboard. |
| HTTPS, the dashboard hostname, `POST` to exactly `/api/v1/apps/<app>/deploy` with no query string, from an address range of an active token with `deploy:write` | Proxied to the dashboard. |
| HTTPS, the dashboard hostname, anything else | `404`. |
| HTTP, the dashboard hostname | `308` redirect to `https://`. |
| HTTP or HTTPS, any hostname, the dashboard hostname included, from any address: a request target that doesn't start with `/` (`GET x:dump.sql`), or a path with a `.` or `..` segment followed by `;` or `\`, a segment that starts with `;`, or a `.` or `..` segment after a `\` | `404` from the edge ([Targets without a leading slash](#targets-without-a-leading-slash), [Dot segments with a semicolon or backslash](#dot-segments-with-a-semicolon-or-backslash)). Not redirected, not proxied. A blocked address gets this `404` too. |
| HTTP or HTTPS, from a [blocked address](#requests-from-blocked-addresses), any other request | `403`. |
| HTTP or HTTPS, hostname of a route, a [guarded path](#path-guard) the route serves | `404` from the edge. Not redirected, not proxied. |
| HTTP, a hostname without a route | `404`. |
| HTTPS, a hostname the edge holds no certificate for | The TLS handshake fails. |

- Apps deployed before the redirect existed are redirected after the upgrade without a deploy.
- The app receives `X-Forwarded-Proto` with the scheme of the connection to the edge: `https`, or
  `http` for a request the edge did not redirect.
- With `edge.trusted_proxies`, a request from a listed proxy that carries
  `X-Forwarded-Proto: https` is not redirected
  ([Behind a CDN or proxy](./edge-proxies-and-load-balancing.md#behind-a-cdn-or-another-proxy)). The
  dashboard hostname is always redirected.
- The edge answers certificate validation requests (ACME HTTP-01) on port 80 before any route.
- The **Edge & TLS** page has a **Plain HTTP** column for each route: `Redirected`, or `Allowed`
  (`redirect_http: false`).
- A guarded path gets `404` over `http://` too, before the redirect: `http://app.example.com/.env`
  gets `404`, not `308` ([Path guard](#path-guard)).

### Response headers

Two route keys add response headers. Both default to `false`.

| Key | Headers added to every response of the route |
|---|---|
| `security_headers: true` | `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` |
| `hsts: true` | The two headers above and `Strict-Transport-Security: max-age=31536000; includeSubDomains` |

`Strict-Transport-Security` is sent on HTTPS responses only. The other two headers are also sent
on the plain-HTTP responses of a route with `redirect_http: false`. When the app sets one of these
headers itself, the response carries both values.

## Path guard

The edge answers `404` itself, before the app, for requests whose path names a hidden file or
folder, a database dump or backup, an editor leftover, a private key file, or a Mooring or Compose
definition file, for requests whose path has a `.` or `..` segment followed by `;` or `\`, a segment that starts with `;`, or a `.` or `..` segment after a `\`
([Dot segments with a semicolon or backslash](#dot-segments-with-a-semicolon-or-backslash)), and
for request targets that don't start with `/`
([Targets without a leading slash](#targets-without-a-leading-slash)). The guard is on for every
app route: catch-all routes, routes without a running container, PR previews
and the [ntfy hosted by Mooring](./alerting.md#ntfy-hosted-by-mooring) included. The dot-segment
and target rules also apply on every other hostname, from every address: the dashboard hostname
(`ip_allowlist` addresses included), a hostname without a route and the server's bare address.

A path is guarded when one of its segments is:

| Segment | Examples |
|---|---|
| A name that starts with `.` (a hidden file or folder), except `/.well-known` and every path under it | `/.env`, `/.env.local`, `/.git/config`, `/.htpasswd`, `/.DS_Store`, `/src/.github/workflows/ci.yml` |
| A name that ends in `.sql`, `.sql.gz`, `.sql.bz2`, `.sql.xz`, `.sql.zst`, `.sql.zip`, `.sql.7z`, `.dump`, `.bak`, `.backup`, `.old`, `.orig`, `.swp`, `.swo`, `.sqlite`, `.sqlite3` or `.db` | `/dump.sql`, `/backup/db.sql.gz`, `/wp-config.php.bak`, `/data.db` |
| A name that ends in one `~` after another character | `/index.php~` |
| `mooring*.yaml`, `compose*.yaml` or `docker-compose*.yaml`, each also with `.yml`. `*` is any characters except `/`. | `/mooring.yaml`, `/mooring-staging.yaml`, `/mooring_prod.yml`, `/compose-prod.yaml`, `/composer.yaml`, `/docker-compose.override.yml`, `/docker-compose_test.yaml` |
| `id_rsa`, `id_dsa`, `id_ecdsa` or `id_ed25519` | `/.ssh/id_rsa`, `/keys/id_ed25519` |

Not guarded, for example: `/.well-known/security.txt`, `/db.sql.txt`, `/x.old.txt`, `/~user/`,
`/id_rsa.pub`, `/server.pem`, `/server.key`, `/config.yaml`, `/my-mooring.yaml`, `/x-compose.yml`,
`/compose.yaml.txt`, `/mooring/config.yaml`, `/search?q=.env`.

How a path is compared:

- Letter case is ignored: `/.ENV` and `/DUMP.SQL` are guarded.
- The path is compared as the edge reads it: decoded once, `.` and `..` segments resolved,
  repeated slashes merged. `/%2eenv`, `/static/../.env`, `/x/..%2f.env` and `//.env` are guarded;
  `/x/../index.html` is not.
- A `\` counts as a `/`. A name also counts when a `;` or a NUL byte (`%00`) follows it:
  `/dump.sql;x` and `/db.sql%00.png` are guarded.
- The query string is not compared.
- `/.well-known` and every path under it are not guarded by the names above, on every route
  (`/.well-known/acme-challenge/<token>`, `/.well-known/security.txt`). A path that resolves outside
  it is guarded (`/.well-known/../.env`), and so is a `.well-known` folder further down
  (`/x/.well-known/y`). The [dot-segment rule](#dot-segments-with-a-semicolon-or-backslash)
  applies under `/.well-known/` too.
- A route guards the paths it serves: with `path_prefix: /api`, `/api/.env`.

The order at the edge for a request to an app route:

1. The [dot-segment](#dot-segments-with-a-semicolon-or-backslash) and
   [target](#targets-without-a-leading-slash) rules answer `404`, also to a blocked address.
2. A [blocked address](#requests-from-blocked-addresses) gets `403`.
3. The path guard of the route that serves the path answers `404`.
4. The route's `http://` to `https://` redirect ([HTTP and HTTPS](#http-and-https)).
5. The proxy to the app, or `503` without a running container.

The guard's answer is `404` with an empty body, the same answer as for a hostname without a
route. It has none of the route's `security_headers` or `hsts` headers. The app does not see the
request.

### Dot segments with a semicolon or backslash

On every hostname the edge also answers `404` for a request whose path has:

- a `.` or `..` segment followed by `;` or `\`: `/.well-known/..;/.env`, `/.well-known/.;/../.env`,
  `/downloads/%2e%2e;/x`, `/x/..\y`;
- a segment that starts with `;`: `/.well-known/;/../.env`, `/.well-known/;x=1/../.env`;
- a `.` or `..` segment after a `\` that ends the path or a `/`: `/.well-known/x%5c../../.env`.

Servers such as Tomcat and Jetty drop `;` parameters, and some backends split a path at `\`, so to
them such a path names a file outside its folder.

- The path is compared as the client sent it, in any letter case, without the query string. `%2e`
  counts as `.`, `%3b` as `;` and `%5c` as `\`; the separator before the segment is `/`, `\`,
  `%2f` or `%5c`.
- A `\` counts as a separator, so `\.\` gets `404` anywhere in a path: `/regex/%5C.%5Cd`.
- The rule has no exemptions. It applies under `/.well-known/` (the ACME challenge folder
  included), to the paths in `path_guard_allow`, on a route with `path_guard: false`, on
  catch-all routes and routes without a running container, and on every other hostname, one
  without a route and the server's bare address included, over `http://` and `https://`.
- On the dashboard hostname it applies to every address, those in `ip_allowlist` included, before
  the dashboard's `http://` redirect and proxy, the webhook paths and the API deploy path.
- It comes before the [block list](#requests-from-blocked-addresses): a blocked address gets this
  `404`, not `403`.
- The rule is in every configuration the edge loads: on an edge without app routes, and while
  Caddy runs its start-up configuration after a start of the Caddy process. Its answers are not
  marked in the start-up configuration.
- Not refused by this rule: `/a..;`, `/x.;y`, `/a;b`, `/a/x;/b`, `/a%5c..b`, a `;` or `\` in the
  query string, and the double-encoded `/%252e%252e;/x`.
- The answer and its access-log marker are those of the rest of the guard
  ([Guard answers in the logs](#guard-answers-in-the-logs)): such requests count for the
  `edge.guarded_path` rule. With the marker on, the `404` a blocked address gets is marked too,
  and `edge.guarded_path` can place its block again or extend it
  ([Automatic blocks](./security-responses.md#automatic-blocks)).

### Targets without a leading slash

The edge answers `404` for a request whose target doesn't start with `/`, on every hostname,
before any app: `GET x:dump.sql`, `GET http:.env`, `GET x:.evil.example/`.

- Over HTTP/2, Caddy 2.11.9 resets the stream of such a request. Caddy 2.6.2 and 2.7.6 accept it,
  and the edge answers `404`.
- The target `*` alone (`OPTIONS *`) is not refused.
- The rule is part of the [dot-segment rule](#dot-segments-with-a-semicolon-or-backslash). It
  applies in the same places, with no exemptions, and gives the same answer and access-log
  marker: every route, `path_guard: false` included, under `/.well-known/`, to the paths in
  `path_guard_allow`, on the dashboard hostname for every address, to a blocked address, on an
  edge without app routes and in the start-up configuration.
- Over `http://` such a request gets `404`, not the `308` redirect, on the dashboard hostname too.

### Turn the guard off or let paths through

Two keys of a route in `mooring.yaml`
([Edge routes](./definition-file.md#edge-routes)):

```yaml
    routes:
      - hostname: shop.example.com
        service: web
        port: 8080
        path_guard_allow:
          - /.nojekyll
          - /downloads/*
      - hostname: shop.example.com
        path_prefix: /api
        service: api
        port: 3000
        path_guard_allow: [/api/export.sql]
      - hostname: files.example.com
        service: web
        port: 8080
        path_guard: false
```

- `path_guard: false` turns off the guarded names for the route. The default is `true`. The
  [dot-segment rule](#dot-segments-with-a-semicolon-or-backslash) still applies on the route.
- `path_guard_allow` lists the paths the guard lets through on the route: an exact path
  (`/.nojekyll`) or a folder and every path under it (`/downloads/*`). Entries are compared like
  the guard: letter case ignored, on the resolved path. `/downloads/../x.sql` is still guarded, and
  so is `/downloads/..;/x` (the dot-segment rule).
- An entry that covers every path of the route is refused: a bare `/*`, or the route's
  `path_prefix` followed by `/*` (`/api/*` on the `/api` route). Use `path_guard: false`.
- An entry works only on the route that serves the path. In the example, `/api/export.sql` is
  served by the `/api` route, so it is listed there; on the first route it does nothing. An entry
  outside the route's `path_prefix` is refused.
- The two keys can't be used together on one route. The rules for entries and the error texts are
  in [Path guard entries](./definition-file.md#path-guard-entries).
- A change takes effect at the next deploy. A PR preview takes both keys from the pull request's
  `mooring.yaml`.
- The **Edge & TLS** page has a **Path guard** column: `On`, `Off`, `On, 1 path allowed` or
  `On, <n> paths allowed`, with the allowed paths listed below it. `Off` is `path_guard: false`:
  the dot-segment rule still applies there.
- A stored route whose entries break one of the rules (a route saved before the rule existed, for
  example) is guarded with no `path_guard_allow`. The journal has, once, at level `WARN`, with
  `app`, `hostname`, `path_prefix` and `err`:
  `edge: a stored path guard setting is not valid; the route is guarded with no path_guard_allow until it is saved again (a deploy of its app)`.
  Fix the entries in `mooring.yaml` and deploy the app.

### Guard answers in the logs

Each answer of the guard has the field `mooring_guard: "1"` in the edge's access log. The
[security logs](./security-logs.md#kinds) store such a request with `f.guard: true`, and the rule
[`edge.guarded_path`](./security-detections.md#built-in-rules) fires on 3 different guarded paths
from one address in 10 minutes. Its default [response](./security-responses.md#default-responses)
blocks the address for 24 hours.

- The field needs Caddy 2.8.0 or later. Mooring reads the running Caddy's version at start and at
  every start of the Caddy process, and marks the answers by the binary that runs, without a
  restart of Mooring. With an older Caddy, or a version it can't read, the guard still answers
  `404` and its answers are not marked. The journal has, at level `WARN`, with `why`:
  `edge: path-guard answers are not marked in the access log, so the edge.guarded_path rule can't see them; the guard still answers 404`.
  When the version can't be read and `security_logs.response.mode` is not `off`, the line also
  has `http3="off until the next Caddy launch reads its version"`
  ([Early data and the Caddy version](./security-responses.md#early-data-and-the-caddy-version)).
  When they are marked again: `edge: path-guard answers are marked in the access log again`.
  Each line is logged once per change.
- When Caddy starts on a file whose version Mooring hasn't read yet, the routes are applied at
  once without the field, then again with it once the version is read.
- Marked answers are not counted in the edge's request metrics (latency, request rate, request
  history, the `source: edge` scaling signals) and are not written to the
  [route error log](./errors.md). They count as `404` answers in the security logs, also for
  `edge.scan`.
- The answers of the dot-segment rule and of a target without a leading `/` are marked on every
  hostname, the dashboard hostname included, and for a blocked address.
- While answers are marked and the access log is on, a request for a guarded name that no route
  serves is marked too. It gets the edge's default `404`. This covers a hostname without a route
  and the server's bare address over `http://` (port 80), and a path outside a hostname's routes
  over `https://`. Over `https://`, a hostname the edge holds no certificate for fails the TLS
  handshake first. Over `http://`, a guarded name outside a served hostname's routes gets the
  `308` redirect first; a path the dot-segment rule refuses and a target without a leading `/`
  get `404`.
- The access log is on unless `server.route_error_log_enabled` is `false`, security logs are not
  collecting and no scaling policy uses `source: edge`.

### Limits of the guard

- [L4 routes](./edge-proxies-and-load-balancing.md#the-l4-load-balancer) (TCP and UDP) do not go
  through Caddy and are not guarded.
- A path encoded twice passes: the edge decodes `/%252eenv` once, to `/%2eenv`, which names no
  hidden file, and the app receives `/%252eenv`. An app that decodes the path a second time reads
  `/.env`.
- Files under other names are not guarded, for example `/backup.tar.gz`, `/server.key` or
  `/config.yaml`.
- A `path_guard_allow` entry works only on the route that serves the path.
- The guard's `404` has none of the route's `security_headers` or `hsts` headers.
- With `edge.mode: external` Mooring runs no edge, and there is no guard.

Check it:

```bash
curl -sI https://app.example.com/.env
# HTTP/2 404

sudo journalctl -u mooring | grep 'path-guard answers'
```

## Routes without a running container

On every refresh Mooring lists the running containers of each route's app and service and gives
the edge their addresses on the app's `<slug>_default` network.

| Situation | What a visitor gets |
|---|---|
| At least one copy is healthy, or running without a health check | Proxied to those copies. Copies that are starting, unhealthy or not yet seen get no traffic. |
| Copies are running and none is ready yet | Proxied to every running copy. |
| No running container | `503 Service Unavailable` with `Retry-After: 5` and the body `503 Service Unavailable`. Over `http://` the request is redirected to `https://` first. The hostname keeps its certificate. |
| The container list cannot be read (the Docker socket proxy is down) | Proxied to the last known addresses for up to 5 minutes, then `503`. |
| A container does not accept the connection | `502` from the edge. |

- One-off containers (`docker compose run`) get no traffic.
- A copy being stopped from the dashboard is taken out of the edge before it is removed.
- With `upstream_scheme: https`, the edge connects to the container's address and verifies its
  certificate against the service name.
- Each change of a route's state is logged and shown on the [Activity](./activity.md) page:
  `edge: route is not being served normally` with the reason, and `edge: route is served`.
- A route that answers `503` for more than 60 seconds raises an `edge_unroutable` alert (level
  `warning`), with the reason. It is not raised while the app is deploying or when the operator
  stopped the service. It resolves when the route is served again.
- After a restart of Mooring, no `edge_unroutable` or `edge_route_not_served` alert is raised or
  resolved until the edge alerts open before the restart can be read. Until then the log has
  `edge alerts: the alerts open before the restart can't be read; no edge alert is raised or resolved until they can`
  at level `WARN`.

Load balancing over several copies:
[Load balancing over copies](./edge-proxies-and-load-balancing.md#load-balancing-over-copies).

## Hostnames the edge leaves out

The edge gives no route, no certificate and no TLS policy to a hostname of a route or
[cert binding](./edge-certificates.md#certificates-for-app-containers) when:

| Reason | Text |
|---|---|
| It is the dashboard hostname | `is the dashboard hostname` |
| Its `ca` names a CA that is not in `config.yaml` `edge.cas` | `uses CA "<name>", which is not in config.yaml edge.cas` |

Other hostnames are served as before. A catch-all route's `ca` is not used.

Where it shows:

| Where | What |
|---|---|
| Alert `edge_route_not_served` | Level `critical`, raised at once, one per hostname: `<host> is not served: it <reason>.` or `the cert binding for <host> gets no certificate: it <reason>.`, then the fix. It resolves with `<host> is served again` or `<host> is no longer left out of the edge (served again, or removed)`. Checked after each edge refresh Caddy accepts. |
| **Edge & TLS** page | A **Not served** panel: hostname (`(cert binding)` after a cert binding's), app, reason and fix. The route's state is `refused`. |
| Deploy log | `✗ <host>: not served: <reason>`. The deploy fails its edge check. |
| `sudo mooring doctor` | One `✗ edge host` line per hostname, with the fix ([The edge host and api deploy lines](./cli.md#the-edge-host-and-api-deploy-lines)). |

The fixes:

| Reason | Fix |
|---|---|
| The dashboard hostname | Give the route or cert binding another hostname and deploy the app. Or move the dashboard hostname back. |
| A CA not in `edge.cas` | Add the CA back to `edge.cas` and restart Mooring. Or change the route's or cert binding's `ca` and deploy the app. |

An open `edge_unroutable` alert for such a hostname resolves with
`<host><path> no longer answers 503: the edge leaves it out (<reason>)`.

## Requests from blocked addresses

A request from an address on the [block list](./security-responses.md#what-a-blocked-client-gets)
gets `403` before any app route and the guarded names of the [path guard](#path-guard), over HTTP
and HTTPS, and before the dashboard hostname's `/webhook/<token>` and `/webhook/pr/<token>` paths.
An address in `ip_allowlist` still reaches the dashboard. A path the
[dot-segment rule](#dot-segments-with-a-semicolon-or-backslash) refuses and a
[target without a leading `/`](#targets-without-a-leading-slash) get the guard's `404` instead,
before the block list.

## When Caddy refuses a config

Mooring loads each configuration as one document. Caddy either accepts all of it or keeps running
the configuration it accepted before.

| Case | What happens |
|---|---|
| A stored route is invalid | Nothing is loaded. The deploy log has `✗ edge config not applied: edge: render: …`. |
| Caddy refuses a wildcard of a base domain | The configuration is loaded without that wildcard ([When Caddy refuses a wildcard](./edge-certificates.md#when-caddy-refuses-a-wildcard)). |
| Caddy refuses a new `ip_allowlist` | The configuration is loaded with the previous list ([The allowlist at the edge](#the-allowlist-at-the-edge)). |
| Caddy refuses the configuration for another reason | The previous configuration keeps serving. No route or container address changes until the cause is fixed. |
| Caddy's admin API does not answer | The same; the refresh tries again 3 seconds later. |

- There is no automatic return to an earlier configuration and no rollback of the deploy.
- The journal has `edge reconcile failing; the live config is not being updated` once, with Caddy's
  error in `err`, and `edge reconcile recovered` when a configuration is accepted again. The first
  line is also on the [Activity](./activity.md) page.
- If Caddy is restarted while it refuses the configuration, it serves the dashboard hostname only
  and every app hostname answers `404` until the cause is fixed.
- A Caddy older than 2.11 refuses `edge.trusted_proxies`
  ([Caddy version](./edge-proxies-and-load-balancing.md#caddy-version)).

## Package upgrades of Caddy and nginx

The edge's Caddy and the [L4 load balancer](./edge-proxies-and-load-balancing.md#the-l4-load-balancer)'s
nginx are children of the `mooring` service. A package upgrade (`apt upgrade`,
unattended-upgrades) restarts `caddy.service` and `nginx.service`, not these children. Mooring
checks its children every minute.

1. A child counts as outdated when its binary, or a file it loaded from `/usr`, `/lib`, `/lib32`,
   `/lib64`, `/bin`, `/sbin`, `/opt` or `/var/lib`, was replaced on disk.
2. Mooring waits until the set of replaced files has not changed for 2 minutes.
3. It checks the updated files. For nginx: `nginx -t` on the current L4 configuration. For Caddy:
   the binary is Caddy 2.x (2.11 or later when a setting needs it, unless it is no older than the
   running one) and accepts the edge's start-up configuration and the configuration the edge serves
   (`caddy validate`).
4. When the check passes, Mooring restarts the child and sends an `edge_child_restarted` alert
   (level `warning`). The restart briefly interrupts every app (Caddy) or the L4 listeners (nginx).
5. When the check fails, the old process keeps running and Mooring sends an `edge_child_stale`
   alert (level `warning`) with the error. The check runs again every minute.

- A binary deleted with nothing in its place does not count until a new file is at its path:
  after `sudo rm /var/lib/mooring/bin/caddy && sudo mooring setup --yes` the edge keeps running
  until setup has installed the new build, then restarts on it. A deleted library counts at once.
- Each child is restarted this way at most once per 30 minutes. A child that is outdated again
  within 30 minutes gets an `edge_child_stale` alert and is restarted when the 30 minutes have
  passed.
- A process gets at most one `edge_child_stale` alert for each reason (failed check, 30-minute
  limit).
- While Caddy refuses the current edge configuration, Caddy is restarted only when the new binary
  accepts that configuration and the running one refuses it in `caddy validate`. Otherwise the
  alert's error starts with `Caddy refuses the current edge config`: fix what Caddy reports. If
  Caddy has refused every configuration since Mooring started, the refusal does not hold the
  restart back.
- When the updated files fail the check (an interrupted upgrade), fix what the check reports
  (`sudo dpkg --configure -a`) and run `sudo mooring doctor`.
- `sudo systemctl restart mooring` restarts both children at once.

`sudo journalctl -u mooring | grep hostproc`

| Line | Meaning |
|---|---|
| `hostproc: <child> runs files a package upgrade replaced; restarting it once they have settled` | Replaced files were found. `files=` lists them. |
| `hostproc: <child> runs files a package upgrade replaced; restarting it on the updated files` | The check passed and the child is restarted. |
| `hostproc: <child> runs files a package upgrade replaced; not restarting it` | `reason=` is the failed check or the 30-minute limit. Logged once per process and reason. |
| `hostproc: can't read which files the <child> process runs; …` | Mooring cannot read the child's `/proc` entries. That child is not restarted after upgrades. |

## Check that it works

```bash
sudo mooring doctor
```

| Line | Meaning |
|---|---|
| `✓ caddy  found at /usr/bin/caddy — v2.11.0, managed HTTPS edge (:80/:443 + ACME)` | The binary the edge runs and its version. |
| `✓ caddy conflict  no conflicting distro caddy.service` | No packaged `caddy.service` holds ports 80 and 443. |
| `✓ net-bind cap  CAP_NET_BIND_SERVICE is active in the unit` | The edge can bind ports 80 and 443. |
| `✓ run dir  /run/mooring present for the admin socket` | Caddy can create its admin socket. |
| `✓ egress  no cgroup egress lockdown …` | The unit does not block the edge's outbound connections. |
| `✓ loopback guard  loaded: …` | The [loopback guard](./security.md#loopback-guard) rule is loaded. |
| `✗ edge host  <host> (app <app>) is not served: <reason>` | The edge leaves the hostname out ([Hostnames the edge leaves out](#hostnames-the-edge-leaves-out)). |
| `✓ api deploy  POST /api/v1/apps/<app>/deploy through <host> is open at the edge to …` | The address ranges that reach API deploys through the dashboard hostname. |

A line that starts with `✗` or `!` is followed by `→` and the command that fixes it.

```bash
# An app route: the app's response.
curl -sI https://app.example.com

# The same route over http://: the redirect.
curl -sI http://app.example.com/
# HTTP/1.1 308 Permanent Redirect
# Location: https://app.example.com/

# A hostname without a route, sent to this server: 404.
curl -sI -H 'Host: unknown.example.com' http://203.0.113.5/

# A guarded path: 404 from the edge (Path guard).
curl -sI https://app.example.com/.git/config

# The certificate the edge serves for a hostname.
echo | openssl s_client -connect app.example.com:443 -servername app.example.com 2>/dev/null \
  | openssl x509 -noout -subject -issuer -enddate

# Is Caddy running, and on which binary.
sudo journalctl -u mooring | grep -e 'managed edge started' -e 'edge child'
```

The **Edge & TLS** page lists every route with its hostname, path, service and port.

## Logs

Caddy's own log lines are in the journal of the `mooring` service
(`sudo journalctl -u mooring`), as JSON. Requests are not logged there; errors per route are on the
[Errors](./errors.md) page.

Mooring leaves three warnings that Caddy prints at every start out of the journal:
`admin endpoint on open interface; host checking disabled` for the admin socket, and
`HTTP/2 skipped because it requires TLS` and `HTTP/3 skipped because it requires TLS` for the
`:80` listener. Every other line Caddy prints is passed on, including the admin warning for an
admin endpoint that is not a unix socket, with these changes:

- The API token of each `dns01` credential is written as `[redacted]`.
- A webhook path is written as `/webhook/…`, or `/webhook/pr/…` when its next segment is `pr`.
  A webhook path is a path whose first segment is `webhook`, in any letter case and with extra
  slashes ignored: a request's `uri`, or the path of a URL in any field or message. What follows
  it is dropped up to the next space, quote (`"`, `'` or `` ` ``), backslash, `<`, `>` or control
  character: the rest of the path, its query and its fragment, and in a plain-text line any
  punctuation after them. `POST /webhook/<token>, retrying` is written as
  `POST /webhook/… retrying`.
- A URL whose host is `webhook` is rewritten the same way: `http://webhook/health` is written as
  `http:/webhook/…`.

The same two warnings for `:443` are logged. They mean the HTTPS port is serving without TLS.
They appear at each edge start and each config change while the server has no route and no
dashboard hostname, and stop once it has one.

Lines written by versions before 0.39.0 can hold a webhook URL token. **Rotate webhook**
([Turn on auto-deploy and the webhook](./gitops.md#turn-on-auto-deploy-and-the-webhook)) issues a
new URL, and the old token stops working.

## Configuration keys

Keys in `config.yaml`. They are read when Mooring starts; change them with
`sudo mooring config edit` and `sudo systemctl restart mooring`. `edge.apply_probe_window` and a
catch-all turned off (`edge.catch_all`, `edge.base_domains`) also apply on
`sudo systemctl reload mooring`. `edge.acme_email`, `edge.acme_ca`, `edge.base_domain`,
`edge.base_domains`, `edge.dns01`, `edge.catch_all`, `edge.trusted_proxies`, `edge.l4_enabled` and
`edge.apply_probe_window` can also be set on the Settings page ([Dashboard settings](./settings.md)).

| Key | Default | Meaning |
|---|---|---|
| `edge.mode` | `managed` | `managed` or `external` ([Managed and external mode](#managed-and-external-mode)). |
| `edge.acme_email` | none | ACME contact. Required with `managed`, in `config.yaml` or the dashboard settings. |
| `edge.acme_ca` | none | ACME directory URL of the issuer, `https://`. Required with `managed`, in `config.yaml` or the dashboard settings. |
| `edge.apply_probe_window` | `20s` | How long a deploy waits for the edge to serve every route of the app. `0s`–`30m`. |
| `edge.base_domain` | none | Default base domain for `subdomain`. |
| `edge.base_domains` | none | Named base domains: `name`, `domain`, `dns01`, `catch_all`. |
| `edge.dns01` | none | `credential`, or `provider` and `api_token`, for the wildcard certificate of `edge.base_domain`. |
| `edge.dns01_credentials` | none | Named DNS provider tokens: `name`, `provider`, `api_token`. A `dns01` block refers to one with `credential`. |
| `edge.catch_all` | `false` | Allows one catch-all route on `edge.base_domain`. Requires `edge.dns01`. |
| `edge.cas` | none | Additional ACME issuers: `name`, `directory_url`, `email`, `trusted_root`. |
| `edge.trusted_proxies` | none | Proxies in front of the edge. Requires Caddy 2.11 or later. |
| `edge.client_ip_header` | `CF-Connecting-IP` with the `cloudflare` preset, else `X-Forwarded-For` | Header the client address is read from. |
| `edge.l4_enabled` | `false` | Starts the L4 load balancer. |
| `edge.l4_nginx_digest` | none | SHA-256 of the `nginx` binary. |
| `admin.hostname` | none | Dashboard hostname. Without it (and `admin.subdomain`) the edge serves no dashboard. |
| `admin.subdomain` | none | Dashboard at `<subdomain>.<edge.base_domain>`. |
| `admin.edge_listen` | `127.0.0.1:9001` | Loopback address the edge proxies the dashboard hostname to. |
| `admin.listen` | `unix//run/mooring/caddy-admin.sock` | Address of Caddy's admin API: a unix socket (`unix//path`), `127.0.0.1:2019` or `[::1]:2019`. |

Where each is described:

| Keys | Page |
|---|---|
| `edge.acme_*`, `edge.dns01`, `edge.dns01_credentials`, `edge.catch_all`, `edge.cas` | [Edge certificates](./edge-certificates.md) |
| `edge.trusted_proxies`, `edge.client_ip_header`, `edge.l4_*` | [Proxies and load balancing](./edge-proxies-and-load-balancing.md) |
| Every key of `config.yaml` | [`config.yaml` reference](./host-file.md) |
