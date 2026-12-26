# Proxies and load balancing

How to run the edge behind a CDN or another proxy, how requests are spread over the copies of a
service, and how to serve TCP and UDP ports with the L4 load balancer. The edge is the Caddy
process Mooring runs; see [Domains and HTTPS](./edge-and-tls.md).

See also: [Edge certificates](./edge-certificates.md) ·
[`mooring.yaml` reference](./definition-file.md) · [`config.yaml` reference](./host-file.md) ·
[Troubleshooting](./troubleshooting.md)

---

## Ports and firewall

| Port | Listener | When |
|---|---|---|
| TCP 80 | Edge | `edge.mode: managed` |
| TCP 443 | Edge (HTTP/1.1 and HTTP/2) | `edge.mode: managed` |
| UDP 443 | Edge (HTTP/3) | `edge.mode: managed` |
| The `listen` port of each L4 route, TCP or UDP, IPv4 | L4 load balancer, or Docker for `forward: kernel` | `edge.l4_enabled: true` |

- Open TCP 80 and 443 to the internet for certificate validation and for clients. UDP 443 is needed
  only for HTTP/3; without it clients use HTTP/2.
- The dashboard (`127.0.0.1:9000`), the dashboard's edge listener (`127.0.0.1:9001`), Caddy's admin
  socket and the Docker socket proxy (`127.0.0.1:2375`) listen on loopback or a unix socket. Open
  none of them.
- The edge and the L4 load balancer bind ports below 1024 with the `mooring` unit's
  `CAP_NET_BIND_SERVICE`.
- A packaged `caddy.service` or `nginx.service` that is active or enabled takes the same ports.
  `sudo mooring setup --yes` disables `caddy.service`, and `nginx.service` with `--l4`.
  `mooring doctor` reports it as `✗ caddy conflict` or `✗ nginx conflict`.

## Behind a CDN or another proxy

Without configuration, every request that arrives through a CDN or a load balancer has the proxy's
address as its client address. List the proxy's addresses in `edge.trusted_proxies` and apps
receive the client's address.

Without `edge.trusted_proxies`, the security log rules also see the proxy as the client of every
request. With automated response in its default `block` mode, a rule such as `edge.guarded_path`
then blocks the proxy's address, and every visitor who arrives through it gets `403` for up to 24
hours. Cloudflare's ranges are never blocked; the addresses of other proxies are not protected.
Set `edge.trusted_proxies` for such a proxy, or set `security_logs.response.mode: recommend`
([Behind a CDN or proxy](./security-responses.md#behind-a-cdn-or-proxy)).

1. Add the proxies to `config.yaml` (`sudo mooring config edit`):

   ```yaml
   edge:
     mode: managed
     acme_email: ops@example.com
     acme_ca: https://acme-v02.api.letsencrypt.org/directory
     trusted_proxies:
       - cloudflare
       - 198.51.100.0/24
     client_ip_header: CF-Connecting-IP
   ```

2. Check the Caddy version: `sudo mooring doctor`. The `caddy` line fails when the Caddy the edge
   runs is older than 2.11. `sudo mooring setup --yes` upgrades it.
3. Restart: `sudo systemctl restart mooring`.
4. Check it: send a request through the proxy and read `X-Forwarded-For` in the app's log. It holds
   the client's address, not the proxy's.

| Key | Default | Meaning |
|---|---|---|
| `edge.trusted_proxies` | none | List of CIDRs, IP addresses and the preset `cloudflare`. `0.0.0.0/0`, `::/0` and `::ffff:0.0.0.0/96` are refused. |
| `edge.client_ip_header` | `CF-Connecting-IP` when `cloudflare` is listed, else `X-Forwarded-For` | Header a trusted proxy's client address is read from. Letters, digits and `-`, at most 64 characters. Refused without `edge.trusted_proxies`. |

Both keys are valid only with `edge.mode: managed` and are read when Mooring starts.

Behind Cloudflare only, the **Behind Cloudflare** box on the dashboard's Settings page sets
`edge.trusted_proxies: [cloudflare]` without editing `config.yaml`. It applies at the next restart.
It is offered when `config.yaml` sets neither `edge.trusted_proxies` nor `edge.client_ip_header`;
any other list and the header are set in `config.yaml`
([Behind Cloudflare](./settings.md#behind-cloudflare)).

These header names are refused for `client_ip_header`: `Host`, `Forwarded`, `Cookie`,
`Authorization`, `Proxy-Authorization`, `Connection`, `Content-Length`, `Transfer-Encoding`,
`Upgrade`.

### What the app receives

| Request arrives from | `X-Forwarded-For` sent to the app |
|---|---|
| an address in `trusted_proxies` | the client address read from `client_ip_header` |
| any other address | the TCP peer address; an `X-Forwarded-For` the client sent is replaced |

- `X-Forwarded-For` always holds exactly one address.
- `X-Forwarded-Proto` and `X-Forwarded-Host` are the scheme and `Host` of the request the edge
  received, whether or not the peer is trusted. Values a proxy or a client sent are replaced.
- The header is read right to left: the client address is the last address in it that is not in
  `trusted_proxies`. When the header is missing or holds only trusted addresses, the client address
  is the TCP peer address.
- Without `trusted_proxies`, `X-Forwarded-For` is the TCP peer address.

When the proxy connects to the server over plain HTTP:

| Request arrives over HTTP from | Answer |
|---|---|
| an address in `trusted_proxies`, with `X-Forwarded-Proto: https` | Proxied to the app. It is not redirected, and `hsts: true` sends `Strict-Transport-Security`. |
| an address in `trusted_proxies`, without that header value | `308` redirect to `https://`. |
| any other address | `308` redirect to `https://`. An `X-Forwarded-Proto` header it sent is ignored. |

- The app still receives `X-Forwarded-Proto: http` for such a request: the scheme of the
  connection to the edge, not the value the proxy sent. An app that redirects on
  `X-Forwarded-Proto: http` redirects every request of a proxy that connects over HTTP.
- A route with `redirect_http: false` is never redirected
  ([HTTP and HTTPS](./edge-and-tls.md#http-and-https)).
- A guarded path gets `404` before any redirect, whatever the proxy sends
  ([Path guard](./edge-and-tls.md#path-guard)).

### Choosing the header

| Header | Use it when |
|---|---|
| `CF-Connecting-IP` | The proxy is Cloudflare. Cloudflare sets it to the connecting address and replaces a value the client sent. |
| `X-Forwarded-For` | The proxy appends the address it received the request from. |
| Another header, such as `True-Client-IP` | The proxy always sets it itself. |

- With `X-Forwarded-For` behind Cloudflare, a client that itself connects from a Cloudflare address
  (Cloudflare Workers, WARP) chooses the address the app receives.
- With a header the proxy passes through from the client, clients choose their own address.

### The cloudflare preset

`cloudflare` expands to the ranges published at <https://www.cloudflare.com/ips-v4> and
<https://www.cloudflare.com/ips-v6>. The list ships with Mooring and changes only with a new
release. To use a newer list, write the ranges as CIDRs instead of the preset.

### The dashboard hostname behind a proxy

The edge checks `ip_allowlist` for the dashboard hostname against the TCP peer address, never
against an address from a header, and the dashboard receives the TCP peer address as
`X-Forwarded-For`. `edge.trusted_proxies` does not change this. An `http://` request for the
dashboard hostname is always redirected to `https://`, also from a trusted proxy that sends
`X-Forwarded-Proto: https`.

When the dashboard hostname is proxied by the CDN, requests arrive from the CDN's addresses and are
refused unless those addresses are in `ip_allowlist`. Give the dashboard hostname a DNS-only (not
proxied) record.

### What trusted proxies do not change

- `lb: ip_hash` hashes the TCP peer address.
- The [Errors](./errors.md) page records the TCP peer address.
- The top-level `trust_proxy` and `trusted_proxies` keys are separate settings for the dashboard
  with `edge.mode: external`.

With `trusted_proxies` set, the edge's [block list](./security-responses.md#behind-a-cdn-or-proxy)
matches the client address the trusted proxy reports; without it, the TCP peer address. Trusted
proxies and Cloudflare's ranges are never blocked.

### Caddy version

`edge.trusted_proxies` requires Caddy 2.11 or later.

- An older Caddy refuses the config (`unknown field "allow_0rtt"`, or
  `unknown field "trusted_proxies_strict"` before 2.8). The edge then serves only its start-up
  config: the dashboard hostname if configured, no app routes, no HTTP/3.
- `mooring doctor` fails its `caddy` check when the Caddy the edge runs is older than 2.11 and
  `trusted_proxies` is set.
- `sudo mooring setup --yes` upgrades the system `caddy` from Caddy's apt repository. If it is
  still older than 2.11 afterwards, setup installs a current build as `<data_dir>/bin/caddy`
  ([The Caddy build with the DNS plugin](./edge-certificates.md#the-caddy-build-with-the-dns-plugin)).
  A build there older than 2.11 is replaced. Restart Mooring afterwards.

## Early data and 0-RTT

The edge serves HTTP/3 on UDP 443. It refuses HTTP/3 0-RTT (early data) when either is set:

- `edge.trusted_proxies`;
- `security_logs.response.mode` other than `off`, the default `block` included
  ([automated response](./security-responses.md#early-data-and-the-caddy-version)).

A client resuming an HTTP/3 connection then sends its first request after the handshake completes.
With either setting, the edge serves HTTP/1.1 and HTTP/2 only from each start of Caddy until it has
loaded the config with the app routes, normally a few seconds. With automated response on, HTTP/3
opens only once Mooring has also read the running Caddy's version, on any Caddy version
([Early data and the Caddy version](./security-responses.md#early-data-and-the-caddy-version)).
When that version can't be read, HTTP/3 stays off until a later start of Caddy reads it.

## Load balancing over copies

A route to a service with more than one running copy spreads requests over the copies. `lb` on the
route selects how:

| `lb` | A request goes to |
|---|---|
| `least_conn` (default) | The copy with the fewest active requests. |
| `round_robin` | Each copy in turn. |
| `ip_hash` | The same copy for the same TCP peer address. Behind a CDN or proxy that is the proxy's address. |
| `cookie` | The same copy for the same browser session. |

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
        replicas: 3
        ports: [{ internal: 8080 }]
  edge:
    routes:
      - hostname: app.example.com
        service: web
        port: 8080
        lb: cookie
```

- With one running copy, `lb` has no effect.
- A copy with 3 failed requests within 30 seconds gets no traffic until those failures are
  30 seconds old.
- A new copy gets traffic once it is healthy, or running when it has no health check
  ([Routes without a running container](./edge-and-tls.md#routes-without-a-running-container)).
- The **Edge & TLS** page shows each route's policy in the **LB** column.

### The cookie policy

- The edge sets a cookie named `mlb_` followed by 10 hexadecimal characters, on path `/`. Each
  route has its own name, derived from its hostname and `path_prefix`.
- A request without a valid cookie goes to a copy picked at random and gets a new cookie.
- The cookie value is a keyed hash of the copy's address. A session moves to another copy when its
  copy is replaced (deploy, restart, scale-down) or gets no traffic after failed requests.
- The key is derived from `encryption_key`. Changing `encryption_key` moves every session once.

## The L4 load balancer

The L4 load balancer puts a public TCP or UDP port in front of a service that does not speak HTTP:
DNS, MQTT, a database port. It is an nginx `stream` proxy that Mooring starts as a child of the
`mooring` service and whose config Mooring writes. It is off by default. L4 routes do not go
through Caddy: the [path guard](./edge-and-tls.md#path-guard) and the route keys for HTTP do not
apply to them.

### Turn it on

1. Install nginx with its stream module and check the server:

   ```bash
   sudo mooring setup --l4 --yes
   sudo mooring doctor --l4
   ```

   `setup --l4` installs `nginx` and `libnginx-mod-stream` and disables `nginx.service`. `doctor --l4`
   prints the lines `nginx`, `nginx conflict`, `nginx stream` and `port 53`.
2. Set `edge.l4_enabled` in `config.yaml`:

   ```yaml
   edge:
     mode: managed
     acme_email: ops@example.com
     acme_ca: https://acme-v02.api.letsencrypt.org/directory
     l4_enabled: true
   ```

3. Restart: `sudo systemctl restart mooring`. The journal has `managed L4 LB started`.

| Key | Default | Meaning |
|---|---|---|
| `edge.l4_enabled` | `false` | Start the L4 load balancer. Needs `edge.mode: managed`, Linux and `nginx` on `PATH`. |
| `edge.l4_nginx_digest` | none | SHA-256 of the `nginx` binary, in lowercase hexadecimal ([The nginx digest pin](#the-nginx-digest-pin)). |

When `l4_enabled` is `true` and nginx is missing, Mooring starts without the L4 load balancer and
logs `managed L4 LB not owned on this host`.

### Add an L4 route

1. Declare the route in the app's `mooring.yaml`:

   ```yaml
   apiVersion: mooring/v1
   kind: App
   metadata:
     slug: resolver
   spec:
     compose:
       source: generated
       services:
         dns:
           image: ghcr.io/example/resolver:1.2.0
           replicas: 2
           ports: [{ internal: 5353, protocol: udp }]
     edge:
       l4_routes:
         - listen: 53
           protocol: udp
           service: dns
           port: 5353
           lb: hash_client_ip
   ```

2. Open the `listen` port in the firewall.
3. Deploy.
4. Check it from another machine, for this example: `dig @203.0.113.5 example.com`.

| Key | Values | Meaning |
|---|---|---|
| `listen` | 1 to 65535, not 80, 443, 9000, 2019, 2375 | Public port on the server. |
| `protocol` | `tcp`, `udp` | A port can have one TCP and one UDP route. |
| `service`, `port` | A service of this app and its container port | Where connections go. |
| `lb` | `round_robin` (default), `least_conn`, `hash_client_ip` | How a copy is chosen. `hash_client_ip` sends the same client address to the same copy. |
| `forward` | `proxy` (default), `kernel` | Who forwards the traffic ([Keep the client address](#keep-the-client-address)). |
| `tls` | `passthrough` | Accepted and has no effect: the L4 load balancer never terminates TLS. `terminate` is refused. |

Behavior:

- The listeners are IPv4 (`0.0.0.0`).
- Connections go to the addresses of the service's running copies. The list is refreshed after a
  deploy and every 15 seconds.
- A route with no running copy has no listener: connections to its port are refused until a copy
  runs.
- When the container list cannot be read, a route keeps its last known copies for up to 5 minutes.
- A UDP session ends after 5 seconds without traffic.
- The L4 load balancer does not use certificates. A service that needs one terminates TLS itself
  with a [cert binding](./edge-certificates.md#certificates-for-app-containers).
- A service cannot publish a host port that an L4 route of the same app listens on.
- A deploy fails before anything starts when a `listen` port and protocol is taken by another app's
  L4 route (`l4 route 53/udp is already in use by app "…" — pick a different listen port`) or by a
  port another app's service publishes. An app whose stored definition fails its integrity check is left out of the second
  check; the log has `l4 route check: an app's stored definition can't be read; its published ports are not checked`
  with the app's name.
- A dashboard save that stores the app's definition (the **Auto-scaling** panel, **Managed config
  files**) checks the app's L4 routes against other apps' L4 routes. When another app's L4 route
  took the port since the last deploy, the save is refused with
  `l4 route 53/udp is already in use by app "…" — pick a different listen port` and stores nothing.
- With the L4 load balancer off, L4 routes are not served and the deploy log has
  `warning: edge.l4_routes are not served on this server: the L4 load balancer is off (it needs edge.mode: managed, edge.l4_enabled: true and nginx with the stream module)`.
- Mooring tests each config change with `nginx -t`. A config nginx refuses is not applied and the
  previous one keeps serving.
- With `security_logs.blocking.l4: true`, `forward: proxy` listeners refuse new connections from
  the IPv4 addresses on the [block list](./security-responses.md#l4-listeners).

### Port 53

On a server with `systemd-resolved`, its stub listener holds `127.0.0.53:53`, and a listener on
port 53 fails with `address already in use`. `mooring doctor --l4` reports it as `! port 53`.
`mooring setup` does not change the server's DNS settings. Turn the stub listener off:

```bash
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/no-stub.conf
sudo systemctl restart systemd-resolved
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
```

Check it: `sudo ss -ulpnH 'sport = :53'` and `sudo ss -tlpnH 'sport = :53'` print nothing, and
`getent hosts github.com` prints an address.

### Keep the client address

With `forward: proxy`, nginx accepts each connection and opens its own to a copy. The service sees
nginx's address as the peer. With `forward: kernel`, Docker publishes the port and forwards the
packets, and the service sees the client's IPv4 address.

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: resolver
spec:
  compose:
    source: generated
    services:
      dns:
        image: ghcr.io/example/resolver:1.2.0
        ports: [{ internal: 5353, protocol: udp }]
  edge:
    l4_routes:
      - listen: 53
        protocol: udp
        service: dns
        port: 5353
        forward: kernel
```

Mooring publishes the port on the service as `0.0.0.0:53:5353/udp`.

Constraints of `forward: kernel`:

- The service runs one copy. `replicas` above 1 and an enabled `spec.scaling` entry for the service
  are refused.
- `lb` is refused.
- IPv4 only. The port is never bound on `[::]`.
- It needs the L4 load balancer on (`edge.l4_enabled: true`), although nginx serves nothing for the
  route.
- `ufw` does not filter ports Docker publishes. Restrict access with the provider's firewall or
  Docker's `DOCKER-USER` chain.
- The block list is not applied to the port.
- PR previews drop every L4 route.

Changing a route from `proxy` to `kernel` takes one deploy. Before the service starts, nginx
releases the port and the deploy waits up to 10 seconds for it to be free. The port is unavailable
for a few seconds. A port still held after 10 seconds fails the deploy before anything starts
(`port 53/udp is still held after the L4 load balancer released it`) and the route stays on nginx.

### The nginx digest pin

With `edge.l4_nginx_digest` set, Mooring compares the SHA-256 of the `nginx` on `PATH` with the pin
before every `nginx -t` and before every start of the L4 load balancer, including a start after
the process exited.

- A binary that does not match is never run. Config changes are not applied and the previous config
  stays.
- When the start is refused, the L4 listeners are down. The journal has
  `l4: not starting nginx: the binary fails the edge.l4_nginx_digest check; …`, with the binary's
  SHA-256 in `err=`.
- The start is retried with backoff, so the L4 load balancer starts again when the pinned binary is
  put back.
- The pin is read when Mooring starts. After an nginx upgrade, check the new binary, set
  `edge.l4_nginx_digest` to its SHA-256 (`sha256sum "$(command -v nginx)"`) and run
  `sudo systemctl restart mooring`.

Package upgrades of nginx while Mooring runs:
[Package upgrades of Caddy and nginx](./edge-and-tls.md#package-upgrades-of-caddy-and-nginx).
