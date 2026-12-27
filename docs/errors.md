# The Errors page

The **Errors** page lists every route that returned a `4xx` or `5xx` status at the edge in the last
24 hours, grouped by app. A route that keeps returning `5xx` raises an alert.

See also: [Domains and HTTPS](./edge-and-tls.md) · [Alerts](./alerting.md) ·
[Service trends and logs](./service-trends-and-logs.md)

---

## What it shows

One entry per route (a hostname and path prefix), under its app:

| Item | Content |
|---|---|
| Counts | Errors **in 24h**, errors **in the last hour**, and how many were **server 5xx**. |
| Requests | Open a route to list its failed requests, newest first: time, method, path, status, client IP and latency. |
| Filter | Type words to narrow a route's list, for example `POST 500` or part of a path. |
| Request details | Click a request for its full path and its route, with the link **View app logs around this time**. |

- The page refreshes every 10 seconds. Open routes and filter text are kept.
- The entries come from the edge's access log. They show the request and the status, not the
  app's own error text; that is in the service's logs.
- A request whose `Host` matches no route is not recorded. Nor is a request to a hostname the edge
  does not serve for an app: a route on the dashboard hostname, or a route whose `ca` is not in
  `edge.cas`.
- The `404` answers of the edge's [path guard](./edge-and-tls.md#path-guard) are not recorded,
  with Caddy 2.8.0 or later. With an older Caddy they are listed as the route's `404`s.
- Errors through a [catch-all route](./edge-certificates.md#catch-all-routes) are listed under the
  route's `*.<apex>` name.
- The path is recorded without its query. A path whose first segment is `webhook`, in any letter
  case and with extra slashes ignored, is recorded as `/webhook/…`, or `/webhook/pr/…` when its next
  segment is `pr`, on every host: the rest of such a path can be a webhook URL token. Entries
  recorded by versions before 0.39.0 hold such paths in full until they expire.
- The **app logs** links need [log history](./service-trends-and-logs.md#log-history-and-search),
  which is on by default.
- Entries are kept for 24 hours, in a file of their own, not in Mooring's database.
- The page needs `edge.mode: managed`. With an external edge it stays empty.

## The alert

A route that returns 10 server errors (`5xx`) within 5 minutes raises the `route_error_rate` alert
(level `warning`), which names the route and the app. It is raised at most once per 15 minutes per
route. `4xx` responses do not count.

The alert is sent to your [alert channels](./alerting.md) when alerting is on.

## Turn it off

It is on by default. To turn it off, set this in `config.yaml` and restart Mooring:

```yaml
server:
  route_error_log_enabled: false
```
