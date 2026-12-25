# The HTTP API

Mooring serves a JSON API at `/api/v1` for CI pipelines, status pages and scripts. It has four
read endpoints and one write endpoint (deploy an app). Requests are authenticated with a token. The
API does not return secrets, create tokens or change settings.

See also: [Command line](./cli.md) · [Deploy from Git](./gitops.md) · [Security](./security.md)

---

## Authentication

- Send `Authorization: Bearer hmt_<id>_<secret>` with each request. A request that carries a
  dashboard session cookie is rejected with `401`, even with a valid token. The API needs no CSRF
  token.
- Create a token on the server with `sudo mooring token mint` (see [Example](#example) and the
  [command line reference](./cli.md)). Every token has scopes, a set of CIDR ranges it is valid
  from, and an expiry. The token is printed once. The dashboard cannot create tokens.
- Each endpoint requires one scope (below). A request outside the token's scopes gets `403`.
- The token's `<id>` is what `sudo mooring token list` shows. The API records it as the actor
  `api:<id>` in the audit log.

Responses are `application/json; charset=utf-8` with `Cache-Control: no-store`. Errors are `{"error": "<message>"}`.

## Endpoints

| Method and path | Scope required | Returns |
|---|---|---|
| `GET /api/v1/status` | `status:read` | Per-app health: `{ ok, docker_ok, apps: [{ project, services: [{ service, state, health }] }] }`. |
| `GET /api/v1/metrics` | `metrics:read` | The host resource sample (CPU, memory, disk). |
| `GET /api/v1/events` | `events:read` | The 100 most recent info-level events. |
| `GET /api/v1/audit` | `audit:read` | The 100 most recent security-level events (the audit log). |
| `POST /api/v1/apps/{project}/deploy` | `deploy:write:<project>` | Fetches the app's tracked branch and deploys its head. See [Deploying from CI](#deploying-from-ci). |

The deploy scope names one app: a token with `deploy:write:shop` can deploy `shop` and nothing else. There is no wildcard deploy scope.

## Deploying from CI

`POST /api/v1/apps/{project}/deploy` fetches the branch the app tracks and deploys the commit at its head, through the same pipeline as the **Deploy** button: validation, build, paced start (one service at a time), edge check. The request body is ignored (capped at 1 MiB); the commit is always the branch head at the time of the fetch.

The request waits for the fetch (up to 90 seconds), then answers. The deploy runs in the
background: the response does not wait for it to finish. Follow it on the app's **Repository**
page and its **Deploy history**, on the **Activity** page (failures), or in the audit log.

When Mooring's database is slow to answer, the request waits for it, and the answer can come
several minutes after the request. Mooring keeps the connection open for the answer for up to 9
minutes. A client timeout shorter than that can end the request before the answer.

### Responses

| Status | Body | Meaning |
|---|---|---|
| `200` | `{"status":"up_to_date","commit":"<sha>"}` | The branch head is already deployed. Nothing runs. |
| `202` | `{"status":"accepted","commit":"<sha>"}` | The deploy of `<sha>` started. |
| `202` | `{"status":"queued"}` | Another git operation (a deploy, fetch or certificate renewal of any app) is running. The request runs when it finishes. |
| `401` | `error` | Missing, malformed, unknown, expired or revoked token, or a session cookie was sent. |
| `403` | `error` | The token lacks `deploy:write:<project>`, is used from outside its CIDR set, or the app is one of Mooring's own projects. |
| `404` | `{"error":"app not found"}` | No app has that name. |
| `409` | `{"error":"history rewritten (force-push) — review and deploy it from the dashboard"}` | The deployed commit is not an ancestor of the branch head. |
| `409` | `{"error":"deploys are paused after a rollback — resume auto-deploy or deploy from the dashboard"}` | See [After a rollback](#after-a-rollback). |
| `409` | `{"error":"previews deploy from pull requests"}` | The app is a pull-request preview. |
| `409` | `{"error":"this app is not deployed from a git repository — deploy it from the dashboard"}` | The app is a legacy provisioned app. |
| `429` | `error` | More than 6 deploy requests in a minute from this token. The response has the header `Retry-After: 60`. |
| `500` | `{"error":"internal error"}` | Mooring could not read the app's repository settings or whether it is a legacy provisioned app (also when the database did not answer within a minute), or the request failed for another reason. See the log. |
| `502` | `{"error":"git fetch failed: <reason>"}` | The fetch failed. `<reason>` is the same message the Repository page shows, for example `git: authentication failed`. |
| `503` | `error` | The write plane is disabled on this host (the message says why). |
| `503` | `{"error":"Mooring's database did not answer in time; try again"}` | Mooring's database did not answer within a minute when the fetch read the app's repository settings or credentials. Nothing was fetched or deployed. Send the request again. |
| `503` | `{"error":"the API is busy; retry shortly"}` | Too many tokens are being verified at once. The response has the header `Retry-After: 2`. Nothing ran; send the request again. Every endpoint can answer this. |

### Queued requests

- An app has at most one waiting API request. Further requests while it waits answer `202 queued` and add no second request; the waiting request deploys the branch head as it is when it runs.
- The waiting request runs with the token and client address of the most recent request for the app. That token is the one checked when it runs and the one recorded as the actor.
- A waiting API request is separate from a waiting webhook for the same app. Both run, in arrival order.
- When it runs, the request is decided by the same rules as above (up to date, history rewritten, paused after a rollback). The token must still be valid and hold the scope at that point.
- The result of a queued request is recorded only in the audit log, the logs and the deploy history; the caller has already had its `202`.
- The queue is kept in memory. A waiting request is dropped if Mooring restarts; send it again.

### After a rollback

A rollback turns auto-deploy off for the app. From then on, API deploys of the app answer `409` until either:

- auto-deploy is turned on again (**Auto-deploy on webhook** on the app's **Repository** page, under **Connection**), or
- a deploy of the app is run from the dashboard and finishes starting the new version (a deploy that only fails the final edge check counts).

- This also applies to a rollback made while auto-deploy was already off.
- A rollback that failed before it started the older version does not pause API deploys. One that
  failed only the final edge check does.
- A deploy that failed before it started the new version does not end a pause.
- A rollback that was interrupted (Mooring stopped while it ran) pauses API deploys until one of
  the two above.

### Audit log entries

| Action | Actor | Written |
|---|---|---|
| `api_deploy` | `api:<token id>` | For each deploy request: the client IP, the app, the commit once fetched, the outcome and the reason for a refusal. |
| `git_deploy` | `api:<token id>` | When a deploy the API started finishes: `ok`, or `error` with the failure. |
| `api_token_use` | `api:<token id>` | For a request accepted with a token, at most once per token and client address every 5 minutes. |
| `api_request` | `api:<token id>` | For a request refused for the token's scopes or CIDR ranges, at most once per token and kind (scope, CIDR) every 5 minutes. |

An `api_deploy` entry waits at most a minute for Mooring's database. Past that it is not written, and
Mooring's log has `audit write failed` with the entry's action and target.

Read them with `GET /api/v1/audit`.

### Example

Mint a token for one app, valid from the CI runners' address range, then reload so the allowlist admits that range at once:

```bash
sudo mooring token mint --scopes deploy:write:shop --cidrs 203.0.113.0/24 --ttl 2160h --label ci-shop
sudo systemctl reload mooring
```

In the CI job, after pushing to the branch the app tracks:

```bash
curl -sS --fail-with-body -X POST "https://admin.example.com/api/v1/apps/shop/deploy" \
  -H "Authorization: Bearer $MOORING_DEPLOY_TOKEN"
```

`--fail-with-body` makes `curl` exit non-zero on a `4xx`/`5xx` answer and still print the error.

A read-only status check:

```bash
curl -sS "https://admin.example.com/api/v1/status" \
  -H "Authorization: Bearer $MOORING_STATUS_TOKEN" | jq .
```

## Notes

- The CIDR ranges are checked on every call. A token used from outside its ranges gets `403`.
- The allowlist admits a new token's ranges within 2 minutes of `mooring token mint`. Run
  `sudo systemctl reload mooring` to apply them at once.
- Token verification runs 2 at a time. A request that waits more than 2 seconds for its turn gets
  `503` with `Retry-After: 2`; retry it.
- An address admitted only by a token's ranges reaches only paths under `/api/v1/`. No session is
  used.
- At the dashboard hostname the edge forwards `POST /api/v1/apps/<app>/deploy` over HTTPS from
  any address in the ranges of an active token with a `deploy:write` scope. The token must still be
  valid for that app and that address. The path must be exactly `/api/v1/apps/<app>/deploy`, with
  no query string. Over `http://` the request is not forwarded.
- Every other `/api/v1` request at the dashboard hostname needs an address in `ip_allowlist` and in
  the token's ranges.
- The edge compares the ranges with the address of the TCP connection, never with a request
  header. Behind a CDN or another proxy, a token's ranges must contain the proxy's addresses.
- The edge leaves out a range that admits every address (`0.0.0.0/0`, `::/0`) and logs
  `edge: an API deploy address range is left out of the edge` once.
- The edge's deploy ranges follow the tokens at start, on `sudo systemctl reload mooring`, every
  2 minutes, and at once after a token is revoked in the dashboard or an app is deleted.
  `sudo mooring doctor` lists them on its `api deploy` line.
- Revoke a token with `sudo mooring token revoke --id <id>`. A revoked token is rejected on its
  next request. Its ranges leave the allowlist within 2 minutes, or at once after a reload; a
  token revoked in the dashboard leaves it at once.
- Deleting an app removes `deploy:write:<app>` from every token. A token left with no scopes is
  revoked; a token with other scopes keeps them. An app connected later under the same name cannot
  be deployed with a token created before the delete.
- `mooring token mint` flags: `--scopes` (comma-separated), `--cidrs` (comma-separated, required; a
  range that admits every address is refused), `--ttl` (required), `--label` (a note).
