# Automated response and the block list

A [detection rule](./security-detections.md) can have a **response**: block the detection's address
at the edge for a time, or sign a Mooring account out of every dashboard session. Mooring records
each response as a recommendation for an owner to apply, or applies it by itself, depending on the
mode. Blocks are kept in the edge's **block list**, where an owner can also place blocks by hand.
This page covers the response mode, working with recommendations and blocks, and the reference
for what is blocked, the caps, the events and the alerts.

Automated response runs in `block` mode by default: automatic blocks are placed at the edge, and
sign-outs wait as recommendations. The block list works without it, and with security logs off.
Only an **owner** can see responses and blocks and change them.

Before you start:

- Blocks need the managed edge (`edge.mode: managed`). Manual blocks need nothing else.
- Recommendations and automatic responses need [detection](./security-detections.md) running.
- Automatic blocks need Caddy 2.11 or later (see
  [Early data and the Caddy version](#early-data-and-the-caddy-version)).
- Behind a CDN or proxy, set `edge.trusted_proxies` first (see
  [Behind a CDN or proxy](#behind-a-cdn-or-proxy)).

---

## The response mode

`security_logs.response.mode` sets what happens to a rule's response:

| Mode | What happens to a rule's response |
|---|---|
| `off` | Nothing is recorded or done. At startup, every automatic block still in force is removed. |
| `recommend` | Every response is recorded as a recommendation on the Responses page. Nothing is blocked or signed out until an owner applies it. |
| `block` (default) | Automatic blocks are placed at once, within the [caps](#caps). Sign-outs, and recommend-only blocks (see [Blocks](#blocks) and [Requests sent by a browser](#requests-sent-by-a-browser)), are recorded as recommendations. |
| `enforce` | Automatic blocks and sign-outs are applied at once, within the caps. Recommend-only blocks are recorded as recommendations. |

- Without the key, the mode is `block` while detection runs. With security logs or detection off,
  the mode is `off`.
- In `config.yaml`, the key written empty (`mode:`, `mode: ""`, `mode: ''`, `mode: ~` or
  `mode: null`) counts as not set: the value set in the
  [dashboard settings](./settings.md) applies, and without one the default `block`. A named mode,
  quoted or not, is set and wins over the dashboard value.
- An automatic block needs Caddy 2.11 or later
  ([Early data and the Caddy version](#early-data-and-the-caddy-version)).
- Behind a reverse proxy or a CDN other than Cloudflare, without `edge.trusted_proxies`, every
  request seems to come from the proxy's address. The edge rules then see the proxy as the client,
  and an automatic block of its address answers every visitor with `403`, for up to 24 hours. Set
  `edge.trusted_proxies` for the proxy, or set the mode to `recommend`
  ([Behind a CDN or proxy](#behind-a-cdn-or-proxy)).

To change the mode:

1. Run `sudo mooring config edit` and set `security_logs.response.mode` (the block is in
   [Configuration](#configuration)). `off` stops every response; `recommend` records each one for
   an owner to apply.

   ```yaml
   security_logs:
     response:
       mode: recommend
   ```

2. Run `sudo systemctl restart mooring`.
3. Open **Security logs**, then the **Responses** tab (`/security/responses`). The **Automated
   response** panel shows the mode in force:

   | Panel | Text |
   |---|---|
   | `Block` | `Automatic blocks are applied within the hourly cap. Sign-outs, and recommend-only blocks such as those for addresses an app reported, wait for you below.` |
   | `Recommend` | `Responses are recorded as recommendations for you to apply below.` |
   | `Enforce` | `Automatic responses are applied within the hourly caps. Recommend-only ones, such as blocks for addresses an app reported, wait for you below.` |
   | `Off` | The first cause and where to change it, ending `, then restart Mooring.` (below). |

   While the key is not set, **Configured mode** shows `Block (default)` and
   `security_logs.response.mode not set`.

   The `Off` panel names the first of these causes:

   | Cause | Text |
   |---|---|
   | Security logs off | `Automated response is off because security logs are off (security_logs.enabled is false): nothing is collected or detected, so no block or sign-out is recommended or made. To turn it on, set security_logs.enabled to true …` |
   | Detection off | `Automated response is off because detection is off (security_logs.detection.enabled is false): no detection is made, so no block or sign-out is recommended or made. To turn it on, set security_logs.detection.enabled to true …` |
   | Mode `off` | `Automated response is off: security_logs.response.mode is off; detections are recorded, but no block or sign-out is recommended or made. To turn it on, set security_logs.response.mode to block (the default when it is not set), recommend or enforce …` |

   The text goes on with where to change the key: `in /etc/mooring/config.yaml` when it is set
   there, `in the dashboard settings, where it is set now (the Settings page or sudo mooring settings set KEY VALUE)`
   when it is set there, and `in /etc/mooring/config.yaml or in the dashboard settings (…)` when
   neither sets it. The Settings page is left out with `settings_lock: security` or `all`. It ends
   `, then restart Mooring.` When the text names `config.yaml`, the panel shows the lines to add.

To have sign-outs made automatically too, work with the sign-out recommendations for a while (next
section). When they are the sign-outs you would have made, set the mode to `enforce` and restart
Mooring. The panel shows `Enforce`.

When it does not work:

| What you see | Cause |
|---|---|
| The panel shows `Off` after the restart | Security logs or detection are off: the mode is then `off`. With the mode set, Mooring logs `config: security_logs.response.mode is <mode> but detection is off: nothing is recommended or done` (or `security logs are off`). |
| **Automated response is not running**: `Automated response didn't start on this host: detections are recorded, but nothing is blocked or signed out automatically, and no recommendation is made. Mooring's startup log says why; fix the cause, then restart Mooring.` | It couldn't start. Mooring's startup log, and a `security_response` alert with the target `respond`, give the cause. |
| `Not placed: automatic blocks need Caddy 2.11 or later` on the Blocked addresses page | See [Early data and the Caddy version](#early-data-and-the-caddy-version). |
| No recommendation appears | No rule with a response has fired. Only the rules in [Default responses](#default-responses) have one until you [set one](#set-the-response-of-a-rule). |
| `config: ip_allowlist contains 0.0.0.0/0: every address is protected, so no automatic block can be placed` (or `::/0`) | `ip_allowlist` contains `0.0.0.0/0` or `::/0`. Every address of that family is protected, and no block of it can be placed. Given whenever the mode in force is not `off` (the default `block` included) and security logs and detection are on; one line, also when both are listed. Logged at each start and each reload. `sudo mooring config check` prints it as `warning: …` and exits `0` (`--errors-only` prints nothing); `sudo mooring doctor` has a `config` warning with the fix `fix it in /etc/mooring/config.yaml, then sudo systemctl restart mooring`. |

## Apply or dismiss a recommendation

1. Open the **Responses** tab. **Recommended** lists the recommendations waiting, each with what
   it would do (`Block 203.0.113.7/32 for 1 hour`, `Sign out alice`) and the detection or
   incident it comes from.
2. Select **Apply** and confirm. The page shows `Response applied.`
   - A block is placed as a manual block in your name for the recommended length, at most
     `security_logs.blocking.manual_max_duration`. The
     [never-blocked addresses](#addresses-that-are-never-blocked) apply.
   - A sign-out ends the account's sessions and sends the alert.
3. Or select **Dismiss**: `Recommendation dismissed.` The same action for the same target and
   incident is not recommended again for 24 hours.

When **Apply** does not work:

| Message | Meaning |
|---|---|
| `The block was refused: <reason>` | The block list refused it (see [Refusals](#refusals)). The response is set to `refused`. |
| `The response was not applied: <reason>.` | Refused for one of the [reasons](#response-states-and-reasons). The response is set to `refused`. |
| `The response was not applied. Mooring's log has the details.` | The block list or the sessions couldn't be written, or the action was done and its record couldn't be written. Mooring's log says which (`the block WAS placed`, `the account WAS signed out`). |

- Each response has a badge, `Automatic` or `Recommend only`. `Recommend only` marks a response
  Mooring never applies by itself: a [recommend-only block](#blocks), and in `block` mode a
  sign-out, also while responses are paused. Such a sign-out's `siem.response` event has
  `automatic: false`. In `recommend` mode every response waits for an owner, whatever its badge.
- A recommendation whose **Apply** failed stays `recommended` and can be applied again.
- When the action was done and only the record failed, the event, the timeline entry and the
  sign-out's alert are written, and the record is written at the next **Apply** or **Dismiss** of
  it, or within 10 minutes. Until then an **Apply** of it does nothing a second time.
- After a restart before that record is written, the response is `recommended` again: applying a
  block then only records it while that block is still in force, and applying a sign-out signs
  out the sessions opened since.
- At most one recommendation waits per action, target and incident. A new one for the same three
  updates it (its rule, detection, summary and length). A recommendation nobody acts on expires 7
  days after its last update; recommendations are expired every 10 minutes.
- The **Block state** column shows the address's block at this time: `Not blocked`, `Blocked`
  (with its end), `Suspended`, `Expired` or `Removed`. `Blocked` or `Partly blocked` with
  `by <prefix>` means another block covers the address, or a narrower block is inside its /64.
- **History** lists every response, 50 a page, filtered by **State** and **Action**. An
  incident's page and a detection's page list their responses. Responses are kept for 400 days.

## Pause responses

The Responses page can lower the mode until the pause is lifted. A pause never raises the
configured mode, and it is kept across a restart.

| Button | Shown in mode | Effect | Page shows |
|---|---|---|---|
| **Pause to recommend only** | `block`, `enforce` | Responses are recorded as recommendations only. | `Paused: responses are recorded as recommendations only.` |
| **Pause all responses** | `recommend`, `block`, `enforce` | No response is recorded or done, and every automatic block is removed now. | `Paused: no responses are made, and every automatic block was removed.` |
| **Lift the pause** | while paused | Back to the configured mode. | `Pause lifted: responses follow security_logs.response.mode again.` |

When the automatic blocks can't be removed, the pause is in force all the same. The page says
`Responses are paused. The automatic blocks couldn't be removed yet; Mooring keeps trying.`, and
the removal is tried again every 10 minutes.

## Block an address by hand

1. Open the **Responses** tab and follow the link to **Blocked addresses** (`/security/blocks`).
2. Under **Block an address**, fill in:

   | Field | Values |
   |---|---|
   | Address or range | An IPv4 address or a CIDR from /24 to /32; an IPv6 address or a CIDR from /48 to /128. An IPv4-mapped IPv6 address is the IPv4 address. |
   | Length | `1 hour`, `24 hours` (preselected), `7 days` or `30 days`, up to `security_logs.blocking.manual_max_duration`. |
   | Reason | Optional, at most 300 bytes, shown on the page. Don't put secrets in it. |

3. Select **Block address**. The page shows
   `Block placed. The edge takes the change within about a minute.` and the block is listed under
   **Blocks in force**.
4. Check the **Edge** card: **Applied** means the edge has the list. **Pending** means it takes
   it within about a minute. **Failing** shows the last error and `Mooring retries every minute.`

A refused block shows `The block was refused:` and the reason; the codes are in
[Refusals](#refusals).

- From an address's entity page (linked from an incident): **Block for 24 hours** (the longest
  manual length, when that is shorter) does the same with the reason
  `Blocked from the address page`. An IPv6 address is blocked as its whole /64
  network; the page says so.
- When `security_logs.blocking.manual_max_duration` is not one of the four lengths, it is offered
  as a fifth, `<length> (the longest)`.
- A manual block of an address that has an automatic block in force takes it over: the block
  becomes manual, and is extended when the new end is later.
- Manual blocks don't need automated response, detection or security logs.

## Remove a block

1. Open **Blocked addresses** and select **Remove** on the block under **Blocks in force**, or
   select **Unblock** on the address's entity page.
2. Confirm. The page shows `Block removed. Automatic blocks of it are paused for 24 hours.`

- The address is exempt from automatic blocks for 24 hours (refusal `exempt`), and its repeat
  history is reset. Removing a range also exempts every address inside it. A manual block can
  still be placed.
- An address with no block of its own that an active block of a range covers shows
  `Blocked by <prefix>` and no button on its entity page: remove that block on the Blocked
  addresses page.
- An IPv6 /64 with a narrower active block inside it shows `Partly blocked by <prefix>` and keeps
  the **Block** button, which blocks the whole /64.
- To lift every automatic block at once, use **Pause all responses**.
- When the blocks came from a false alarm, mark the incident instead: see
  [False positives and exemptions](#false-positives-and-exemptions).

## Set the response of a rule

1. Open the **Rules** tab and select **Edit** on the rule.
2. Under **Automated response**, pick a **Response**: `None`, `Block the address at the edge` or
   `Sign the Mooring account out of every session`. Only the ones the rule can have are offered;
   when it can have none, the section says why.
3. For a block, pick the **Block length** of the first block: `1 hour`, `4 hours`, `24 hours` or
   `7 days`.
4. Select **Save rule**. The Rules page shows `Response: block the address for 1 hour` or
   `Response: sign the account out` on the rule's row.

- **Reset** on the rule's row puts a built-in rule's response back to its
  [default](#default-responses).
- A custom rule's response is set here after the rule is saved; the **New custom rule** form has
  no response setting.
- A response that the rule's query no longer allows is shown with `(not available for this rule)`
  and is never applied.
- What a rule can have is in [Blocks](#blocks) and [Sign-outs](#sign-outs).
- Under **Automated response** the page says what each mode does with the rule's detections:
  `What Mooring does about this rule's detections, by security_logs.response.mode: block (the default) makes a block and records a sign-out for you to apply on the Responses page; enforce makes both; recommend records both for you to apply.`

## Which detections get a response

A rule's response is asked for each time the rule fires for a detection: when the detection is
first recorded, and at each update. Each firing is checked by itself, as things are at that time:
the requests it counted, the rule's snooze, the mutes, and whether the rule is on and can have the
response.

- A block is asked for at most once every 5 minutes per detection; an automatic block and a
  recommendation are counted apart, so a recommendation never delays the automatic block.
- A block request is dropped while the address's own block, active or
  [suspended](#suspended-blocks), has 2 minutes or more to go. Nothing is recorded for it: no
  response, no count toward a [cap](#caps), no audit record, no event and no timeline entry.
- A sign-out is asked for once per detection and account. A detection of a rule grouped by `ip`
  asks for each account that signs in from the address. A detection remembers the last 32 accounts
  it asked for; an account past those can be asked for again.
- A detection recorded before a restart can ask once more after it.

No response is asked for:

- a rule that is switched off, or has no response;
- a muted detection (a [false-positive mute](./security-incidents.md#mark-a-false-positive)) or a
  detection of a snoozed rule;
- a rule's rollup detection (key `*`) and an [app alert](./security-detections.md#app-alerts).

### Blocks

A rule can have a block response when it is grouped by `ip` and its query matches only edge events
(`src:edge`), only app events (`src:app`), or both.

| The rule's query lets through | Response |
|---|---|
| Edge events only (`src:edge`): the address the edge saw | Automatic. |
| App events (`src:app`), or edge and app events: an address an app reported counts | Recommend only, in every mode, also for a detection of edge events. |
| Mooring's own events or the host logs | Never blocked. A rule over these events can't have a block response. |

- For a `sequence` rule both queries count: the block is automatic only when both let through
  edge events only.
- The block's target is the detection's key: an IPv4 address, or the /64 of an IPv6 address.
- Mooring's sign-in addresses are inside `ip_allowlist`, which is never blocked. Addresses in the
  host logs reach SSH and other ports the edge doesn't serve.
- `baseline.ip_behaviour` has no response by default. When one is set, the requests of the burst
  it fired on are the ones checked below.

### Requests sent by a browser

A web page or an email can make its readers' browsers and mail clients send requests to any site.
Every edge request counted toward a firing is checked, in the rule's `window` before the firing,
not only the evidence events kept with the detection:

| A counted request | Is | Block |
|---|---|---|
| Has a `Sec-Fetch-Site` header with a value browsers send: `cross-site`, `same-origin`, `same-site`, `none` (stored as `f.fetch_site`) | Sent by a browser | Recommend only, in every mode. |
| Has no such header, and a User-Agent (`f.ua`) that starts with `Mozilla/` or contains `ms-office`, `Microsoft Office` or `Thunderbird` (in any letter case) | Sent with a browser-like agent | Recommend only, in every mode. |

- One such request among the counted ones is enough: the block is a recommendation, whatever the
  others are.
- Any client can send these headers. A scanner that sends them is not blocked automatically; its
  block waits on the Responses page for an owner to apply.
- A rule whose query needs the address on a threat-intelligence list (a positive `list:` term, as
  in `edge.spamhaus_ip` and `edge.dshield_ip`) is not affected: it blocks whatever sent the
  request.
- The detection is still recorded. Its page marks the evidence events `browser` or
  `browser-like agent`.

### Sign-outs

A sign-out ends every dashboard session of a Mooring user. The user can sign in again; the
password, two-factor setting, role and API tokens are not changed, and no account is locked.

- A rule can have a sign-out response when it is grouped by `actor` or `ip`, its query (for a
  `sequence` rule, both queries) lets through Mooring's events only (`src:mooring`), and its query
  (for a `sequence` rule, its closing query) lets through successful events only (`out:success`).
- `baseline.signin_unusual` is the one rule over several sources with a sign-out response. Only
  its detections of Mooring's own events sign out: Mooring users, never SSH or app accounts.
- The account is the detection's key for a rule grouped by `actor`, and the account of the
  successful sign-in for a rule grouped by `ip`.
- A user name that is an email address is stored in the security logs as one keyed hash, whatever
  its letter case. Mooring users whose email-address names differ only in letter case are one
  account there: a sign-out ends the sessions of all of them.
- An account name that is not plain text on one line, of at most 256 bytes, is refused
  (`invalid_target`).
- A sign-out is automatic in `enforce`, and a recommendation in `recommend` and `block`. Each
  applied sign-out sends a `critical` [`security_response` alert](#alerts).

### Default responses

| Rule | Response |
|---|---|
| `edge.scan` | Block for 1 hour |
| `edge.guarded_path` | Block for 24 hours |
| `edge.spamhaus_ip` | Block for 24 hours |
| `edge.dshield_ip` | Block for 24 hours |
| `mooring.login_success_after_failures` | Sign out the account that signed in |
| `mooring.login_new_country` | Sign out |
| `mooring.login_tor` | Sign out the account that signed in |
| `mooring.login_travel` | Sign out |
| `baseline.signin_unusual` | Sign out (Mooring users only) |

Every other built-in rule has no response. The defaults do nothing while the mode is `off`. In
`block` mode the sign-outs are recommendations.

## Caps

| Cap | Default | Config key |
|---|---|---|
| Automatic blocks placed in an hour | 60 | `security_logs.response.max_blocks_per_hour` |
| Automatic sign-outs in an hour | 3 | `security_logs.response.max_revokes_per_hour` |
| Automatic sign-outs of one account | 1 an hour | |
| Longest automatic block | 24h | `security_logs.response.max_block_duration` |
| Automatic blocks in force | 1,000 | `security_logs.blocking.max_entries` |
| Manual blocks in force | 1,000 | |
| Responses waiting to be handled | 256; more are dropped and logged | |

- An hour is the 60 minutes before the response, not the clock hour. Only responses Mooring applied
  by itself count: a recommendation an owner applies doesn't. A [repeat](#automatic-blocks), and
  an automatic request that extends a manual block, count as a block placed.
- Past an hourly cap the response is refused (`hourly_cap`), and a `warning` `security_response`
  alert is sent, at most once an hour per action. The Responses page shows the hour's counts
  against the caps.
- A second automatic sign-out of an account within the hour is refused (`cooldown`).
- When the cap can't be counted (Mooring's database busy), nothing is blocked or signed out and
  the response is recorded as failed.
- When Mooring stops, the responses still waiting are handled for at most 2 seconds. The rest are
  recorded as failed (`interrupted`) and not applied.

## Response states and reasons

| State | Meaning |
|---|---|
| `recommended` | Waiting for an owner. |
| `applied` | The block was placed, or the sessions were ended. |
| `refused` | Not done, with the reason. |
| `failed` | Tried and failed. Mooring's log has the details. |
| `dismissed` | An owner dismissed the recommendation. |
| `expired` | A recommendation nobody acted on for 7 days. |

A refused or failed response gives one of these reasons, or a [block refusal](#refusals):

| Reason | Meaning |
|---|---|
| `hourly_cap` | Refused: the hourly cap of automatic actions was reached. |
| `cooldown` | Refused: automated response signed this account out less than an hour ago. |
| `unknown_account` | Refused: no Mooring user is stored as that account. |
| `invalid_target` | Refused: the account name is not valid. |
| `no_revoker` | Refused: dashboard sign-outs are not available (Mooring is still starting). |
| `refused` | Refused: the block list refused it with a code that is no fixed word. |
| `interrupted` | Failed: Mooring stopped before it was handled. |
| `error` | Failed. Mooring's log has the details. |

A refusal of a response Mooring handles by itself is recorded at most once an hour for the same
action, target and reason: the response, its `siem.response` event, its timeline entry and its
audit record. The block list still counts each refused block and writes its `siem.block_refused`
event.

## The block list

The block list holds the addresses and ranges the edge refuses, each until a set time. It has
automatic blocks (placed by automated response) and manual blocks (placed by an owner). It is on
`/security/blocks` (**Blocked addresses**, linked from the Responses page), which lists up to
1,000 blocks in force and the 50 most recent refusals.

### Automatic blocks

- An automatic block is one IPv4 address or one IPv6 /64, for 5 minutes at least.
- The first block lasts the rule's block length, at most
  `security_logs.response.max_block_duration`.
- A repeat is an automatic block of an address whose previous automatic block was placed less than
  30 days ago. It lasts 4 times the length the previous automatic block was placed with (or the
  rule's length when that is longer), at most `security_logs.response.max_block_duration`. With a
  1 hour rule and the default 24h: 1h, 4h, 16h, 24h.
- An automatic request in the last 2 minutes of an automatic block is a repeat: the block is
  placed again from that time, with the next length. Its `siem.block` event has the action
  `applied`.
- Extensions and manual blocks don't count: a repeat multiplies the length the previous automatic
  block was placed with, not its extended length, and a manual block of the address leaves the
  repeat history as it is.
- An owner's **Remove** or **Unblock**, and a false-positive incident, reset the address's repeat
  history: its next automatic block is the first step again.
- An automatic request for an address with a manual block in force extends the block to the
  rule's length (at most `security_logs.response.max_block_duration`) from that time, when that
  is later than its end. The block stays manual. A manual block is never placed again as a repeat.
- When the block list can't be read to check how long a block has to go, the request extends an
  automatic block in the same way.
- The **Times blocked** column counts the automatic blocks of the address placed within 30 days of
  each other (0 for a manual block of an address without one).
- Mode `off` at startup, and **Pause all responses**, remove every automatic block. Manual blocks
  stay. The repeat history is kept.

### Addresses that are never blocked

A block, manual or automatic, that overlaps one of these is refused:

| Addresses | Refusal |
|---|---|
| Loopback, private (RFC 1918), link-local, shared (100.64.0.0/10), multicast, reserved and unspecified IPv4 ranges; every IPv6 address outside `2000::/3` | `local` |
| This server's own addresses (read every 5 minutes) | `local` |
| `ip_allowlist`, as in force (a reload included) | `allowlist` |
| The allowed CIDRs of every active API token, as read at the last start or reload | `token_cidr` |
| `edge.trusted_proxies` and the top-level `trusted_proxies` | `trusted_proxy` |
| Cloudflare's published ranges (built into Mooring) | `cdn` |
| `security_logs.blocking.never_block` | `never_block` |
| The address each signed-in dashboard session signed in from | `session` |
| Your own address, for a block placed with the **Block an address** form | `self` |

The edge checks the list again when it renders its config, and leaves out an entry that overlaps
`ip_allowlist`, `edge.trusted_proxies`, Cloudflare's ranges or a non-public range.

### Refusals

| Code | Meaning |
|---|---|
| `invalid` | Not an IP address or CIDR. |
| `width` | Manual: wider than /24 (IPv4) or /48 (IPv6). Automatic: not one IPv4 address or an IPv6 /64. |
| `duration` | The length is outside the allowed range (a manual block: 5 minutes to `security_logs.blocking.manual_max_duration`). |
| `no_edge` | Mooring doesn't run the edge (`edge.mode: external`), or no usable Caddy is on the server. |
| `old_caddy` | Automatic: the running Caddy is older than 2.11. |
| `exempt` | Automatic: an owner unblocked the address or a range that contains it, or its incident was a false positive, recently. |
| `full` | The blocks of that kind in force are at their cap. A block whose time ran out doesn't count. |
| `local`, `allowlist`, `token_cidr`, `trusted_proxy`, `cdn`, `never_block`, `session`, `self` | The block overlaps an address that is never blocked (above). |

Refusals are counted per address and reason under **Recent refusals**. They are kept for 30 days
after the last one, at most 5,000.

### Suspended blocks

A block in force that comes to overlap a never-blocked address (an owner signs in from it, an
`ip_allowlist` entry is added) is **suspended**: the edge doesn't apply it, and it covers nothing.
It is applied again when the overlap ends, until its time runs out. The list is checked every
minute. A suspended block is stored as such: after a restart it stays suspended until the first
check.

### When a change takes effect

- The edge takes the block list at most once a minute. A change after a quiet minute is applied at
  once; further changes within the minute are applied together when it ends.
- A block whose time ran out is removed from the edge within about 2 minutes.
- The edge reloads its config for each change of the list. WebSocket connections through the edge
  are closed by a reload and have to reconnect.
- When the edge doesn't take the list 3 times in a row, a `warning`
  [`security_blocking` alert](#alerts) is sent; it is resolved when the edge takes the list again,
  also after a restart. The attempt is repeated every minute.

## What a blocked client gets

A request from a blocked address whose path has a `.` or `..` segment followed by `;` or `\`, a segment that starts with `;`, or a `.` or `..` segment after a `\`, or
whose target doesn't start with `/`, gets the path guard's `404`
([Dot segments with a semicolon or backslash](./edge-and-tls.md#dot-segments-with-a-semicolon-or-backslash)).
Every other HTTP and HTTPS request through the edge from a blocked address is answered:

```
HTTP/1.1 403 Forbidden
Content-Type: text/plain; charset=utf-8
Cache-Control: no-store

403 Forbidden
```

- The block applies to every app route, catch-all routes and unknown host names included. The
  response names no rule and no reason.
- The dashboard's route comes before the block list and admits only `ip_allowlist` addresses,
  which are never blocked.
- The path guard's `404` for such a request is marked in the access log with Caddy 2.8.0 or later,
  and counts for `edge.guarded_path`, whose block request can place the block again or extend it
  ([Automatic blocks](#automatic-blocks)).
- ACME HTTP-01 challenges are answered before any route.
- Blocked requests are in the security logs (`src:edge f.status:403`). They are not counted in the
  edge metrics that drive auto-scaling and are not written to the [route error log](./errors.md).

## Early data and the Caddy version

With any mode other than `off` (the default `block` included), the edge refuses HTTP/3 0-RTT
(early data), as it does with `edge.trusted_proxies`: in early data the client's address is not
verified yet.

Refusing early data needs Caddy 2.11 or later. With the mode not `off`, Mooring reads the running
Caddy's version at startup and at every start of the Caddy process. Automatic blocks follow the
binary that runs, without a restart of Mooring:

- 2.11 or later: automatic blocks are placed.
- Older, or the version can't be read, and no `edge.trusted_proxies`: automatic blocks are refused
  (`old_caddy`) and recorded as refused responses. Recommendations, manual blocks and sign-outs
  still work. When Caddy falls back to an older binary, such as the system `caddy`, automatic
  blocks stop, and they start again when a 2.11 or later build runs.
- With mode `off` and no `edge.trusted_proxies`, the edge doesn't refuse early data.

Mooring logs each change once:

| Level | Message |
|---|---|
| `WARN`, with `why` | `automated response: automatic blocks are refused until the edge can refuse QUIC 0-RTT` |
| `INFO` | `automated response: automatic blocks are made again; the edge refuses QUIC 0-RTT` |

The Blocked addresses page shows the automatic blocks as `Not placed: <reason>`:

| Reason | When |
|---|---|
| `the running Caddy is <version>, older than 2.11.0; run sudo mooring setup to upgrade it` | The running Caddy is older than 2.11. |
| `the running Caddy's version couldn't be read: …` | `caddy version` failed. |
| `the running Caddy's version hasn't been read yet` | Caddy has started on a file whose version Mooring is still reading. A block refused in that moment is not made again once the version is read. |
| `the edge doesn't refuse QUIC 0-RTT while automated response is off (security_logs.response.mode)` | The mode is `off`. |
| `Mooring doesn't run the edge on this host: …` | `edge.mode: external`, or the managed edge doesn't run on this host (the start log has `managed edge not owned on this host`). |

HTTP/3 with the mode not `off`:

- From each start of Caddy, on any Caddy version, the edge serves HTTP/1.1 and HTTP/2 only. HTTP/3
  opens when Mooring has read the running Caddy's version and applied the config again.
- When Caddy starts on a file whose version Mooring hasn't read before, the app routes are applied
  at once, without HTTP/3 and the 0-RTT setting, then again once the version is read.
- When the version can't be read, HTTP/3 stays off until a later start of Caddy reads it. The
  lines `automated response: automatic blocks are refused until the edge can refuse QUIC 0-RTT`
  and `edge: path-guard answers are not marked in the access log, …` then have
  `http3="off until the next Caddy launch reads its version"`.

To fix an old Caddy:

1. Run `sudo mooring doctor`. With the mode set to `recommend`, `block` or `enforce`, its `caddy`
   check fails, naming
   `security_logs.response`. With the default mode it warns:
   `! caddy  v<version> at <path> is older than 2.11.0 — automatic blocks are refused until the edge runs Caddy 2.11.0 or newer (security_logs.response.mode is block by default)`.
2. Run `sudo mooring setup --yes`. It upgrades the system Caddy; when that is still older than
   2.11, it installs a current build as `<data_dir>/bin/caddy`, also with the default mode
   ([The Caddy build with the DNS plugin](./edge-certificates.md#the-caddy-build-with-the-dns-plugin)).
3. Run `sudo systemctl restart mooring`.

## Behind a CDN or proxy

- Without `edge.trusted_proxies`, the edge sees the proxy's address for every request, and blocks
  match that address. Cloudflare's ranges are never blocked: an automatic block of one is refused
  (`cdn`), and a `warning` `security_blocking` alert says to set `edge.trusted_proxies`, at most
  once a day.
- With `edge.trusted_proxies` (see
  [Proxies and load balancing](./edge-proxies-and-load-balancing.md)), detections and blocks use
  the client address the trusted proxy reports, and the proxies' own addresses are never blocked.
- A proxy or load balancer other than Cloudflare isn't known to Mooring. Without
  `edge.trusted_proxies`, the tripwire (`edge.guarded_path`) and the other edge rules see the
  proxy as the client of every request, and the default `block` mode blocks the proxy's address:
  every visitor who arrives through it gets `403` for up to 24 hours. Set `edge.trusted_proxies`
  for the proxy (and `edge.client_ip_header` when it reports the client in another header than
  `X-Forwarded-For`), or set `security_logs.response.mode: recommend`. Listing its addresses in
  `security_logs.blocking.never_block` stops the blocks, and the rules still see the proxy as the
  client.

## L4 listeners

With `security_logs.blocking.l4: true`, the
[L4 load balancer](./edge-proxies-and-load-balancing.md) refuses new TCP connections and UDP
sessions from blocked IPv4 addresses on every `forward: proxy` listener. It is off by default.

1. Check that `edge.l4_enabled` is `true` and nginx with the stream module is installed.
2. Set `security_logs.blocking.l4` to `true` with `sudo mooring config edit` and restart Mooring.
3. Open **Blocked addresses**. The **L4 listeners** card shows **Filtered**. **Not filtered**
   comes with the reason: `edge.l4_enabled is off`,
   `the L4 load balancer doesn't run on this host: …`, or that Mooring doesn't run the edge.

Not filtered:

- Connections that are already open.
- IPv6 addresses: blocked IPv6 ranges are left out of the L4 list.
- `forward: kernel` listeners: Docker forwards those ports, not nginx.
- SSH and every other port the server opens itself. Use Fail2Ban or the host firewall.

The page's **Not filtered by Mooring** list names each L4 port that is not filtered, with the
reason. When nginx refuses its config with the block list, the listeners are served without it,
and the apply counts as failed (the `security_blocking` alert after 3 in a row).

## Fail2Ban

Mooring does not install, configure or run Fail2Ban, and its block list does not change the host
firewall. The two keep separate lists.

| | Mooring's block list | Fail2Ban |
|---|---|---|
| Acts on | HTTP and HTTPS requests through the edge (answered `403`); L4 `forward: proxy` listeners with `security_logs.blocking.l4`. | The ports its jails cover, in the host firewall. |
| Does not act on | SSH and every other port the server opens itself. | Nothing in Mooring's block list. |
| Never blocks | The addresses in [Addresses that are never blocked](#addresses-that-are-never-blocked). | Only what its own `ignoreip` lists. |

What Mooring does with Fail2Ban:

- It reads Fail2Ban's log (`security_logs.host_logs.fail2ban_log`, default
  `/var/log/fail2ban.log`) and records each ban and unban as a `fail2ban.ban` or `fail2ban.unban`
  [event](./security-logs.md#kinds), with the address and the jail.
- The rule `fail2ban.ban_burst` fires on 20 bans in one jail in 10 minutes. It has no response.
- A Fail2Ban ban places nothing on Mooring's block list, and a Mooring block bans nothing in
  Fail2Ban.

Running both:

- An address can be banned by both. **Remove** in Mooring lifts only Mooring's block; a
  false-positive incident and the 24-hour exemption apply to Mooring's automatic blocks only.
  Unban the address in Fail2Ban separately.
- The edge's access log is not written to a file, so a Fail2Ban jail can't read it. Use Mooring's
  rules and block list for requests through the edge.
- A jail that reads an app's own log sees the address the app was given. Behind a CDN or proxy
  without `edge.trusted_proxies`, that is the proxy's address: banning it cuts off every visitor
  who arrives through that proxy. Mooring refuses a block of a Cloudflare address (`cdn`) or a
  trusted proxy (`trusted_proxy`); Fail2Ban does not.

What to configure:

1. Keep Fail2Ban for SSH and other ports the edge doesn't serve.
2. Add your own addresses, and the addresses of any CDN or proxy in front of the server, to
   Fail2Ban's `ignoreip`.
3. Behind a CDN or proxy, set `edge.trusted_proxies`.
4. Check that Mooring reads the Fail2Ban log: `host:fail2ban` shows **Collecting** on the
   Security logs page (see [Host log access](./security-logs.md#host-log-access)).

## False positives and exemptions

Marking an [incident](./security-incidents.md#mark-a-false-positive) a false positive, with or
without a mute:

- removes the automatic blocks placed for it;
- exempts every address automatically blocked for it from automatic blocks for 30 days (also one
  whose block already ran out), and resets their repeat history;
- dismisses its waiting recommendations;
- adds a `response` entry to the incident's timeline
  (`false positive: lifted 1 automatic block, dismissed 0 recommendations`).

Blocks an owner placed or took over, an applied recommendation included, are not removed. When
the blocks can't be removed, the incident is still marked and the page says so: remove them on
the Blocked addresses page.

An exemption applies to automatic blocks only (refusal `exempt`). A manual block can still be
placed.

## Events

With security logs on, responses and block changes are written as security events, searchable,
exported and archived like any other. They are never evaluated by the rules.

| Kind | `lvl` | `f` | Other fields |
|---|---|---|---|
| `siem.response` | `warn` for applied, refused and failed; else `info` | `action` (`block`, `revoke`), `target`, `state`, `rule`, `duration_s`, `response_id`, `automatic`; `reason`, `detection_id`, `incident_id`, `by` when set | `ip` for a block of one address; `actor` for a sign-out; `msg` says what happened (`blocked 203.0.113.7/32 for 1h`) |
| `siem.block` | `info` | `action` (`applied`, `extended`, `expired`, `removed`, `suspended`, `resumed`), `prefix`, `source` (`auto`, `manual`), `until`; `rule`, `incident_id`, `why` when set | `ip` for one address; `actor`: the owner who placed or removed it |
| `siem.block_refused` | `warn` | `prefix`, `code`, `source`; `rule` when set | `ip` for one address; `actor`: the owner who asked |

```
kind:siem.response f.state:applied
kind:siem.block f.action:removed
kind:siem.block_refused f.code:cdn
```

- A sign-out's `siem.response` event names the account in its stored form, in `actor`, `f.target`
  and `msg`: the user name, or its keyed hash when the user name is an email address. The
  Responses page, the incident's timeline, the audit log and the alert have the user name.
- When more than 100 blocks expire or are removed at once, the first 100 get an event each and one
  more event counts the rest (`f.count`).
- An incident's timeline gets a `response` entry for each response about it
  (`blocked 203.0.113.7/32 for 1h`, `recommended signing alice out`,
  `block of 203.0.113.7/32 refused: hourly_cap`), at most 100 per incident.
- A request that only updates a waiting recommendation, and a request that is dropped, get
  neither an event nor an entry.

## Audit log

| Action | Recorded when | Actor |
|---|---|---|
| `security_response` | Mooring applies a response by itself, or it is refused or fails. The detail has the action, state, reason, rule and length or session count. | `siem` |
| `security_response` | Automatic blocks were removed at startup or by the 10-minute retry, because the mode is `off` or paused. The detail has the count. | `siem` |
| `security_response_apply`, `security_response_dismiss` | An owner applies or dismisses a recommendation. | the owner |
| `security_response_pause` | An owner pauses responses or lifts the pause. The detail has `level=<level>`, and `result=ok lift=error` when the automatic blocks weren't removed yet. | the owner |
| `security_block_add`, `security_block_remove` | An owner places or removes a block. The detail has the prefix and length, never the reason. | the owner |

## Alerts

Both kinds go to every enabled channel (see [Alerts](./alerting.md)). Every `security_blocking`
alert has the target `blocklist`. A `security_response` alert has the target `security-logs`, or
`respond` when automated response couldn't start. A placed block sends no alert.

| Kind | Level | Sent when |
|---|---|---|
| `security_response` | `critical` | A Mooring account was signed out, automatically or by an owner applying a recommendation. The message names the user, the number of sessions ended, the rule and the detection's summary. |
| `security_response` | `warning` | Automatic blocks or sign-outs reached their hourly cap. At most once an hour per action. |
| `security_response` | `warning` | Automated response couldn't start. Nothing is blocked or signed out automatically until Mooring is restarted with the cause fixed. Resolved by the next start at which it starts. |
| `security_blocking` | `warning` | The edge didn't take the block list 3 times in a row. Resolved by the next apply that works, also after a restart. |
| `security_blocking` | `warning` | The automatic blocks in force reached `security_logs.blocking.max_entries`; new automatic blocks are refused. At most once an hour. Resolved when they are below it again. |
| `security_blocking` | `warning` | An automatic block of a CDN address was refused. At most once a day. |
| `security_blocking` | `warning` | The block list couldn't be read at startup. No address is blocked until Mooring is restarted with the cause fixed. Resolved by the next start at which it is read. |

## Configuration

The keys this page documents, in `/etc/mooring/config.yaml`, with the default mode and two example
`never_block` entries. The other values are the defaults.

```yaml
security_logs:
  response:
    mode: block                       # off, recommend, block (the default when unset) or enforce
    max_blocks_per_hour: 60
    max_revokes_per_hour: 3
    max_block_duration: 24h
  blocking:
    max_entries: 1000
    manual_max_duration: 30d
    l4: false
    never_block:
      - 198.51.100.10
      - 2001:db8:10::/48
```

| Key | Default | Range | Meaning |
|---|---|---|---|
| `security_logs.response.mode` | `block` | `off`, `recommend`, `block`, `enforce` | See [The response mode](#the-response-mode). Any other value refuses startup. Unset is `block` while detection runs; written empty (`mode:`, `mode: ""`, `mode: ~`) counts as unset. |
| `security_logs.response.max_blocks_per_hour` | `60` | `1`–`1000` | Automatic blocks placed in an hour. |
| `security_logs.response.max_revokes_per_hour` | `3` | `1`–`100` | Automatic sign-outs in an hour. |
| `security_logs.response.max_block_duration` | `24h` | `1h`–`7d` | The longest automatic block, also for repeats. |
| `security_logs.blocking.max_entries` | `1000` | `1`–`10000` | Automatic blocks in force. |
| `security_logs.blocking.manual_max_duration` | `30d` | `1h`–`30d` | The longest manual block. |
| `security_logs.blocking.l4` | `false` | | `true`: see [L4 listeners](#l4-listeners). With `edge.l4_enabled` off, Mooring logs a `config:` warning at startup. |
| `security_logs.blocking.never_block` | `[]` | 256 entries | IP addresses and CIDRs that are never blocked. An entry that is neither refuses startup. |

- Every key is read at startup: restart Mooring after a change (`sudo systemctl restart mooring`).
- A number or duration outside its range is clamped. With security logs on, Mooring logs a
  `config:` warning at startup saying which value it used
  (`security_logs.response.max_block_duration 30d is out of range; using 7d`).
- The `security_logs.blocking` keys apply with security logs off too.

## Storage

- Blocks and refusals (tables `edge_blocks`, `edge_block_refusals`), responses and the pause
  (`security_responses`, `security_response_pause`) are in Mooring's database, so the
  [Mooring-state backup](./backup-and-recovery.md) and `mooring restore` include them. A restored
  block whose time has not run out is in force again.
- A block's row is kept until the block ended more than 30 days ago and its exemption ran out. It
  holds the address's repeat history and whether the block is suspended.
- Each rule's response is stored with the rule's other settings (table `security_rules`).
