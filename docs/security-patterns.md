# Log patterns

Mooring groups the log lines of each app service, and the server's unclassified host log lines,
into **patterns**: templates with the variable parts masked. After a source's learning period, a
template seen for the first time is reported as new, and a sharp rise of a known one as a spike.
The reports are [detections](./security-detections.md) of the four `pattern.*` rules. This page
covers reading patterns, setting their state, and the reference for templates, rules and limits.

Log patterns are on by default and run whenever detection is on. Only an **owner** can see
patterns and change their state.

Before you start: [detection](./security-detections.md) is running, and at least one app service
or the host log has written lines since Mooring started.

---

## Review patterns

1. Open **Security logs** in the sidebar, then the **Patterns** tab (`/security/patterns`).
2. Read the cards: **Patterns** (and the number of sources), **Lines mined** since Mooring
   started, **CPU budget used** in the last minute, and **Lines not mined**.
3. Filter the list with **App**, **Service**, **State**, **Level** and **Host only**; sort by
   `Last seen`, `Most lines in 24 hours` or `Newest first`. The list shows 50 patterns a page, and
   the first page updates every 30 seconds.
4. Select a pattern. Its page (`/security/patterns/<id>`) shows the template, the sample line,
   the state, the highest level, the source, the first and last time, the lines per hour for the
   last 7 days and its 20 newest detections.
5. Select **Find events** to search the Security logs for the pattern's lines.

What the page shows:

| You see | Meaning |
|---|---|
| `No patterns yet` | No line has been sorted into a pattern yet. |
| `Still learning, so no new patterns are reported for them yet:` and a list of sources | Those sources are in their [learning period](#learning-period) (at most 50 are listed). |
| `N counted only (over budget or a template cap)` under **Lines not mined** | Lines counted without making a template: see [CPU budget](#cpu-budget) and [Limits](#limits). |
| `N dropped (queue full)` | Lines dropped while the miner was paused over its budget. |
| **Log patterns are off** | Set `security_logs.detection.patterns.enabled` to `true` and restart Mooring. |
| **Detection is off** | See [Security detections](./security-detections.md#review-a-detection). |

- A service filter needs its app (`A service needs its app.`), and **Host only** can't be combined
  with an app (`Pick an app or the host, not both.`).
- **Find events** searches the source (`app:<slug> svc:<service>`, or `src:host`) and up to 6
  constant parts of the template as text, the longest first, from a minute before the pattern's
  first line to a minute after its last. Lines of other patterns that share that text match too.
- A part with a control character or a Unicode format character (a zero-width space, a
  bidirectional override) is left out of that search.

## Set the state of a pattern

1. Open the pattern's page.
2. Under **State**, select one of the buttons:

   | Button | Sets | Page shows |
   |---|---|---|
   | **Mark expected** | `expected` | `Marked as expected: the pattern rules stay silent for it.` |
   | **Ignore spikes** | `ignored` | `Spikes ignored: the spike rule stays silent for it.` |
   | **Watch again** (**Keep watching** for a new pattern) | `learned` | `Watching again: the pattern rules report it again.` |

3. The list shows the new state. A state can't be set to `new`.

| State | Meaning | `pattern.new`, `pattern.new_error` | `pattern.spike` |
|---|---|---|---|
| `learned` | Seen while its source was learning, or put back to watching by an owner. | not reported | reported |
| `new` | First seen after its source's learning period. | reported once | reported |
| `expected` | An owner marked it normal. | not reported | not reported |
| `ignored` (shown as **Spikes ignored**) | An owner switched its spikes off. | reported once, when it was new and not reported yet | not reported |

- **Keep watching** on a new pattern that is not reported yet cancels its report.
- A state change is recorded in Mooring's audit log (action `security_pattern_state`).
- The `expected` and `ignored` states an owner set are also kept apart from the templates, by
  template ID: at most 2,000, the ones set longest ago dropped first. A template that was
  forgotten and is made again by the same line has its owner's state again.

## Exclude an app or lower the CPU budget

1. Run `sudo mooring config edit` and set the keys in [Configuration](#configuration): add the
   app's slug to `security_logs.detection.patterns.exclude_apps`, or lower
   `security_logs.detection.patterns.max_cpu_percent`.
2. Run `sudo systemctl restart mooring`.
3. Open the **Patterns** tab. The excluded app's line counts stop rising; **CPU budget used**
   is shown against the new budget.

Patterns already learned for an excluded app stay until they are forgotten (see
[Limits](#limits)).

## What is mined

| Source | Lines | Scope |
|---|---|---|
| An app service | Every [security log](./security-logs.md) event of the app (`src:app`) with a message, whatever its kind. | `app:<slug>/<service>`: one per service of each app. |
| The host | Host events of kind `log` (lines of the host logs that are no SSH, sudo, su, account or Fail2Ban event). A systemd journal line is mined only when root sent it. | `host` |

Not mined: the edge's access log, Mooring's own events, `siem.*` events, events without a message,
the apps in `security_logs.detection.patterns.exclude_apps`, and events older than 24 hours or
more than 5 minutes ahead of the server clock.

A line is the event's `msg` after [redaction](./security-logs.md#redaction): its first 1024 bytes.
Each scope has its own templates and its own learning period. The dashboard calls a scope a
source.

## Templates

A line is split at whitespace and control characters into tokens. ANSI colour sequences are
skipped. Of a line with more than 64 tokens, the first 63 are kept and the rest is one `<*>`. The
variable part of each token is replaced by a mask:

| Mask | Replaces |
|---|---|
| `<NUM>` | A decimal number, with an optional sign, fraction, exponent and unit (`12`, `3.5ms`, `80%`, `10MiB`), or a duration such as `1h2m3.5s`. |
| `<HEX>` | `0x` and hex digits, or at least 8 hex digits. |
| `<UUID>` | A UUID. |
| `<IP>` | An IPv4 address with an optional port or prefix length, or an IPv6 address (bare, in brackets with an optional port, or with a prefix length). |
| `<TS>` | An RFC 3339 time, a date (`2026-11-25`, `2026/11/25`) with an optional time, or a clock time (`08:14`, `08:14:03.120`), with an optional zone. |
| `<HASH>` | A keyed hash written by redaction (`h:` and 16 hex digits). |
| `<B64>` | At least 20 base64 or base64url characters with an upper-case letter, a lower-case letter and a digit. |
| `<STR>` | A quoted run (`"…"` or `'…'`), spaces included, when the quote opens the token or the value of a `key=`. |
| `<LONG>` | Any other token longer than 32 bytes, and a masked token longer than 64 bytes. |
| `<*>` | A position where the lines of the template differ. |

- A `key=value` token keeps `key=`, and its value is masked like any token (`user_id=<NUM>`,
  `path=<STR>`, `level=info`). The key is letters, digits, `_`, `.` and `-`, starting with a
  letter or `_`, at most 32 bytes.
- Leading brackets and trailing brackets and punctuation stay around a mask: `(12ms),` is
  `(<NUM>),`.
- A line joins the most similar template among those with the same number of tokens and the same
  first two tokens, when at least half of its tokens are the template's. The template keeps the
  tokens they share and has `<*>` elsewhere. Otherwise the line starts a template of its own.
- For the first two tokens, a token with a digit counts as any, and a `key=value` token is
  compared by its key.

```
user=<STR> signed in from <IP> in <NUM>
GET <*> <NUM> <NUM>
job <UUID> failed after <NUM> attempts
```

A template's text is at most 512 bytes. Its ID is `p` and 16 hex digits, derived from the scope and
the template's first text: the same on every server and across restarts.

## Learning period

A scope learns from its first mined line for the `learn` of the new-pattern rules: 7 days by
default.

- A template first seen while its scope learns has the state `learned` and is never reported as
  new.
- `pattern.new`'s `learn` applies to a template whose first line is below `warn`,
  `pattern.new_error`'s to one whose first line is at `warn` or above.
- `pattern.churn` doesn't fire while a scope learns (the longer of the two `learn` values).

## Rules

| ID | Name | Severity | Fires when |
|---|---|---|---|
| `pattern.new` | New log pattern | low | A template whose highest level is below `warn` is first seen after its scope's learning period. |
| `pattern.new_error` | New error log pattern | medium | The same, for a template whose highest level is `warn`, `error` or `critical`. |
| `pattern.spike` | Log pattern spike | medium | A known template has far more lines in a short time than usual at that time of day. |
| `pattern.churn` | Log pattern churn | medium | A scope makes new templates faster than the limits allow. |

The rules are built-in rules of type `baseline`: they can be switched off, snoozed, tuned and
reset on the Rules page (see [Tune a built-in rule](./security-detections.md#tune-a-built-in-rule)).
Their queries aren't evaluated.

| Rule | Parameter | Default | Range | Meaning |
|---|---|---|---|---|
| `pattern.new`, `pattern.new_error` | `count` | 1 | 1–100000 | Lines the template needs before it is reported. |
| | `window` | 5m | 1m–24h | The settle time: the template is reported this long after its first line. |
| | `learn` | 7d | 1h–30d | The scope's learning period. |
| `pattern.spike` | `count` | 100 | 1–100000 | Lines of the template in the window, at least. |
| | `window` | 10m | 1m–1h | The time the lines are counted over. |
| | `factor` | 5 | 1.5–1000 | Times the usual count the lines must exceed. |
| | `learn` | 3d | 1d–7d | How old the template must be (since its first line). |
| `pattern.churn` | `count` | 1 | 1–100000 | Lines past the scope's limits, at least. |

### New patterns

A template first seen after its scope's learning period has the state `new`. It is reported once,
`window` after its first line, when it has at least `count` lines: by `pattern.new_error` when a
line of it was at `warn` or above by then, else by `pattern.new`.

```
log pattern p3f9a1c0b7d2e4a68 — new in shop/web: 3 lines in 5m (error)
```

- A template an owner sets to `expected` or `learned` before it is reported is not reported. One
  set to `ignored` is still reported: `ignored` switches off its spikes only.
- A template that settles while its rule is switched off is not reported, also after the rule is
  switched on again.
- Every new template is reported, also the ones a deploy brings.
- Each of the two rules reports at most 40 templates per clock hour, the oldest first. The others
  are reported in the following hours.
- A new template [forgotten for room](#limits) before its report: when it had settled and had
  `count` lines, and its rule is on, it is reported at that time if the hour has reports left;
  otherwise it is not reported and Mooring logs a warning. A template forgotten before it settled
  is not reported.

### Spikes

`pattern.spike` fires for a template whose first line is `learn` ago or more when its lines in the
last `window` are at least `count` and more than `factor` times its usual count.

```
log pattern p3f9a1c0b7d2e4a68 — shop/web: 480 lines in 10m, usually about 12
```

- The usual count is the highest of three medians, scaled to the window: the median of the
  template's hourly counts at the same local hour of the day on the previous 7 days, and the same
  for the hour before it and for the hour after it. Of an even number of hours a median is the
  higher of the two middle counts.
- Only hours Mooring watched whole count: not the hour Mooring started in, not hours it was
  stopped, not hours in which lines were dropped or left unmined over the
  [CPU budget](#cpu-budget), and not hours before the template's first line.
- Each of the three medians needs at least 3 such hours. An hour of the day with fewer has no
  median; when none of the three has one, the rule doesn't fire.
- A template fires at most once per `window`. Hours are in the server's local time zone.

### Churn

A scope makes at most 20 new templates per clock minute and 100 per clock hour. Lines that would
start a template past those limits, or past the scope's other [limits](#limits), are counted and
not sorted into a pattern. Once the scope has learned, `pattern.churn` fires when `count` such
lines have accumulated, at most once every 10 minutes per scope. Its key is the scope.

| Lines counted since the last report | Summary |
|---|---|
| Past the new-template limits only | `new log patterns past the cap (20 a minute, 100 an hour); N lines not sorted into a pattern` |
| No room for a new template only | `no room left for new log patterns; N lines not sorted into a pattern` |
| Both | `new log patterns past the cap (20 a minute, 100 an hour) and no room left for new ones; N lines not sorted into a pattern` |

```
log scope app:shop/web — new log patterns past the cap (20 a minute, 100 an hour); 37 lines not sorted into a pattern
```

## Detections and alerts

- A pattern detection's key is the pattern's ID (`pattern.churn`: the scope). The detection names
  the app and service. Its page has **View the log pattern** in place of **Find related events**;
  with `security_logs.detection.patterns.enabled: false` it has neither.
- The summary holds the scope and the counts, never the template or a line's text. Alerts and
  `siem.detection` events carry the summary only.
- Pattern detections join no [incident](./security-incidents.md).
- With the default severities (low and medium) no alert is sent: the detections are on the
  Detections page and the pattern's page only. A rule raised to `high` or `critical` on its
  **Edit** page sends `security_detection` alerts with the limits in
  [Severities and alerts](./security-detections.md#severities-and-alerts).
- The pattern rules have no [response](./security-responses.md).

## Sample line

Each pattern keeps one sample: a redacted line of it, at most 512 bytes, shown on the pattern's
page only.

- It is replaced by a newer line at most once an hour.
- It is removed once it is older than `security_logs.hot_retention` (checked every hour, and when
  Mooring starts).
- With `security_logs.detection.patterns.enabled: false`, every stored sample is removed when
  Mooring starts.

## CPU budget

Mining runs in one background worker with a CPU budget:
`security_logs.detection.patterns.max_cpu_percent` of one CPU core (default 5), measured per
second.

- Over the budget in a second: a line is counted only when it fits a template it was sorted into
  before. Other lines are counted as not mined; no template is made or changed.
- Over twice the budget in a second: the worker pauses until the second ends. Lines wait in a queue
  of 4,096 lines (4 MiB); when it is full, new lines are dropped and counted.
- An hour in which lines were dropped, or left unmined over the budget, is not used as a spike's
  history.

Collection, search and the other detection rules are not affected.

## Limits

| What | Limit |
|---|---|
| Scopes | 1,000; lines of further scopes are not mined. |
| Templates per scope | 500 |
| Templates in all | 10,000 |
| New templates per scope | 20 a minute, 100 an hour |
| Templates of one shape (same token count and first two tokens) | 64; a further line counts for the most similar one, or is not sorted. |
| Tokens per line | 64 |
| Line length mined | 1,024 bytes |
| Hourly counts kept per template | 8 days |
| A template without a line | Forgotten after 30 days; one marked `expected` or `ignored`, after 400 days. |
| A scope without a template | Dropped 30 days after its last line. |
| Owner's states kept apart from the templates | 2,000 |
| New-pattern detections per rule | 40 an hour |

Past the template limits, the template used least recently is forgotten, in this order:

1. The templates seen in one hour only; of those, the new templates not reported yet go last.
2. The templates seen in two or more hours, which take at most three quarters of the places.
3. The templates marked `expected` or `ignored`.

A forgotten template that comes back is a new template; one that was marked `expected` or
`ignored` and comes back from the same line has that state again.

## Storage

- Templates, their states, counts and samples, each scope's start and the time of its last line
  (to the day), the states an owner set, and the hours watched are in
  `<data_dir>/security-logs/detect.db`, with the detections.
- New and changed templates and state changes are saved every second (at most 128 a second, an
  owner's state changes first). Counts are saved when an hour ends, every 10 minutes and when
  Mooring stops; after Mooring was killed, the counts are those of the last save.
- A row that can't be read is dropped, and learned again.
- Deleting an app deletes its patterns, also with
  `security_logs.detection.patterns.enabled: false`, and the app's lines are not mined for 10
  minutes after. After a start, the patterns of apps that no longer exist are removed.

Clock changes: when the server clock is set back into an hour Mooring already closed (a step of
more than 2 minutes back across the start of an hour), the hours watched start again: the hourly
history is not used, and spikes need 3 watched hours again. Templates, their states and the
owner's states are kept. Stored times more than 2 minutes after the clock are set to the clock.

Upgrades: after an upgrade that changes how lines are split or masked, every scope learns again
for 24 hours. Templates, their counts and their states are kept; a template first seen in those
24 hours is `learned`, not `new`.

## Configuration

```yaml
security_logs:
  detection:
    patterns:
      enabled: true
      max_cpu_percent: 5
      exclude_apps: []
```

| Key | Default | Range | Meaning |
|---|---|---|---|
| `security_logs.detection.patterns.enabled` | `true` | | `false`: lines are not mined and the `pattern.*` rules don't fire. |
| `security_logs.detection.patterns.max_cpu_percent` | `5` | `1`–`25` | The miner's share of one CPU core. A value outside the range is clamped, with a `config:` warning at startup. |
| `security_logs.detection.patterns.exclude_apps` | `[]` | 256 app slugs | Apps whose lines are not mined. A value that is no app slug (lowercase letters, digits, `_` and `-`) refuses startup. |

- An app is excluded in `config.yaml` only.
- `security_logs.detection.enabled: false` or `security_logs.enabled: false` turns log patterns
  off.
- The keys are read at startup: restart Mooring after a change (`sudo systemctl restart mooring`).
