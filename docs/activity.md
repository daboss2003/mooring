# The Activity page

The **Activity** page lists the warnings and errors Mooring logged in the last 24 hours. They are
the `WARN` and `ERROR` lines of Mooring's own log (`sudo journalctl -u mooring`).

See also: [Alerts](./alerting.md) · [The Server tab](./server-tab.md)

---

## What it shows

Warnings and errors from deploys and image builds, vulnerability scans, backups, git fetches,
auto-scaling, self-healing and the edge. An app's own log output is not listed here; see
[service trends and logs](./service-trends-and-logs.md).

| Column | Content |
|---|---|
| **Level** | `WARN` or `ERROR`. |
| **Event** | What happened. |
| **Details** | The fields of the event. |
| **Count** | How often the event occurred. Repeats of one event are one row. |
| **Last seen** | When it last occurred, and when it first did. |

The page is read-only.

## Limits

- Events are kept for 24 hours.
- At most 500 different events are kept. Beyond that, the oldest are dropped.
- Events are stored in `<data_dir>/events.jsonl`, not in Mooring's database, and are kept across a
  restart.
- There is nothing to configure.

## Activity, alerts and the audit log

| Page | Content |
|---|---|
| **Activity** | Recent warnings and errors. Always on. |
| [**Alerts**](./alerting.md) | Messages Mooring sends to your channels. Off until turned on. |
| **Audit log** | The record of sign-ins and actions (deploys, deletes, setting changes). |
