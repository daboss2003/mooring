# Security logs

Mooring collects security-relevant events from your apps, the edge, itself and the server into one
log. Secrets and personal data are removed before anything is stored. The last 14 days are kept
and searchable on the server; with an S3 bucket configured, every hour is also uploaded encrypted
and kept for a year. This page covers collection, search, export, the archive and the event
format.

Security logs are on by default. Only an **owner** can search or export them. For how this page
fits with detection, incidents and responses, see [Security monitoring](./security-overview.md).

Before you start: Mooring is installed and running, and you can sign in to the dashboard as an
owner. Nothing else has to be configured.

---

## Check that collection works

1. Open **Security logs** in the dashboard sidebar. The page lists the newest events of the last
   24 hours under **Events**.
2. Scroll to **Collection** and read the source table. `app`, `edge`, `mooring` and `host` each show **Collecting**, with an
   event count and the time of the last event. The rows `host:auth`, `host:fail2ban` and
   `host:journal` are the host log files.

When a source shows **Not collecting**, the reason is next to it:

| Reason | Fix |
|---|---|
| `permission denied: the mooring user needs the adm group (sudo mooring setup --yes, then restart Mooring)` | Follow [Host log access](#host-log-access). |
| `permission denied: reading sshd, sudo, su and user changes from the journal instead` | Nothing is lost: the journal replaces the auth log. To read the file, make it readable and restart Mooring. |
| `not found` | The log file doesn't exist on this server (for example, Fail2Ban is not installed). The Fail2Ban log is read once it appears. |
| `not started: <error>` on source `pipeline` | Collection did not start. Run `sudo mooring doctor`, fix the cause, restart Mooring. |

When the page shows **Security logs are off**, set `security_logs.enabled` to `true` (or remove
the key) and restart Mooring.

## Search

1. Open **Security logs**.
2. Pick a **Range**: `Last 15 minutes`, `Last hour`, `Last 6 hours`, `Last 24 hours` (the
   default), `Last 7 days` or `Last 14 days`. Or fill in **From (UTC)** and **To (UTC)**.
3. Type the search in **Search** and select **Search**. Results are newest first, 200 per page.
4. Select a row to see the full event. **Show older events** loads the next page.

A search is terms separated by spaces; every term must match.

| Term | Matches |
|---|---|
| `field:value` | The field equals the value. Strings compare without regard to case. |
| `field:value*` | The field starts with the value (`kind:auth.*`). `field:*` matches any event that has the field. |
| `field!=value` | Events that have the field with another value. |
| `field~text` | The field contains the text. |
| `field>N`, `field>=N`, `field<N`, `field<=N` | Numbers, on `f.*` fields and `geo.asn` (`f.status>=500`); levels, on `lvl` (`lvl>=warn`). |
| `ip:203.0.113.7`, `ip:10.0.0.0/8` | The address, or any address in the prefix. |
| `list:tor-exit` | The address is on that threat-intelligence list. |
| `-term` | The term doesn't match (also events without the field): `-app:web`. |
| `word`, `"quoted text"` | The message contains it. A word with an operator character in it (`http://x`) must be quoted. A value can be quoted too: `f.path:"/a b"`. |

Fields: `src`, `app`, `svc`, `copy`, `lvl`, `kind`, `out`, `actor`, `ip`, `geo.cc`, `geo.city`,
`geo.asn`, `geo.org`, `list`, and `f.<name>` for a key of `f` (the exact flattened key, for
example `f.req.method`). Field names ignore letter case, except the key after `f.`. A search is at
most 2 KiB and 32 terms. A bare word or quoted text can't be negated.

```
kind:ssh.login out:failure
src:mooring kind:mooring.login* out:failure
lvl>=warn app:shop
src:edge f.status>=500 -ip:10.0.0.0/8
kind:auth.* actor:alice@example.com
```

Personal data is searched by its clear value:

- For a field stored as a hash, the page hashes the value before it searches
  (`f.email:alice@example.com`, `f.device_id:356938035643809`). An email address matches in any
  letter case.
- For `actor` and in free text, an email address or phone number is hashed the same way it was
  stored.
- A prefix pattern (`f.email:*`) is not hashed. A contains term (`f.email~alice`) on a hashed
  field matches nothing.
- After a search runs, the search box, the address bar, **Show older events** and **Export
  NDJSON** carry the hashed values. The clear value stays only in what you typed.
- A term on a field stored as `[redacted]` (`f.password`, `f.api_key`) is refused:
  `secret fields are stored redacted; their values can't be searched.` `f.password:*` is allowed.

Limits and what the page says:

| Limit | When it is reached |
|---|---|
| A search reads at most 512 MiB of events and runs at most 10 seconds. | `The search stopped early; narrow the range or add terms.` **Show older events** continues from where it stopped. |
| Two searches or exports run at once; another waits up to 2 seconds. | `Other security-log searches or an export are running. Try again in a moment.` |

Every submitted search and every older page is recorded in Mooring's audit log as
`security_logs_search`, with the search as run and its range, never the results. A search that
didn't finish is recorded with outcome `error` and `result=busy`, `result=time limit` or
`result=error`. Opening the page without a search is not recorded.

## Export

1. Run the search you want on the **Security logs** page.
2. Select **Export NDJSON**. The browser downloads `security-logs-<from>-<to>.ndjson`: every event
   the search and range match, in the [event format](#event-format), one per line, oldest first,
   up to 100,000 events.

An export that stopped before every matching event was written ends with one more line. A file
without that line is complete.

```json
{"export":"incomplete","reason":"cap reached","events":100000}
```

| `reason` | Meaning |
|---|---|
| `cap reached` | 100,000 events were written. |
| `time limit` | The export ran 10 minutes. |
| `scan budget` | The store's read limit was reached. |
| `segment removed` | A segment was removed while the export ran. |
| `error` | Mooring's log has the details. |

- One export runs at a time. Another one, or one while the store is busy with searches, gets `503`
  and `Another security-log export is running. Try again when it finishes.`
- An export with a term on a secret field is refused with `400`.
- Every export is recorded in the audit log (`security_logs_export`, with the search and range)
  before the first event is sent; when the record can't be written, the export is refused. An
  incomplete export also records `security_logs_export_incomplete`, with the reason and the count.

## Log security events from your app

The `app.*` [detection rules](./security-detections.md#built-in-rules) work on events your app
writes to stdout as JSON lines with an `event` field.

1. Write one JSON object per line for each sign-in, failed sign-in, second-factor failure, role
   change and API key creation:

   ```json
   {"level":"warn","time":"2026-11-23T08:14:03.120Z","msg":"sign-in failed","event":"auth.login","outcome":"failure","actor_id":"usr_8f2c","account":"acme","ip":"203.0.113.7"}
   ```

2. Use the event names the rules match: `auth.login`, `admin.login`, `auth.mfa_failed`,
   `admin.mfa_failed`, `user.role_changed`, `admin.role_changed`, `apikey.created`,
   `device.auth_failed`, `device.shell_opened`.
3. Deploy the app, trigger the event, and search `src:app kind:auth.login` on the Security logs
   page. The event shows the kind, the outcome, the actor and the address.
4. When the event has kind `log` instead, the `event` value is not a valid kind (see the table).

| Field | Becomes |
|---|---|
| `event` (or `evt`, `event_type`) | `kind`, when it is lowercase dot.case of 2 to 4 parts of letters, digits and `_`, starting with a letter: `auth.login`, `apikey.created`. |
| `outcome` | `out`: `success` (also `ok`, `succeeded`) or `failure` (also `fail`, `failed`, `denied`, `error`). Without it, a kind ending in `_failed`, `.failed`, `_denied` or `.denied` is a failure. |
| `actor_id` | `actor`. Without it, the first of `actorId`, `user_id`, `userId`, `uid`, `account`, `username`, `user` and `sub` that is a string. |
| `ip` | `ip`. Also read from `client_ip`, `clientIp`, `remote_ip`, `remoteAddress`, `req.remoteAddress`, `req.ip` or `request.ip`. |
| `account` | With `actor_id` present, `f.account`, stored as a keyed hash. |
| `ua` | Kept as `f.ua`: the User-Agent, used by the [unusual sign-in](./security-detections.md#unusual-sign-in) rule. |
| `level`, `lvl`, `severity`, `log.level` | `lvl` (a Pino or Bunyan number, or a level name). Without one, from `res.statusCode`: 5xx `error`, 4xx `warn`. |
| `time`, `ts`, `timestamp`, `@timestamp` | `ts`, when within 24 hours of when the line was read. |
| `msg`, `message`, `@message`, `error.message` | `msg`. |

- An `event` value under `mooring.`, `siem.`, `ssh.`, `sudo.`, `su.`, `fail2ban.`, `host.` or
  `http.` gives kind `log`; the field is kept in `f`.
- When the address is private, loopback or link-local, or the line has none, the first address of
  `x-forwarded-for` or `req.headers.x-forwarded-for` is used.
- Every other field goes to `f`, after redaction. Don't put tokens, passwords or personal data in
  the line beyond these fields.
- A line that is not JSON, or a JSON line over 16 KiB, is kept as text with kind `log`.

## S3 archive

With `security_logs.archive.s3` set, every hour is sealed when it ends and uploaded within a
minute. Without it, security logs stay on the server only; Mooring logs
`config: security_logs: no archive.s3 configured — security logs are kept only on this host (14 days)`
at startup, and `sudo mooring doctor` shows the same on its `security archive` line.

### Set up the archive

1. Create the bucket with your S3 provider. Mooring never creates a bucket: it must exist before
   Mooring starts.
2. Create an access key that may do the following on that bucket, and nothing else:

   | Permission | Used for |
   |---|---|
   | `s3:PutObject` | Uploading each segment and its seal. |
   | `s3:GetObject` | Reading the seal already stored for a segment before each upload; `mooring security-logs fetch`. |
   | `s3:ListBucket` | Listing objects to delete after `security_logs.archive.retention`; `mooring security-logs fetch`. |
   | `s3:DeleteObject` | Deleting objects older than `security_logs.archive.retention`. |

   All four are needed to archive. A key without `s3:GetObject` is a failing bucket: no segment
   is uploaded.

3. Run `sudo mooring config edit` and add the `archive` block shown in
   [Configuration](#configuration). Replace `REPLACE-WITH-YOUR-BUCKET` and the two key
   placeholders with your own values; set `endpoint` and `region` to your provider's.
4. Save, then run `sudo systemctl restart mooring`.
5. Open **Security logs** and look at the **S3 archive** card under **Collection**. It shows `On`,
   and after the current hour ends, `Last upload <time> UTC`. It shows `Failing` while the archive
   has an error (see [Checking the bucket](#checking-the-bucket)). `sudo mooring doctor` shows
   `security logs are archived to <endpoint>/<bucket>/<prefix>` on its `security archive` line.

When it does not work:

- Mooring refuses to start on an incomplete or invalid `security_logs.archive.s3` block.
  `sudo mooring config check` prints the key and the reason.
- A block that loads and still can't be used raises one `security_log_archive_failed` alert:
  `security_logs.archive.s3 in config.yaml is incomplete or not valid, so nothing is archived`.
  What to do: `run mooring config check, fix what it reports, then restart Mooring`.
- A `404` that is not an S3 answer (a proxy or CDN in front of the storage) stops uploads. It is
  not read as "no seal stored".
- A failing upload shows its error on the **Security logs** page, above the source table. Failed
  uploads are retried with a growing wait of up to 30 minutes.
- A request the provider refuses raises the bucket's `security_log_archive_failed` alert at once;
  3 failed upload attempts in a row raise it for any other failed request (see
  [Checking the bucket](#checking-the-bucket)).
- When uploads have failed for a cause on the server (the store, a segment or temp file, the
  encryption) for an hour, or are failing for such a cause with 6 sealed segments waiting, Mooring
  sends a second `security_log_archive_failed` alert: `Security logs can't be uploaded to S3 for a
  reason on this server, so the off-host copy is behind: …`. It resolves when an upload works.
- The **S3 archive** card shows the number of sealed segments waiting.

`bucket`, `endpoint`, `region`, `access_key_id` and `secret_access_key` are required; the keys are
the same as `backups.s3` (see [Backup and recovery](./backup-and-recovery.md)). `prefix` is
optional: letters, digits, `/`, `-`, `_` and `.`, at most 256 characters, ending in `/`, not
starting with `/`; each part between `/` is 1 to 128 characters and doesn't start with `.`.

### Checking the bucket

Mooring never creates the bucket. Create it first, with a key that may list, read, write and
delete under the prefix.

About 15 seconds after start, Mooring checks the bucket. The check does not delay the start.

1. One list request under `prefix`.
2. A zero-byte object `<prefix>mooring-check/write-test` is written.
3. The object is read back. When it is not there, it is read once more after 1 second.
4. The object is deleted. The delete is sent also when the read failed.

| Result | What happens |
|---|---|
| The bucket works | One `INFO` line: `s3 check: the bucket is usable`. |
| The test object can't be deleted | A `WARN` line. No alert. |
| The list is denied and the write test works | A `WARN` line: `s3 check: the bucket takes uploads, but the key can't list it`. No alert. Segments are uploaded; objects past `security_logs.archive.retention` are not deleted, and `mooring security-logs fetch` can't list the bucket. |
| The list, the write or the read fails | A `WARN` line, one `security_log_archive_failed` alert, and the page shows the bucket as failing. |

The bucket has one `security_log_archive_failed` alert. It is raised:

- when the check fails at the list, the write or the read;
- at once when the provider refuses a request of an upload (wrong key, missing bucket, wrong
  region);
- when 3 upload attempts in a row fail for another reason (a `5xx`, a timeout, a connection
  error). A failed upload is retried after 1, 2, 4, 8 and 16 minutes, then every 30, so the
  third failure is about 3 minutes after the first.

It resolves when a segment upload works, or a check whose write test works. More:
[S3 bucket alerts](./alerting.md#s3-bucket-alerts).

- While the check fails at the list or the write, it runs again every 10 minutes.
- A read or delete problem that the provider did not refuse (a timeout, for example) is checked
  again, at most 2 times per start. Each check writes the test object.
- A bucket that is failing because of its uploads is not checked again; the next upload that
  works ends it.
- What a write test leaves on a bucket with versioning or Object Lock:
  [The bucket check at start](./backup-and-recovery.md#the-bucket-check-at-start).

On the **Security logs** page the **S3 archive** card shows `Failing`, and the line
`The S3 archive is failing: <reason>` appears above the source table, while one of these holds:

- The last check of the bucket failed.
- The provider refused an upload and none has worked since.
- The last upload attempt failed and none has worked since. The cause is an S3 request, or this
  host: the segment store, a temp file, a full disk. No segment is uploaded until an attempt
  works.
- `security_logs.archive.s3` is set and can't be used. The reason is
  `security_logs.archive.s3 in config.yaml is incomplete or not valid, so nothing is archived. What to do: run mooring config check, fix what it reports, then restart Mooring.`

While uploads work and a segment still waits, because its place in the bucket holds a different
seal, the card stays `On` and the page shows `A segment is waiting: <reason>`. The other segments
are uploaded. While the archive is failing, the page shows the failure only.

The alert and the page give the reason as one sentence and what to do, for example
`bucket <your-bucket> doesn't exist in <region>. What to do: create the bucket, or fix the name in config.yaml.`
The sentences are listed in [Backup and recovery](./backup-and-recovery.md#s3-problems-and-what-to-do).
`sudo mooring doctor` runs the same check and prints it as the `archive bucket` line. There a read
the provider refuses is `✗`.

### Objects in the bucket

Each segment is uploaded as two objects, with one `PutObject` request each:

```
<prefix>v1/YYYY/MM/DD/HH/<box>-<seq>.ndjson.gz.enc
<prefix>v1/YYYY/MM/DD/HH/<box>-<seq>.seal.json
```

- `.ndjson.gz.enc` is the segment, encrypted with `encryption_key` in Mooring's backup format
  (AES-256-GCM).
- `.seal.json` is plain JSON with no event data (see [Archive seals](#archive-seals)).
- `<box>` is the server's hostname, with every character other than letters, digits, `_` and `-`
  replaced by `-`, at most 64 bytes. `<seq>` is four digits (`web1-0001`).
- Each server that writes to the same bucket and prefix must have its own box name. Mooring never
  overwrites a seal that belongs to another segment: such a segment is not uploaded, and the
  `security_log_segment_changed` alert names it.
- Once a day, Mooring deletes this server's objects whose hour and last-modified time in the
  bucket are both older than `security_logs.archive.retention` (default `365d`, minimum `1d`).
  After a hostname change it also deletes the expired objects of the server's earlier box names.
  After a start on [dashboard settings that fail their integrity check](./settings.md#integrity-check),
  it deletes none until the next start.

### Protect the archive

The access key above can delete the archive. To protect it from deletion with the server's keys:

1. Turn on versioning and S3 Object Lock with a default retention on the bucket. An object then
   can't be overwritten or deleted before that time, with Mooring's key or any other. Mooring's
   deletes after `security_logs.archive.retention` leave the data as noncurrent versions.
2. Add a lifecycle rule that expires objects, and noncurrent versions, a little after the
   retention you need.
3. Keep `encryption_key` (after a key rotation, as `encryption_key_previous`). The archive can't
   be decrypted without it.

### Read the archive

Run the commands as root or as the `mooring` user; they read `encryption_key` from `config.yaml`.
Each takes `--config PATH` for a config file elsewhere.

1. Download the objects of a time range, still encrypted. `<time>` is RFC 3339 or `YYYY-MM-DD`
   (UTC); a date alone as `--to` includes that whole day.

   ```sh
   sudo mooring security-logs fetch --from 2026-11-01 --to 2026-11-07 -o /root/archive
   ```

   Success: `fetched N object(s) (N segment(s), N bytes) to /root/archive`. Files are written with
   mode `0600` under `/root/archive/v1/…`; an existing file is never overwritten.
2. Check them:

   ```sh
   sudo mooring security-logs verify /root/archive
   ```

   Success: a `checked N segment(s) from N host(s) …` line, then `OK`. Any problem is printed and
   the command exits 1; it also exits 1 when the directory has no seals.
3. Decrypt one object to gzip NDJSON. The default output is the input path without `.enc`;
   `-o -` writes to stdout.

   ```sh
   sudo mooring security-logs decrypt /root/archive/v1/2026/11/01/08/web1-0001.ndjson.gz.enc
   ```

   Success: `wrote <file> (<n> bytes, gzip NDJSON)`. The command tries `encryption_key`, then
   `encryption_key_previous`.

### Archive seals

Each `<box>-<seq>.ndjson.gz.enc` object has a `<box>-<seq>.seal.json` object next to it:

| Field | Meaning |
|---|---|
| `v` | Seal format version (`1`). |
| `name` | The segment's file name on the server. |
| `box` | The name of the server that wrote the segment. |
| `hour`, `seq` | The UTC capture hour, and the segment's number within that hour. |
| `n` | The segment's position in its server's seal order (1, 2, ...). |
| `events`, `first`, `last` | Event count, oldest and newest event time. |
| `sha256` | SHA-256 of the decrypted segment. |
| `prev_sha256` | `sha256` of the segment sealed before it on the same server (`""` for the first). |
| `enc_sha256`, `enc_bytes` | SHA-256 and size of the `.enc` object. |
| `archived_at` | Upload time. |
| `sha256_mismatch`, `actual_sha256` | Set when the segment changed on the server after it was sealed. The segment is uploaded anyway, and `actual_sha256` is the hash of what was uploaded. |
| `mac` | HMAC-SHA256 (hex) of all the other fields, keyed with HKDF-SHA256 of `encryption_key` (info `mooring siem seal v1`). A seal can't be changed without the key. |

`mooring security-logs verify <dir>` checks that:

- every object has its seal, and every seal its object;
- each seal's `mac` verifies with `encryption_key` or `encryption_key_previous`; a seal without a
  `mac` is reported as unauthenticated;
- each object decrypts with one of those keys;
- the decrypted segment's SHA-256 is the seal's `sha256`, and the object's size and SHA-256 are its
  `enc_bytes` and `enc_sha256`;
- no seal has `sha256_mismatch` set;
- each file name and its `YYYY/MM/DD/HH` directories match the seal;
- per server, the `prev_sha256` links form one chain, with `n` increasing along it: no missing
  segment, fork, restart or duplicate. Only seals whose `mac` verifies count.

Missing segments after the newest one in the directory can't be detected.

After a leak of `encryption_key` ([After a leak of the master key](./backup-and-recovery.md#after-a-leak-of-the-master-key)),
seals and objects made with the leaked key prove nothing against whoever holds it: with the key
they can write segments, seals and chain links that pass `verify`. An object version stored under
Object Lock retention before the leak stays as it was uploaded until its retention ends
([Protect the archive](#protect-the-archive)).

## Host log access

The host logs are readable by the `adm` group on Debian and Ubuntu (`/var/log/auth.log` and
`/var/log/fail2ban.log` are `root:adm 0640`, and the systemd journal gives `adm` read access). The
package adds the `mooring` service user to `adm` once, when the server has that group.

To give Mooring access when a host log shows **Not collecting**:

1. Run `sudo mooring doctor`. It checks the `adm` group (also whether the running service has it),
   each host log file and the journal, and prints the fix for what the service can't read.
2. Run `sudo mooring setup --yes`. It adds the `mooring` user to `adm` when the group exists and
   the user isn't in it (unless security logs or `security_logs.host_logs.enabled` are off).
3. Run `sudo systemctl restart mooring`. The service gets a new group only when it starts.
4. Open **Security logs** and check that `host:auth`, `host:fail2ban` or `host:journal` shows
   **Collecting**.

To keep Mooring out of `adm`, run `sudo gpasswd -d mooring adm`. The package records the first
addition in `/etc/mooring/.adm-group-added` and doesn't add the user again on upgrades;
`sudo mooring setup --yes` does.

Which log is read:

| Situation | Read |
|---|---|
| `/var/log/auth.log` exists and is readable | That file. |
| No `/var/log/auth.log` | `/var/log/secure`. |
| Neither file exists | The systemd journal. |
| The auth log exists but can't be read (Fedora and RHEL: `/var/log/secure` is `root:root 0600`) | The journal, not the file. The page shows the auth log as **Not collecting**, with the reason. |
| `security_logs.host_logs.journal: true` | The journal as well as the file. |
| `security_logs.host_logs.journal: false` | Never the journal. |

- The choice is made when Mooring starts: restart Mooring after making a file readable. A host
  log the service can't read is retried.
- A host log starts from its newest line the first time it is read, and when it is read again
  after a start on which it was not.

From the systemd journal:

- The user and group programs (`useradd`, `usermod`, `userdel`, `groupadd`, `groupmod`,
  `groupdel`, `gpasswd`, `chpasswd`, `chage`) are read only from entries journald records as sent
  by root (`_UID` 0).
- An `sshd` entry sent by another user is kept only as a `log` event, so `logger -t sshd …` can't
  add an `ssh.*` event.
- `sudo`, `su` and `passwd` are read whichever user sent them: journald records them under the
  user who ran them.
- Every journal event records journald's sender uid in `f.sender_uid`. A `sudo.command`,
  `su.session` or `passwd` `host.user_change` event has `f.sender_mismatch: true` when that uid is
  not root and its user name (from `/etc/passwd`) is not the user the line names, or the line
  states another uid. The event is kept. A uid with no `/etc/passwd` entry (a user known only to
  LDAP or SSSD) is not flagged.

Lines in `/var/log/auth.log` and `/var/log/secure` carry no sender identity: any local user can
write a line that reads like an `sshd`, `sudo` or user-change event (`logger -t sshd …`).

## What is collected

| Source (`src`) | What | Kinds |
|---|---|---|
| `app` | Every line each running app service writes to stdout and stderr. A JSON line is read field by field; any other line is kept as text. | `log`, or the app's own kind |
| `edge` | One event per request through the managed edge (`edge.mode: managed`). `ip` is the client address: behind `edge.trusted_proxies`, the address the trusted proxy reports. | `http.request` |
| `mooring` | Mooring's audit events: sign-ins and failed sign-ins, lockouts, API token use, user, role and config changes, deploys and other operator actions. | `mooring.<action>` |
| `host` | `sshd`, `sudo`, `su` and user and group changes from the auth log or the journal; Fail2Ban bans and unbans from `/var/log/fail2ban.log`. | `ssh.*`, `sudo.command`, `su.session`, `host.user_change`, `fail2ban.*`, `log` |
| `siem` | The collector's own events, detections, incidents, responses and block list changes. | `siem.*` |

Events written by `mooring token` and `mooring secret import` (actor `cli:<user>`) are copied
within 30 seconds while Mooring runs, and on its next start otherwise.

## Event format

Every event is one JSON object (schema version 1). The same form is stored on the server, archived
to S3 and written by an export.

```json
{"v":1,"ts":"2026-11-23T08:14:03Z","src":"host","lvl":"warn","kind":"ssh.login","out":"failure","ip":"203.0.113.7","f":{"method":"password","user":"root"},"msg":"Failed password for root from 203.0.113.7 port 52144 ssh2"}
```

| Field | Meaning |
|---|---|
| `v` | Schema version: `1`. |
| `ts` | When it happened, UTC (RFC 3339): the source's own timestamp when it has one, else when Mooring read the line. |
| `src` | `app`, `edge`, `mooring`, `host` or `siem`. |
| `app`, `svc`, `copy` | The app, its service, and the short container ID of the copy (app events). |
| `lvl` | `debug`, `info`, `warn`, `error` or `critical`. |
| `kind` | What happened, in dot.case (below). `log` for a line that isn't classified. |
| `out` | `success` or `failure`, for an event with an outcome. |
| `actor` | The account or user acting. An email address or phone number is stored as a keyed hash. |
| `ip` | The client IP address. |
| `geo` | What is known about `ip` (see [Enrichment](#enrichment)). |
| `f` | The other structured fields, after redaction. Nested keys are flattened with dots (`req.method`). Values are strings, numbers or booleans. |
| `msg` | The message text, after redaction. |

Limits: `msg` 8 KiB; `f` at most 64 fields, string values up to 1 KiB; `app`, `svc`, `copy`,
`kind`, `actor` and `ip` up to 256 bytes. Longer values are cut. A field whose key is over 64
bytes, and fields past the 64th, are left out.

### Kinds

| Kind | Source | `out` | `f` |
|---|---|---|---|
| `log` | any | | Unclassified output. |
| `http.request` | `edge` | | See below. |
| `ssh.login` | `host` | `success` / `failure` | `method` (`password`, `publickey`, `keyboard-interactive`, …), `user`, `key_fp`, `key_type`, `port`, `invalid` |
| `ssh.invalid_user` | `host` | | `user`, `port` |
| `ssh.disconnect` | `host` | | `user`, `reason` (disconnects before authentication, "Too many authentication failures") |
| `sudo.command` | `host` | `success` / `failure` | `user`, `target_user`, `target_group`, `command`, `cwd`, `tty`, `reason`; see below for `ambiguous` |
| `su.session` | `host` | `success` / `failure` | `user`, `target_user`, `tty`, `reason` |
| `host.user_change` | `host` | | `program`, `user` or `group`, `detail` |
| `fail2ban.ban`, `fail2ban.unban` | `host` | | `jail`; `restore: true` on a ban Fail2Ban restores at its start |
| `mooring.<action>` | `mooring` | `success` / `failure` | The audit event: `target`, `ua` (the client's User-Agent); `unavailable: true` on a refusal whose `msg` is `lockout unavailable`. |
| `siem.dropped` | `siem` | | `source`, `count`, `reason`; `segment` for a removed segment. |
| `siem.archive_failed` | `siem` | | `segment`, `error` |
| `siem.detection` | `siem` | | See [Detections as security events](./security-detections.md#detections-as-security-events). |
| `siem.incident` | `siem` | | See [Incidents as security events](./security-incidents.md#incidents-as-security-events). |
| `siem.response`, `siem.block`, `siem.block_refused` | `siem` | | See [Events](./security-responses.md#events). |

- `http.request` fields: `method`, `host`, `path`, `query`, `proto`, `sni`, `status`, `dur_ms`,
  `size`, `bytes_read`, `ua` (the User-Agent), `user_id`. `lvl` is `warn` for a status of 400 and
  above, `error` for 500 and above.
- A `path` whose first segment is `webhook`, in any letter case and with extra slashes ignored, is
  stored as `/webhook/…`, or `/webhook/pr/…` when its next segment is `pr`, on every host, with no
  `query`: the rest of such a path can be a webhook URL token. The event's message holds the same
  path. Events stored by versions before 0.39.0 hold such paths in full; **Rotate webhook**
  ([Turn on auto-deploy and the webhook](./gitops.md#turn-on-auto-deploy-and-the-webhook)) makes
  an old token useless.
- `http.request` also has `fetch_site` when the request has a `Sec-Fetch-Site` header with a value
  browsers send: `cross-site`, `same-origin`, `same-site` or `none` (letter case and surrounding
  spaces ignored). Another value is not stored.
- `http.request` has `guard: true` (a boolean) when the edge's
  [path guard](./edge-and-tls.md#path-guard) answered the request with `404`: the access-log line
  has the top-level field `mooring_guard` with the string `"1"`, which the edge writes with Caddy
  2.8.0 or later. A request header or response header of that name, or the field anywhere else in
  the line, does not set it. The `path` is stored as sent. Search: `kind:http.request f.guard:true`.
- A `sudo.command` event has `ambiguous: true`, at `warn`, without `command`, `target_user` or the
  directory, when the line's fields are out of sudo's order (TTY, PWD, USER, GROUP, ENV, COMMAND),
  repeated or unknown, as with a directory named `/tmp/COMMAND=x`.
- `mooring.<action>` examples: `mooring.login` (`msg`: `invalid password`, `invalid TOTP code`,
  `unknown user`, `locked out`, `lockout unavailable`, …), `mooring.login_lockout`, `mooring.api_token_use`, `mooring.api_token_mint`,
  `mooring.user_added`, `mooring.user_role_changed`, `mooring.env_set_secret`,
  `mooring.security_logs_export`.
- A `mooring.<action>` refusal with `msg` `lockout unavailable` (a sign-in, or the password check
  of a sensitive action) was refused because of a database error: Mooring could not read the
  sign-in lockout or count the attempt, and checked no password, or the password and 2FA code were
  right and Mooring could not record the use of the code. It has `f.unavailable: true`. The
  [sign-in rules](./security-detections.md#built-in-rules) do not count it.
- `siem.dropped` reasons include `disk` (the disk-pressure threshold), `disk cap`, `error` and
  `not archived within the retention + 7 days`.

## Redaction

Every event is redacted before it is stored or archived. To change what is redacted, set the
`security_logs.pii` lists (below) and restart Mooring.

**How names match.** A field name is matched part by part: each part between dots or brackets,
ignoring case, `_` and `-`. Empty and numeric parts (`password[]`, `token[0]`) are skipped.

- In a field, a rule that matches any part applies to the whole field: `password.new`,
  `session.id` and `cookies.connect.sid` are secrets, `phone.number` and `account.id` are hashed,
  `location.city` is dropped.
- A secret wins over a dropped name, and a dropped name over a hashed one.
- For a `key=value` pair in a message only the key's last part counts, so
  `session.example.com:8443` is left as is.

### Secrets

Secrets are replaced with `[redacted]`.

| Rule | Names |
|---|---|
| Exact names | password, passwd, pwd, pass, passphrase, secret, client_secret, token, access_token, refresh_token, id_token, api_key, api_secret, x-api-key, authorization, proxy-authorization, cookie, cookies, set-cookie, session, session_id, session_token, jwt, otp, totp, otp_code, pin, cvv, cvc, card_number, pan, private_key, credentials |
| Names ending in | password, passwd, passphrase, secret, token, apikey, privatekey, secretkey, accesskey, signingkey, encryptionkey, masterkey, credentials, sessionid, authorization, cookie |
| `signature`, or a name ending in signature | When the value is 32 or more base64 or hex characters. |

A number in a secret field is redacted too, unless the field's own last part is a measure and not
itself a secret name. A boolean is never redacted (`has_password: true` is kept).

| Measures | Names |
|---|---|
| Exact names | duration, elapsed, latency, ttl, max_age, expires, expires_in, expiry, exp, iat, nbf, age, count, total, attempts, retries, tries, size, length, len, bytes, status, status_code, ok, valid, verified, enabled, expired, secure, http_only, success, succeeded, failed, passed, fail, failures, limit, remaining, version, index, idx |
| Names ending in | ms, millis, seconds, secs, at, count, size, length, ttl, duration, attempts, total, bytes |

`session.duration_ms` and `token.expires_in` are kept; `pass: 1234`, `checks.pass` and `otp.code`
are redacted.

In messages and text fields the following are also redacted:

- JSON Web Tokens, `Bearer` and `Basic` credentials, PEM and PGP private keys, AWS access key IDs, GitHub,
  Slack and Stripe live keys, and the password in a URL (`scheme://user:password@host`);
- the value of a `key=value`, `key: value` or `"key":"value"` pair whose key is a secret name;
- such pairs inside a percent-encoded value (`?variables=%7B%22password%22%3A%22…%22%7D`), which
  is decoded once.

The `ip` field and IP addresses in text are never redacted.

### Personal data

Hashed values are `h:` and 16 hex characters, a keyed HMAC-SHA256 whose key is derived from
`encryption_key`; the same value always gives the same hash.

| Rule | Names |
|---|---|
| Hashed, exact names | imei, imei1, imei2, meid, serial, serial_number, device_id, android_id, udid, email, email_address, phone, phone_number, msisdn, account |
| Hashed, names ending in | email, email_address, phone, phone_number, mobile_number, msisdn, imei, device_id, android_id, serial_number, account, account_number |
| Dropped, exact names | lat, lon, lng, latitude, longitude, coords, coordinates, gps, location, altitude |
| Dropped, names ending in | latitude, longitude, coords, coordinates, gps, location, altitude |

- Email addresses are lowercased before hashing. Punctuation around a hashed value (`<…>`, a
  trailing `.`) is kept outside the hash. A number in a hashed field is hashed.
- Email addresses anywhere in text are hashed, including Unicode and `xn--` addresses. An address
  used as a URL's user (`ssh://git@host`) is kept, unless it is encoded (`%40`) or is itself a
  full address.
- Phone numbers in text are hashed: `+` and 10 to 15 digits, or a national number of `0` (not
  `00`) and 10 more digits. The digits may be grouped by single spaces, dashes or dots
  (`+234 803 123 4567`, `0803-123-4567`), and the area code may be in parentheses.
- The actor is hashed when it is an email address, `+` and 7 to 15 digits, or 10 to 15 digits
  (spaces, dots, dashes and parentheses allowed). An actor that is an IPv4 address of 10 or more
  digits is hashed by this rule.
- An email address or phone number in a field name is replaced by its hash; the rest of the name
  is kept (`limits.login:h:…`).
- Pairs with a dropped name in text get `[redacted]`. The `geo` field Mooring adds is kept.
- Whoever holds the key can hash values they guess or know (phone numbers, email addresses) and
  match them with `h:` values made under it. After a leak of `encryption_key`, the `h:` values
  stored before the key change can be matched this way.

### Your own names

| Key | Effect |
|---|---|
| `security_logs.pii.hash_fields` | More names stored as a keyed hash. |
| `security_logs.pii.drop_fields` | More names removed. |
| `security_logs.pii.keep_fields` | Names taken out of the built-in hashed and dropped lists. A kept part stops only its own match; a kept field keeps addresses and phone numbers in its value. Secrets can't be kept. |

Each list holds at most 64 exact names of letters, digits, `_`, `-` and `.`, up to 64 characters
each. A name in several lists is dropped, else hashed, else kept. An invalid name refuses startup.

## Enrichment

Before an event is stored, Mooring looks up its `ip` in GeoIP databases and threat-intelligence
lists it keeps on the server, and adds what it finds as `geo`:

```json
"geo":{"cc":"NG","city":"Lagos","lat":6.4273,"lon":3.4211,"asn":36923,"org":"Example Networks Limited","lists":["tor-exit"]}
```

| Key | Search | Meaning |
|---|---|---|
| `cc` | `geo.cc:NG` | Country, ISO 3166-1 alpha-2. |
| `city` | `geo.city:Lagos` | City, English name, up to 64 bytes. |
| `lat`, `lon` | | Approximate coordinates of the city (not a device's position). |
| `asn` | `geo.asn:36923`, `geo.asn>=64512` | Autonomous system number. |
| `org` | `geo.org~airtel` | Organisation of the autonomous system, up to 128 bytes. |
| `lists` | `list:tor-exit` | The lists the address is on, at most 8: `spamhaus-drop`, `tor-exit`, `dshield`. |

Keys with nothing known are left out, and an event with nothing known has no `geo`. Every event
with an `ip` is enriched, except events with `src` `siem`. An IPv4-mapped IPv6 address
(`::ffff:203.0.113.7`) is looked up as its IPv4 address. These addresses are skipped:

- private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), loopback, link-local, shared address
  space (`100.64/10`), multicast and unspecified;
- documentation (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`, `2001:db8::/32`, `3fff::/20`);
- the other IANA special-purpose ranges (`0/8`, `192.0.0/24`, `192.88.99/24`, `198.18/15`,
  `240/4`, `2001::/23`, `2002::/16`) and IPv6 addresses outside `2000::/3`.

### Feeds

Mooring downloads the data itself and keeps it up to date. The first check is 2 minutes after
Mooring starts.

| Feed | Data | Updates | On disk | Key |
|---|---|---|---|---|
| `dbip-city` | DB-IP City Lite: `cc`, `city`, `lat`, `lon` | Checked daily; a new file each month | about 130 MB | `security_logs.feeds.geoip` |
| `dbip-asn` | DB-IP ASN Lite: `asn`, `org` | Checked daily; a new file each month | about 10 MB | `security_logs.feeds.geoip` |
| `spamhaus-drop` | Spamhaus DROP (IPv4 and IPv6) and ASN-DROP: list `spamhaus-drop` | Daily | under 1 MB | `security_logs.feeds.spamhaus` |
| `tor-exits` | Tor exit relays: list `tor-exit` | Every 6 hours | under 1 MB | `security_logs.feeds.tor` |
| `dshield` | DShield's recommended block list (the most active attacking /24 networks): list `dshield` | Daily | under 100 KB | `security_logs.feeds.dshield_contact` |

The **Rules** page shows each feed's state, version, last update, entries, next try and last
error under **Enrichment feeds**.

- `spamhaus-drop` matches an address in a listed network, or in a listed autonomous system. The
  second uses the address's `asn` from `dbip-asn`, so it needs `security_logs.feeds.geoip`.
- DB-IP: Mooring downloads the current month's file (UTC), or the previous month's until the
  current one is published, and only when it is newer than the file in use. A download is refused
  over 120 MB compressed or 256 MB uncompressed for City, 20 MB or 40 MB for ASN.
- A DB-IP file must open as a MaxMind DB of the right type; the ASN file is also verified in
  full. While a new file is checked the previous one stays in use, so an update needs room for
  both for a moment.
- Spamhaus: an update downloads `drop_v4.json`, `drop_v6.json` and `asndrop.json`, each at most
  4 MB. Each file must end with its metadata line, and its size and record count must match.
- Tor: at most 2 MB and at least 100 addresses. DShield: at most 256 KB.
- An entry broader than an IPv4 `/8` or an IPv6 `/16` is skipped. A list with no valid entry is
  refused.

Failed updates:

- A refused or failed update keeps the data in use and is retried after 1 hour, then 2, 4, 8 and
  16 hours, then every 24 hours until it works. After an HTTP `429` the wait is that, or what its
  `Retry-After` header says when longer (at most 24 hours).
- After a Spamhaus update that received any file, successful or not, the next is at least 24 hours
  later. After one that received none, the retry wait applies, at least 1 hour.
- Each update's time, and the wait a failure would set (24 hours for Spamhaus), are saved in
  `state.json` before the first request, so after a crash during an update the next one waits that
  long. When `state.json` can't be written, nothing is downloaded and the update counts as failed.
- An update stopped by a Mooring shutdown is retried 5 minutes after it started (Spamhaus: 1 hour,
  or 24 hours when it received a file).
- A recorded time in the future (the clock was set back) is moved back to the current time, and
  the next update with it. No feed waits more than 24 hours for its next update.

The data is kept in `<data_dir>/security-logs/feeds/` (mode `0700`, files `0600`):
`dbip-city.mmdb`, `dbip-asn.mmdb`, `spamhaus-drop.json`, `tor-exits.json`, `dshield.json`, and
`state.json` with each feed's version, last attempt, next try and last error.

- What is there is used from startup, so enrichment works after a restart and without network
  access until the next update.
- A file that can't be used (damaged or changed) is reported in the feed's last error. The feed
  starts without data, and the file is downloaded again at the next update.
- Turning a feed off leaves its files in `feeds/`; they are not used.

### Outbound connections

Feed downloads use HTTPS (port 443) to these hosts only. Allow them in an egress firewall, or turn
the feeds off.

| Host | Feeds |
|---|---|
| `download.db-ip.com` | `dbip-city`, `dbip-asn` |
| `www.spamhaus.org` | `spamhaus-drop` |
| `check.torproject.org` | `tor-exits` |
| `feeds.dshield.org` | `dshield` (only with `security_logs.feeds.dshield_contact`) |

- Redirects are not followed. `HTTPS_PROXY` and other proxy settings are not used.
- A host whose name resolves to any address of a kind skipped above (private, loopback,
  link-local, shared address space, …) is refused, and the address that was checked is the one
  connected to. A NAT64 address (`64:ff9b::/96`) is judged by the IPv4 address it carries.
- The User-Agent is `Mooring/<version>`; for DShield, `Mooring/<version> (+<dshield_contact>)`.

### DShield contact

SANS ISC asks automated users of its DShield feeds to identify themselves with a contact address.
DShield's list is downloaded only when `security_logs.feeds.dshield_contact` is set to an email
address SANS ISC can reach; the address is sent in the User-Agent of that download only.

### Attribution

IP geolocation by [DB-IP](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Spamhaus DROP list © The Spamhaus
Project. Tor exit list from [The Tor Project](https://www.torproject.org). DShield block list from
the [SANS Internet Storm Center](https://isc.sans.edu), licensed under
[CC BY-NC-SA](https://creativecommons.org/licenses/by-nc-sa/4.0/); SANS ISC allows using it to
protect your own network and asks that it is not resold.

## Storage on the server

Events are stored under `<data_dir>/security-logs/` (`/var/lib/mooring/security-logs/`, mode
`0700`, owned by the `mooring` user), separate from Mooring's database:

| Path | Holds |
|---|---|
| `segments/` | One gzip-compressed NDJSON segment per UTC hour, `<YYYYMMDDHH>-<box>-<seq>.ndjson.gz`, with every event. `<box>` is this server's name. |
| `security.db` | An SQLite database that indexes the classified events (every kind except `log` and `http.request`, and anything at `warn` or above) and lists the segments with their hash chain. |
| `detect.db` | Detections, incidents and log patterns (see [Security detections](./security-detections.md#storage-and-retention)). |
| `feeds/` | The enrichment data. |
| `hostlog/` | How far each host log has been read. |
| `tmp/` | Temporary files of archive uploads. |

- A new segment starts when the hour ends, when a segment reaches 256 MiB uncompressed or
  2,000,000 events, and when Mooring starts.
- A segment is sealed when its hour is over: its SHA-256 and the SHA-256 of the segment sealed
  before it are recorded. A segment left open when Mooring stopped is sealed as found at the next
  start.
- Events are written to disk and become searchable within about 3 seconds.

Retention and disk use:

- `security_logs.hot_retention` (default `14d`): a segment is removed this long after its hour
  ends. With `security_logs.archive.s3` set, a segment not yet uploaded is kept up to 7 more days,
  then removed and recorded as a `siem.dropped` event.
- After a start on [dashboard settings that fail their integrity check](./settings.md#integrity-check),
  no segment and no archived object is removed for its age until the next start.
  `security_logs.hot_max_disk_mb` and the disk threshold still apply.
- `security_logs.hot_max_disk_mb` (default `10240`) caps the segments and the data in
  `security.db` together. Over it, the oldest uploaded segments are removed first, then the oldest
  segments not uploaded, each recorded as a `siem.dropped` event (`reason` `disk cap`). The newest
  sealed segment not uploaded is never removed by this limit.
- At `server.disk_gc_threshold` (default 75% of the data directory's filesystem), uploaded
  segments are removed, oldest first, until usage is below the threshold. Segments not uploaded
  are kept. If usage is still at or above it, new events are not stored, and are counted as
  dropped (`reason` `disk`), until it falls below.
- Space freed in `security.db` is returned to the filesystem over the following minutes. Removing
  old segments and returning free space are done in small steps, so events keep being stored and
  searched meanwhile.
- If the system clock steps forward by more than 6 hours, or Mooring is stopped for longer than
  that, segments captured before are aged by the time that has passed since, so none is removed
  early. A warning is logged. This ends when the clock steps back or when those segments have aged
  out.

## Resource use

- The systemd unit sets `MemoryMax=1G` and `GOMEMLIMIT=600MiB`. The cap covers Mooring and the
  processes it runs: the edge's Caddy, nginx, `docker` and `docker compose`, and `journalctl`.
  With `OOMPolicy=continue`, a child killed at the cap fails on its own; Mooring and the edge keep
  running ([the systemd unit](./security.md#the-systemd-unit)).
- `sudo mooring doctor` warns on its `memory max` line when the loaded unit's `MemoryMax` is lower
  (the unit from an upgrade wasn't loaded, or a drop-in lowers it). Fix:
  `sudo systemctl daemon-reload && sudo systemctl restart mooring`.
- The collector queues up to 8,192 events and 64 MiB of line text. When the queue is full, new
  lines are dropped and counted, and a `siem.dropped` event records how many, at most once a
  minute. Mooring's own audit events have a separate queue of 1,024.
- An edge access log line over 1 MiB is dropped. A host log line is cut at 16 KiB.

## Configuration

The keys this page documents, in `/etc/mooring/config.yaml`, with their defaults. The `s3` block
is optional: leave it out for no archive. Replace the three `REPLACE-…` values with your own.

```yaml
security_logs:
  enabled: true
  hot_retention: 14d
  hot_max_disk_mb: 10240
  archive:
    retention: 365d
    s3:                               # leave the s3 block out for no archive
      bucket: REPLACE-WITH-YOUR-BUCKET
      endpoint: s3.eu-west-1.amazonaws.com    # or a MinIO / R2 / B2 endpoint
      region: eu-west-1
      access_key_id: "REPLACE-WITH-ACCESS-KEY-ID"
      secret_access_key: "REPLACE-WITH-SECRET-ACCESS-KEY"
      prefix: "mooring/"              # optional
      path_style: true
      insecure: false                 # true allows plain http:// (a private MinIO)
  pii:
    hash_fields: []
    drop_fields: []
    keep_fields: []
  host_logs:
    enabled: true
    auth_log: ""
    fail2ban_log: ""
    journal: null
  feeds:
    geoip: true
    spamhaus: true
    tor: true
    dshield_contact: ""
```

| Key | Default | Range | Meaning |
|---|---|---|---|
| `security_logs.enabled` | `true` | | `false` turns collection off, and with it the feeds, detection, log patterns and automated response. |
| `security_logs.hot_retention` | `14d` | `1d`–`90d` | How long events stay on this server. |
| `security_logs.hot_max_disk_mb` | `10240` | `256` and up | Disk for the segments and `security.db` together. |
| `security_logs.archive.retention` | `365d` | `1d` and up | How long archived objects are kept in S3. |
| `security_logs.archive.s3` | none | | The [S3 archive](#s3-archive). |
| `security_logs.pii.hash_fields`, `security_logs.pii.drop_fields`, `security_logs.pii.keep_fields` | `[]` | 64 names each | See [Your own names](#your-own-names). |
| `security_logs.host_logs.enabled` | `true` | | `false`: no host logs are read. |
| `security_logs.host_logs.auth_log` | `""` | absolute path | The auth log; `""` reads `/var/log/auth.log`, else `/var/log/secure`. |
| `security_logs.host_logs.fail2ban_log` | `""` | absolute path | The Fail2Ban log; `""` reads `/var/log/fail2ban.log`, also once it appears. |
| `security_logs.host_logs.journal` | unset | `true` / `false` | See [Host log access](#host-log-access). |
| `security_logs.feeds.geoip` | `true` | | `false`: no DB-IP downloads; `geo` has no `cc`, `city`, `lat`, `lon`, `asn` or `org`. |
| `security_logs.feeds.spamhaus` | `true` | | `false`: no Spamhaus DROP lists (`spamhaus-drop`). |
| `security_logs.feeds.tor` | `true` | | `false`: no Tor exit list (`tor-exit`). |
| `security_logs.feeds.dshield_contact` | `""` | an email address | Set: download DShield's block list (`dshield`) daily, with this address in the User-Agent. |

The other blocks: `security_logs.detection` in [Security detections](./security-detections.md#configuration),
`security_logs.detection.patterns` in [Log patterns](./security-patterns.md#configuration),
`security_logs.response` and `security_logs.blocking` in
[Automated response](./security-responses.md#configuration).

- Every key is read at startup: restart Mooring after a change (`sudo systemctl restart mooring`).
  A reload does not apply it.
- A number or duration outside its range is clamped. With security logs on, Mooring logs a
  `config:` warning at startup saying which value it used
  (`security_logs.hot_retention 120d is outside 1d–90d; using 90d`); `sudo mooring doctor` and
  `sudo mooring config check` show the same warnings. `0` counts as unset.
- With the archive set, a `security_logs.hot_retention` longer than
  `security_logs.archive.retention` is a warning too.
- An invalid `security_logs.archive.s3` block, log path, `security_logs.pii` name or
  `security_logs.feeds.dshield_contact` refuses startup.
