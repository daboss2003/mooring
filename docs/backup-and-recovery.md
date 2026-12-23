# Backup and recovery

How to back up Mooring's own state and your apps' data volumes, keep copies in an S3 bucket, and
restore them.

See also: [Alerts](./alerting.md) · [`config.yaml` reference](./host-file.md) ·
[Command line](./cli.md)

---

## What is backed up

| Backup | Contents | Taken |
|---|---|---|
| Mooring state | Mooring's database: every app's settings, definitions, routes and secrets (the secrets stay encrypted), and the stored [dashboard settings](./settings.md). | When you click **Back up state now**, and daily when `backups.s3` is set. |
| App data volume | The contents of one Docker volume of an app. | On a schedule, when `backups.enabled` is `true`. |

- Every backup is one encrypted `.mbk` file under `<data_dir>/backups/`, encrypted with
  `encryption_key` from `config.yaml` (AES-256-GCM).
- A backup can only be restored with the key it was made with, as `encryption_key` or
  `encryption_key_previous` ([the master key](#the-master-key-and-key-rotation)). Keep that key in
  a place that is not the server and not the bucket.
- `config.yaml` is not part of any backup. The dashboard settings are: a restore of a
  Mooring-state backup brings back the dashboard settings as they were when the backup was made.
- A Mooring-state backup holds the whole of Mooring's state. One app cannot be restored from it
  separately.
- Redeploying an app from its `mooring.yaml` recreates the app with empty volumes. Its data comes
  back only from a volume backup.

## Back up Mooring's state

Needs the `owner` role.

1. Open **Backups**.
2. Click **Back up state now**. A row with **What** `Mooring state` appears.
3. Click **download** on the row to save the file (`mooring-backup-<id>.mbk`).

**delete** removes a backup from the server.

## Restore Mooring on a new server

1. Install Mooring on the new server with the same `encryption_key` in `config.yaml`.
2. Stop the service:

   ```bash
   sudo systemctl stop mooring
   ```

3. Restore the file:

   ```bash
   sudo mooring restore --from mooring-backup-<id>.mbk --force
   ```

   The output ends with `restored <data_dir>/mooring.db from <file>`.

4. Start the service:

   ```bash
   sudo systemctl start mooring
   ```

5. Deploy each app. Mooring writes their files again and requests their certificates.

- The file is decrypted and checked before anything is replaced. A wrong key or a damaged file
  fails with `decrypt archive (wrong master key, or corrupt/tampered backup)`; with
  `encryption_key_previous` set, `decrypt archive (made with neither encryption_key nor
  encryption_key_previous, or corrupt/tampered backup)`.
- Without `--force` the command checks the file, changes nothing and prints
  `this REPLACES the current database at <path>. Stop the service first, then re-run with --force`.
- The database that was there is kept next to it as `mooring.db.pre-restore-<time>`.
- The restore does not bring back app data volumes; see
  [Restore a data volume](#restore-a-data-volume).
- The restored database holds the [dashboard settings](./settings.md) of the backup. A key the new
  server's `config.yaml` sets wins over them. `sudo mooring config check` before step 4 checks the
  two together; `sudo mooring settings list` shows them.

## Set up the S3 bucket

With `backups.s3` set, Mooring uploads the daily Mooring-state backup and every volume backup to
an S3-compatible bucket.

1. Create the bucket with your S3 provider. Mooring never creates a bucket: it must exist first.
2. Create an access key that may do the following on that bucket:

   | Permission | Used for |
   |---|---|
   | `s3:ListBucket` | The check at start, deleting old copies, `mooring restore --from-s3`. |
   | `s3:PutObject` | Uploading backups. |
   | `s3:DeleteObject` | Deleting old copies. |
   | `s3:GetObject` | `mooring restore --from-s3` only. |

   Backups run with the first three. A key without `s3:GetObject` uploads, and the Backups page
   shows `The S3 bucket works, with one problem`: a warning, no alert.

3. Run `sudo mooring config edit` and add:

   ```yaml
   backups:
     s3:
       bucket: <your-bucket>
       endpoint: s3.us-east-1.amazonaws.com
       region: us-east-1
       access_key_id: "<access key id>"
       secret_access_key: "<secret access key>"
       prefix: "mooring/"
   ```

4. Restart Mooring: `sudo systemctl restart mooring`.
5. Run `sudo mooring doctor`. The `backups bucket` line reads
   `bucket <your-bucket> at <endpoint> is reachable and writable`.

| Key | Default | Meaning |
|---|---|---|
| `bucket` | required | The bucket's name. |
| `endpoint` | required | Host and optional port of the S3 service, without a scheme. |
| `region` | required | The bucket's region. |
| `access_key_id`, `secret_access_key` | required | The access key. |
| `prefix` | none | Prefix of every object key, for example `mooring/`. |
| `path_style` | `true` | `false` puts the bucket name in the host name instead of the path. |
| `insecure` | `false` | `true` uses `http://`. Only for a private store on a trusted network. |

- An incomplete `backups.s3` block turns the S3 copies off. It is reported at start and by
  `sudo mooring doctor`. With `backups.enabled: true`, Mooring refuses to start on it.
- A `backups.s3` block that is set and can't be used raises one `backup` alert, and the Backups
  page shows the reason:
  `backups.s3 in config.yaml is incomplete or not valid, so nothing is uploaded`. What to do:
  `run mooring config check, fix what it reports, then restart Mooring`.
- When `encryption_key` is not a usable key, the alert reads
  `backups can't be encrypted on this server (encryption_key is not a usable key), so nothing is uploaded to backups.s3`.
- The access key is read from `config.yaml` only. That file is owned by `root:mooring` with mode
  `0640`.

### The bucket check at start

About 15 seconds after start, Mooring checks the bucket:

1. One list request under `prefix`.
2. A zero-byte object `<prefix>mooring-check/write-test` is written.
3. The object is read back. When it is not there, it is read once more after 1 second.
4. The object is deleted. The delete is sent also when the read failed.

A failed write ends the check. A failed list ends it too, with one exception: after a list the
provider denies (`403` with the code `AccessDenied` or with no code), the write test still runs.
The check never delays the start. One check takes at most 30 seconds.

| Result | State on the Backups page | Alert |
|---|---|---|
| All four steps work | OK | None. An open one resolves. |
| The list or the write fails | Failing | The `backup` alert; see [S3 bucket alerts](./alerting.md#s3-bucket-alerts). |
| The list is denied and the write test works | OK with a warning | None. A `WARN` line in the log. An open one resolves. |
| The read fails | OK with a warning | None. A `WARN` line in the log. An open one resolves. |
| The delete fails | OK with a warning | None. A `WARN` line in the log. An open one resolves. |

- With a key that can write and can't list, uploads work. The old Mooring-state backups in the
  bucket are not removed, and `mooring restore --from-s3` can't list them.
- When the list is denied and the delete of the test object fails too, the warning names both:
  `the key can write to bucket X but can't list it. Also: the key can't delete in bucket X: old
  copies won't be removed.`
- When the list is denied and the read fails too, the warning is the read's. When the provider
  did not refuse the read (a timeout, a `5xx`), the re-check that reads the object shows the
  list's.
- A key that may write the backups and neither list nor write the test object fails the check at
  each start. The first upload that works resolves the alert and leaves the warning
  `the key can write to bucket X but can't list it`.

When it is checked again:

- A bucket that works is not checked again; its uploads report on it.
- While the check fails at the list or the write, it runs again every 10 minutes.
- A read or delete problem that the provider did not refuse (a timeout, a `5xx`) is checked
  again, 10 minutes apart, at most 2 times per start.
- A read, a delete or a list that the provider refused is not checked again. The warning stays
  until Mooring restarts.
- Every check is the whole check, with the write test.

What uploads change:

- An upload that works sets the state to OK and resolves the bucket's alert.
- An upload that works after a check whose list was denied sets the state to OK with the warning
  `the key can write to bucket X but can't list it`, and resolves the bucket's alert. The bucket
  is then checked once more: when the list works, the warning is removed; when it is denied again,
  the warning stays and no alert is raised.
- An upload the provider refuses (wrong key, missing bucket, wrong region) sets the state to
  Failing and raises the bucket's alert, at the first refusal.
- An upload that fails for another reason (a provider error, a timeout) shows on the page as
  `The last upload failed`. The third such failure in a row, with no working upload in between,
  sets the state to Failing and raises the bucket's alert.
- A bucket that is Failing because of its uploads is not checked again. The next upload that
  works sets it to OK. The Mooring-state upload is retried every hour.

When the test object is written:

- Every check writes it: the check at start, and each re-check.
- Once a write test has worked, at most 2 more are made before the next restart.
- `sudo mooring doctor` writes it on every run.
- On a bucket with versioning or object lock, each write test that works leaves one noncurrent
  version of the test object and one delete marker.

### The status line on the Backups page

| State | Text |
|---|---|
| `backups.s3` not set | `Copies are kept on this server only. Set backups.s3 in config.yaml to also keep them in an S3 bucket.` |
| Not checked yet | `Copies are kept on this server and in the S3 bucket <bucket> at <endpoint>.` `Not checked yet.` |
| OK | The same sentence, then `OK`, `checked <time>`. |
| OK with a warning | As OK, and the box `The S3 bucket works, with one problem: <problem> What to do: <what to do>` |
| Failing | `Copies should also go to the S3 bucket <bucket> at <endpoint>.` `Not working`, `checked <time>`, and the box below. |

- Failing: the check failed, the provider refused an upload, or 3 uploads in a row failed. The
  `backup` alert of the bucket is open in this state.
- The warnings: the test object can't be read back, the test object can't be deleted, or the key
  can't list the bucket.
- `checked <time>` is the time of the last check or upload that set the state.

The box of a failing bucket:

```text
New copies stay on this server only until the S3 bucket works. Reason: <problem> What to do: <what to do>
```

The last failed upload. From the first upload that fails until the next one that works, in every
state except Failing, the page also shows:

```text
The last upload failed (<time>): <problem> It is tried again at the next backup.
```

One or two failed uploads do not change the state. With one volume that fails among others that
work, the box shows until the next volume's upload works.

A user without the `owner` role sees the state only:

| Part | Text for other roles |
|---|---|
| Bucket and endpoint | `an S3 bucket` |
| Box, failing | `New copies stay on this server only until the S3 bucket works. Ask an owner: they see the reason on this page.` |
| Box, warning | `The S3 bucket works, with one problem. An owner sees what it is on this page.` |
| Box, last failed upload | `The last upload failed. An owner sees the reason on this page.` |
| Snapshots, none yet | `No backups yet. An owner can take one.` |

**Back up state now**, **download** and **delete** are shown to the `owner` role only.

The line is not shown when backups are unavailable (no usable `encryption_key`).

### What doctor reports

`sudo mooring doctor` runs the same check: a list, a zero-byte write, a read and a delete, within
15 seconds.

| Line | Result | Text |
|---|---|---|
| `backups` | ok | `app data volumes are backed up (schedule: …, N kept) and uploaded to <endpoint>/<bucket>/<prefix>` |
| `backups` | warning | `backups are kept only on this server: backups.s3 isn't set` |
| `backups` | warning | `backups.enabled is false: app data volumes are not backed up (Mooring's own state is uploaded to … once a day)` |
| `backups` | warning | `backups are off and backups.s3 is incomplete: app data volumes and Mooring's own state are not backed up` |
| `backups` | warning | `backups are off: app data volumes and Mooring's own state are not backed up` |
| `backups bucket` | ok | `bucket <bucket> at <endpoint> is reachable and writable` |
| `backups bucket` | failed | The provider answered the list or the write with an error, a refusal or a `5xx`: one of the sentences below, with what to do. |
| `backups bucket` | warning | The test object could not be read back or deleted, or the list is denied and the write test works. The bucket takes uploads. |
| `backups bucket` | warning | The provider did not answer (DNS, connection, certificate, timeout). The text ends with `doctor's view of the network can differ from the service's …`. |
| `backups bucket` | warning | `backups.s3 can't be used: <reason>`: the block's own values are wrong. |

The `archive bucket` line reports the same for `security_logs.archive.s3`, with one difference: a
read the provider answers with an error is `failed`.

### S3 problems and what to do

These sentences appear in the alert, on the Backups page, in `sudo mooring doctor` and in the log.
`bucket X` is your bucket's name and `<endpoint>` your endpoint.

| Sentence | What to do |
|---|---|
| `the backup is larger than 5 GiB, the most one S3 upload can hold` | `keep less data in the volume, or split it across volumes; the copy on this server is kept` |
| `bucket X doesn't exist` (with `in <region>` when a region is set) | `create the bucket, or fix the name in config.yaml` |
| `the provider doesn't know this access_key_id` | `check access_key_id and endpoint in config.yaml` |
| `secret_access_key doesn't match the access key` | `check secret_access_key in config.yaml; if it is right, switch path_style (true or false)` |
| `this server's clock is off` | `fix time sync on this server (NTP)` |
| `bucket X is in region R, but config.yaml says <region>` | `set region to R in config.yaml, and endpoint to the one for R` |
| `the region or endpoint doesn't match bucket X` | `check region and endpoint in config.yaml against the bucket's region` |
| `the access key can't use bucket X, or the bucket doesn't exist` | `check the key's policy and the bucket name in config.yaml` |
| `the key can read bucket X but can't write to it` | `allow the key to write (s3:PutObject) under the configured prefix` |
| `the key can write to bucket X but can't read from it` | `allow the key to read (s3:GetObject) under the configured prefix` |
| `the key can't delete in bucket X: old copies won't be removed` | `allow the key to delete (s3:DeleteObject) under the configured prefix` |
| `the key can write to bucket X but can't list it` | `allow the key to list the bucket (s3:ListBucket) under the configured prefix` |
| `the test object written to bucket X can't be read back` | `check that the key can read (s3:GetObject) under the configured prefix` |
| `the storage provider is failing or throttling requests` | `usually temporary; the request is retried` |
| `<endpoint> didn't answer like an S3 service` | `check endpoint in config.yaml` |
| `<endpoint> speaks plain HTTP, but config.yaml expects HTTPS` | `use the endpoint's HTTPS port; for a private store on a trusted network, set insecure: true` |
| `<endpoint> expects HTTPS, but config.yaml has insecure: true` | `remove insecure from config.yaml, or use the endpoint's plain-HTTP port` |
| `can't resolve <endpoint>` | `check endpoint in config.yaml, and this server's DNS` |
| `can't verify <endpoint>'s certificate` | `check endpoint in config.yaml; insecure: true is only for a private store on a trusted network` |
| `<endpoint> didn't answer in time` | `check endpoint in config.yaml and the network between this server and it` |
| `can't connect to <endpoint>` | `check endpoint (and its port) in config.yaml, and that this server can reach it` |
| `the storage provider answered <status>` (with the provider's code when it sent one) | None given. See the log: `sudo journalctl -u mooring`. |
| `the object isn't in bucket X` | None given. |
| `the S3 request failed`, `the S3 request was cancelled` | None given. See the log: `sudo journalctl -u mooring`. |

- `bucket X` reads `the bucket`, and `<endpoint>` reads `the storage endpoint`, when the value is
  not known.
- `<endpoint> didn't answer like an S3 service` is also given for a `404` without an S3 error
  code, such as the page of a web server, a proxy or a CDN at that address, and for a port that
  answers the TLS handshake with something that is neither TLS nor HTTP (an SSH or a mail server).
- `<endpoint> speaks plain HTTP, but config.yaml expects HTTPS` is given only when the port
  answered the TLS handshake with an HTTP response.
- A `404` for an object with no body, or with only white space for a body, is a missing object.
- A volume backup over 5 GiB is not uploaded. It is kept on the server and alerted with the first
  sentence, as its own alert, once per volume. It does not count as a failed upload and does not
  change the bucket's state.
- A `404` without an S3 error code counts as a refusal of the bucket for an upload or a list. For
  the read or the delete of one object it counts as one failed request.

## Daily copies in S3

With `backups.s3` set, with or without `backups.enabled`, Mooring takes a Mooring-state backup once
a day and uploads it as `<prefix>mooring-state/<YYYYMMDD>T<HHMMSS>Z-<id>.mbk` (UTC). It is the same
file **Back up state now** makes.

- It is taken at the first hourly check after 03:00 server time. When that day's backup was missed
  (Mooring was stopped, or this is the first start), it is taken a few minutes after start. A
  restart does not add a second one.
- 10 are kept in the bucket and 10 on the server. In the bucket, the oldest objects under
  `<prefix>mooring-state/` are deleted; other objects are not touched. On the server, the newest 10
  Mooring-state backups are kept, **Back up state now** ones included.
- A failed upload is kept on the server and retried every hour. A failed request to S3 counts
  toward the bucket's alert: [S3 bucket alerts](./alerting.md#s3-bucket-alerts).
- When the upload has failed 3 times in a row and the bucket's alert is not open (the volume
  uploads work), Mooring raises `Mooring state backup upload keeps failing`, once. It resolves when
  an upload works.
- An upload that stalls is stopped after an hour, plus a minute per 64 MiB of file, and counts as
  failed.
- With versioning on, a deleted object stays in the bucket as a noncurrent version. Add a
  lifecycle rule that expires noncurrent versions under `<prefix>mooring-state/`.

Restore from the bucket: follow [Restore Mooring on a new server](#restore-mooring-on-a-new-server)
with the same `backups.s3` block in `config.yaml`, and in step 3 run:

```bash
sudo mooring restore --from-s3 latest --force
```

| Command | Result |
|---|---|
| `sudo mooring restore --from-s3 list` | Prints the backups in the bucket, newest first. |
| `sudo mooring restore --from-s3 latest --force` | Restores the newest one. |
| `sudo mooring restore --from-s3 <name> --force` | Restores the one with that name. The start of a name is enough, for example `20261124`. |

The data directory needs about twice the backup's size free. The command checks this before it
downloads.

## Back up app data volumes

1. Run `sudo mooring config edit` and add:

   ```yaml
   backups:
     enabled: true
     schedule: 24h
     retention: 7
   ```

2. Restart Mooring: `sudo systemctl restart mooring`.
3. After the first run, open **Backups**. Each volume has a row with **What** `<app> / <volume>`.
   **Where** is `local`, or `local+s3` when the copy is also in the bucket.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn scheduled volume backups on. |
| `schedule` | `24h` | Time between two runs. `1h`–`31d`. |
| `retention` | `7` | Backups kept per volume. Older ones are deleted, in the bucket first, then on the server. While Mooring runs after a start that found the stored [dashboard settings](./settings.md#integrity-check) failing their integrity check, no backup is deleted. |
| `helper_image` | `busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662` | Image (with `tar`) of the container that reads or writes a volume. |
| `s3` | none | See [Set up the S3 bucket](#set-up-the-s3-bucket). |

- A run backs up every Docker volume of every app: a `tar` of the volume, read from a container
  that mounts it read-only, compressed with gzip and encrypted.
- A run is skipped while a deploy or another Docker command of Mooring is running.
- A volume backup that fails raises the `backup` alert (level `critical`). It resolves when that
  volume's next backup works (`Backup works again`).
- An upload that fails leaves the file on the server; the run goes on with the next volume. A
  failed request to S3 counts toward the bucket's alert, one alert for all volumes:
  [S3 bucket alerts](./alerting.md#s3-bucket-alerts).
- An upload that stalls is stopped after an hour, plus a minute per 64 MiB of file, and counts as
  a failed upload.
- A volume whose upload failed in 3 runs in a row, while the bucket's alert is not open, raises
  `Backup off-box upload keeps failing` (level `warning`), once. It resolves when that volume's
  next upload works.
- A backup over 5 GiB, and a backup file that can't be opened for the upload, each raise their
  own `backup` alert (level `warning`), once per volume.
- When an old copy in the bucket can't be deleted, that snapshot stays in the list and on the
  server, and the delete is retried at the next backup. At most `retention` extra snapshots per
  volume wait like this; beyond that the oldest are removed from the server and their copies stay
  in the bucket.
- The volume is copied while the app runs. For a database, a dump made by the database's own tool
  (`pg_dump`) is consistent where a copy of its files may not be.

### Restore a data volume

Restoring replaces the contents of the volume.

1. Find the backup's id: it is the `id` in the row's **download** link and in the downloaded
   file's name, `mooring-backup-<id>.mbk`.
2. Stop the app from its page (**Stop**).
3. Run:

   ```bash
   sudo mooring restore-volume --backup <id> --force
   ```

   The output ends with `restored volume "<volume>". Start the app again from the dashboard.`

4. Start the app (**Start**).

| Flag | Meaning |
|---|---|
| `--backup <id>` | The backup to restore. Required. It must be a volume backup whose file is on this server. |
| `--volume <name>` | Restore into this Docker volume instead of the one the backup was made from. |
| `--force` | Required to restore. Without it the command names the volume and changes nothing. |
| `--config <path>` | The config file. Default `/etc/mooring/config.yaml`. |

The file is decrypted and checked in full before the volume is written, with `encryption_key` or,
when that does not open it, `encryption_key_previous`. A wrong key or a damaged file changes
nothing.

## The master key and key rotation

`encryption_key` in `config.yaml` is the master key: 32 bytes, base64. `encryption_key_previous`
is an optional second key of the same form: the key used before a key change.
`sudo mooring config check` refuses an `encryption_key_previous` that is not 32 bytes of base64.

| What | Key used |
|---|---|
| Values Mooring stores encrypted (secrets, credentials) | Written with `encryption_key`. Read with `encryption_key`, then with `encryption_key_previous` when it is set. |
| Stored `mooring.yaml` versions | Each carries an HMAC keyed from `encryption_key`. A version whose HMAC does not verify under `encryption_key` is not used for a deploy or a rollback. |
| Stored [dashboard settings](./settings.md) versions | Each carries an HMAC keyed from `encryption_key`. A version that verifies under `encryption_key` or `encryption_key_previous` is valid. When the newest one verifies under neither, Mooring runs on `config.yaml` and the defaults ([Integrity check](./settings.md#integrity-check)). |
| The Caddy build record (`<data_dir>/bin/caddy.sums`) | An HMAC keyed from `encryption_key`. A record that verifies with `encryption_key_previous` is accepted. |
| The key check | A known value sealed with the master key and stored in the database. `serve`, `verify-key`, `token` and `secret import` check it. Only `serve` writes it: on a new database, and when a key change completes. |
| The key-change record | The settings row `key_change`: which change of `encryption_key` the database is in or last completed (`moving` or `done`). It names the two keys by a fingerprint (HMAC-SHA256 under the key), never by the key. Only `serve` writes it. |
| `.mbk` backups | Written with `encryption_key`. `restore` and `restore-volume` try `encryption_key`, then `encryption_key_previous`. |
| Security-log archive objects and seals | Written with `encryption_key`. `mooring security-logs verify` and `decrypt` try `encryption_key`, then `encryption_key_previous`. |
| Hashed personal data in security logs (`h:…`) | Keyed from `encryption_key`. Not changed by a key change. |

### Change the key

1. Print a new key:

   ```bash
   sudo mooring gen-key
   ```

2. Open `config.yaml` with `sudo mooring config edit`. Put the new key in `encryption_key` and the
   old key in `encryption_key_previous`:

   ```yaml
   encryption_key: "<new key>"
   encryption_key_previous: "<old key>"
   ```

3. Restart the service:

   ```bash
   sudo systemctl restart mooring
   ```

4. Read the start log:

   ```bash
   sudo journalctl -u mooring | grep 'key change'
   ```

   ```text
   level=INFO msg="key change: the move to encryption_key is complete" values_rekeyed=42 values_unreadable=0 versions_resigned=12 versions_invalid=0 settings_resigned=3 settings_invalid=0
   level=INFO msg="key change: encryption_key_previous is no longer needed by the database; remove it from config.yaml, and keep a copy offline while backups or security-log archives made with it are kept"
   ```

   `sudo mooring verify-key` then prints
   `verify-key: OK — the key change is complete; encryption_key_previous is no longer needed.`
5. Remove `encryption_key_previous` from `config.yaml` and restart the service.
6. Keep a copy of the old key outside the server while backups or security-log archives made
   before the change are kept. They can be read only with it.

At every start with `encryption_key_previous` set, before anything else uses the database, Mooring:

1. Records the change as `moving`, from `encryption_key_previous` to `encryption_key`.
2. Encrypts again with `encryption_key` every stored value that opens only with
   `encryption_key_previous`.
3. Signs again with `encryption_key` every stored `mooring.yaml` version that verifies only under
   `encryption_key_previous`. The version's content does not change.
4. Signs again with `encryption_key` every stored dashboard settings version that verifies only
   under `encryption_key_previous`. The settings do not change.
5. Writes the Caddy build record again with `encryption_key` when it verifies only under
   `encryption_key_previous`. While the service runs as root, a record that exists fails this
   step: `the Caddy build record can't be signed again while the service runs as root; start it as
   its service user`.
6. When steps 2 to 5 succeeded, stores the key check under `encryption_key` and records the change
   as `done`, in one transaction.

| Start log line | Meaning |
|---|---|
| `INFO key change: the move to encryption_key is complete` | Steps 1 to 6 succeeded. `values_rekeyed`, `versions_resigned` and `settings_resigned` count what was moved at this start: `0` when nothing was left. |
| `INFO key change: encryption_key_previous is no longer needed by the database; …` | The change is recorded as `done`. Remove `encryption_key_previous` from `config.yaml`. |
| `WARN key change: stored values that open with neither encryption_key nor encryption_key_previous are left as they are` with `<table>=<count>` | Values neither key opens, counted by database table (`env_blobs`, `app_git`, `alert_channels`, …). The key change completes. |
| `WARN key change: stored mooring.yaml versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused` with `count` | A rollback to those versions stays refused. Deploy the app to store a new version. The key change completes. |
| `WARN key change: stored dashboard settings versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused` with `count` | Those versions can't be restored. When the newest is one of them, see [Integrity check](./settings.md#integrity-check). The key change completes. |
| `ERROR key change: moving the data to encryption_key did not finish; …` with `err` | A step failed; `err` names it. The service starts and reads with both keys. The change stays `moving`, and the next start runs the steps again. |
| `INFO edge: the Caddy build record was made with encryption_key_previous; wrote it again with encryption_key` | Step 5 rewrote the record. |

- The steps run at every start while `encryption_key_previous` is set. A stop or a crash during
  them loses nothing: the next start does the rest.
- While the change is `moving`, the service starts only with its two keys:
  `encryption_key` the new key and `encryption_key_previous` the old key, or the other way round.
  Any other keys are refused (exit status `78`):

  | `msg` | When |
  |---|---|
  | `a change of encryption_key has not finished; not starting` | `encryption_key_previous` is not set. |
  | `encryption_key and encryption_key_previous are not the two keys of the unfinished key change; not starting` | `encryption_key_previous` is set, and the pair is not the change's. |

  `detail` says which configured key is the old or the new key of the change. The `hint` is
  `set encryption_key to the new key and encryption_key_previous to the old key, or the other way
  round to go back to the old key, then: sudo systemctl restart mooring`.
- Finish one key change before starting the next.
- When neither key opens the key check, Mooring does not start:
  `encryption_key does not match the database; not starting`
  ([exit status 78](./troubleshooting.md#the-service-does-not-start)).
- Hashed personal data in security logs: after a change the same value hashes to a different
  `h:` value. A search does not match events stored before the change.
- If the old key leaked, also change the secrets Mooring stores (app environment values, git
  credentials, webhook secrets, alert channel settings, the GitHub connection), then deploy each
  app. A key change does not change them. A stored `mooring.yaml` version written with the leaked
  key verifies under it and is signed again too: do not roll back to a version made before the
  change.

### Go back to the old key

While a change is `moving`, swap the two keys: the old key in `encryption_key`, the new key in
`encryption_key_previous`, then restart. The start records the change the other way round and
moves every value back to the old key. When the start log says the move is complete, remove
`encryption_key_previous`. Backups and security-log archives made while the new key was set are
encrypted with it: keep a copy of the new key offline while you keep them.

### Upgrading during a key change

A version before the key-change record (v0.35.x and earlier) did not move stored values. Upgrading
with `encryption_key_previous` set: keep it set until this version's start log says
`key change: the move to encryption_key is complete`. Until then `sudo mooring verify-key` does not
say the change is complete.

### Backups and archives made with an old key

- `restore` and `restore-volume` try `encryption_key`, then `encryption_key_previous`. With the
  previous key they print `the backup was made with encryption_key_previous; decrypted with it`.
- A Mooring-state backup holds the database as it was when the backup was taken. A backup taken
  before the start log says `encryption_key_previous is no longer needed` can hold values under
  the old key, including a backup taken after `encryption_key` was changed. After restoring one,
  start the service with the old key as `encryption_key_previous`; the start moves the data to
  `encryption_key`.
- Take a new Mooring-state backup after the start log says `encryption_key_previous` is no longer
  needed.
- Security-log archive objects and seals made before the change need the old key as
  `encryption_key_previous` to be read ([Read the archive](./security-logs.md#read-the-archive)).
