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
| Stored `mooring.yaml` versions | Each carries an HMAC keyed from `encryption_key`. A version whose HMAC does not verify under `encryption_key` is not used for a deploy or a rollback. After a leak, versions signed with the leaked key are not signed again ([After a leak of the master key](#after-a-leak-of-the-master-key)). |
| Stored [dashboard settings](./settings.md) versions | Each carries an HMAC keyed from `encryption_key`. A version that verifies under `encryption_key`, or under `encryption_key_previous` while that key is not declared leaked, is valid. When the newest one is not valid, Mooring runs on `config.yaml` and the defaults ([Integrity check](./settings.md#integrity-check)). |
| The Caddy build record (`<data_dir>/bin/caddy.sums`) | An HMAC keyed from `encryption_key`. A record that verifies with `encryption_key_previous` is accepted, unless that key is declared leaked. |
| The key check | A known value sealed with the master key and stored in the database. `serve`, `verify-key`, `token` and `secret import` check it. Only `serve` writes it: on a new database, and when a key change completes. |
| The key-change record | The settings row `key_change`: which change of `encryption_key` the database is in or last completed (`moving` or `done`; after a leak `moving-leaked` or `done-leaked`). It names the two keys by a fingerprint (HMAC-SHA256 under the key), never by the key. Only `serve` writes it. |
| The keys declared leaked | The settings row `leaked_keys`: the fingerprint of every key ever declared leaked on the database. `serve` adds a key at the start that records a change from it after a leak, in the same transaction as the key-change record. `restore` copies the list into the restored database. No key is removed from it ([After a leak of the master key](#after-a-leak-of-the-master-key)). |
| `.mbk` backups | Written with `encryption_key`. `restore` and `restore-volume` try `encryption_key`, then `encryption_key_previous`. A backup that opens only with a key declared leaked is restored with a warning ([Backups and archives made with an old key](#backups-and-archives-made-with-an-old-key)). |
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

With `encryption_key_previous_leaked: true` the steps differ:
[After a leak of the master key](#after-a-leak-of-the-master-key).

| Start log line | Meaning |
|---|---|
| `INFO key change: the move to encryption_key is complete` | Steps 1 to 6 succeeded. `values_rekeyed`, `versions_resigned` and `settings_resigned` count what was moved at this start: `0` when nothing was left. |
| `INFO key change: encryption_key_previous is no longer needed by the database; …` | The change is recorded as `done`. Remove `encryption_key_previous` from `config.yaml`. |
| `WARN key change: stored values that open with neither encryption_key nor encryption_key_previous are left as they are` with `<table>=<count>` | Values neither key opens, counted by database table (`env_blobs`, `app_git`, `alert_channels`, …). The key change completes. |
| `WARN key change: stored mooring.yaml versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused` with `count` | A rollback to those versions stays refused. Deploy the app to store a new version. The key change completes. |
| `WARN key change: stored dashboard settings versions that verify under neither encryption_key nor encryption_key_previous are left as they are, and stay refused` with `count` | Those versions are restored only with `sudo mooring settings restore ID --unverified --yes`. When the newest is one of them, see [Integrity check](./settings.md#integrity-check). The key change completes. |
| `ERROR key change: moving the data to encryption_key did not finish; …` with `err` | A step failed; `err` names it. The service starts and reads with both keys. The change stays `moving`, and the next start runs the steps again. |
| `ERROR key change: moving the data to encryption_key did not start; encryption_key_previous is still needed, and the next start tries again` with `err` | The steps could not be prepared: the database could not be read. The service starts and reads with both keys. The change stays `moving`. |
| `INFO edge: the Caddy build record was made with encryption_key_previous; wrote it again with encryption_key` | Step 5 rewrote the record. |
| `WARN key change after a leak: encryption_key_previous was declared leaked after a routine change from it to encryption_key had started or finished; …` | `encryption_key_previous_leaked: true` was set after a change between the same two keys had started or completed without it. What that change signed again with `encryption_key` is valid and is not listed by the lines below. The start runs the steps of [a change after a leak](#after-a-leak-of-the-master-key). |
| `WARN key change after a leak: stored values that open with neither encryption_key nor encryption_key_previous are left as they are` with `<table>=<count>` | As the line without `after a leak`. |
| `WARN key change after a leak: these values could be read with the leaked key: change each at its source and enter it again` with `table`, `what`, and `apps` or `channels` | One line per table that holds encrypted values. `what` says what the values are; `apps` or `channels` names whose they are. A `github_connection` line has neither. |
| `WARN key change after a leak: the stored mooring.yaml versions of these apps were signed with the leaked key and stay refused: deploy each app from git; rollbacks to those versions stay refused` with `apps` and `versions` | Deploy each app in `apps` from git. |
| `WARN key change after a leak: the newest dashboard settings version was signed with the leaked key and is not used: …` with `versions` and `newest` | Mooring runs on `config.yaml` and the defaults until a version is reviewed and accepted (step 9 of [the steps](#steps-after-a-leak)). |
| `WARN key change after a leak: older dashboard settings versions were signed with the leaked key and are not accepted: …` with `versions` | The newest version is valid. The older ones signed with the leaked key are restored only with `sudo mooring settings restore ID --unverified --yes`. |
| `INFO key change after a leak: the move to encryption_key is complete` | The values were moved and the change is recorded as `done-leaked`. `versions_leaked_key` and `settings_leaked_key` count the versions only the leaked key signed; `versions_invalid` and `settings_invalid` count those neither key signed. |
| `INFO key change after a leak: next: …` | What is left to do: steps 9 to 14 of [the steps](#steps-after-a-leak). |
| `ERROR key change after a leak: moving the data to encryption_key did not finish; encryption_key_previous is still needed, and the next start tries again` with `err` | As the line without `after a leak`. The change stays `moving-leaked`. |
| `ERROR key change after a leak: moving the data to encryption_key did not start; encryption_key_previous is still needed, and the next start tries again` with `err` | As the line without `after a leak`. The change stays `moving-leaked`. |
| `ERROR encryption_key is a key declared leaked; not starting` with `detail` and `hint` | The start is refused (exit status `78`): [Keys declared leaked](#keys-declared-leaked). |
| `ERROR encryption_key_previous_leaked is set while the keys go back from an unfinished key change; not starting` with `detail` and `hint` | The start is refused (exit status `78`): `encryption_key` is the old key of the unfinished change and `encryption_key_previous` its new key ([Keys declared leaked](#keys-declared-leaked)). |
| `ERROR encryption_key_previous_leaked is set while encryption_key is the old key of the last key change; not starting` with `detail` and `hint` | The start is refused (exit status `78`): `encryption_key` is the old key of the last, completed change and `encryption_key_previous` its new key ([Keys declared leaked](#keys-declared-leaked)). |
| `ERROR encryption_key_previous_leaked is set, but encryption_key is the key this database uses now; not starting` with `detail` and `hint` | The start is refused (exit status `78`): the keys are the wrong way round, or `encryption_key_previous` is a key nothing in the database is stored under any more ([Keys declared leaked](#keys-declared-leaked)). |
| `ERROR the list of keys declared leaked in the database is corrupt; not starting` with `detail` and `hint` | The start is refused (exit status `78`): [Keys declared leaked](#keys-declared-leaked). |
| `WARN key change after a leak: could not record that the change is complete; older versions of Mooring keep refusing this database until a start without encryption_key_previous records it` with `err` | At a start without `encryption_key_previous`, the record could not be changed from `done-leaked` to `done`. The start goes on; the next start without `encryption_key_previous` tries again. |
| `ERROR key change after a leak: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked; running on config.yaml and the defaults alone until they are reviewed and accepted` with `version` and `hint` | Logged after the key-change lines. The newest dashboard settings version is not used ([Integrity check](./settings.md#integrity-check)). |
| `WARN key change: stored values don't open with encryption_key; if you changed encryption_key, set encryption_key_previous to the old key and restart` with `table`, `count`, and `apps` or `channels` (neither for `github_connection`) | At a start without `encryption_key_previous`: values of that table don't open with `encryption_key`. For `env_blobs`, `count` leaves out older versions of an app's environment and `older_versions` counts them. |
| `WARN key change: could not check that the stored values open with encryption_key` with `err` | The check of the line above failed. The start goes on. |
| `WARN key change: could not record the alert about stored values that don't open with encryption_key` with `err` | The `key_values_unreadable` alert could not be raised or resolved. |

- The steps run at every start while `encryption_key_previous` is set. A stop or a crash during
  them loses nothing: the next start does the rest.
- While the change is `moving` or `moving-leaked`, the service starts only with its two keys:
  `encryption_key` the new key and `encryption_key_previous` the old key, or the other way round.
  Any other keys are refused (exit status `78`):

  | `msg` | When |
  |---|---|
  | `a change of encryption_key has not finished; not starting` | `encryption_key_previous` is not set. |
  | `encryption_key and encryption_key_previous are not the two keys of the unfinished key change; not starting` | `encryption_key_previous` is set, and the pair is not the change's. |

  `detail` says which configured key is the old or the new key of the change. The `hint` is
  `set encryption_key to the new key and encryption_key_previous to the old key, or the other way
  round to go back to the old key, then: sudo systemctl restart mooring`. During a change from a
  key declared leaked the `hint` is
  `a change from a leaked key can only be finished: set encryption_key to the new key and encryption_key_previous to the leaked key, then: sudo systemctl restart mooring`.
- Finish one key change before starting the next.
- When neither key opens the key check, Mooring does not start:
  `encryption_key does not match the database; not starting`
  ([exit status 78](./troubleshooting.md#the-service-does-not-start)).
- Hashed personal data in security logs: after a change the same value hashes to a different
  `h:` value. A search does not match events stored before the change.
- If the old key leaked, follow [After a leak of the master key](#after-a-leak-of-the-master-key)
  instead. A routine change signs again what the old key signed, including what someone holding
  it wrote.

At every start without `encryption_key_previous`, Mooring checks that every stored encrypted value
opens with `encryption_key`. The start goes on in every case. Values that don't open, left under
another key by a change outside the key-change record (by an older version of Mooring, or in a
restored database), are logged once per table and raise the `key_values_unreadable` alert (level
`warning`):
`<N> stored values don't open with encryption_key (<table>=<count>, …). If you changed encryption_key, set encryption_key_previous to the old key and restart. Setting encryption_key_previous can't help for values that neither key opens: enter those again (<what>, …); the start log names the apps and alert channels they belong to.`
`<what>` names each table's values: `app environment values`, `git credentials, known_hosts and webhook secrets`,
`ops interface secrets`, `config file templates`, `setup scripts`, `alert channel settings`,
`the GitHub connection`.

- When the old key leaked, also set `encryption_key_previous_leaked: true`: the start makes a
  [change after a leak](#after-a-leak-of-the-master-key) from it.
- Older versions of an app's environment are logged and not alerted.
- A start that finds the same counts raises nothing. A start that finds other counts resolves the
  open alert with
  `The stored values that don't open with encryption_key changed; a new alert has the current count.`
  and raises a new one.
- A start that finds none resolves the alert: `Every stored value opens with encryption_key again.`
- `sudo mooring verify-key` prints the same text ([`mooring verify-key`](./cli.md#mooring-verify-key)).

### After a leak of the master key

When `encryption_key` leaked, or a copy of `config.yaml` that holds it, change the key with
`encryption_key_previous_leaked: true` in `config.yaml`. The flag declares the key in
`encryption_key_previous` leaked. Without `encryption_key_previous` it has no effect now, and
`config check` (`warning:`) and the start log (`WARN config:`) say
`encryption_key_previous_leaked is set without encryption_key_previous: it has no effect now, but at the next change of encryption_key it declares that change's old key leaked. Remove it from config.yaml`.

Only the old key of the change being made can be declared leaked: `encryption_key` must be the new
key. A start with the flag set is refused when `encryption_key` already opens the database, unless
the database records a change from `encryption_key_previous` to `encryption_key`, already
declares `encryption_key_previous` leaked, or holds an encrypted value that opens only with
`encryption_key_previous` ([Keys declared leaked](#keys-declared-leaked)). Such a value is left by
a key change made outside the key-change record, by an older version of Mooring (after a
downgrade, for example): `encryption_key_previous` is then the database's old key, and the change
after a leak goes ahead. A start with the flag set is also refused while the keys go back from an
unfinished key change (`encryption_key` its old key, `encryption_key_previous` its new key), unless
the database already declares `encryption_key_previous` leaked
([Go back to the old key](#go-back-to-the-old-key)). The same holds after the last key change is
complete: with `encryption_key` its old key and `encryption_key_previous` its new key (the key the
database uses now), a start with the flag set is refused, unless the database already declares
`encryption_key_previous` leaked. The old key of the last change can't be the new key of a change
after a leak: put a new key in `encryption_key` (`sudo mooring gen-key`). A key from two changes
back can't be declared leaked at a start.
`restore` and `restore-volume` with that key as `encryption_key_previous` and the flag set still
warn about a backup made with it
([Backups and archives made with an old key](#backups-and-archives-made-with-an-old-key)).

At every start with `encryption_key_previous` set and declared leaked, before anything else uses
the database, Mooring:

1. Records the change as `moving-leaked`, from `encryption_key_previous` to `encryption_key`, and
   adds `encryption_key_previous` to the database's list of keys declared leaked, in one
   transaction.
2. Encrypts again with `encryption_key` every stored value that opens only with
   `encryption_key_previous`.
3. Logs, without changing anything, which tables, apps and alert channels hold encrypted values,
   which apps have stored `mooring.yaml` versions signed only with the leaked key, and how many
   dashboard settings versions the leaked key signed.
4. When steps 2 and 3 succeeded, stores the key check under `encryption_key` and records the change
   as `done-leaked`, in one transaction.

- Stored `mooring.yaml` versions, dashboard settings versions and the Caddy build record that
  verify only under the leaked key are not signed again and are not accepted. Encrypted values open
  with both keys while `encryption_key_previous` is set.
- A rollback to a `mooring.yaml` version made before the change is refused.
- A dashboard settings version signed with the leaked key is not used until it is reviewed and
  accepted. Until then Mooring runs on `config.yaml` and the defaults
  ([Integrity check](./settings.md#integrity-check)). When `config.yaml` with the defaults alone is
  refused, the start is refused (exit status `78`), and Caddy and the L4 nginx, which run in the
  service's unit, stop with it.
- A Caddy build record made with the leaked key is refused, and the edge does not run
  `<data_dir>/bin/caddy` or `caddy.bak` ([The record of installed builds](./edge-certificates.md#the-record-of-installed-builds)).
- The first start without `encryption_key_previous` records the change as `done`, with the leak
  kept.
- While the change is recorded as `moving-leaked` or `done-leaked`, Mooring v0.36.0 to v0.40.0 do
  not start on the database ([Upgrading during a key change](#upgrading-during-a-key-change)).

#### Keys declared leaked

A key stays declared leaked on the database for good, in the settings row `leaked_keys`. A key is
declared leaked when it is in that list, when it is the old key of a change after a leak in the
key-change record, or when it is `encryption_key_previous` and `encryption_key_previous_leaked: true`
is set.

- After the start that records the change, `encryption_key_previous_leaked` can be removed from
  `config.yaml`. Removing it does not end the change after a leak.
- A key declared leaked is never accepted for a signature again, whatever `config.yaml` says
  later: dashboard settings versions and Caddy build records it signed stay refused.
- A start whose `encryption_key` is a key declared leaked is refused (exit status `78`). This
  covers going back to the leaked key, and `encryption_key_previous_leaked: true` with the same
  key in `encryption_key` and `encryption_key_previous`.
- `restore`, `restore-volume`, `secret import` and the `mooring settings` commands that store a
  version refuse such an `encryption_key` too, and so do `config check` and the checks before a
  restart (`verify-key`, `config edit`, **Restart Mooring**).
- `restore` copies the list into the restored database
  ([Backups and archives made with an old key](#backups-and-archives-made-with-an-old-key)).

The refused start logs `encryption_key is a key declared leaked; not starting`:

| `detail` | `hint` |
|---|---|
| `encryption_key is a key declared leaked on this database` | `put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then: sudo systemctl restart mooring` |
| `encryption_key is a key declared leaked: encryption_key_previous_leaked is set and encryption_key is the same key as encryption_key_previous` | The same. |
| `encryption_key is a key declared leaked: it is the old key of the unfinished key change` | `a change from a leaked key can only be finished: set encryption_key to the new key and encryption_key_previous to the leaked key, then: sudo systemctl restart mooring` |

When the database's last change is complete and went to the key in `encryption_key_previous` (the
leaked key put back in `encryption_key` after the change), the `hint` of
`encryption_key is a key declared leaked on this database` is
`encryption_key_previous is the key this database uses now: set encryption_key to it and remove encryption_key_previous, then: sudo systemctl restart mooring`.

A start with `encryption_key_previous_leaked: true` is refused (exit status `78`) while the keys
go back from an unfinished key change: the change is recorded as `moving`, `encryption_key` is its
old key, `encryption_key_previous` is its new key, and the database does not declare
`encryption_key_previous` leaked yet. It is refused whatever values the change has already moved.
The start writes nothing and logs
`encryption_key_previous_leaked is set while the keys go back from an unfinished key change; not starting`:

| Field | Text |
|---|---|
| `detail` | `encryption_key_previous_leaked is set, but encryption_key is the old key of the unfinished key change and encryption_key_previous is its new key: which of them leaked is not known` |
| `hint` | `if encryption_key, the old key of the change, is the key that leaked: swap encryption_key and encryption_key_previous and keep encryption_key_previous_leaked: true, then: sudo systemctl restart mooring. If encryption_key_previous, the new key of the change, is the key that leaked: swap them and remove encryption_key_previous_leaked, then: sudo systemctl restart mooring, and wait for the start log to say the move is complete; then change from that key after a leak: move it to encryption_key_previous, put a new key in encryption_key (sudo mooring gen-key), set encryption_key_previous_leaked: true, then: sudo systemctl restart mooring` |

When the database already declares `encryption_key_previous` leaked, the flag declares nothing new
and the start goes back from the change.

A start with `encryption_key_previous_leaked: true` is also refused (exit status `78`) when the
database's last key change is complete, `encryption_key` is its old key, `encryption_key_previous`
is its new key (the key the database uses now), and the database does not declare
`encryption_key_previous` leaked yet. It is refused whatever the key check and the stored values
are under. The start writes nothing and logs
`encryption_key_previous_leaked is set while encryption_key is the old key of the last key change; not starting`:

| Field | Text |
|---|---|
| `detail` | `encryption_key_previous_leaked is set, but encryption_key is the old key of the last key change and encryption_key_previous is its new key, the key this database uses now: which of them leaked is not known` |
| `hint` | `if encryption_key, the old key of the last change, is the key that leaked: swap encryption_key and encryption_key_previous and keep encryption_key_previous_leaked: true, then: sudo systemctl restart mooring. If encryption_key_previous, the key this database uses now, is the key that leaked: put a new key in encryption_key (sudo mooring gen-key), keep encryption_key_previous and encryption_key_previous_leaked: true, then: sudo systemctl restart mooring` |

Without the flag the same keys are a key change back to the old key
([Go back to the old key](#go-back-to-the-old-key)). When the database already declares
`encryption_key_previous` leaked, the flag declares nothing new and the start goes ahead.

Otherwise, a start with `encryption_key_previous_leaked: true` is refused (exit status `78`) when
all of these hold:

- `encryption_key` already opens the database's key check;
- the database does not declare `encryption_key_previous` leaked yet;
- no recorded change goes from `encryption_key_previous` to `encryption_key`;
- no stored encrypted value opens only with `encryption_key_previous`.

The keys are the wrong way round, the leaked key was left in `encryption_key`, or
`encryption_key_previous` is an older key that nothing in the database is stored under any more.
The start writes nothing and logs
`encryption_key_previous_leaked is set, but encryption_key is the key this database uses now; not starting`:

| Field | Text |
|---|---|
| `detail` | `encryption_key_previous_leaked is set, but encryption_key already opens this database, so it is not the new key` |
| `hint` | `if encryption_key is the key that leaked, move it to encryption_key_previous, put a new key in encryption_key (sudo mooring gen-key) and keep encryption_key_previous_leaked: true; if encryption_key_previous is an older key that nothing in this database is stored under any more, remove encryption_key_previous and encryption_key_previous_leaked from config.yaml; then: sudo systemctl restart mooring` |

When a stored encrypted value opens only with `encryption_key_previous`, the start is not refused:
the key check is under `encryption_key`, values are left under `encryption_key_previous` by a key
change made outside the key-change record, and the start makes the change after a leak from
`encryption_key_previous`. The stored values are read for this check only when the other three
conditions hold and the keys don't go back from an unfinished key change or from the last,
completed one. When they can't be read,
the start fails with
`mooring serve: checking whether stored values open with encryption_key_previous: …` (exit status
`1`) and systemd starts it again every 2 seconds.

`config check`, `verify-key`, `config edit` and **Restart Mooring** refuse the same keys as these
three refusals, in the same order, after the refusal of a key declared leaked. When the stored
values can't be read, `verify-key` exits `1` with the same error, **Restart Mooring** says
`Mooring was not restarted: the service might not start: checking whether stored values open with encryption_key_previous: …`,
`config check` exits `2` with
`the stored encrypted values can't be read to check which key they are under (checking whether stored values open with encryption_key_previous: …): <file> was not checked with these keys, and mooring will not start with them until the values can be read`
([Keys and the database](./config-editing.md#keys-and-the-database)), and `config edit` installs
the file with a note ([Keys in the copy](./config-editing.md#keys-in-the-copy)).

A list of keys declared leaked that is not a list of key fingerprints (a stored `null` included)
stops the start (exit status `78`) with
`the list of keys declared leaked in the database is corrupt; not starting`, `detail`
`the list of keys declared leaked in the database is corrupt` and `hint`
`restore the database from a state backup (sudo mooring restore --from FILE --force, or --from-s3 latest --force); if encryption_key_previous is a key that has leaked, set encryption_key_previous_leaked: true in config.yaml, then: sudo systemctl restart mooring`.
`config check`, `verify-key` and **Restart Mooring** say the same. A key-change record that can't
be read is a plain start failure (exit status `1`), retried every 2 seconds:
`mooring serve: the key-change record in the database is corrupt` for a corrupt one. `verify-key`
then exits `1` with the same error, `config check` exits `2`, and **Restart Mooring** says
`Mooring was not restarted: the service would not start: the key-change record in the database is corrupt`.
A record that can't be read for another reason (a database error) gives
`Mooring was not restarted: the service might not start: …`.
Like the start, these read the list and the record before the key check: a corrupt list or record
is reported also when neither key opens the database. `config edit` refuses neither. Without
`encryption_key_previous`, its install is preceded by
`note: what the database records about the keys can't be read (<reason>), so the service will not start until it can be`,
for a corrupt record with `<reason>` `the key-change record in the database is corrupt`
([Keys in the copy](./config-editing.md#keys-in-the-copy)).

#### Steps after a leak

1. Cut the access the leak gave. When `config.yaml` leaked, change at its source every credential
   it holds: the S3 keys of `backups.s3` and `security_logs.archive.s3`, the tokens of
   `edge.dns01_credentials`, `github.client_secret`, and the passwords and TOTP secrets of `auth`
   and `users` (`mooring hash-password`, `mooring gen-totp`). Put the new values in
   `config.yaml` with `sudo mooring config edit`, then run `sudo systemctl reload mooring`. A reload
   that changes `auth` or `users` signs every session out. Keys a reload does not apply take effect
   at the restart in step 7.
2. While the leaked key is still `encryption_key`, keep copies to compare with later. They can
   already hold changes made with the leaked key: use them only to compare.

   ```bash
   sudo mooring settings export > /root/settings-before.yaml
   sudo mooring settings history --limit 200 > /root/settings-history.txt
   ```

   Note each app's deployed commit, marked **(current)** on its **Deploy history** page.
3. Print a new key:

   ```bash
   sudo mooring gen-key
   ```

4. Open `config.yaml` with `sudo mooring config edit`. Put the new key in `encryption_key`, the
   leaked key in `encryption_key_previous`, and declare it leaked. Do not restart yet.

   ```yaml
   encryption_key: "<new key>"
   encryption_key_previous: "<leaked key>"
   encryption_key_previous_leaked: true
   ```

   With the two keys the wrong way round, the edit is refused:
   `encryption_key_previous_leaked is set, but encryption_key already opens this database, so it is not the new key, so the service would not start. To fix: …`.
   With the old key of the last key change in `encryption_key` instead of a new key, the edit is
   refused too:
   `encryption_key_previous_leaked is set, but encryption_key is the old key of the last key change and encryption_key_previous is its new key, the key this database uses now: which of them leaked is not known, so the service would not start. To fix: …`.
   When the newest dashboard settings version is signed with the leaked key, the edit is checked
   with `config.yaml` and the defaults alone, as the service will run after the restart. When that
   is refused (for example `edge.acme_email` is set only in the dashboard settings), the edit is
   refused: set the keys it names in `config.yaml` in the same edit. When the Caddy build record
   would be refused after the restart, the edit is installed with
   `note: after the restart Mooring refuses to run its Caddy build (<data_dir>/bin/caddy): the record of builds Mooring installed (<data_dir>/bin/caddy.sums) was made with a key declared leaked. Install a fresh build recorded under encryption_key before the restart: sudo mooring setup --yes`.
   Step 5 does that.
5. When `<data_dir>/bin/caddy` exists (a Mooring-owned Caddy build), install a fresh build after
   step 4 and before the restart:

   ```bash
   sudo mooring setup --yes
   ```

   It installs a build recorded under the new `encryption_key` and does not keep the old build as
   `caddy.bak`: its plan says
   `no earlier build is kept, as the record of builds Mooring installed does not verify`. Until the
   restart, the running service does not run the new build and sends no alert about it. The Caddy
   it runs keeps running. The log has
   `edge: not running the file at the Mooring-owned Caddy build's path until Mooring restarts: it was recorded under the encryption_key the next restart uses`
   (`INFO`). Any other file at `<data_dir>/bin/caddy` meanwhile is refused as not recorded, with
   the `caddy_build_refused` alert ([The record of installed builds](./edge-certificates.md#the-record-of-installed-builds)).
   A DNS-plugin install or a Caddy refresh by the running service fails meanwhile with
   `edge: the Caddy build record was recorded under the encryption_key the next restart uses; no build is installed until Mooring restarts`.
   After the restart the new build runs.
6. Check the keys:

   ```console
   $ sudo mooring verify-key
   verify-key: the key change after a leak is not recorded as finished: start the service once with encryption_key_previous set; the start log says when it is complete.
   verify-key: encryption_key_previous_leaked is set, so the next start declares encryption_key_previous leaked: this database then lists it as leaked for good, and nothing it signed is signed again or accepted. If that key has not leaked, remove encryption_key_previous_leaked from config.yaml before you restart.
   verify-key: the stored dashboard settings (version 7) are signed with encryption_key_previous, which is declared leaked: after the restart the service does not use them, and runs on config.yaml and the defaults alone, until they are reviewed and accepted (sudo mooring settings show 7, then sudo mooring settings restore 7 --unverified --yes)
   ```

   The third line is printed only when the newest dashboard settings version is signed with the
   leaked key. When step 5 was not run, a last line says
   `verify-key: after the restart Mooring refuses to run its Caddy build (…): …`. When the service
   would not start after the restart, the command exits `1` with
   `the service would not start after the restart: …` and the keys to set in `config.yaml`
   ([`mooring verify-key`](./cli.md#mooring-verify-key)). With the two keys the wrong way round it
   exits `1` with
   `encryption_key_previous_leaked is set, but encryption_key already opens this database, so it is not the new key, so the service would not start: …`.
7. Restart the service:

   ```bash
   sudo systemctl restart mooring
   ```

   From this start on, the database lists the leaked key as declared leaked.
   `encryption_key_previous_leaked` can be removed from `config.yaml` now or in step 14.
8. Read the start log:

   ```bash
   sudo journalctl -u mooring | grep 'key change'
   ```

   ```text
   level=WARN msg="key change after a leak: these values could be read with the leaked key: change each at its source and enter it again" table=env_blobs what="environment values" apps="billing-api, shop"
   level=WARN msg="key change after a leak: these values could be read with the leaked key: change each at its source and enter it again" table=alert_channels what="alert channel settings" channels=ops-mail
   level=WARN msg="key change after a leak: the stored mooring.yaml versions of these apps were signed with the leaked key and stay refused: deploy each app from git; rollbacks to those versions stay refused" apps="billing-api, shop" versions=14
   level=WARN msg="key change after a leak: the newest dashboard settings version was signed with the leaked key and is not used: Mooring runs on config.yaml and the defaults until you review a version and accept it with sudo mooring settings show ID, then sudo mooring settings restore ID --unverified --yes" versions=7 newest=7
   level=INFO msg="key change after a leak: the move to encryption_key is complete" values_rekeyed=42 values_unreadable=0 versions_leaked_key=14 versions_invalid=0 settings_leaked_key=7 settings_invalid=0
   level=INFO msg="key change after a leak: next: change the values listed above at their source and enter them again, review the dashboard settings, and deploy the apps listed above; if Mooring runs its own Caddy build and you did not run sudo mooring setup --yes before this start, run it now; then run sudo mooring verify-key, remove encryption_key_previous and encryption_key_previous_leaked from config.yaml, and restart: sudo systemctl restart mooring. Keep a copy of the old key offline while backups or security-log archives made with it are kept"
   level=ERROR msg="key change after a leak: the newest stored dashboard settings are signed with encryption_key_previous, which is declared leaked; running on config.yaml and the defaults alone until they are reviewed and accepted" version=7 hint="…"
   ```

   Every line: [the start log lines](#change-the-key).
9. Review the dashboard settings and accept a version:

   ```bash
   sudo mooring settings history                        # CHECK is LEAKED KEY for versions the leaked key signed
   sudo mooring settings show 7                         # compare with the copy from step 2
   sudo mooring settings restore 7 --unverified --yes
   sudo systemctl restart mooring
   ```

   `show` prints the version's time, actor, source and note, `verifies under: encryption_key_previous (declared leaked)`,
   and the stored settings. `restore --unverified --yes` stores them as a new version signed with
   `encryption_key`, noted `restored from version 7 without verification`. To take no stored
   version, run `sudo mooring settings reset`, then `sudo mooring settings import <file>` with a file
   you reviewed ([`mooring settings`](./cli.md#mooring-settings)).
10. Deploy each app the log lists from git. Before each deploy, open **Connection** on the app's
    **Repository** page and check the **Repository URL**, the **Ref**, the credentials and
    **Known hosts**. A rollback to a version from before the change stays refused.
11. Change every value the log lists at its source, then enter it again:

    | `table` | What to change |
    |---|---|
    | `env_blobs` | Each secret at its source, then on the app's **Environment** page. For a `generate:` secret, remove it there and deploy: the deploy creates a new value ([Generated secrets](./config-files-and-secrets.md#generated-secrets)). |
    | `app_git` | The token or deploy key and **Known hosts** under **Connection**; for a repository connected with GitHub, **Reinstall deploy key**. The webhook: **Rotate webhook** on **Automation**, then the new URL and signing secret in your CI. |
    | `github_connection` | Revoke the OAuth App's authorization in GitHub, click **Disconnect** on the repository list, then authorize **Connect with GitHub** again. |
    | `alert_channels` | The password or token of each channel at its provider, then the channel under **Alerts**, **Channels**. |
    | `app_ops` | The shared secret of the app's [ops interface](./app-ops-interface.md), in the app and in its ops settings. |
    | `app_config_files` | Review each [config file](./config-files-and-secrets.md#config-files) template, and change the secrets it holds. |
    | `setup_scripts` | Review each [setup script](./security.md#setup-scripts), and change the secrets it holds. |

12. Revoke every API token (`sudo mooring token list`, `sudo mooring token revoke --id ID`) and mint
    new ones. When step 1 did not change them, change every account's password and TOTP secret.
13. Check the keys again:

    ```console
    $ sudo mooring verify-key
    verify-key: OK, the key change after a leak is complete; encryption_key_previous is no longer needed by the database.
    Before you remove it and encryption_key_previous_leaked from config.yaml: change the values the start log lists at their source and enter them again, review the dashboard settings, and deploy the apps it lists. If Mooring runs its own Caddy build and you did not run sudo mooring setup --yes before the restart, run it now. Keep a copy of the old key offline while backups or security-log archives made with it are kept.
    ```

14. Remove `encryption_key_previous` and `encryption_key_previous_leaked` from `config.yaml`
    (`sudo mooring config edit`), restart the service, and take a new Mooring-state backup
    (**Back up state now**). Keep a copy of the leaked key offline while backups or security-log
    archives made with it are kept. The database keeps the leaked key in its list: a later start
    with it as `encryption_key` is refused ([Keys declared leaked](#keys-declared-leaked)).

#### What this does not cover

- The secrets the leaked key opened. Whoever holds the key can read them in any copy of the
  database or of a backup. Moving them to `encryption_key` does not change them.
- Encrypted values written into the database with the leaked key. They open, and are moved to
  `encryption_key` as they are.
- Data a database writer can change without any key: sessions, API tokens, an app's repository
  URL and ref, and routes.
- What Mooring already applied: running containers, the files of deployed apps, certificates and
  the edge configuration.
- Backups and security-log archives made before the change. They open with the leaked key.
- Code that ran on the server, and what it changed.
- An attacker who still has access to the server.

### Go back to the old key

While a change is `moving`, swap the two keys: the old key in `encryption_key`, the new key in
`encryption_key_previous`, then restart. The start records the change the other way round and
moves every value back to the old key. When the start log says the move is complete, remove
`encryption_key_previous`. Backups and security-log archives made while the new key was set are
encrypted with it: keep a copy of the new key offline while you keep them.

With the keys swapped, before the restart, `sudo mooring verify-key` prints
`verify-key: the key change has not finished, and encryption_key is its old key: the next start goes back to the old key and moves the data back to it; the start log says when the move is complete (the configured keys are the change's two keys).`

With `encryption_key_previous_leaked: true` set, going back is refused, whatever values the change
has already moved ([Keys declared leaked](#keys-declared-leaked)). The `hint` says to finish the
change instead: with the flag kept when the old key leaked, or without it when the new key leaked,
then to change from the new key after a leak. When the database already declares the new key
leaked, the flag declares nothing new and going back goes ahead.

After a change is complete, going back to its old key is a new key change: the old key in
`encryption_key`, the key the database uses now in `encryption_key_previous`, then restart. With
`encryption_key_previous_leaked: true` set, that start is refused, whatever the key check and the
stored values are under, unless the database already declares `encryption_key_previous` leaked
([Keys declared leaked](#keys-declared-leaked)). After a leak of the key the database uses now, put
a new key in `encryption_key` (`sudo mooring gen-key`), not the old key of the last change.

A change after a leak can't be gone back from once a start has recorded it: the leaked key is
declared leaked on the database, and a start with it as `encryption_key` is refused
([Keys declared leaked](#keys-declared-leaked)). Before that start nothing is recorded, and
`config.yaml` can still be changed back.

- During such a change, a start refused for the unfinished change or for the leaked key has the
  `hint`
  `a change from a leaked key can only be finished: set encryption_key to the new key and encryption_key_previous to the leaked key, then: sudo systemctl restart mooring`.
- After the change is complete, a start with the leaked key back in `encryption_key` and the new
  key in `encryption_key_previous` has the `hint`
  `encryption_key_previous is the key this database uses now: set encryption_key to it and remove encryption_key_previous, then: sudo systemctl restart mooring`.

### Upgrading during a key change

A version before the key-change record (v0.35.x and earlier) did not move stored values. Upgrading
with `encryption_key_previous` set: keep it set until this version's start log says
`key change: the move to encryption_key is complete`. Until then `sudo mooring verify-key` does not
say the change is complete.

Mooring v0.36.0 to v0.40.0 do not start on a database whose key change after a leak is recorded as
`moving-leaked` or `done-leaked`. Their log has
`mooring serve: the key-change record in the database is corrupt`, and systemd starts the service
again every 2 seconds. Install the current version again. Its first start without
`encryption_key_previous` records the change as `done`; from then on those versions start.

### Backups and archives made with an old key

- `restore` and `restore-volume` try `encryption_key`, then `encryption_key_previous`. With the
  previous key they print `the backup was made with encryption_key_previous; decrypted with it`.
- The live database's list of keys declared leaked and its key-change record are read one apart
  from the other. A part that can't be read, a corrupt list included, leaves the other in use.
- When `encryption_key_previous` is declared leaked, by `encryption_key_previous_leaked: true` or
  by what can be read of the live database (its list of keys declared leaked, or its key-change
  record), the next line is
  `warning: encryption_key_previous is declared leaked, and this backup was made with it: whoever had the key could have made or changed the backup, so what it holds may be forged`.
  The restore goes on.
- When it is not, and a part of the live database can't be read, the line is
  `note: could not check whether encryption_key_previous is declared leaked (the live database's <part> can't be read: <error>); if it is, what the backup holds may be forged`.
  `<part>` is `key-change record`, `list of keys declared leaked`, or
  `key-change record and its list of keys declared leaked`.
- When `encryption_key` is a key declared leaked ([Keys declared leaked](#keys-declared-leaked)),
  by the flag or by either part that can be read, both commands refuse and change nothing:
  `encryption_key is a key declared leaked (nothing was restored); <hint>`
  (`restore-volume`: `(the volume was NOT touched)`). The `<hint>`:

  | When | `<hint>` |
  |---|---|
  | The live database's last change is complete and went to the key in `encryption_key_previous` | `encryption_key_previous is the key the live database uses now: set encryption_key to it and remove encryption_key_previous (to restore a backup made with the leaked key, put the leaked key in encryption_key_previous instead), then run this command again` |
  | `encryption_key` is the leaked old key of the live database's unfinished key change, and `encryption_key_previous` its new key | `encryption_key is the leaked old key of the live database's unfinished key change: set encryption_key to the change's new key and encryption_key_previous to the leaked key, then run this command again` |
  | The live database's last change is complete and went from the key in `encryption_key`, and `encryption_key_previous` is not set or is not that change's new key | `encryption_key is the leaked key the live database's last key change moved away from: set encryption_key to the key the live database uses now (the new key of that change); to restore a backup made with the leaked key, also put the leaked key in encryption_key_previous, otherwise remove encryption_key_previous; then run this command again` |
  | Otherwise | `put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then run this command again` |
- Before it replaces the live database, `restore` writes into the restored one every key declared
  leaked that it can read: the backup's own list, the live database's list, and the leaked old key
  of the live key-change record. When that adds keys, it prints
  `the restored database keeps the keys declared leaked on the live database (<N> not in the backup's list)`.
  The restored database then declares them leaked from its first start: no flag is needed.
- `restore` refuses a backup whose own list declares `encryption_key` leaked:
  `in the backup: encryption_key is a key declared leaked (nothing was replaced); put a new key in encryption_key (sudo mooring gen-key) and the leaked key in encryption_key_previous, then run this command again`.
- When a part of the live database can't be read, the restore goes on with the other and prints
  `warning: the restored database may not get every key declared leaked on the live database: its <part> can't be read`,
  followed, when `encryption_key_previous` is set and is not declared leaked by the flag or by
  what was read, by
  `; if encryption_key_previous is a key that has leaked, set encryption_key_previous_leaked: true in config.yaml before you start the service`.
  This is the way out of a corrupt list ([Keys declared leaked](#keys-declared-leaked)): restore a
  state backup, and set the flag when `encryption_key_previous` is a key that has leaked.
- Without a live database (a new server), only the backup's own list and
  `encryption_key_previous_leaked` declare a key leaked.
- A Mooring-state backup holds the database as it was when the backup was taken. A backup taken
  before the start log says `encryption_key_previous is no longer needed` can hold values under
  the old key, including a backup taken after `encryption_key` was changed. After restoring one,
  start the service with the old key as `encryption_key_previous`; the start moves the data to
  `encryption_key`.
- Take a new Mooring-state backup after the start log says `encryption_key_previous` is no longer
  needed.
- Security-log archive objects and seals made before the change need the old key as
  `encryption_key_previous` to be read ([Read the archive](./security-logs.md#read-the-archive)).
