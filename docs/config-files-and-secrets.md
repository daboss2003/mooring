# Config files and secrets

How an app gets its configuration: env values, secrets, secret files and rendered config files.
This page covers where secret values are stored, how they are set, how `{{hm.KEY}}` templating
works, and the files Mooring writes for a service.

See also: [`mooring.yaml` reference](./definition-file.md) · [App guide](./app-guide.md) · [Importing a `.env` file](./env-import.md) · [Edge certificates](./edge-certificates.md)

---

## Overview

| Input | Declared in `mooring.yaml` as | The container gets |
|---|---|---|
| Env value | `services.<name>.env`, a literal | An environment variable. |
| Secret as env | `services.<name>.env`, `{ secret: NAME }` | An environment variable holding the stored value. |
| Secret file | `services.<name>.secret_files` | The read-only file `/run/secrets/<name>`. |
| Config file | `services.<name>.config_files` | A read-only file at `mount`, with `{{hm.KEY}}` tokens filled in. |
| Certificate | `services.<name>.cert_bindings` | A read-only folder with `tls.crt` and `tls.key`. |

`mooring.yaml` holds secret names only. Values are stored on the server, per app.

## Secrets

### Declare a secret

List every secret name under `spec.secrets`. A reference to an undeclared name is refused.

```yaml
  secrets:
    - name: DATABASE_URL
    - name: SENTRY_DSN
    - name: SESSION_KEY
      generate: hex:32
    - name: JWT_KEY
      generate: ed25519
```

A name matches `^[A-Za-z_][A-Za-z0-9_]{0,63}$`.

### Set a value

A secret without `generate` needs a value before the first deploy. Set it in one of two ways:

- **Dashboard.** Open the app, then **Environment**. Under **Secrets**, enter the key and the value
  and press **Set secret**. The key is the secret's name.
- **CLI.** Put `NAME=value` lines in a file and run
  `sudo mooring secret import --slug <slug> --from <file>`. See
  [importing a `.env` file](./env-import.md).

The Environment page also has **Variables (non-secret)**. A variable is stored in the same place
and referenced the same way; its value stays visible on the page.

A key on the Environment page must be a variable name: letters, digits and `_`, not starting with
a digit. Another key is refused with `422` and nothing is saved. The refusal never shows the key's
text; a pasted text names it by line:

| Form | Refusal |
|---|---|
| **Add / update variable**, **Set secret** | `invalid key: must match [A-Za-z_][A-Za-z0-9_]*` |
| **Bulk edit (advanced — replaces all variables)** | See [Bulk edit refusals](#bulk-edit-refusals). |
| **Import from a `.env` file** | See [importing a `.env` file](./env-import.md#refusals). |

A key the store refuses at a save or a rollback is reported without it:
`invalid env: envstore: invalid key (use letters, digits, underscore; not starting with a digit)`.

#### Bulk edit refusals

**Bulk edit (advanced — replaces all variables)** refuses a text with `422` and saves nothing. The
checks run in this order. Each refusal names lines, never keys or values: every line the check
applies to (a key set on several lines is listed on each), at most 10 line numbers, then
`and N more`.

| Check | Refusal |
|---|---|
| A key not stored for the app yet that looks like a credential: 24 characters or more with a lower-case letter, an upper-case letter and a digit, and no `_`; 24 characters or more, all capital letters and the digits `2`–`7` (base32), with at least one digit; or 32 characters or more, all hex digits | `invalid env: the key on line 3 looks like a credential, not a variable name — write it as NAME=value`, or `invalid env: the keys on lines 1, 3 look like credentials, not variable names — write them as NAME=value` |
| A key that is not a variable name | `invalid env: the key on line 3 is invalid (use letters, digits, underscore; not starting with a digit)`, or `invalid env: the keys on lines 1, 3 are invalid (…)` |
| A value with a NUL byte, a carriage return or a newline | `invalid env: the value on line 2 must not contain NUL or newlines`, or `invalid env: the values on lines 2, 3 must not contain NUL or newlines` |
| A new or changed value that looks like a credential ([pasted secrets](#pasted-secrets)) | `nothing saved: the value on line 3 looks like a secret (a token, a key, or a URL with a password in it). Add it under Secrets instead, so it is stored encrypted and shown masked.`, or `nothing saved: the values on lines 1, 3 look like secrets (a token, a key, or a URL with a password in it). Add them under Secrets instead, so they are stored encrypted and shown masked.` |
| The key of a stored secret | `invalid env: the key on line 3 is already a secret — set it under Secrets, or remove the secret first`, or `invalid env: the keys on lines 1, 3 are already secrets — set them under Secrets, or remove the secrets first` |

A key already stored for the app, as a variable or a secret, is not checked for looking like a
credential: a stored `S3BucketNameForUserUploads1` does not block a save. A new key of that shape
is refused; write it with `_` (`S3_BUCKET_NAME_FOR_USER_UPLOADS`). **Add / update variable** does
not run this check. The [import](./env-import.md#refusals) checks every line.

Setting a value changes nothing in a running container. Containers get the value the next time
they are created: at the next deploy, or at a redeploy from the app page.

Each change on the Environment page and each `mooring secret import` is applied to the values
stored at that moment. A change saved meanwhile, by another user or by a deploy that creates
[generated secrets](#generated-secrets), is kept.

### Where values are stored

- Values are stored in Mooring's database, encrypted with AES-256-GCM under the master key
  (`encryption_key` in `/etc/mooring/config.yaml`).
- Each app has its own set. A reference in one app never reads another app's value.
- A secret's value is not shown on the Environment page. **reveal** shows one value to a user with
  the `admin` permission and writes an audit entry.
- The Environment page lists the last 20 versions under **History** (3 for a PR preview), with
  **roll back**. See [history and rollback](#history-and-rollback).
- Without the master key the values can't be decrypted. See
  [backup and recovery](./backup-and-recovery.md).

#### Size limit

An app's stored values, variables and secrets together, can take at most 16 MiB in the store.
Names, values and flags count as stored: `<`, `>`, `&` and control characters take up to 6 bytes
each. A save, an import, a setup capture or a deploy's generated secrets that would go over it is
refused. The Environment page answers `env not saved: <message>`:

```text
the app's environment would take 16.1 MiB in Mooring's store, more than the 16 MiB it keeps per app (env values and secrets together); remove variables or secrets the app no longer uses
```

Values saved larger by a version before v0.35.0:

| Stored size | What works |
|---|---|
| Up to 32 MiB | They are read and used. A change that does not make them larger is saved; one that does is refused with `the app's environment takes 20.4 MiB in Mooring's store, more than the 16 MiB it keeps per app (it was saved before that limit existed), and this change would make it larger; only changes that make it smaller are saved: remove variables or secrets the app no longer uses`. |
| Over 32 MiB | They can't be read (below). Roll back to an earlier, smaller version, or delete the app. |

```text
the app's environment takes 40.2 MiB in Mooring's store, more than the 32 MiB Mooring reads (it was saved before the 16 MiB limit existed); roll the environment back to an earlier, smaller version on the app's Env page, or delete the app
```

A version over 32 MiB can't be rolled back to ([history and rollback](#history-and-rollback)).

#### When the stored values can't be read

Over 32 MiB, or after a database or decryption error, Mooring can't read an app's stored values.
The message is the one above, or
`Mooring could not read the app's environment from its store (the reason is in Mooring's log)`.

- The Environment page shows `This app's environment can't be shown or changed: <message>.` and
  the **History**, whose **roll back** still works. It shows no variables or secrets. A change or a
  reveal answers `env not changed: <message>` or `not revealed: <message>`.
- Every compose command of the app but a stop is refused; none runs without the stored values.
  **Start**, **Restart** and **Redeploy** answer `<action> blocked: could not write the env file: <message>`,
  a scheduled task is `not run: could not write the env file: <message>`, and a deploy fails with
  the message.
- The app is listed as one Mooring [can't start](./installation.md#apps-mooring-cant-start-or-deploy-again),
  with the reason `its stored environment can't be read: <message>`, or
  `its stored environment can't be read: a database or decryption error (the reason is in Mooring's log)`.
  A rollback on the Environment page checks the app again
  ([history and rollback](#history-and-rollback)).

#### History and rollback

**History** on the Environment page lists the app's last 20 versions, the current one included. A
[PR preview](#previews) keeps its last 3. Each save, import, setup capture and rollback, each
deploy that creates `generate` secrets, and each preview push that changes the values, adds a
version. **roll back** on a row saves that version's values as a new version.

- A version past that number deletes the oldest. An app with more versions, kept by a version
  before v0.35.0, is cut down at its next save.
- Deleted versions free space inside Mooring's database file, which does not shrink. A
  [backup](./backup-and-recovery.md) holds only the versions kept.
- A save or a rollback checks the app's
  [can't-start record](./installation.md#apps-mooring-cant-start-or-deploy-again) again, unless a
  deploy, a fetch or another app change is running on the server at that moment. A deploy checks
  it when it ends.

A rollback keeps the [generated secrets](#generated-secrets) the old version doesn't have. For each
`generate` name of the deployed `mooring.yaml` that the old version lacks, the current value is
saved with the old version's values, so the next deploy creates no new one:

- A keypair is kept whole. Both `NAME` and `NAME_PUB` are kept when the old version has neither.
  One half is kept only when the old version holds the other half with the same value.
- The **Actor** column of the new version, and the `env_rollback` entry in the audit log, say what
  was kept, at most 20 names and then `and N more`:

  ```text
  admin (rollback to v3; kept 3 generated secret(s) the old version didn't have: DB_PASSWORD, JWT_KEY, JWT_KEY_PUB)
  ```

- When the deployed `mooring.yaml` or the current version can't be read, nothing is kept, the
  rollback still runs, and the note is
  `no generated secret kept: the deployed mooring.yaml can't be read` or
  `no generated secret kept: the current version can't be read`.
- A rollback that, with the kept values, comes to more than 16 MiB and more than the current
  version is refused with a [size limit](#size-limit) message.

| Rollback refused | HTTP | Cause |
|---|---|---|
| `rollback failed: that version of the app's environment is not kept; roll back to a version listed under History` | `400` | The version is not listed under **History**, or the request names no version number. |
| `rollback failed: version 3 of the app's environment takes 40.2 MiB in Mooring's store, more than the 32 MiB Mooring reads; roll back to a smaller version` | `422` | The version is too large to read. A version over 16 MiB that is larger than the current one gets `rollback failed:` and one of the [size limit](#size-limit) messages. |
| `rollback failed: invalid env: …` | `422` | The version holds a key or a value the store refuses. A key that is not a variable name is not shown: `rollback failed: invalid env: envstore: invalid key (use letters, digits, underscore; not starting with a digit)`. |
| `rollback failed: Mooring could not roll the app's environment back (the reason is in Mooring's log)` | `500` | A database or decryption error. |

### Generated secrets

A secret with `generate` gets its value from Mooring on the first deploy where no value is stored.
The deploy log shows `minted secret NAME`.

| `generate` | Value |
|---|---|
| `hex:N` | `N` random bytes as hex (`N` 16–1024). |
| `base64:N` | `N` random bytes as base64 (`N` 16–1024). |
| `password:N` | `N` letters and digits (`N` 16–256). |
| `rsa:2048`, `rsa:3072`, `rsa:4096` | An RSA private key in `NAME` and its public key in `NAME_PUB`. |
| `ed25519` | An Ed25519 private key in `NAME` and its public key in `NAME_PUB`. |

- A stored value is never replaced. A later deploy keeps it, and a value you set before the first
  deploy is kept too.
- A change saved on the Environment page while a deploy creates values is kept. The deploy saves
  only the names that still have no value when it saves them.
- To get a new value, remove the secret on the Environment page and deploy. For a keypair, remove
  both `NAME` and `NAME_PUB`.
- A secret renamed or removed in `mooring.yaml` keeps its stored value until it is removed on the
  Environment page. A [PR preview](#previews) removes it at its next push.
- At most 1024 entries with `generate`, 64 of them keypairs
  ([limits](./definition-file.md#secrets)).
- Before it creates any value, a deploy checks that the new values fit in the
  [size limit](#size-limit). Otherwise it fails with
  `secrets: minting 2 new generate: secrets could bring the app's environment to 16.1 MiB in Mooring's store, more than the 16 MiB it keeps per app (env values and secrets together); remove secrets the app no longer uses on its Env page: a generate: secret that was renamed or removed from mooring.yaml stays in the store until it is removed there`.
- A deploy that is cancelled or runs out of time while it creates values stops before the next one
  and saves none of them:
  `secrets: minting stopped before secret "JWT_KEY": the deploy ran out of time; nothing this deploy minted was saved`
  (or `the deploy was cancelled`).
- Keys are PEM text with several lines. Use them through `secret_files`, not `env`. `NAME_PUB`
  needs no entry of its own under `spec.secrets`.
- A keypair is created only while neither `NAME` nor `NAME_PUB` has a value, and saved only while
  neither has one when the deploy saves it. When `NAME` has a value, nothing is created and no
  line is written, also when `NAME_PUB` has none. When only `NAME_PUB` has a value, or a half is
  set while the deploy creates the pair, the deploy log has one of the lines below, no pair is
  saved and the deploy continues. Set both halves on the Environment page, or remove the half the
  line names and deploy again.

| Deploy log line | Cause |
|---|---|
| `keypair JWT_KEY not minted: JWT_KEY_PUB has a value; JWT_KEY and JWT_KEY_PUB must come from one pair: set both on the Environment page, or remove JWT_KEY_PUB and deploy again` | `JWT_KEY_PUB` has a value and `JWT_KEY` has none. |
| `minted keypair JWT_KEY not saved: JWT_KEY was given a value while it was minted; JWT_KEY and JWT_KEY_PUB must come from one pair: set both on the Environment page, or remove JWT_KEY and deploy again` | `JWT_KEY` or `JWT_KEY_PUB` (the line names which) was set while the deploy created the pair. The line comes after `minted secret JWT_KEY`. |

### Missing values

A deploy fails before anything is written or started when a required secret has no stored value:

```text
service "api" env DATABASE_URL: secret "DATABASE_URL" has no value — set it before deploying, or mark it optional: true
```

- A value set to the empty string counts as set.
- A value in a `.env` file committed to the repository does not count.
- `{ secret: NAME, optional: true }` deploys without a value; the variable is then empty.
- `optional` applies to `env` only. A `secret_files` entry or a `{ secret: NAME }` binding without a
  value always fails the deploy.
- A PR preview does not get the base app's secret values. A missing one is a `warning:` line in the
  deploy log and the variable is empty. See [previews](#previews).

### Previews

A [PR preview](./gitops.md#pr-previews) has its own stored values. At each push:

- The base app's current variables are copied to the preview. A variable the base app no longer
  has is removed from the preview, and variables set on the preview's own Environment page are
  replaced.
- The preview keeps each of its secrets that the pull request's `mooring.yaml` declares or uses
  (below): the `generate` secrets its deploys created, and secrets set on its own Environment
  page. Every other secret of the preview is removed. Mooring's log has a `preview` line with the
  count only:
  `removed 2 secret(s) from the preview's environment that the pull request's mooring.yaml neither declares nor uses`.
- A base app variable with the name of one of the kept secrets is not copied.
- The base app's secret values are never copied.
- A push that changes nothing adds no version. A preview keeps its last 3 versions.
- When the base app's or the preview's stored values can't be read, the push fails and the preview
  is not deployed. The log has `preview deploy failed` with
  `err="preview: read the env of \"shop\": …"`, naming the app whose values can't be read, or
  `err="preview: copy the env of \"shop\": …"` when the store refuses the copy.

A secret name counts as declared or used by the pull request's `mooring.yaml` when it is:

| Where | Example |
|---|---|
| A `spec.secrets` name, with or without `generate` | `- name: API_TOKEN` |
| The public half of a `generate` keypair | `JWT_KEY_PUB` for `JWT_KEY` with `generate: ed25519` |
| A service `env` value | `API_TOKEN: { secret: API_TOKEN }` |
| A `secret_files` entry | `secret_files: [JWT_KEY]` |
| A `config_files` binding | `TOKEN: { secret: API_TOKEN }` |
| `ops_interface.secret`, on the app or on a service | `secret: OPS_TOKEN` |

- `${NAME}` in a `command` or `healthcheck` argument does not count. To keep a secret set by hand
  on the preview, declare it under `spec.secrets` without `generate`.
- When the pull request's head has no `mooring.yaml` and the preview gets the
  [generated default](./gitops.md#a-repository-without-a-mooring-file), every secret of the
  preview is removed. When the head's mooring file is missing for another reason, can't be read or
  is refused, none is removed, and the deploy then fails on it.

## Env values

```yaml
        env:
          LOG_LEVEL: info
          PRICE_LABEL: "from $5"
          DATABASE_URL: { secret: DATABASE_URL }
          SENTRY_DSN: { secret: SENTRY_DSN, optional: true }
          SESSION_KEY: { secret: SESSION_KEY }
```

- A literal and a stored value reach the container exactly as written, including `$`, `$$`, `#`,
  quotes, backslashes and surrounding spaces. `$VAR` is not expanded.
- A literal can't contain `${` or a newline. Use a secret for such a value.
- A stored value can hold any text except a NUL byte: YAML syntax, `#`, quotes, `---`, tabs. It
  is passed to the container unchanged and cannot change the generated compose file.
- A container gets only the variables listed in its service's `env`. A value stored for the app
  that no service references is passed to no container.
- A literal is written into the generated compose file. A secret value is not.
- For each compose command Mooring writes a `0600` file under `<data_dir>/envfiles/`, passes it
  with `--env-file`, and deletes it when the command ends. When the app has stored values
  (variables or secrets on its **Environment** page), the file holds them with the values of the
  `.env` file in the app's directory. When it has none, the file is a copy of that `.env`. With
  neither, compose gets `--env-file /dev/null`. See
  [the `.env` file in the app's directory](#the-env-file-in-the-apps-directory).
- Env files left under `<data_dir>/envfiles/` by a Mooring that was killed are removed when
  Mooring starts.
- Mooring sets `MOORING_COMMIT` on every service with `build`. An app can't set it.
- Stored keys that are Docker Compose settings are not passed to compose. See
  [keys that are ignored](./env-import.md#keys-that-are-ignored).

### Where a variable is not allowed

A `$` is refused in a volume's `source` and `target` and in the `mount` of a `config_files` or
`cert_bindings` entry. This covers `${NAME}`, `$NAME`, `$$` and a single `$`. `mooring validate`
and the deploy log show:

```text
mooring.yaml:11:21: service "web" volume source "data/${WHERE}" contains $, which docker compose reads as a variable: rename the path
```

- Rename the path. A stored value can't be used in these keys.
- `${NAME}` in a `command` or `healthcheck` argument is filled in by Docker Compose with the app's
  value `NAME` at each compose command. Write `$$` for a literal dollar. A reference with a
  default, an alternative or a check (`${NAME:-…}`) counts toward the
  [work limits](#work-limits), and every reference toward the
  [16 MiB limit of the compose file](#limits-of-the-compose-file).

### The `.env` file in the app's directory

A `.env` file committed to the repository is written into the app's directory at each deploy, like
any other file. The edge answers `404` for `/.env` on every route
([Path guard](./edge-and-tls.md#path-guard)), and a deploy of a `static` service without a build
step warns when it serves one
([Static files served as committed](./app-guide.md#static-files-served-as-committed)).

- Mooring reads it and adds the stored values; a stored value replaces a `.env` key of the same
  name. The compose file is checked with the result. When the app has stored values, Mooring's
  `0600` file holds the result.
- Mooring reads at most 1 MiB, only a regular file, and never through a symbolic link. When it
  can't, the log has the warning `the app directory's .env is not used: none of its values are passed on`.
- When the app has no stored values, Mooring reads `.env` once before each compose command and
  passes Docker Compose a byte-for-byte copy (`<data_dir>/envfiles/<slug>-*.env`, `0600`, removed
  when the command ends). Compose reads the values of the copy with its own rules. It never reads
  the file in the app's directory. Mooring refuses the command when the file is:

| File | Message |
|---|---|
| A symbolic link | `.env in the app directory is a symbolic link. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Remove the link, or add the app's variables on the Environment page.` |
| Not a regular file | `.env in the app directory is not a regular file. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Remove it (a service that mounts .env must mount a file), or add the app's variables on the Environment page.` |
| Larger than 1 MiB | `.env in the app directory is larger than 1 MiB. Mooring passes .env to docker compose only as a regular file of at most 1 MiB. Make it smaller (if a service writes to it, mount it read-only), or add the app's variables on the Environment page.` |
| Not readable for another reason | `… Mooring could not read .env to pass a copy of it to docker compose.` |

A stop never reads `.env` or the compose file. It always runs by project name,
`docker compose -p <app> --env-file /dev/null stop`, and each container keeps the stop timeout it
was created with. Deleting an app and removing a PR preview do not read the `.env` file either.

An app whose compose file is fine and whose `.env` is refused is recorded as one Mooring
[can't start](./installation.md#apps-mooring-cant-start-or-deploy-again), with the reason
`its .env is refused: <message>`. The record is checked again when Mooring starts, at the next
deploy, after a **Start**, **Restart** or **Redeploy** that works, and after a change on the
Environment page. It is removed once `.env` is fixed. An app with stored values never passes
`.env` to compose: only the limits of Mooring's own reading ([value limits](#value-limits)) can
refuse its `.env`.

#### Value limits

Mooring fills in the variables of each `.env` value (`${NAME}`, `$NAME`). Once filled in, one value
can be at most 1 MiB, and all values together at most 4 MiB. The messages name the key, never the
value:

```text
the .env value BIG is larger than 1 MiB once its variables are filled in; Mooring refuses a value that large. Make it smaller, or make it refer to fewer or smaller variables.
the .env values come to more than 4 MiB together once their variables are filled in (the limit is passed at BIG); Mooring refuses that much. Make them smaller, or make them refer to fewer or smaller variables.
```

When the app has no stored values, compose reads the copy of `.env` itself. Mooring then also
checks the limits as compose reads the file: `KEY: value` lines, values in quotes over several
lines, escapes in double quotes, single-quoted values taken literally, a `KEY` line with no value,
`#` comments after a space, and defaults that hold variables (`${A:-${B}}`). A value counts as its
own length plus, for each `$` reference, the largest value the variable it names can have, at
least 4096 bytes. That is the largest value the file gives that name anywhere, before or after the
reference: Docker Compose reads the file twice, and its second reading finds the values of the
first. In practice a `.env` with more than about 1000 references is refused, and so is a chain of
values that each refer twice to the one before, deeper than about 7 levels.

A `.env` with more than 16384 comment lines in a row, where compose looks for the next value, is
refused before any value is checked. Blank lines between the comments do not end the row:

```text
the .env file has more than 16384 comment lines in a row (blank lines between them don't end the run): docker compose reads each one a step deeper; Mooring refuses that many. Remove some, or put a value between them.
```

Mooring also reads the file line by line, as a parser that doesn't know quoted values does, and
takes the larger result. In that reading, each line that starts with `KEY=` or `KEY:` (after an
optional `export`) is a value, and any other line that is not blank or a comment belongs to the
value before it.

- A comment line and a single-quoted value that opens and closes on one line count as literal
  text, as in compose's reading. This holds up to the first line compose refuses.
- A single-quoted value over several lines counts with its references.
- Past a line compose refuses (a key with a space, an unterminated quote), Mooring reads on.
- A refusal from the line-by-line reading, or from past a refused line, names no key.

| Message | Limit passed |
|---|---|
| `the .env value BIG can be larger than 1 MiB as docker compose reads the file and fills in its variables; Mooring refuses a value that large. Make it smaller, or make it refer to fewer or smaller variables.` | One value, as compose reads the file. |
| `the .env values can come to more than 4 MiB together as docker compose reads the file and fills in their variables (the limit is passed at BIG); Mooring refuses that much. Make them smaller, or make them refer to fewer or smaller variables.` | All values, as compose reads the file. |
| `a .env value can be larger than 1 MiB once its variables are filled in, read line by line (as a parser that doesn't know quoted values reads it) or past a line docker compose refuses; Mooring refuses a value that large. Make them smaller, or make them refer to fewer or smaller variables.` | One value, read line by line. |
| `the .env values can come to more than 4 MiB together once their variables are filled in, read line by line (as a parser that doesn't know quoted values reads it) or past a line docker compose refuses; Mooring refuses that much. Make them smaller, or make them refer to fewer or smaller variables.` | All values, read line by line. |
| `the app's compose file can come to more than 16 MiB once docker compose fills in the .env values it refers to; Mooring refuses that much. Make those .env values smaller, or refer to them fewer times in mooring.yaml.` | The values the app's compose file refers to, filled in there. |

### Work limits

A reference with a default, an alternative or a check (`${NAME:-…}`, `${NAME-…}`, `${NAME:+…}`,
`${NAME+…}`, `${NAME:?…}`, `${NAME?…}`) makes Docker Compose read the rest of its line again and
copy what that rest fills in to. For each reading of a `.env` file, and for each compose file,
this can come to at most 1 MiB of text read again and 64 MiB copied.

- Each such reference counts the rest of its line, and what that rest fills in to, with every
  reference in it at least 4096 bytes.
- Each `$` that starts a variable (`$NAME`, `${`) and each `$$` also count 64 bytes toward the
  1 MiB. That is at most 16384 of them per reading of a `.env` file or per compose file, fewer
  when the file also has references with a default.
- In a `.env` file, each escape in a double-quoted value (`\n`, `\0`, `\\`, `\$` …) also counts
  64 bytes. `\$` counts twice: as an escape, and as the `$$` it becomes.
- A literal `$` in a `mooring.yaml` env value counts too: the generated compose file writes it as
  `$$`.
- In practice about 180 references with a default on one short line is the most a file can hold.
  A compose file Mooring generates has them only where `mooring.yaml` writes them in a `command`
  or `healthcheck` argument, and one per optional secret (`${NAME:-}`).

| Message | Where |
|---|---|
| `the .env file's references with a default, an alternative or a check (${NAME:-…}, ${NAME-…}, ${NAME:+…}, ${NAME+…}, ${NAME:?…}, ${NAME?…}) make docker compose read more than 1 MiB of it again, or copy more than 64 MiB, as it reads the file and fills them in (the limit is passed at BIG): each reads the rest of its line again and copies what that rest fills in to, and each $ that starts a variable, a $$ or a ${, and each escape in a double-quoted value (\n, \0, \\, \$ …), counts 64 bytes too; Mooring refuses that much. Write fewer of them on long lines or before references to large values.` | `.env`, as compose reads it. |
| `the .env file's references with a default, … can make docker compose read more than 1 MiB of it again, or copy more than 64 MiB, while it fills them in, read line by line (as a parser that doesn't know quoted values reads it) or past a line docker compose refuses, and each $ that starts a variable, a $$ or a ${, and each escape in a double-quoted value (\n, \0, \\, \$ …), counts 64 bytes too; Mooring refuses that much. Write fewer of them on long lines or before references to large values.` | `.env`, read line by line. |
| `the app's compose file makes docker compose read more than 1 MiB of its text again while it fills in its variables: each of its references with a default, … reads the rest of its line again, and each $ that starts a variable, a $$ or a ${ counts 64 bytes too (mooring.yaml writes each $ of a value as $$); Mooring refuses that much. Write fewer of them in mooring.yaml.`, or `the app's compose file makes docker compose copy more than 64 MiB once it fills in the .env values it refers to: …` | The compose file, with the values of the `.env` copy. |
| `filling in the variables costs docker compose more than 1 MiB of text read: the references with a default, an alternative or a check (…) make docker compose read the rest of their line again, once for each of them, and each $ that starts a variable or a $$ counts 64 bytes (mooring.yaml writes each $ of a value as $$); write fewer of them, or put the references with a default at the end of a long value; the document is refused`, or `the references with a default, … make docker compose copy what the rest of their line fills in to, once for each of them, and that comes to more than 64 MiB; write fewer of them before references to large values; the document is refused` | The compose validator, on any compose file. |

A `.env` over a value or work limit, or over the limit of comment lines in a row, fails:

| Action | Result |
|---|---|
| Deploy | Fails before it stops a container, checks out the commit or writes into the app's directory. It checks the commit's `.env`, or, when the commit has none, the one in the app's directory. When the commit has none and the deployed commit had one, the checkout removes it and nothing is checked. A deploy of an app created before `mooring.yaml` checks the one in the app's directory and answers `deploy blocked: …`. A commit's `.env` that is a symbolic link or larger than 1 MiB fails the deploy later, when it writes the env file after the checkout: `could not render env file: …`. |
| **Start**, **Restart**, **Redeploy** | `<action> blocked: …`, HTTP `409`. **Stop** works. |
| Scheduled task | `not run: …`. |
| Scaling, self-healing (except the restart of one copy), certificate renewal | The step fails with the message. |
| Config file binding `{ env: … }` or `{ secret: … }` | `binding "KEY": …`. |

### Limits of the compose file

The compose validator bounds the values of the app's compose file that hold a variable: each
`{ secret: NAME }` env value, and each `${…}` in a `command` or `healthcheck` argument. Once
filled in, they can come to at most 16 MiB together.

- A service's values count once for each of its copies (`replicas`).
- A reference counts as the longest value Docker Compose can insert for it: the value it names,
  and at least 4 KiB. A compose file can hold at most about 4096 references, fewer when they name
  large values or are in a service with several copies.
- The [work limits](#work-limits) apply too.

| Message | Cause |
|---|---|
| `the values that hold a variable come to more than 16 MiB together once their variables are filled in, a service's values counted once for each copy of it (scale); the document is refused` | The values, filled in with the app's values. |
| `the values that hold a variable can come to more than 16 MiB together once docker compose fills in their variables: each reference counts as the longest value compose can insert for it, the value it names and at least 4 KiB (compose also fills in names from its own environment), so a document can hold at most about 4096 references (fewer to large values; a service's values count once for each copy of it); refer to variables fewer times or to smaller values; the document is refused` | Too many references, or references to large values. |
| `scale holds a variable: docker compose would fill it in, and Mooring counts a service's values once for each copy of it, so the count must be a number in the file (mooring.yaml: replicas); the document is refused` | A compose file edited by hand. Mooring writes `replicas` as a number. |

The deploy log lists them under `generated compose rejected by the compose validator:`, each with
the line of the compose file. `compose_validation.mode: review` does not waive them, nor the
[work limits](#work-limits) ([review mode](./security.md#review-mode)).

### Pasted secrets

Mooring refuses a value that looks like a credential when it is stored as a non-secret:

| Where | What happens |
|---|---|
| **Add / update variable** on the Environment page | The value is refused. Use **Set secret**. |
| **Bulk edit (advanced — replaces all variables)** on the Environment page | Nothing is saved when a new or changed value looks like a credential: `422` with `nothing saved: the value on line 3 looks like a secret (a token, a key, or a URL with a password in it). Add it under Secrets instead, so it is stored encrypted and shown masked.` (`the values on lines 1, 3 look like secrets` for several). A value left as it is stored is not checked. See [Bulk edit refusals](#bulk-edit-refusals). |
| `.env` import (dashboard and CLI) | The value is stored as a secret. |
| Config files of an app created before `mooring.yaml` config files existed | The template is refused. |

It looks for private keys (PEM, PGP and SSH2), AWS, GitHub, Slack and Stripe token prefixes,
JWTs, URLs with `user:password@`, and runs of 32 or more letters and digits of mixed kinds.
Literals and templates in `mooring.yaml` are not checked: do not put a secret value in the file.

Stored variables whose values look like credentials are listed above the **Variables**
table: `These variables look like secrets but are stored as plain values, shown in clear on this page: KEY, …. Set each one again under Secrets with the same key; that replaces the plain variable.`

## Secret files

```yaml
        secret_files: [JWT_KEY, JWT_KEY_PUB]
```

Each name is a declared secret. Its value is written to a file and mounted read-only at
`/run/secrets/<name>`. A generated key is written as PEM.

## Config files

A config file is a file Mooring writes at deploy and mounts read-only into a service. Its content
comes from the repository (`repo`) or from `mooring.yaml` itself (`template`).

```yaml
        config_files:
          - template: |
              listener 8883
              certfile {{hm.CRT}}
              keyfile {{hm.KEY}}
              log_dest {{hm.LOG}}
              # app {{hm.APP}}
              bridge_password {{hm.BRIDGE}}
              topic ${clientid}/# out
            mount: /mosquitto/config/mosquitto.conf
            bindings:
              CRT: { cert: mqtt.example.com.crt }
              KEY: { cert: mqtt.example.com.key }
              LOG: { env: LOG_DEST }
              APP: { app: slug }
              BRIDGE: { secret: BRIDGE_PASSWORD }
          - repo: config/acl.conf
            mount: /mosquitto/config/acl.conf
```

| Key | Meaning |
|---|---|
| `repo` | Path of the file in the repository, read at the deployed commit. A symlink is refused. |
| `template` | The content, inline. Set exactly one of `repo` and `template`. |
| `mount` | Absolute path of the file in the container. |
| `bindings` | The values for the file's `{{hm.KEY}}` tokens. |

### Tokens

Mooring replaces one token form: `{{hm.KEY}}`, where `KEY` is letters, digits, `_` and `-`.

- Everything else is copied unchanged: `${name}`, `$VAR`, `%(name)s`, `{{ .Field }}`, `{{hmKEY}}`.
- There are no conditions, loops or functions.
- A token whose `KEY` is not in the file's `bindings` fails the deploy. `mooring validate` does not
  check tokens against bindings.
- A value that contains a newline, a carriage return or a NUL byte fails the deploy.
- A value is inserted as is and not scanned again, so a value that contains `{{hm.X}}` stays text.
- A `bindings` key that no token uses is ignored.
- The values the tokens of one file fill in can be at most 4 MiB together. A token used several
  times counts each time. Over it the deploy fails with
  `service "web" config file: binding "KEY": the values filled into the file come to more than 4 MiB together; Mooring refuses a file that large`.

### Bindings

| Binding | Value inserted | Fields |
|---|---|---|
| `KEY: text` | The text. | Any scalar. |
| `KEY: { secret: NAME }` | The stored value of secret `NAME`. | `NAME`: a declared secret. |
| `KEY: { env: VAR }` | The value of the same service's `env` entry `VAR`, literal or secret. | `VAR`: an entry in that service's `env`. |
| `KEY: { app: slug }` | The app's slug. | `slug` is the only field. |
| `KEY: { cert: HOST.crt }` | `<mount>/tls.crt` of the service's cert binding for `HOST`. | `HOST`: the `hostname` of a cert binding on the same service. |
| `KEY: { cert: HOST.key }` | `<mount>/tls.key` of that cert binding. | As above. |

- A binding has exactly one of `secret`, `env`, `app` and `cert`.
- `{ env: VAR }` on an `optional: true` secret without a stored value inserts an empty string. An
  `env` entry that does not exist fails the deploy.
- `{ cert: … }` inserts a path, not the certificate. The cert binding must be declared with
  `hostname`; one declared with `subdomain` can't be referenced.
- `{ cert: HOST.ca }` is accepted and inserts `<mount>/tls.ca`, but Mooring writes no `tls.ca` file.

### When files are written

- Config files and secret files are written on every deploy, before any service starts.
- A service whose config file, secret file or certificate content changed is recreated by the
  deploy, even when nothing else about it changed.
- A missing `repo` file fails the deploy.

### The dashboard page

The app's **Managed config files** page lists the config files and cert bindings of the deployed
`mooring.yaml`. Its forms change Mooring's stored copy of the definition: they write no file,
restart no service, and the next deploy uses the repository's `mooring.yaml`. A refused change
stores nothing. A cert binding added or deleted there also changes, at once, which hostnames the
edge gets certificates for, and a deleted one's `tls.crt` and `tls.key` are removed from
`.mooring/certs/<service>/<hostname>/` in the app's directory
([cert bindings changed in the dashboard](./edge-certificates.md#cert-bindings-changed-in-the-dashboard)).
Declare config files and cert bindings in `mooring.yaml`.

When the app's stored `mooring.yaml` can't be read (for example it fails its integrity check), the
page and its forms answer `422` and store nothing:
`app "<slug>"'s stored mooring.yaml can't be read — deploy it again, then <action>`, where
`<action>` is `open config files` (the page), `change config files`, `change cert bindings` or
`migrate config files`. A cert binding add or delete is also refused with `409` while a deploy or
another git operation runs on the server, and during the hourly certificate copy
([cert bindings changed in the dashboard](./edge-certificates.md#cert-bindings-changed-in-the-dashboard)).

When another dashboard save or a deploy stores the app's `mooring.yaml` between a form's read of it
and its write, the form stores nothing and answers `422` with
`mooring.yaml changed meanwhile (another save or a deploy) — reload the page and try again`, after
the form's own prefix: `config file rejected: `, `delete rejected: `, `cert binding rejected: ` or
`migration rejected (legacy file kept): `. A deploy always stores its `mooring.yaml`. The ops
form is not refused this way: it writes its settings into the newest `mooring.yaml` once more
([the app-level form](./app-ops-interface.md#the-app-level-form)).

**Preview (secrets masked)** on that page shows a template with each binding replaced by a
placeholder such as `‹secret:BRIDGE_PASSWORD›`. No stored value is sent to the browser.

For an app whose config files were made before `mooring.yaml` config files existed, the page has a
drift column: `ok`, `missing`, `not-rendered`, or `host-edited` when the file in the app's directory
differs from what Mooring wrote, or is a symbolic link, a FIFO or larger than 16 MiB, or a folder on
its path is not a directory.

Such a config file (listed under **Legacy config files**, with **migrate**) names a cert binding by
name: `cert:<name>.crt`, `cert:<name>.key` or `cert:<name>.ca`. The cert binding of a
`mooring.yaml` service is named `<service>_AT_<hostname>`, with the hostname's dots written as
`_`: `web_AT_mqtt_example_com`. Releases before v0.38.0 named it `<service>-<hostname>` with the
dots written as `-` (`web-mqtt-example-com`); the app's next deploy, or a dashboard save of the
binding, renames it. A config file that uses the old name keeps working. When an older release gave
one name to several bindings (`web` on `mqtt.example.com` and `web-mqtt` on `example.com` both got
`web-mqtt-example-com`), a reference to that name fails the deploy and **migrate** (`422`
`migration rejected: …`):

```text
cert binding "web-mqtt-example-com" is ambiguous: an older release gave that name to service "web"'s cert binding on mqtt.example.com and service "web-mqtt"'s cert binding on example.com — use one of their current names: web_AT_mqtt_example_com, web-mqtt_AT_example_com
```

Use one of the current names in the config file.

## Files and modes

Mooring writes these under the app's directory `/var/lib/mooring-apps/<slug>/`:

| Path | Mode | Content |
|---|---|---|
| `.dockerignore` | `0644` | With a `build` service: the deployed commit's `.dockerignore`, then Mooring's lines (below). |
| `.mooring/Dockerfile.<service>` | `0644` | The generated Dockerfile of a `build` service. |
| `.mooring/Dockerfile.<service>.dockerignore` | `0644` | The ignore file of that Dockerfile. The same content as `.dockerignore`. |
| `.mooring/cfg/<service>/<n>` | `0644` | Config file number `n` (from 0) of the service, rendered. |
| `.mooring/secrets/<service>/<name>` | `0644` | The value of a `secret_files` entry. |
| `.mooring/certs/<service>/<hostname>/` | `0755` | The folder of a cert binding. |
| `.mooring/certs/<service>/<hostname>/tls.crt` | `0644` | The certificate. |
| `.mooring/certs/<service>/<hostname>/tls.key` | `0644` | The private key. |
| a `volumes` entry's `source` folder | `0755` | Created when missing. |

- Rendered config files, secret files and `tls.key` are `0644` so the container's own user can read
  them through the bind mount. They contain secret values.
- `/var/lib/mooring-apps` and each app's directory are `0700` and owned by the `mooring` user.
  Other users on the server, except root, can't reach the files.
- Both ignore files end with these lines, so no pattern in the repository's `.dockerignore`
  brings `.mooring` into an image build:

  ```text
  # Mooring: its own files never go into the build context
  .mooring
  .mooring/**
  ```

- Mooring reads the repository's `.dockerignore` from git at the deployed commit, never from the
  app's directory. The checkout does not write a `.dockerignore` at the top of the app's directory,
  nor anything under a `.dockerignore`, `.mooring` or `docker-compose.yml` path (a commit's
  `.dockerignore/` folder is not checked out), and the removal of deleted files leaves them alone.
- A `.dockerignore` folder left at the top of the app's directory by an earlier deploy is removed
  when Mooring next writes the ignore files (a deploy of an app with a `build` service, or a start),
  with the line
  `removed the .dockerignore directory an earlier deploy left in the app directory; Mooring writes its own .dockerignore file there`.
- A `.dockerignore` in the commit that is a symbolic link, a folder or larger than 1 MiB fails the
  deploy: `read the repository's .dockerignore (Mooring reads a regular file of at most 1 MiB): git: …`.
- A build outside a deploy (a redeploy, a scheduled task or a start that builds a missing image)
  uses the ignore files the last deploy wrote. At each start, Mooring writes the ignore files of
  every app with a `build` service again from its deployed commit.
- Each deploy removes every `.mooring/Dockerfile.*` file it did not write.
- Mooring writes no file in the app's directory through a symbolic link. A link that a container
  left on the path of a file fails the deploy and names the path.
- Mooring starts no container while a bind source path in the app's directory has a symbolic link
  on it, or while another running container of the app can write a parent folder of it. See
  [the start check](./security.md#the-start-check).

The generated compose file is not in the app's directory. It is
`<data_dir>/compose/<slug>/docker-compose.yml` (by default
`/var/lib/mooring/compose/<slug>/docker-compose.yml`), mode `0600` in `0700` folders, owned by the
`mooring` user. It holds env literals, never secret values.

## Cert bindings

A cert binding makes the edge get and renew a certificate for a hostname without routing traffic
to it, and gives the certificate to a service that handles TLS itself.

```yaml
        cert_bindings:
          - hostname: mqtt.example.com
            mount: /mosquitto/certs
```

- The service reads `<mount>/tls.crt` and `<mount>/tls.key`.
- The deploy waits up to 2m30s for the certificate, then fails with a message naming the hostname.
- When the edge renews the certificate, Mooring copies the new files and recreates the service.
  The hourly copy refuses a binding that is not registered (a deploy that removed it failed, or it
  could not be registered) and removes its copy, with a `critical` `cert_binding_not_copied` alert
  ([renewal](./edge-certificates.md#certificates-for-app-containers)).
- The hostname must not be the dashboard hostname, nor a hostname another app routes or has a cert
  binding for, compared in any case with one trailing dot ignored, nor a hostname another app's
  catch-all route serves that this app does not route itself. Such a binding is refused, and a
  copy already in the app is removed
  ([Hostnames a cert binding may name](./edge-certificates.md#hostnames-a-cert-binding-may-name)).
- Removing the entry and deploying removes the cert binding. A deploy that fails before a
  container of its version may run removes the cert bindings it added, with their copies, and
  gives the bindings it keeps their registrations from before the deploy back; once one may run,
  they stay ([When a deploy fails](./gitops.md#when-a-deploy-fails)).

Issuers, private CAs, `subdomain` and renewal are in [edge certificates](./edge-certificates.md).

## Example

A broker that handles TLS itself, with a rendered config file, a secret file, a certificate and a
data volume:

```yaml
apiVersion: mooring/v1
kind: App
metadata:
  slug: broker
spec:
  compose:
    services:
      broker:
        image: eclipse-mosquitto:2.0.20
        ports:
          - internal: 8883
            publish: true
            public: true
        env:
          LOG_DEST: stdout
        config_files:
          - template: |
              listener 8883
              certfile {{hm.CRT}}
              keyfile {{hm.KEY}}
              log_dest {{hm.LOG}}
              # app {{hm.APP}}
              bridge_password {{hm.BRIDGE}}
              topic ${clientid}/# out
            mount: /mosquitto/config/mosquitto.conf
            bindings:
              CRT: { cert: mqtt.example.com.crt }
              KEY: { cert: mqtt.example.com.key }
              LOG: { env: LOG_DEST }
              APP: { app: slug }
              BRIDGE: { secret: BRIDGE_PASSWORD }
          - repo: config/acl.conf
            mount: /mosquitto/config/acl.conf
        secret_files: [BRIDGE_PASSWORD]
        cert_bindings:
          - hostname: mqtt.example.com
            mount: /mosquitto/certs
        volumes:
          - name: broker_data
            target: /mosquitto/data
  secrets:
    - name: BRIDGE_PASSWORD
      generate: password:32
```

The file the container reads at `/mosquitto/config/mosquitto.conf`:

```text
listener 8883
certfile /mosquitto/certs/tls.crt
keyfile /mosquitto/certs/tls.key
log_dest stdout
# app broker
bridge_password <the generated password>
topic ${clientid}/# out
```

Check it:

1. Run `mooring validate`. It prints `OK: broker (kind=App, compose.source=) is valid`.
2. Deploy. The log shows `minted secret BRIDGE_PASSWORD` and
   `edge issued the TLS cert for mqtt.example.com`.

Common refusals:

```text
mooring.yaml:11:13: service "api" config_files binding "KEY" references undeclared secret "API_KEY"
```

```text
mooring.yaml:11:13: service "api" config_files binding "CRT" references cert for "mqtt.example.com", which is not a cert_binding on this service
```

At deploy, for a token with no binding:

```text
service "broker" config file: binding "PORT": cfgfile: unknown binding
```
