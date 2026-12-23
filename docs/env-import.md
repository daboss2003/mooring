# Importing a `.env` file

Import an existing `.env` file into an app's stored values in one step, from the dashboard or the
CLI. Mooring copies the values into its encrypted store; the file itself is not used afterwards.

See also: [Config files and secrets](./config-files-and-secrets.md) · [App guide](./app-guide.md) · [`mooring.yaml` reference](./definition-file.md)

---

## What an import does

- Each `KEY=value` line becomes one stored value of the app.
- Each value is stored as a **secret** or as a **variable**. A secret's value is not shown on the
  Environment page; a variable's is.
- A value is stored as a secret when its key contains one of `SECRET`, `TOKEN`, `PASSWORD`,
  `PASSWD`, `_PASS`, `PRIVATE`, `CREDENTIAL`, `APIKEY`, `API_KEY`, `_KEY`, `AUTH`, `SALT`, `SEED`,
  `DSN`, `CONNECTION_STRING` or `ACCESS_KEY`, or when the value looks like a credential (see
  [pasted secrets](./config-files-and-secrets.md#pasted-secrets)).
- Keys already stored and not in the file are kept.
- The import is applied to the values stored at that moment. A change saved meanwhile on the
  Environment page, or by a deploy that creates `generate` secrets, is kept.
- Each import adds a version to the app's
  [History](./config-files-and-secrets.md#history-and-rollback), which keeps the last 20 (3 for a
  PR preview). Roll back there to undo an import.
- In a PR preview, the next push removes each imported secret that the pull request's
  `mooring.yaml` neither declares nor uses, and replaces the imported variables with the base
  app's ([previews](./config-files-and-secrets.md#previews)).

An import does not pass anything to a container by itself. A service gets a stored value only
through its `env` in `mooring.yaml`:

```yaml
        env:
          LOG_LEVEL: info
          PRICE_LABEL: "from $5"
          DATABASE_URL: { secret: DATABASE_URL }
```

The name must also be listed under `spec.secrets`. See
[env values](./config-files-and-secrets.md#env-values).

Stored values are passed as they are: no reference in them is filled in. A `.env` file committed
to the repository is not imported. Mooring checks it against the
[value limits](./config-files-and-secrets.md#value-limits) before each deploy and compose command,
and, for an app with no stored values, against the
[work limits](./config-files-and-secrets.md#work-limits).

## File format

| Rule | Detail |
|---|---|
| Lines | `KEY=value`. Empty lines and lines starting with `#` are skipped. A leading `export ` is dropped. |
| Keys | `^[A-Z_][A-Z0-9_]*$`: upper-case letters, digits and `_`. Any other key refuses the whole import. The dashboard also refuses a key that looks like a credential ([refusals](#refusals)). |
| Quotes | One pair of matching `"` or `'` around the value is removed. |
| Expansion | None. `$VAR` and `${VAR}` are stored as text. |
| Multi-line values | Not supported: each line is one value. |
| Size | At most 256 KiB. |
| NUL bytes | A value with a NUL byte refuses the import. The dashboard also refuses a value with a carriage return. |

## Import from the dashboard

1. Open the app, then **Environment**.
2. Under **Import from a `.env` file**, choose the file and press **Import**.
3. The page lists the new keys under **Variables** and **Secrets**.

Keys that already exist are updated. When the file would change the value of a secret that already
has one, or turn a secret into a variable, nothing is saved. The page answers `409` and shows:

```text
This import would change these secrets: DATABASE_URL, API_TOKEN (API_TOKEN stops being a secret). Nothing was saved.
```

To apply the whole file, tick **Confirm these changes**, choose the same file again under
**Choose the same file again** and press **Import and change these secrets**. When the stored
secrets changed in the meantime and the file now changes other secrets, nothing is saved and the
page adds:
`The secrets it would change are not the ones you confirmed: the environment changed after the list was shown. Check the list again.`

The audit entry `env_import_file` has the counts, `N added, N changed, N unchanged, N applied`,
followed by `; N rotations confirmed` after a confirmed import.

## Import from the CLI

1. Copy the file to the server.
2. Run:

   ```console
   $ sudo mooring secret import --slug my-app --from ./prod.env
   imported into "my-app": 4 added, 0 changed, 0 unchanged (4 applied)
   the live .env re-renders from the encrypted store on the next deploy; the imported file is not the live file
   ```

3. Delete the file.

| Flag | Default | Meaning |
|---|---|---|
| `--slug` | required | The app. |
| `--from` | required | The file to import. Values are read from the file, never from the command line. |
| `--confirm-rotations` | off | Also apply changes to secrets that already have a value. |
| `--config` | `/etc/mooring/config.yaml` | Mooring's config file. |

Without `--confirm-rotations`, a line that would change the value of an existing secret, or turn an
existing secret into a variable, is not applied. The command lists those keys and applies the rest:

```text
import would rotate/downgrade these live secrets: [DATABASE_URL]
re-run with --confirm-rotations to apply them (other changes are still applied below)
```

The command needs read access to `config.yaml` and the database, hence `sudo`. It writes an audit
entry with the counts, without key names or values.

## When values take effect

A running container keeps the values it started with. New values are used the next time the app's
containers are created: at the next deploy, or at a redeploy from the app page.

## Keys that are ignored

These stored keys are never passed to Docker Compose, which reads them as its own settings:

- `COMPOSE_PROJECT_NAME`, `COMPOSE_FILE`, `COMPOSE_PROFILES`, `COMPOSE_PATH_SEPARATOR`,
  `COMPOSE_ENV_FILES`, `COMPOSE_DISABLE_ENV_FILE`
- `COMPOSE_COMPATIBILITY`, `COMPOSE_IGNORE_ORPHANS`, `COMPOSE_REMOVE_ORPHANS`,
  `COMPOSE_CONVERT_WINDOWS_PATHS`, `COMPOSE_PARALLEL_LIMIT`, `COMPOSE_BAKE`
- `COMPOSE_MENU`, `COMPOSE_EXPERIMENTAL`, `COMPOSE_ANSI`, `COMPOSE_STATUS_STDOUT`,
  `COMPOSE_PROGRESS`, `COMPOSE_HTTP_TIMEOUT`, `COMPOSE_TLS_VERSION`
- `DOCKER_DEFAULT_PLATFORM`

They can be stored but have no effect. Other keys that start with `COMPOSE_` are ordinary values.

An app with no stored values passes Compose a copy of the `.env` file in its directory, as it is.
That file can't change Compose's settings either:

- Mooring sets these in Compose's environment, which wins over the env file:
  `COMPOSE_PROFILES`, `COMPOSE_COMPATIBILITY`, `COMPOSE_IGNORE_ORPHANS`, `COMPOSE_PARALLEL_LIMIT`,
  `COMPOSE_REMOVE_ORPHANS`, `COMPOSE_ANSI`, `COMPOSE_MENU`, `COMPOSE_RELAY_IMAGE`,
  `COMPOSE_EXPERIMENTAL`, `COMPOSE_EXPERIMENTAL_GIT_REMOTE`, `COMPOSE_EXPERIMENTAL_OCI_REMOTE`,
  `COMPOSE_EXPERIMENTAL_WATCH_TAR`, `COMPOSE_CONVERT_WINDOWS_PATHS` and `DOCKER_DEFAULT_PLATFORM`.
- `COMPOSE_PROJECT_NAME`, `COMPOSE_FILE` and `COMPOSE_PATH_SEPARATOR` are overridden by the `-p`
  and `-f` Mooring passes. `COMPOSE_DISABLE_ENV_FILE` is read only without `--env-file`, which
  Mooring always passes.
- Compose (v5.6) reads the other `COMPOSE_` settings, `COMPOSE_ENV_FILES`, `COMPOSE_STATUS_STDOUT`
  and `COMPOSE_PROGRESS` among them, before the env file, or not at all.
- `DOCKER_` keys in the file never reach Compose's settings.

## Refusals

The dashboard checks the file in the order of the first three rows and imports nothing when one
refuses it. Its refusals name lines, never keys or values: every line the check applies to (a key
set on several lines is listed on each), at most 10 line numbers, then `and N more`.

| Message | Cause |
|---|---|
| `import rejected: the key on line 3 looks like a credential, not a variable name — write it as NAME=value`, `import rejected: the keys on lines 1, 3 look like credentials, not variable names — write them as NAME=value` | The dashboard: a key of 24 characters or more with a lower-case letter, an upper-case letter and a digit and no `_`; of 24 characters or more, all capital letters and the digits `2`–`7` (base32), with at least one digit; or of 32 characters or more, all hex digits. Every line is checked, keys already stored included. |
| `import rejected: env key on line 3 is invalid (must match ^[A-Z_][A-Z0-9_]*$)`, `import rejected: env keys on lines 1, 3 are invalid (…)` | The dashboard: a key with lower-case letters or other characters, for example a pasted URL. |
| `import rejected: the value on line 3 must not contain NUL or newlines`, `import rejected: the values on lines 2, 3 must not contain NUL or newlines` | The dashboard: a value with a NUL byte or a carriage return. |
| `env key "…" is invalid (must match ^[A-Z_][A-Z0-9_]*$)` | The CLI: a key with lower-case letters or other characters. |
| `env value for "…" contains a NUL byte` | The CLI: a binary value. |
| `import too large (… bytes, max 262144)` | The file is over 256 KiB. |
| `the app's environment would take … in Mooring's store, more than the 16 MiB it keeps per app (env values and secrets together); …` | The import would take the app's stored values over 16 MiB ([size limit](./config-files-and-secrets.md#size-limit)). The dashboard prefixes it with `env not saved: `. Nothing is imported. |
| `slug must match [a-z][a-z0-9-]{1,30}` | A wrong `--slug`. |
| `env not changed: <message>` | The dashboard: the app's stored values [can't be read](./config-files-and-secrets.md#when-the-stored-values-cant-be-read). Nothing is imported. |
