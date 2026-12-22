-- Dashboard settings (v0.37.0). Each row is one whole settings document (YAML in config.yaml's shape,
-- only keys the dashboard may set); the newest row is the one in force. Rows are only ever added
-- (and the oldest pruned): a save, a restore and a reset each add a row. mac is HMAC-SHA256 under a
-- key derived from encryption_key over the id, the time and every other column (internal/settingsstore).
-- AUTOINCREMENT: an id is never used twice, also after rows are pruned or deleted.
CREATE TABLE settings_versions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    doc        BLOB    NOT NULL,
    actor      TEXT    NOT NULL,
    source     TEXT    NOT NULL,
    note       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    mac        BLOB    NOT NULL
);
