-- The edge path guard answers 404, before the app, for paths that should never be served from a web
-- root (hidden files except /.well-known/, dumps, backups, key and definition files).
-- guard_off is the opt-out: 1 only for a route whose mooring.yaml says path_guard: false.
-- 0 = guarded, so every route stored before this migration is guarded without a redeploy.
-- guard_allow is the route's path_guard_allow as a JSON array of strings, '' when it has none.
ALTER TABLE app_routes ADD COLUMN guard_off INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_routes ADD COLUMN guard_allow TEXT NOT NULL DEFAULT '';
