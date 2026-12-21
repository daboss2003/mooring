-- The edge now redirects http:// to https:// for every route unless its mooring.yaml says
-- redirect_http: false. http_plain is that opt-out: 1 = keep serving plain HTTP for the route.
-- 0 = redirect, so every route stored before this migration redirects without a redeploy.
-- The older redirect_http column is left as it is and no longer read: it was written from a key the
-- edge never acted on, so its stored 0 does not mean the operator asked for plain HTTP.
ALTER TABLE app_routes ADD COLUMN http_plain INTEGER NOT NULL DEFAULT 0;
