-- Edge request history (internal/edgemetrics, docs/service-trends-and-logs.md): one row per service per
-- minute in which the managed edge logged a request for it. ts is the minute's start (unix seconds, a
-- multiple of 60) by the time Mooring read the request's access-log line. requests counts every request,
-- WebSocket and event-stream requests included; those are not timed, so hist, max_ms and the percentile
-- columns leave them out. p50_ms/p95_ms/p99_ms are read from hist (edgemetrics.Histogram) and max_ms is
-- exact; all four are NULL when the minute had no timed request. Rows older than
-- monitor.metrics_retention are pruned; deleting an app deletes its rows.
CREATE TABLE edge_metrics (
    project    TEXT    NOT NULL,
    service    TEXT    NOT NULL,
    ts         INTEGER NOT NULL,
    requests   INTEGER NOT NULL,
    status_4xx INTEGER NOT NULL DEFAULT 0,
    status_5xx INTEGER NOT NULL DEFAULT 0,
    p50_ms     REAL,
    p95_ms     REAL,
    p99_ms     REAL,
    max_ms     REAL,
    hist       BLOB    NOT NULL,
    PRIMARY KEY (project, service, ts)
) WITHOUT ROWID;
-- The retention prune reads by time.
CREATE INDEX edge_metrics_ts ON edge_metrics(ts);

-- The minutes in which Mooring was recording edge requests (it owned the edge, ran, and Caddy's
-- access log was on). A minute listed here with no edge_metrics row for a service had no request for
-- it; a minute not listed was not measured. Pruned with edge_metrics.
CREATE TABLE edge_metrics_minutes (
    ts INTEGER PRIMARY KEY
);
