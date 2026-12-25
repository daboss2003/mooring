package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/daboss2003/mooring/internal/edgemetrics"
	"github.com/daboss2003/mooring/internal/monitor"
)

// serviceMetricsRange is one time range of the service page's charts.
type serviceMetricsRange struct {
	Name      string
	Span      int64         // seconds shown
	ResStep   int64         // CPU/memory seconds per point, before the poll floor
	EdgeStep  int64         // request-history seconds per point, a multiple of 60
	CacheTTL  time.Duration // how long a built response is served again
	RefreshMs int           // how often the page asks again
}

// serviceMetricsRanges are the ranges the page offers; the first is the default.
var serviceMetricsRanges = []serviceMetricsRange{
	{"1h", 3600, 20, 60, 5 * time.Second, 10_000},           // 180 + 60 points
	{"24h", 86400, 360, 360, 30 * time.Second, 60_000},      // 240 + 240
	{"7d", 7 * 86400, 2520, 2520, 2 * time.Minute, 300_000}, // 240 + 240
}

// parseMetricsRange returns the range named v ("" is the default, 1h); false for any other name.
func parseMetricsRange(v string) (serviceMetricsRange, bool) {
	if v == "" {
		return serviceMetricsRanges[0], true
	}
	for _, r := range serviceMetricsRanges {
		if r.Name == v {
			return r, true
		}
	}
	return serviceMetricsRange{}, false
}

// metricsGrid is the chart grid of span seconds at step: n buckets from from (a multiple of step), the
// last one holding now.
func metricsGrid(now, span, step int64) (from int64, n int) {
	end := now - now%step + step
	n = int((span + step - 1) / step)
	return end - int64(n)*step, n
}

// resourceChunkSecs bounds one resource query's time span, so reading 7 days never holds the database
// connection for long: the writer and the monitor get it between chunks.
const resourceChunkSecs = 6 * 3600

// resourceChunk is the chunk for step: whole buckets, at least resourceChunkSecs.
func resourceChunk(step int64) int64 {
	return step * ((resourceChunkSecs + step - 1) / step)
}

// resourceStep is the range's CPU/memory step, never shorter than two monitor polls (a shorter bucket
// would alternate between one sample and none).
func (s *Server) resourceStep(rg serviceMetricsRange) int64 {
	poll := int64((2*s.cfg.Monitor.PollInterval.D() + time.Second - 1) / time.Second)
	return max(rg.ResStep, poll)
}

const (
	edgeStateOK           = "ok"
	edgeStateNoEdge       = "no_edge"
	edgeStateNotRouted    = "not_routed"
	edgeStateAccessLogOff = "access_log_off"
)

const (
	edgeMsgNoEdge       = "Request history needs Mooring's managed edge"
	edgeMsgNotRouted    = "This service has no enabled HTTP route on the edge. Traffic through an L4 port is not logged."
	edgeMsgAccessLogOff = "The edge access log is off, so requests are not recorded. It is on while route_error_log_enabled is true (the default), security logs are collecting, or a scaling policy uses source: edge."
)

type serviceMetricsResponse struct {
	Range     string                `json:"range"`
	RefreshMs int                   `json:"refreshMs"`
	Resources serviceResourceSeries `json:"resources"`
	Edge      serviceEdgeSeries     `json:"edge"`
}

type serviceResourceSeries struct {
	Step   int64                  `json:"step"`
	Points []serviceResourcePoint `json:"points"`
}

// serviceResourcePoint is one bucket of the service's CPU and memory, averaged over its RUNNING copies'
// samples: the monitor also stores a zero row for a copy that isn't running, which would pull a scaled
// service toward zero during a rolling deploy.
type serviceResourcePoint struct {
	T        int64    `json:"t"`
	CPU      *float64 `json:"cpu"`      // average %; null = no running sample in the bucket
	MemBytes *float64 `json:"memBytes"` // average bytes; null = no running sample
	MemLimit *int64   `json:"memLimit"` // highest limit; null when none
}

type serviceEdgeSeries struct {
	State   string             `json:"state"`
	Message string             `json:"message"` // "" when ok
	Step    int64              `json:"step"`
	Points  []serviceEdgePoint `json:"points"` // the full grid, in every state
}

type serviceEdgePoint struct {
	T         int64    `json:"t"`
	Requests  uint64   `json:"requests"`
	Streams   uint64   `json:"streams"` // WebSocket and event-stream requests: counted, not timed
	RPS       *float64 `json:"rps"`     // null = no minute of the bucket was measured
	P95       *float64 `json:"p95"`     // ms; null = no timed request
	Max       *float64 `json:"max"`     // ms; null = no timed request
	Err4xx    uint64   `json:"err4xx"`
	Err5xx    uint64   `json:"err5xx"`
	ErrPerMin *float64 `json:"errPerMin"` // 4xx + 5xx per measured minute; null = no minute was measured
}

// handleServiceMetricsHistory returns one service's charts for ?range= (1h, 24h or 7d) as JSON: CPU and
// memory from container_metrics and the request history from the edge. Protected (requireAuth), GET,
// no-store. Responses are cached per (app, service, range) and built one at a time.
func (s *Server) handleServiceMetricsHistory(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	service := r.PathValue("service")
	rg, ok := parseMetricsRange(r.URL.Query().Get("range"))
	if !ok {
		http.Error(w, "unknown range: use 1h, 24h or 7d", http.StatusBadRequest)
		return
	}
	// Decided before the cache, so only real services take an entry.
	if !s.serviceKnown(project, service) {
		http.Error(w, "service not found", http.StatusNotFound)
		return
	}
	body, err := s.svcMetrics.get(r.Context(), svcMetricsKey{App: project, Service: service, Range: rg.Name}, rg.CacheTTL,
		func(ctx context.Context) ([]byte, error) {
			return s.buildServiceMetrics(ctx, project, service, rg, time.Now())
		})
	switch {
	case errors.Is(err, errMetricsBusy):
		w.Header().Set("Retry-After", "5")
		http.Error(w, "busy: try again in a few seconds", http.StatusServiceUnavailable)
		return
	case err != nil:
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// serviceKnown is the service page's rule (handleServiceGet): the service has a container in the
// snapshot or is declared in the app's current definition.
func (s *Server) serviceKnown(project, service string) bool {
	var app *monitor.App
	if snap := s.snapshot(); snap != nil {
		app = snap.AppByProject(project)
	}
	if _, _, ok := selectCopy(app, service, ""); ok {
		return true
	}
	if def := s.currentDef(project); def != nil {
		_, ok := def.Spec.Compose.Services[service]
		return ok
	}
	return false
}

// buildServiceMetrics reads the charts of one service for rg, as of now.
func (s *Server) buildServiceMetrics(ctx context.Context, project, service string, rg serviceMetricsRange, now time.Time) ([]byte, error) {
	state, msg, err := s.serviceEdgeState(project, service)
	if err != nil {
		return nil, err
	}
	out := serviceMetricsResponse{Range: rg.Name, RefreshMs: rg.RefreshMs,
		Edge: serviceEdgeSeries{State: state, Message: msg, Step: rg.EdgeStep}}

	step := s.resourceStep(rg)
	from, n := metricsGrid(now.Unix(), rg.Span, step)
	pts, err := s.resourceSeries(ctx, project, service, from, n, step, resourceChunk(step))
	if err != nil {
		return nil, err
	}
	out.Resources = serviceResourceSeries{Step: step, Points: pts}

	// Intentional: the stored history is read in every state, not only ok: the range can hold minutes
	// from before the access log went off, the route was removed or the edge was given up, and the
	// minutes since read as not measured (null), not as 0 requests. The state's message says why.
	efrom, en := metricsGrid(now.Unix(), rg.Span, rg.EdgeStep)
	var buckets []edgemetrics.Bucket
	if s.edgeHistory != nil {
		if buckets, err = s.edgeHistory.Series(ctx, project, service, efrom, en, rg.EdgeStep); err != nil {
			return nil, err
		}
	} else {
		buckets = make([]edgemetrics.Bucket, en) // no store: nothing stored, nothing measured
		for i := range buckets {
			buckets[i].T = efrom + int64(i)*rg.EdgeStep
		}
	}
	out.Edge.Points = edgePoints(buckets)
	return json.Marshal(out)
}

// serviceEdgeState says whether the service's request history is being recorded, in this order: Mooring
// owns the edge, an enabled HTTP route fronts the service, and the edge access log is on.
func (s *Server) serviceEdgeState(project, service string) (state, msg string, err error) {
	if !s.edgeHistory.Recording() {
		if s.edgeReason == "" {
			return edgeStateNoEdge, edgeMsgNoEdge + ".", nil
		}
		return edgeStateNoEdge, edgeMsgNoEdge + ": " + s.edgeReason, nil
	}
	routed := false
	if s.edgeRoutes != nil {
		routes, err := s.edgeRoutes.List()
		if err != nil {
			return "", "", err
		}
		// A host the edge refuses (the dashboard hostname, a CA not in edge.cas) is served for no app, and
		// its requests are attributed to none.
		refused := map[string]bool{}
		if es := edgeServingOf(s); es != nil {
			for _, rf := range es.Refused() {
				refused[strings.ToLower(strings.TrimSpace(rf.Hostname))] = true
			}
		}
		for _, rt := range routes {
			if !rt.Enabled || rt.AppID != project || upstreamServiceName(rt.Upstream) != service {
				continue
			}
			if refused[strings.ToLower(strings.TrimSpace(rt.Hostname))] {
				continue
			}
			// A catch-all whose namespace has no consent (or dns01) is not served by the edge
			// (Reconciler.keepCatchAlls, the same check) and its requests are not attributed.
			if rt.CatchAll && !s.catchAllConsent(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rt.Hostname)), "*.")) {
				continue
			}
			routed = true
			break
		}
	}
	if !routed {
		return edgeStateNotRouted, edgeMsgNotRouted, nil
	}
	// A nil rule is an access log that is always on (as edgemetrics.HistoryStore reads it).
	if s.accessLogOn != nil && !s.accessLogOn() {
		return edgeStateAccessLogOff, edgeMsgAccessLogOff, nil
	}
	return edgeStateOK, "", nil
}

// resourceQuery sums one chunk's running samples per bucket. TOTAL and COUNT, not AVG, so a bucket read
// in two chunks would still average over all its samples.
const resourceQuery = `SELECT ts - (ts % ?) AS b,
       TOTAL(CASE WHEN state = 'running' THEN cpu_pct END),
       TOTAL(CASE WHEN state = 'running' THEN mem_bytes END),
       COUNT(CASE WHEN state = 'running' THEN 1 END),
       MAX(CASE WHEN state = 'running' THEN mem_limit END)
  FROM container_metrics
 WHERE project = ? AND service = ? AND ts >= ? AND ts < ?
 GROUP BY b`

// resourceSeries reads n buckets of step seconds from from, chunk seconds per query. Each query is read
// to the end and closed before the next (one database connection).
func (s *Server) resourceSeries(ctx context.Context, project, service string, from int64, n int, step, chunk int64) ([]serviceResourcePoint, error) {
	type acc struct {
		cpu, mem float64
		count    int64
		limit    int64
	}
	accs := make([]acc, n)
	end := from + int64(n)*step
	for lo := from; s.db != nil && lo < end; lo += chunk {
		rows, err := s.db.QueryContext(ctx, resourceQuery, step, project, service, lo, min(lo+chunk, end))
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var b, count int64
			var cpu, mem float64
			var limit sql.NullInt64
			if err := rows.Scan(&b, &cpu, &mem, &count, &limit); err != nil {
				_ = rows.Close() // best effort: the Scan error is the one returned
				return nil, err
			}
			i := (b - from) / step
			if count == 0 || i < 0 || i >= int64(n) {
				continue
			}
			a := &accs[i]
			a.cpu += cpu
			a.mem += mem
			a.count += count
			if limit.Valid {
				a.limit = max(a.limit, limit.Int64)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close() // best effort: the Err error is the one returned
			return nil, err
		}
		_ = rows.Close() // every row was read and Err was nil: nothing is left to fail
	}
	pts := make([]serviceResourcePoint, n)
	for i := range pts {
		pts[i].T = from + int64(i)*step
		a := accs[i]
		if a.count == 0 {
			continue // no running sample: a gap, never a 0
		}
		cpu, mem := a.cpu/float64(a.count), a.mem/float64(a.count)
		pts[i].CPU, pts[i].MemBytes = &cpu, &mem
		if a.limit > 0 { // 0 is no limit
			limit := a.limit
			pts[i].MemLimit = &limit
		}
	}
	return pts, nil
}

// edgePoints maps the stored request history to chart points.
func edgePoints(buckets []edgemetrics.Bucket) []serviceEdgePoint {
	out := make([]serviceEdgePoint, len(buckets))
	for i := range buckets {
		b := &buckets[i]
		p := serviceEdgePoint{T: b.T, Requests: b.Requests, Streams: b.Streams(), Err4xx: b.Status4xx, Err5xx: b.Status5xx}
		if v, ok := b.Rate(); ok {
			p.RPS = &v
		}
		// Over the same measured minutes as the rate, so a partly measured bucket (the newest one filling
		// up, a restart) reads like a whole one.
		if v, ok := b.ErrorsPerMinute(); ok {
			p.ErrPerMin = &v
		}
		if v, ok := b.Quantile(0.95); ok {
			mx := b.MaxMs
			p.P95, p.Max = &v, &mx
		}
		out[i] = p
	}
	return out
}
