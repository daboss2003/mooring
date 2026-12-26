package edgemetrics

// Collector turns raw Caddy access-log lines into per-service latency samples. It is the glue
// between the edge supervisor (which hands it each captured stdout line) and the aggregator the
// autoscaler reads: parse → attribute (host,path → service) → record. A line that doesn't parse, or
// whose host isn't a known route, is silently dropped — so garbage, Caddy's own logs, and hostile
// Host headers never record a sample. With a History attached, every attributed request is also
// counted into the per-minute request history.
type Collector struct {
	agg  *Aggregator
	idx  *HostIndex
	hist *History
}

// NewCollector wires the aggregator (the rolling sample store) to the host index (host→service).
func NewCollector(agg *Aggregator, idx *HostIndex) *Collector {
	return &Collector{agg: agg, idx: idx}
}

// WithHistory also records every attributed request into h (nil: none). Returns c.
func (c *Collector) WithHistory(h *History) *Collector {
	c.hist = h
	return c
}

// Ingest processes ONE access-log line. It never retains the slice (ParseAccess copies out what it
// needs) and never panics, so it is safe to call directly from the supervisor's stdout scanner.
// Unparseable / unattributable lines are no-ops.
func (c *Collector) Ingest(line []byte) {
	if rec, ok := ParseAccessFull(line); ok {
		c.IngestRecord(rec)
	}
}

// IngestRecord records an ALREADY-PARSED access record — so a caller that also feeds another consumer
// (the per-route error log) can json-parse each line only once. Unattributable records are no-ops. A
// WebSocket or event stream (rec.Stream) is counted but not timed.
func (c *Collector) IngestRecord(rec AccessRecord) {
	if c == nil || c.idx == nil {
		return
	}
	if rec.EdgeRedirect() {
		// Intentional: the edge answered this itself (a 308 in well under a millisecond) and the
		// client comes back over https://, which is the request the app serves. Counting both would
		// double the request rate and pull p95 down, so the redirect is no sample of the service.
		return
	}
	if rec.Guard {
		// Intentional: the edge's path guard answered this 404 itself and the app never saw the request;
		// a scanner's probes must not scale the service or count as its traffic. The security logs keep it.
		return
	}
	key, ok := c.idx.Lookup(rec.Host, rec.Path)
	if !ok {
		return
	}
	stream := rec.Stream()
	if c.agg != nil {
		if stream {
			c.agg.RecordStream(key)
		} else {
			c.agg.Record(key, rec.DurMs)
		}
	}
	c.hist.Record(key, rec.Status, rec.DurMs, stream) // nil-safe
}
