package edgemetrics

import (
	"encoding/json"
	"testing"
	"time"
)

// caddyLine is one access-log line in Caddy's shape (request over TLS, the response headers logged as
// resp_headers). contentType "" leaves the Content-Type header out.
func caddyLine(t testing.TB, host, method, uri string, status int, durS float64, contentType string) []byte {
	t.Helper()
	resp := map[string][]string{"Server": {"Caddy"}}
	if contentType != "" {
		resp["Content-Type"] = []string{contentType}
	}
	b, err := json.Marshal(map[string]any{
		"level": "info", "ts": 1800000000.25, "logger": "http.log.access.mooring_access", "msg": "handled request",
		"request": map[string]any{
			"remote_ip": "192.0.2.10", "client_ip": "192.0.2.10", "proto": "HTTP/1.1", "method": method,
			"host": host, "uri": uri, "tls": map[string]any{"resumed": false, "version": 772, "proto": "http/1.1", "server_name": host},
		},
		"bytes_read": 0, "user_id": "", "duration": durS, "size": 12, "status": status, "resp_headers": resp,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseAccessFullContentType(t *testing.T) {
	cases := []struct {
		name, line, want string
	}{
		{"event stream", `{"logger":"http.log.access.mooring_access","request":{"host":"api.example.com","uri":"/events","method":"GET"},"duration":600,"status":200,"resp_headers":{"Server":["Caddy"],"Content-Type":["text/event-stream; charset=utf-8"]}}`, "text/event-stream; charset=utf-8"},
		{"lower-case key", `{"request":{"host":"api.example.com","uri":"/"},"status":200,"resp_headers":{"content-type":["text/html"]}}`, "text/html"},
		{"first value", `{"request":{"host":"api.example.com","uri":"/"},"status":200,"resp_headers":{"Content-Type":["application/json","text/plain"]}}`, "application/json"},
		{"no header", `{"request":{"host":"api.example.com","uri":"/"},"status":200,"resp_headers":{"Server":["Caddy"]}}`, ""},
		{"no resp_headers", `{"request":{"host":"api.example.com","uri":"/"},"status":200}`, ""},
		{"empty list", `{"request":{"host":"api.example.com","uri":"/"},"status":200,"resp_headers":{"Content-Type":[]}}`, ""},
	}
	for _, c := range cases {
		rec, ok := ParseAccessFull([]byte(c.line))
		if !ok {
			t.Fatalf("%s: did not parse", c.name)
		}
		if rec.ContentType != c.want {
			t.Errorf("%s: ContentType = %q, want %q", c.name, rec.ContentType, c.want)
		}
	}
	// A resp_headers value of the wrong shape is a malformed line, as any other wrong-typed field is.
	if _, ok := ParseAccessFull([]byte(`{"request":{"host":"api.example.com","uri":"/"},"status":200,"resp_headers":{"Content-Type":"text/html"}}`)); ok {
		t.Error("a Content-Type that is not a list must not parse")
	}
}

func TestAccessRecordStream(t *testing.T) {
	cases := []struct {
		name   string
		rec    AccessRecord
		stream bool
	}{
		{"websocket 101", AccessRecord{Method: "GET", Status: 101}, true},
		{"h2/h3 extended CONNECT 200", AccessRecord{Method: "CONNECT", Status: 200}, true},
		{"CONNECT 204", AccessRecord{Method: "CONNECT", Status: 204}, true},
		{"CONNECT 502", AccessRecord{Method: "CONNECT", Status: 502}, false},
		{"CONNECT 101", AccessRecord{Method: "CONNECT", Status: 101}, true},
		{"event stream", AccessRecord{Method: "GET", Status: 200, ContentType: "text/event-stream"}, true},
		{"event stream, odd case and spacing", AccessRecord{Method: "GET", Status: 200, ContentType: " TEXT/Event-Stream ;x"}, true},
		{"event stream with charset", AccessRecord{Method: "GET", Status: 200, ContentType: "text/event-stream; charset=utf-8"}, true},
		{"event stream on an error", AccessRecord{Method: "GET", Status: 500, ContentType: "text/event-stream"}, true},
		{"longer media type", AccessRecord{Method: "GET", Status: 200, ContentType: "text/event-streamx"}, false},
		{"html", AccessRecord{Method: "GET", Status: 200, ContentType: "text/html"}, false},
		{"no content type", AccessRecord{Method: "GET", Status: 200}, false},
		{"lower-case connect is not the method", AccessRecord{Method: "connect", Status: 200}, false},
	}
	for _, c := range cases {
		if got := c.rec.Stream(); got != c.stream {
			t.Errorf("%s: Stream() = %v, want %v", c.name, got, c.stream)
		}
	}
}

// A WebSocket's or an event stream's log line is written when the connection closes, so its duration is
// the connection's life. Such requests count toward the request rate (and Live) but never toward p95:
// with them timed, a service with a few long-lived connections reads a p95 of minutes.
func TestCollectorStreamsCountButAreNotTimed(t *testing.T) {
	base := time.Unix(5_000_000, 0)
	agg := New(30 * time.Second)
	agg.now = func() time.Time { return base }
	idx := NewHostIndex()
	key := Key{App: "shop", Service: "api"}
	idx.Set([]Route{{Host: "api.example.com", Key: key}})
	col := NewCollector(agg, idx)

	for i := 0; i < 100; i++ {
		col.Ingest(caddyLine(t, "api.example.com", "GET", "/v1/x", 200, 0.05, "application/json"))
	}
	for i := 0; i < 5; i++ {
		col.Ingest(caddyLine(t, "api.example.com", "GET", "/ws", 101, 300, "")) // WebSocket, 5 minutes open
		col.Ingest(caddyLine(t, "api.example.com", "GET", "/events", 200, 600, "text/event-stream; charset=utf-8"))
	}
	p95, rate, present := agg.Stats(key)
	if !present {
		t.Fatal("expected present")
	}
	if p95 < 49.999 || p95 > 50.001 {
		t.Errorf("p95 = %v ms, want 50 (streams must not be timed)", p95)
	}
	if want := 110.0 / 30.0; rate < want-1e-9 || rate > want+1e-9 {
		t.Errorf("rate = %v req/s, want %v (streams count as requests)", rate, want)
	}
}

// A service that only serves streams is measured (present, Live) with a request rate, and reads p95 0.
func TestAggregatorStreamsOnlyIsPresentZeroP95(t *testing.T) {
	base := time.Unix(6_000_000, 0)
	a := New(10 * time.Second)
	a.now = func() time.Time { return base }
	k := Key{App: "shop", Service: "ws"}
	for i := 0; i < 40; i++ {
		a.RecordStream(k)
	}
	p95, rate, present := a.Stats(k)
	if !present || p95 != 0 || rate != 4 {
		t.Errorf("Stats = (p95 %v, rate %v, present %v), want (0, 4, true)", p95, rate, present)
	}
	if !a.Live() {
		t.Error("a stream is a delivered access-log line: the edge is Live")
	}
	// p95 is the timed requests' alone: the 40 streams don't count as 40 fast requests.
	a.Record(k, 70)
	a.Record(k, 90)
	if p95, rate, _ := a.Stats(k); p95 != 90 || rate != 4.2 {
		t.Errorf("p95 = %v rate = %v, want 90 (of the two timed requests) and 4.2", p95, rate)
	}
}

// Every attributed request goes to the history as well: streams counted and not timed, the edge's own
// redirects and unattributed hosts left out, as for the aggregator.
func TestCollectorFeedsHistory(t *testing.T) {
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	c.set(m0.Add(10 * time.Second))
	agg := New(30 * time.Second)
	agg.now = c.now
	h := NewHistory()
	h.now = c.now
	idx := NewHostIndex()
	key := Key{App: "shop", Service: "api"}
	idx.Set([]Route{{Host: "api.example.com", Key: key}})
	col := NewCollector(agg, idx).WithHistory(h)

	col.Ingest(caddyLine(t, "api.example.com", "GET", "/v1/x", 404, 0.04, "application/json"))
	col.Ingest(caddyLine(t, "api.example.com", "GET", "/ws", 101, 120, ""))
	col.Ingest([]byte(lineHTTPRedirect))
	col.Ingest(caddyLine(t, "unknown.example.com", "GET", "/", 404, 0.001, "text/html"))

	rows, _ := h.Drain(c.now(), true)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want one (shop/api)", rows)
	}
	r := rows[0]
	if r.Key != key || r.Minute != m0.Unix() || r.Requests != 2 || r.Status4xx != 1 || r.Hist.Total() != 1 || r.MaxMs != 40 {
		t.Errorf("row = %+v, want shop/api at %d: 2 requests, one 4xx, 1 timed at 40 ms", r, m0.Unix())
	}
	if _, _, present := agg.Stats(key); !present {
		t.Error("the aggregator must still record when a history is attached")
	}

	// A collector without a history (or a nil one) still feeds the aggregator.
	agg2 := New(30 * time.Second)
	NewCollector(agg2, idx).WithHistory(nil).Ingest(caddyLine(t, "api.example.com", "GET", "/", 200, 0.01, ""))
	if _, _, present := agg2.Stats(key); !present {
		t.Error("WithHistory(nil) must leave the aggregator fed")
	}
	// And a history without an aggregator is fed too.
	h2 := NewHistory()
	h2.now = c.now
	NewCollector(nil, idx).WithHistory(h2).Ingest(caddyLine(t, "api.example.com", "GET", "/", 200, 0.01, ""))
	if rows, _ := h2.Drain(c.now(), true); len(rows) != 1 || rows[0].Requests != 1 {
		t.Errorf("history without an aggregator: rows %+v", rows)
	}
}
