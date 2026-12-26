package edgemetrics

import (
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/edge"
)

// guardMarker is the access-log field the edge's path guard adds to its own 404s (log_append).
var guardMarker = `"` + edge.GuardLogField + `":"` + edge.GuardLogValue + `"`

// guardTestLine is an access-log line in Caddy's shape for a TLS request for /.env answered 404 in
// 20 µs; top is added to the top-level object (after resp_headers, where log_append's fields go),
// request to the request object, reqHeaders and respHeaders to the headers.
func guardTestLine(top, request, reqHeaders, respHeaders string) string {
	return `{"level":"info","ts":1795440881.5,"logger":"http.log.access.mooring_access","msg":"handled request",` +
		`"request":{"remote_ip":"203.0.113.9","client_ip":"203.0.113.9","proto":"HTTP/2.0","method":"GET",` +
		`"host":"api.example.com","uri":"/v1/.env?x=1"` + request + `,"headers":{"User-Agent":["curl/8.5.0"]` + reqHeaders + `},` +
		`"tls":{"resumed":false,"version":772,"proto":"h2","server_name":"api.example.com"}},` +
		`"bytes_read":0,"user_id":"","duration":0.00002,"size":0,"status":404,` +
		`"resp_headers":{"Server":["Caddy"],"Content-Type":["text/plain"]` + respHeaders + `}` + top + `}`
}

// AccessRecord.Guard is set only by the top-level field mooring_guard holding the JSON string "1"
// (Caddy writes the top-level keys; a client sets the request headers and an app the response
// headers). A marker of another type never fails the line.
func TestParseAccessFullGuard(t *testing.T) {
	cases := map[string]struct {
		line  string
		guard bool
	}{
		"marker":            {guardTestLine(","+guardMarker, "", "", ""), true},
		"marker first":      {`{"mooring_guard":"1",` + strings.TrimPrefix(guardTestLine("", "", "", ""), "{"), true},
		"absent":            {guardTestLine("", "", "", ""), false},
		"number 1":          {guardTestLine(`,"mooring_guard":1`, "", "", ""), false},
		"bool true":         {guardTestLine(`,"mooring_guard":true`, "", "", ""), false},
		"string true":       {guardTestLine(`,"mooring_guard":"true"`, "", "", ""), false},
		"trailing space":    {guardTestLine(`,"mooring_guard":"1 "`, "", "", ""), false},
		"null":              {guardTestLine(`,"mooring_guard":null`, "", "", ""), false},
		"array":             {guardTestLine(`,"mooring_guard":["1"]`, "", "", ""), false},
		"object":            {guardTestLine(`,"mooring_guard":{"v":"1"}`, "", "", ""), false},
		"other case":        {guardTestLine(`,"Mooring_Guard":"1"`, "", "", ""), false},
		"overwritten":       {guardTestLine(`,"mooring_guard":"1","mooring_guard":"0"`, "", "", ""), false},
		"under request":     {guardTestLine("", ","+guardMarker, "", ""), false},
		"request header":    {guardTestLine("", "", `,"Mooring_guard":["1"],"Mooring-Guard":["1"]`, ""), false},
		"request header 2":  {guardTestLine("", "", ","+guardMarker, ""), false},
		"response header":   {guardTestLine("", "", "", `,"Mooring_guard":["1"],"Mooring-Guard":["1"]`), false},
		"response header 2": {guardTestLine("", "", "", ","+guardMarker), false},
		"in the uri":        {strings.Replace(guardTestLine("", "", "", ""), `"uri":"/v1/.env?x=1"`, `"uri":"/v1/x\",\"mooring_guard\":\"1"`, 1), false},
		"nested":            {guardTestLine(`,"extra":{`+guardMarker+`}`, "", "", ""), false},
	}
	for name, c := range cases {
		rec, ok := ParseAccessFull([]byte(c.line))
		if !ok {
			t.Fatalf("%s: did not parse", name)
		}
		if rec.Guard != c.guard {
			t.Errorf("%s: Guard = %v, want %v", name, rec.Guard, c.guard)
		}
		if rec.Host != "api.example.com" || rec.Status != 404 || !rec.TLS || rec.ClientIP != "203.0.113.9" {
			t.Errorf("%s: record %+v", name, rec)
		}
	}
}

// A guard answer is the edge's own 404: the app never saw the request. It records no latency
// sample, no request rate and no per-minute history; the same request without the marker (the
// app's own 404) counts.
func TestCollectorSkipsGuardAnswers(t *testing.T) {
	var c clock
	c.set(time.Unix(1_800_000_000-1_800_000_000%60+10, 0))
	agg := New(30 * time.Second)
	agg.now = c.now
	hist := NewHistory()
	hist.now = c.now
	idx := NewHostIndex()
	key := Key{App: "shop", Service: "api"}
	idx.Set([]Route{{Host: "api.example.com", Key: key}})
	col := NewCollector(agg, idx).WithHistory(hist)

	for range 50 {
		col.Ingest([]byte(guardTestLine(","+guardMarker, "", "", "")))
	}
	if _, _, present := agg.Stats(key); present {
		t.Fatal("guard answers recorded a sample")
	}
	if agg.Live() {
		t.Error("guard answers made the service look measured")
	}

	col.Ingest([]byte(guardTestLine("", "", "", "")))                                             // the app's own 404
	col.Ingest([]byte(guardTestLine(`,"mooring_guard":1`, "", "", "")))                           // no marker: counts
	col.Ingest([]byte(guardTestLine("", "", "", `,"Mooring-Guard":["1"],"Mooring_guard":["1"]`))) // an app's header
	p95, rate, present := agg.Stats(key)
	if !present {
		t.Fatal("the app's 404s recorded nothing")
	}
	if want := 3.0 / 30.0; rate < want-1e-9 || rate > want+1e-9 {
		t.Errorf("rate = %v req/s, want %v (3 app answers, 50 guard answers left out)", rate, want)
	}
	if p95 <= 0 {
		t.Errorf("p95 = %v", p95)
	}
	rows, _ := hist.Drain(c.now().Add(2*time.Minute), false)
	if len(rows) != 1 || rows[0].Requests != 3 || rows[0].Status4xx != 3 {
		t.Fatalf("history rows %+v, want one minute of 3 requests (50 guard answers left out)", rows)
	}
}
