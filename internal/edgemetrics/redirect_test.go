package edgemetrics

import (
	"testing"
	"time"
)

// Access-log lines in Caddy's shape: a request that arrived with TLS has request.tls, a plain-HTTP
// one has no such key.
const (
	lineHTTPRedirect = `{"logger":"http.log.access.mooring_access","request":{"remote_ip":"192.0.2.66","client_ip":"192.0.2.66","proto":"HTTP/1.1","method":"GET","host":"api.example.com","uri":"/v1/x"},"duration":0.00002,"status":308}`
	lineHTTPSServed  = `{"logger":"http.log.access.mooring_access","request":{"remote_ip":"192.0.2.66","client_ip":"192.0.2.66","proto":"HTTP/2.0","method":"GET","host":"api.example.com","uri":"/v1/x","tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"h2","server_name":"api.example.com"}},"duration":0.25,"status":200}`
	lineHTTPS308     = `{"logger":"http.log.access.mooring_access","request":{"method":"POST","host":"api.example.com","uri":"/v1/moved","tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"h2","server_name":"api.example.com"}},"duration":0.12,"status":308}`
	lineHTTPServed   = `{"logger":"http.log.access.mooring_access","request":{"method":"GET","host":"api.example.com","uri":"/hooks/x"},"duration":0.4,"status":200}`
	lineHTTP301      = `{"logger":"http.log.access.mooring_access","request":{"method":"GET","host":"api.example.com","uri":"/old"},"duration":0.3,"status":301}`
)

func TestParseAccessFullTLS(t *testing.T) {
	cases := []struct {
		name     string
		line     string
		tls      bool
		redirect bool
	}{
		{"plain http 308", lineHTTPRedirect, false, true},
		{"https 200", lineHTTPSServed, true, false},
		{"https 308 (the app's own)", lineHTTPS308, true, false},
		{"plain http 200 (redirect_http: false)", lineHTTPServed, false, false},
		{"plain http 301 (the app's own)", lineHTTP301, false, false},
		{"tls: null", `{"status":308,"request":{"host":"a.example.com","uri":"/","tls":null}}`, false, true},
	}
	for _, c := range cases {
		rec, ok := ParseAccessFull([]byte(c.line))
		if !ok {
			t.Fatalf("%s: did not parse", c.name)
		}
		if rec.TLS != c.tls || rec.EdgeRedirect() != c.redirect {
			t.Errorf("%s: TLS=%v EdgeRedirect=%v, want %v %v", c.name, rec.TLS, rec.EdgeRedirect(), c.tls, c.redirect)
		}
	}
}

// The edge's own http:// → https:// redirect is no sample of the service: with it counted, every
// visitor arriving over http:// would be two requests (doubling req/s) and half of them would take
// microseconds (halving p95). Everything the app answered still counts.
func TestCollectorSkipsEdgeRedirects(t *testing.T) {
	base := time.Unix(5_000_000, 0)
	agg := New(30 * time.Second)
	agg.now = func() time.Time { return base }
	idx := NewHostIndex()
	key := Key{App: "shop", Service: "api"}
	idx.Set([]Route{{Host: "api.example.com", Key: key}})
	col := NewCollector(agg, idx)

	for i := 0; i < 50; i++ {
		col.Ingest([]byte(lineHTTPRedirect))
	}
	if _, _, present := agg.Stats(key); present {
		t.Fatal("edge redirects alone must record no sample")
	}
	if agg.Live() {
		t.Error("edge redirects alone must not make the service look measured")
	}
	col.Ingest([]byte(lineHTTPSServed)) // 250 ms
	col.Ingest([]byte(lineHTTPS308))    // 120 ms: the app's own redirect, over TLS
	col.Ingest([]byte(lineHTTPServed))  // 400 ms: plain HTTP on a redirect_http: false route
	col.Ingest([]byte(lineHTTP301))     // 300 ms: the app's own plain-HTTP 301
	p95, rate, present := agg.Stats(key)
	if !present {
		t.Fatal("served requests must record")
	}
	if want := 4.0 / 30.0; rate < want-1e-9 || rate > want+1e-9 {
		t.Errorf("rate = %v req/s, want %v (4 served requests, 50 redirects left out)", rate, want)
	}
	if p95 < 399 || p95 > 401 {
		t.Errorf("p95 = %v ms, want ~400 (redirects must not pull it down)", p95)
	}
}
