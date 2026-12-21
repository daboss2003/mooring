package edgemetrics

import (
	"encoding/json"
	"net"
	"strings"
)

// accessEntry is the slice of a Caddy JSON access-log line we use. Caddy logs each handled request
// as {"logger":"http.log.access...","request":{"host":...,"uri":...},"duration":<seconds float>,"status":n}.
type accessEntry struct {
	Logger   string  `json:"logger"`
	Duration float64 `json:"duration"` // seconds
	Status   int     `json:"status"`
	Request  struct {
		Host     string `json:"host"`
		URI      string `json:"uri"` // path + optional ?query
		Method   string `json:"method"`
		RemoteIP string `json:"remote_ip"`   // Caddy ≥ 2.5
		RemoteAt string `json:"remote_addr"` // older Caddy ("ip:port")
		ClientIP string `json:"client_ip"`   // Caddy ≥ 2.7: the address derived through trusted proxies
		// TLS is the connection's TLS state; Caddy logs the key only for a request that arrived with TLS.
		TLS json.RawMessage `json:"tls"`
	} `json:"request"`
}

// AccessRecord is the parsed, attribution-ready view of one access-log line (a superset of what
// ParseAccess returns) — used by the per-route error log, which also needs the method + client IP.
type AccessRecord struct {
	Host     string
	Path     string // URI with the query string stripped
	Method   string
	RemoteIP string // the TCP peer
	// ClientIP is the client address the edge derived (request.client_ip): the TCP peer, or behind a
	// trusted proxy the address it reported — what the edge's block list matches. RemoteIP when the
	// line has none (Caddy before 2.7, which has no trusted proxies).
	ClientIP string
	Status   int
	DurMs    float64
	// TLS reports a request that arrived with TLS (the line has request.tls); false is plain HTTP.
	TLS bool
}

// EdgeRedirect reports whether rec is the edge's own http:// → https:// redirect: a 308 to a request
// that arrived without TLS. The app never saw such a request. (An app's own 308 on a route that
// keeps plain HTTP, redirect_http: false, reads the same.)
func (r AccessRecord) EdgeRedirect() bool { return r.Status == 308 && !r.TLS }

// ParseAccessFull parses one Caddy JSON access-log line into an AccessRecord. ok=false for any
// non-access / malformed / host-less line (callers skip those). The TCP peer prefers request.
// remote_ip and falls back to the host part of request.remote_addr on older Caddy.
func ParseAccessFull(line []byte) (AccessRecord, bool) {
	var e accessEntry
	if err := json.Unmarshal(line, &e); err != nil || e.Request.Host == "" {
		return AccessRecord{}, false
	}
	host := e.Request.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	path := e.Request.URI
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	ip := e.Request.RemoteIP
	if ip == "" && e.Request.RemoteAt != "" {
		if h, _, err := net.SplitHostPort(e.Request.RemoteAt); err == nil {
			ip = h
		} else {
			ip = e.Request.RemoteAt
		}
	}
	client := e.Request.ClientIP
	if client == "" {
		client = ip
	}
	tls := len(e.Request.TLS) > 0 && string(e.Request.TLS) != "null"
	return AccessRecord{Host: host, Path: path, Method: e.Request.Method, RemoteIP: ip, ClientIP: client, Status: e.Status, DurMs: e.Duration * 1000.0, TLS: tls}, true
}

// ParseAccess extracts (host, path, latency-ms, status) from one Caddy JSON access-log line. The
// path is the request URI with any query string stripped (so it can be prefix-matched to a route).
// ok=false for any non-access line (Caddy's own logs, errors, malformed JSON) or an entry missing a
// host — callers simply skip those, so a hostile/garbage line can never crash or mis-record.
func ParseAccess(line []byte) (host, path string, durMs float64, status int, ok bool) {
	var e accessEntry
	if err := json.Unmarshal(line, &e); err != nil {
		return "", "", 0, 0, false
	}
	if e.Request.Host == "" {
		return "", "", 0, 0, false // not an access entry (or no host to attribute to)
	}
	host = e.Request.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h // a client that sent "Host: name:443" still attributes to the bare hostname
	}
	path = e.Request.URI
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return host, path, e.Duration * 1000.0, e.Status, true
}
