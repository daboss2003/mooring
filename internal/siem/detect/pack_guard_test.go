package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/siem"
	"github.com/daboss2003/mooring/internal/siem/parse"
)

const curlUA = "curl/8.5.0"

// guardHit is, through the real parser, a Caddy access-log line of a request from ip for path
// answered 404: by the edge's path guard (marked: the top-level mooring_guard "1" its log_append
// writes) or by the app (no marker). headers are more request headers (JSON members, "" for none).
func guardHit(t *testing.T, at time.Duration, ip, path, ua, headers string, marked bool) siem.Event {
	t.Helper()
	return guardHitVia(t, at, ip, ip, path, ua, headers, marked)
}

// guardHitVia is guardHit for a request that reached the edge from remote (a trusted proxy) for
// client: Caddy logs the proxy as remote_ip and the address it forwarded for as client_ip.
func guardHitVia(t *testing.T, at time.Duration, remote, client, path, ua, headers string, marked bool) siem.Event {
	t.Helper()
	ts := t0.Add(at)
	top := ""
	if marked {
		top = `,"mooring_guard":"1"`
	}
	if headers != "" {
		headers = "," + headers
	}
	line := fmt.Sprintf(`{"level":"info","ts":%d.%03d,"logger":"http.log.access.log0","msg":"handled request",`+
		`"request":{"remote_ip":%q,"client_ip":%q,"proto":"HTTP/1.1","method":"GET","host":"shop.example.com",`+
		`"uri":%q,"headers":{"User-Agent":[%q]%s}},"bytes_read":0,"user_id":"","duration":0.00002,"size":0,"status":404,`+
		`"resp_headers":{"Server":["Caddy"]}%s}`,
		ts.Unix(), ts.Nanosecond()/int(time.Millisecond), remote, client, path, ua, headers, top)
	e, ok := parse.EdgeAccess([]byte(line), ts)
	if !ok {
		t.Fatalf("not parsed: %s", line)
	}
	return e
}

// edge.guarded_path fires on the third DISTINCT guarded path one address asks for within 10
// minutes. Fewer paths, one path asked for again and again, paths spread over more than the
// window, two addresses with two paths each, and the app's own 404s (no marker) never fire it.
func TestPackGuardedPath(t *testing.T) {
	paths := []string{"/.env", "/.git/config", "/backup.sql", "/id_rsa", "/docker-compose.yml"}
	type hit struct {
		at     time.Duration
		ip     string
		path   string
		marked bool
	}
	cases := []struct {
		name string
		hits []hit
		want map[string]int // detections per key
	}{
		{"three distinct paths", []hit{{0, addrX, paths[0], true}, {time.Minute, addrX, paths[1], true}, {9 * time.Minute, addrX, paths[2], true}},
			map[string]int{addrX: 1}},
		{"two distinct paths", []hit{{0, addrX, paths[0], true}, {time.Second, addrX, paths[1], true}}, nil},
		{"one path three times", []hit{{0, addrX, paths[0], true}, {time.Second, addrX, paths[0], true}, {2 * time.Second, addrX, paths[0], true}}, nil},
		{"one path again and again, then a second", []hit{{0, addrX, paths[0], true}, {time.Second, addrX, paths[0], true},
			{2 * time.Second, addrX, paths[0], true}, {3 * time.Second, addrX, paths[1], true}, {4 * time.Second, addrX, paths[1], true}}, nil},
		{"spread over more than 10m", []hit{{0, addrX, paths[0], true}, {5 * time.Minute, addrX, paths[1], true}, {10*time.Minute + time.Second, addrX, paths[2], true}}, nil},
		{"just within 10m", []hit{{0, addrX, paths[0], true}, {5 * time.Minute, addrX, paths[1], true}, {10*time.Minute - time.Second, addrX, paths[2], true}},
			map[string]int{addrX: 1}},
		{"two addresses, two paths each", []hit{{0, addrX, paths[0], true}, {time.Second, addrY, paths[1], true},
			{2 * time.Second, addrX, paths[2], true}, {3 * time.Second, addrY, paths[3], true}}, nil},
		{"the app's own 404s", []hit{{0, addrX, paths[0], false}, {time.Second, addrX, paths[1], false}, {2 * time.Second, addrX, paths[2], false},
			{3 * time.Second, addrX, paths[3], false}, {4 * time.Second, addrX, paths[4], false}}, nil},
		{"app 404s don't make up the count", []hit{{0, addrX, paths[0], true}, {time.Second, addrX, paths[1], true},
			{2 * time.Second, addrX, paths[2], false}, {3 * time.Second, addrX, paths[3], false}}, nil},
		{"five distinct paths fire once", []hit{{0, addrX, paths[0], true}, {time.Second, addrX, paths[1], true}, {2 * time.Second, addrX, paths[2], true},
			{3 * time.Second, addrX, paths[3], true}, {4 * time.Second, addrX, paths[4], true}}, map[string]int{addrX: 1}},
		{"two addresses, three paths each", []hit{{0, addrX, paths[0], true}, {time.Second, addrY, paths[0], true}, {2 * time.Second, addrX, paths[1], true},
			{3 * time.Second, addrY, paths[1], true}, {4 * time.Second, addrX, paths[2], true}, {5 * time.Second, addrY, paths[3], true}},
			map[string]int{addrX: 1, addrY: 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, false)
			for _, x := range c.hits {
				h.feed(guardHit(t, x.at, x.ip, x.path, curlUA, "", x.marked))
			}
			got := map[string]int{}
			for _, d := range h.detections(t, "edge.guarded_path") {
				got[d.Key]++
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("detections per address %v, want %v", got, c.want)
			}
			// Nothing else in the pack fires on a handful of 404s.
			if ids := ruleIDs(h.all(t)); len(ids) > 1 || len(ids) == 1 && ids["edge.guarded_path"] == 0 {
				t.Fatalf("other rules fired: %v", ids)
			}
		})
	}
}

// The detection itself: low (page only, no alert), T1595.003, and a summary in plain words.
func TestPackGuardedPathDetection(t *testing.T) {
	h := newHarness(t, false)
	for i, p := range []string{"/.env", "/.git/HEAD", "/dump.sql.gz"} {
		h.feed(guardHit(t, time.Duration(i)*time.Second, addrX, p, curlUA, "", true))
	}
	ds := h.detections(t, "edge.guarded_path")
	if len(ds) != 1 {
		t.Fatalf("detections %+v", ds)
	}
	d := ds[0]
	if d.Severity != siem.SevLow || d.Count != 3 || d.Key != addrX || d.RuleName != "Requests for guarded paths" ||
		strings.Join(d.MITRE, ",") != "T1595.003" || len(d.Evidence) != 3 {
		t.Fatalf("detection %+v", d)
	}
	if d.Summary != addrX+" — 3 guarded paths in 10m" {
		t.Errorf("summary %q", d.Summary)
	}
	if a := h.alerts(); len(a) != 0 {
		t.Errorf("a low detection alerted: %+v", a)
	}
}

// The default response: a scripted client's probes block its address for 24 hours automatically;
// a browser's or a browser-like client's (a web page can make visitors' browsers request any URL)
// only recommend the block.
func TestPackGuardedPathResponse(t *testing.T) {
	probe := func(t *testing.T, ip, ua, headers string) []siem.ResponseRequest {
		t.Helper()
		h, fr := respHarness(t, false)
		for i, p := range []string{"/.env", "/.git/config", "/wp-config.php.bak"} {
			h.feed(guardHit(t, time.Duration(i)*time.Second, ip, p, ua, headers, true))
		}
		h.e.flush(false)
		if ds := h.detections(t, "edge.guarded_path"); len(ds) != 1 {
			t.Fatalf("detections %+v", ds)
		}
		return fr.all()
	}
	got := probe(t, addrX, curlUA, "")
	if len(got) != 1 {
		t.Fatalf("a scripted client: %+v, want one request", got)
	}
	if r := got[0]; !r.Automatic || r.Action != siem.ResponseBlock || r.Target != addrX || r.RuleID != "edge.guarded_path" ||
		r.Duration != 24*time.Hour || r.Severity != siem.SevLow {
		t.Fatalf("a scripted client: %+v, want an automatic 24h block of %s", r, addrX)
	}
	for name, c := range map[string]struct{ ua, headers string }{
		"browser agent":    {chromeWin, ""},
		"fetch metadata":   {curlUA, `"Sec-Fetch-Site":["cross-site"]`},
		"mail client":      {"Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.17928; Pro)", ""},
		"browser and meta": {firefoxLx, `"Sec-Fetch-Site":["none"]`},
	} {
		if got := probe(t, addrY, c.ua, c.headers); !recommended(got, addrY) || got[0].Duration != 24*time.Hour {
			t.Errorf("%s: %+v, want a recommended 24h block only", name, got)
		}
	}
}
