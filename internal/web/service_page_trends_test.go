package web

import (
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// The Trends section's mounts the page script reads: the range select (the page's ?range= selected, an
// invalid one falling back to 1h), the range on the chart grid, the five charts with their empty
// notes, the errors chart read per minute at every range, the edge-state line above the charts, and
// copy links that keep the range.
func TestServicePageTrendsMarkup(t *testing.T) {
	e, cookies := trendsEnv(t)
	page := func(q string) string {
		t.Helper()
		resp := e.req(t, "GET", "/apps/shop/services/web"+q, "127.0.0.1:1", nil, cookies, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", q, resp.StatusCode)
		}
		return readBody(resp)
	}
	selected := regexp.MustCompile(`<option value="([^"]+)" selected>`)
	copyLink := regexp.MustCompile(`href="/apps/shop/services/web\?copy=[^"]*"`)

	body := page("?range=24h")
	if !strings.Contains(body, "<select") || !regexp.MustCompile(`<select[^>]*data-metrics-range[ >]`).MatchString(body) {
		t.Fatal("no <select data-metrics-range>")
	}
	if m := selected.FindAllStringSubmatch(body, -1); len(m) != 1 || m[0][1] != "24h" {
		t.Fatalf("selected options = %v, want only 24h", m)
	}
	for _, v := range []string{"1h", "24h", "7d"} {
		if !strings.Contains(body, `<option value="`+v+`"`) {
			t.Errorf("no %s option", v)
		}
	}
	if !strings.Contains(body, `data-metrics-range-value="24h"`) {
		t.Error(`no data-metrics-range-value="24h" on the chart grid`)
	}
	for _, id := range []string{"svc-cpu", "svc-mem", "svc-rps", "svc-p95", "svc-err"} {
		if !strings.Contains(body, `data-chart="`+id+`"`) || !strings.Contains(body, `data-chart-empty="`+id+`"`) || !strings.Contains(body, `data-chart-now="`+id+`"`) {
			t.Errorf("chart %s: data-chart, data-chart-empty or data-chart-now missing", id)
		}
	}
	// Errors are a rate per minute at every range, so the chart has no per-range step label.
	errLabel := regexp.MustCompile(`<span class="chart-label">Edge errors/min</span><span class="chart-now" data-chart-now="svc-err">`)
	if !errLabel.MatchString(body) || strings.Contains(body, "data-err-step") {
		t.Error(`the errors chart must be labelled "Edge errors/min", with no data-err-step`)
	}
	if !regexp.MustCompile(`<p[^>]*data-edge-state[^>]*hidden`).MatchString(body) {
		t.Error("no hidden <p data-edge-state>")
	}
	if st, grid := strings.Index(body, "data-edge-state"), strings.Index(body, "data-service-metrics"); st < 0 || grid < 0 || st > grid {
		t.Error("the edge-state line must come before the charts (it explains what they show)")
	}
	links := copyLink.FindAllString(body, -1)
	if len(links) != 2 {
		t.Fatalf("copy links = %v, want 2", links)
	}
	if n := len(regexp.MustCompile(`<a [^>]*data-keep-range[^>]*href="/apps/shop/services/web\?copy=`).FindAllString(body, -1)); n != 2 {
		t.Errorf("%d copy links carry data-keep-range, want 2 (the page script rewrites their range)", n)
	}
	for _, l := range links {
		if !strings.Contains(l, "range=24h") {
			t.Errorf("copy link %s doesn't keep the range", l)
		}
	}

	for _, q := range []string{"?range=bogus", "", "?range=30d"} {
		body = page(q)
		if m := selected.FindAllStringSubmatch(body, -1); len(m) != 1 || m[0][1] != "1h" {
			t.Fatalf("%q: selected options = %v, want only 1h", q, m)
		}
		if !strings.Contains(body, `data-metrics-range-value="1h"`) {
			t.Fatalf("%q: the page must fall back to 1h", q)
		}
		for _, l := range copyLink.FindAllString(body, -1) {
			if !strings.Contains(l, "range=1h") {
				t.Errorf("%q: copy link %s", q, l)
			}
		}
	}
	if body = page("?range=7d"); !errLabel.MatchString(body) || strings.Contains(body, "data-err-step") {
		t.Error(`7d: the errors chart must read "Edge errors/min" too`)
	}
}

// jsBlock is the part of app.js from the first marker up to the second.
func jsBlock(t *testing.T, js, from, to string) string {
	t.Helper()
	i := strings.Index(js, from)
	if i < 0 {
		t.Fatalf("app.js has no %q", from)
	}
	j := strings.Index(js[i:], to)
	if j < 0 {
		t.Fatalf("app.js has no %q after %q", to, from)
	}
	return js[i : i+j]
}

// jsonTags is the set of JSON field names of a struct type.
func jsonTags(v any) map[string]bool {
	out := map[string]bool{}
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		if tag, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ","); tag != "" {
			out[tag] = true
		}
	}
	return out
}

// TestAppJSServiceTrendsContract pins app.js's service-chart code to the page markup and to the
// metrics JSON: the range select, the address and copy links, refreshMs, the stale-response drop,
// the five charts, null as a gap, the open newest bucket left out, the header's one-point fallback,
// errors per minute, small rates, the edge-state line, no fetches from a hidden tab, and no
// innerHTML/eval. Its behaviour is checked in a browser (designC §4).
func TestAppJSServiceTrendsContract(t *testing.T) {
	raw, err := embeddedAssets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)
	block := jsBlock(t, js, "// ---- per-service trend charts (service page) ----", "// ---- per-route error-log filter")
	for _, want := range []string{
		`[data-service-metrics]`, `data-metrics-url`, `select[data-metrics-range]`, `data-metrics-range-value`,
		`svcUrl + "?range=" + encodeURIComponent(rng)`, `u.searchParams.set("range", rng)`,
		`history.replaceState(history.state, "", u.pathname + u.search + u.hash)`,
		`a[data-keep-range]`, `h.searchParams.set("range", rng)`,
		`data.refreshMs`, `svcSchedule(`, `clearTimeout(svcTimer)`,
		`if (seq !== svcSeq) return null;`, `if (!data || seq !== svcSeq) return;`, `if (data.range === rng) drawSvc(data);`,
		`if (!dashFocused()) return;`, `onFocusedNow(refreshSvc)`,
		`r.status === 503 ? 5000`,
		`"svc-cpu": {`, `"svc-mem": {`, `"svc-rps": {`, `"svc-p95": {`, `"svc-err": {`,
		`=== null`, `"no data"`, `"counted, not timed"`, `"No requests in this range"`, `"No request history"`,
		`weekday: "short"`, `rng === "7d"`,
		`[data-edge-state]`, `var off = edge.state !== "ok" && !!edge.message;`, `stateEl.textContent = off ? edge.message : "";`,
		`stateEl.hidden = !off;`,
		// Errors are charted and read per measured minute (errPerMin), never as a count per point.
		`val: function (p) { return p.errPerMin; }`, `p.errPerMin === null ? noData() : { v: fmtPerMin(p.errPerMin) }`, `"/min"`,
		// Under 0.01 a rate keeps two significant digits (one request in a 42-minute point is not 0.00/s).
		`var fmtSmall = function (v) { return v >= 0.01 ? v.toFixed(2) : v.toPrecision(2); };`,
		`v >= 10 ? v.toFixed(1) : fmtSmall(v)) + "/s"`,
		// The header falls back one point while the minute that just ended is not written yet.
		`if (s.edge && li > 0 && pts[li].rps === null && pts[li - 1].rps !== null) li--;`,
		`var last = li >= 0 ? s.read(pts[li]) : noData();`,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the service-chart code has no %s", want)
		}
	}
	for _, gone := range []string{`data-err-step`, `p.err4xx + p.err5xx`, `pts[pts.length - 1]`} {
		if strings.Contains(block, gone) {
			t.Errorf("the service-chart code still has %s", gone)
		}
	}
	// The newest bucket holds the current moment and is written only when it ends: a null there is
	// left out (not a gap), only the newest one, on the request and the CPU/memory charts.
	openTail := "function svcOpenTail(points, value) {\n" +
		"    var n = points.length;\n" +
		"    return (n && value(points[n - 1]) === null) ? points.slice(0, n - 1) : points;\n" +
		"  }"
	if !strings.Contains(block, openTail) {
		t.Error("svcOpenTail changed: it must drop only the newest point, and only when it is null")
	}
	for _, call := range []string{
		`svcOpenTail(edge.points || [], function (p) { return p.rps; })`,
		`svcOpenTail((data.resources && data.resources.points) || [], function (p) { return p.cpu; })`,
	} {
		if !strings.Contains(block, call) {
			t.Errorf("the service charts don't call %s", call)
		}
	}
	// Refresh follows refreshMs; a fixed interval would refresh 7d every few seconds.
	if strings.Contains(block, "setInterval(") {
		t.Error("the service charts use setInterval; the refresh must follow refreshMs")
	}
	// Every field the code reads is one the endpoint sends.
	fields := map[string]map[string]bool{
		"p":    jsonTags(serviceEdgePoint{}),
		"data": jsonTags(serviceMetricsResponse{}),
		"edge": jsonTags(serviceEdgeSeries{}),
	}
	for k := range jsonTags(serviceResourcePoint{}) {
		fields["p"][k] = true
	}
	for _, m := range regexp.MustCompile(`\b(p|data|edge)\.([a-zA-Z0-9]+)\b`).FindAllStringSubmatch(block, -1) {
		if !fields[m[1]][m[2]] {
			t.Errorf("the service charts read %s.%s, which the metrics JSON doesn't have", m[1], m[2])
		}
	}
	// A null value is a gap in drawArea, never a 0.
	if draw := jsBlock(t, js, "function drawArea(", "function pct("); !strings.Contains(draw, "values[i] !== null") {
		t.Error("drawArea doesn't treat null as a gap")
	}
	// CSP: the admin pages allow script-src 'self' only.
	for _, bad := range []string{"innerHTML", "eval(", "new Function", "javascript:", `setAttribute("on`, "insertAdjacentHTML", "document.write"} {
		if strings.Contains(block, bad) {
			t.Errorf("the service-chart code uses %s", bad)
		}
	}
}
