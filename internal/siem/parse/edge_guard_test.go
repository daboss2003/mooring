package parse

import (
	"strings"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/edge"
)

// guardMarker is the access-log field the edge's path guard adds to its own 404s (log_append).
var guardMarker = `"` + edge.GuardLogField + `":"` + edge.GuardLogValue + `"`

// guardTestLine is a Caddy 2.11 access-log line of a request for /.env answered 404. top is added
// to the top-level object after resp_headers (where log_append's fields go), request to the request
// object, reqHeaders and respHeaders to the request's and the response's headers.
func guardTestLine(top, request, reqHeaders, respHeaders string) string {
	return `{"level":"info","ts":1795440881.5,"logger":"http.log.access.log0","msg":"handled request",` +
		`"request":{"remote_ip":"203.0.113.9","remote_port":"51234","client_ip":"203.0.113.9","proto":"HTTP/1.1",` +
		`"method":"GET","host":"shop.example.com","uri":"/.env"` + request + `,"headers":{"User-Agent":["curl/8.5.0"]` +
		reqHeaders + `}},"bytes_read":0,"user_id":"","duration":0.00002,"size":0,"status":404,` +
		`"resp_headers":{"Server":["Caddy"]` + respHeaders + `}` + top + `}`
}

// Only the top-level field mooring_guard holding the JSON string "1" marks a guard answer. Caddy
// writes the top-level keys itself; a client controls the request headers and an app the response
// headers, so a header of that name, or the field anywhere else, never counts.
func TestEdgeAccessGuardMarker(t *testing.T) {
	now := time.Unix(1795440881, 0)
	marked := map[string]string{
		"log_append's place":      guardTestLine(","+guardMarker, "", "", ""),
		"first key":               `{"mooring_guard":"1",` + strings.TrimPrefix(guardTestLine("", "", "", ""), "{"),
		"spaces around the colon": guardTestLine(`,"mooring_guard" : "1"`, "", "", ""),
		"escaped one":             guardTestLine(`,"mooring_guard":"\u0031"`, "", "", ""),
		"last of two":             guardTestLine(`,"mooring_guard":"0","mooring_guard":"1"`, "", "", ""),
	}
	for name, line := range marked {
		e, ok := EdgeAccess([]byte(line), now)
		if !ok {
			t.Fatalf("%s: not parsed", name)
		}
		if g, has := e.F["guard"]; !has || g != true {
			t.Errorf("%s: f.guard = %#v (present %v), want true", name, g, has)
		}
		checkEvent(t, e)
	}

	forged := map[string]string{
		"absent":               guardTestLine("", "", "", ""),
		"number 1":             guardTestLine(`,"mooring_guard":1`, "", "", ""),
		"number 1.0":           guardTestLine(`,"mooring_guard":1.0`, "", "", ""),
		"string true":          guardTestLine(`,"mooring_guard":"true"`, "", "", ""),
		"bool true":            guardTestLine(`,"mooring_guard":true`, "", "", ""),
		"trailing space":       guardTestLine(`,"mooring_guard":"1 "`, "", "", ""),
		"leading space":        guardTestLine(`,"mooring_guard":" 1"`, "", "", ""),
		"01":                   guardTestLine(`,"mooring_guard":"01"`, "", "", ""),
		"empty":                guardTestLine(`,"mooring_guard":""`, "", "", ""),
		"null":                 guardTestLine(`,"mooring_guard":null`, "", "", ""),
		"array":                guardTestLine(`,"mooring_guard":["1"]`, "", "", ""),
		"object":               guardTestLine(`,"mooring_guard":{"value":"1"}`, "", "", ""),
		"other case":           guardTestLine(`,"Mooring_Guard":"1"`, "", "", ""),
		"upper case":           guardTestLine(`,"MOORING_GUARD":"1"`, "", "", ""),
		"hyphen":               guardTestLine(`,"mooring-guard":"1"`, "", "", ""),
		"key with a space":     guardTestLine(`,"mooring_guard ":"1"`, "", "", ""),
		"overwritten":          guardTestLine(`,"mooring_guard":"1","mooring_guard":"0"`, "", "", ""),
		"under request":        guardTestLine("", ","+guardMarker, "", ""),
		"under request.tls":    guardTestLine("", `,"tls":{`+guardMarker+`}`, "", ""),
		"request header":       guardTestLine("", "", `,"Mooring_guard":["1"]`, ""),
		"request header -":     guardTestLine("", "", `,"Mooring-Guard":["1"]`, ""),
		"request header raw":   guardTestLine("", "", ","+guardMarker, ""),
		"response header":      guardTestLine("", "", "", `,"Mooring_guard":["1"]`),
		"response header -":    guardTestLine("", "", "", `,"Mooring-Guard":["1"]`),
		"response header raw":  guardTestLine("", "", "", ","+guardMarker),
		"in the message":       strings.Replace(guardTestLine("", "", "", ""), `"handled request"`, `"handled request \"mooring_guard\":\"1\""`, 1),
		"in the uri":           strings.Replace(guardTestLine("", "", "", ""), `"uri":"/.env"`, `"uri":"/x\",\"mooring_guard\":\"1"`, 1),
		"in the user agent":    strings.Replace(guardTestLine("", "", "", ""), `"curl/8.5.0"`, `"\",\"mooring_guard\":\"1"`, 1),
		"in user_id":           strings.Replace(guardTestLine("", "", "", ""), `"user_id":""`, `"user_id":"\"mooring_guard\":\"1\""`, 1),
		"in a nested object":   guardTestLine(`,"extra":{`+guardMarker+`}`, "", "", ""),
		"in an array":          guardTestLine(`,"extra":[{`+guardMarker+`}]`, "", "", ""),
		"as a value":           guardTestLine(`,"x":"mooring_guard","y":"1"`, "", "", ""),
		"string with the text": guardTestLine(`,"x":"`+strings.ReplaceAll(guardMarker, `"`, `\"`)+`"`, "", "", ""),
	}
	for name, line := range forged {
		e, ok := EdgeAccess([]byte(line), now)
		if !ok {
			t.Fatalf("%s: not parsed: %s", name, line)
		}
		if g, has := e.F["guard"]; has {
			t.Errorf("%s: f.guard = %#v, want no field", name, g)
		}
		// The rest of the line is kept as without the field.
		if e.F["path"] != "/.env" && name != "in the uri" || e.F["status"] != 404.0 || e.IP != "203.0.113.9" {
			t.Errorf("%s: event %+v", name, e)
		}
		checkEvent(t, e)
	}

	// Another logger's line with the field is no access-log event at all.
	if _, ok := EdgeAccess([]byte(`{"level":"error","logger":"http.log.error.log0",`+guardMarker+`}`), now); ok {
		t.Error("an error-log line parsed as an access-log event")
	}
}

// A guard answer keeps its path as sent (the guard matched it after Caddy's cleaning; the event
// records what the client asked for) and is otherwise the same event as without the marker.
func TestEdgeAccessGuardKeepsTheRest(t *testing.T) {
	now := time.Unix(1795440881, 0)
	plain := strings.Replace(guardTestLine("", "", "", ""), `"uri":"/.env"`, `"uri":"/%2e%65nv?x=1"`, 1)
	marked := strings.Replace(guardTestLine(","+guardMarker, "", "", ""), `"uri":"/.env"`, `"uri":"/%2e%65nv?x=1"`, 1)
	a, ok1 := EdgeAccess([]byte(plain), now)
	b, ok2 := EdgeAccess([]byte(marked), now)
	if !ok1 || !ok2 {
		t.Fatal("not parsed")
	}
	if b.F["path"] != "/%2e%65nv" || b.F["query"] != "x=1" {
		t.Errorf("path %v query %v, want them as sent", b.F["path"], b.F["query"])
	}
	if b.F["guard"] != true || len(b.F) != len(a.F)+1 {
		t.Errorf("marked %v\nplain  %v", b.F, a.F)
	}
	for k, v := range a.F {
		if b.F[k] != v {
			t.Errorf("f.%s: %v with the marker, %v without", k, b.F[k], v)
		}
	}
	if a.Msg != b.Msg || a.IP != b.IP || a.Lvl != b.Lvl || !a.TS.Equal(b.TS) {
		t.Errorf("events differ beyond f.guard:\n%+v\n%+v", a, b)
	}
}
