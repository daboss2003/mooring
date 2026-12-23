package edge

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

// Hostile input can't make the writer slow or large: lines built to make a naive rewrite rescan (a path start every
// other byte, a slash run, URL prefixes, webhook paths back to back), passed on as one line longer than the writer
// holds back and then as a line of their own, take about as long as plain text of the same length on this machine,
// and what the writer holds back stays bounded.
func TestRedactWriterWebhookPathsAbuse(t *testing.T) {
	const size = 256 << 10
	run := func(unit string, check bool) time.Duration {
		line := strings.Repeat(unit, size/len(unit))
		var out bytes.Buffer
		w := NewRedactWriter(&out, []string{"dns01-0123456789-token"}).(*redactWriter)
		start := time.Now()
		for i := 0; i < len(line); i += 4096 {
			_, _ = w.Write([]byte(line[i:min(i+4096, len(line))]))
			if len(w.buf) > redactLineMax+4096 || cap(w.hooks.first) > hookSegMax || cap(w.hooks.second) > hookSegMax {
				t.Fatalf("%q: holds %d bytes (+ %d, %d of a path)", unit, len(w.buf), cap(w.hooks.first), cap(w.hooks.second))
			}
		}
		_, _ = w.Write([]byte("\n"))
		_, _ = io.WriteString(w, line[:redactLineMax/2]+"\n")
		el := time.Since(start)
		if want := refRewrite(line + "\n" + line[:redactLineMax/2] + "\n"); check && out.String() != want {
			t.Errorf("%q: output differs from the rewrite of the whole text (%d vs %d bytes)", unit, out.Len(), len(want))
		}
		return el
	}
	// Plain text sets the scale (the fastest of three runs); a rewrite that rescans a line per path start takes
	// hundreds of times as long on these lines.
	base := run("a", false)
	for range 2 {
		base = min(base, run("a", false))
	}
	limit := 25*base + 250*time.Millisecond
	long := strings.Repeat("a", 40)
	for _, unit := range []string{"=/", "/", "://", "a://b/", " /webhook", "/webhook/pr/", "?/w", ":/" + "/webhook", "=/" + long, "=/webhook/" + long} {
		if el := run(unit, true); el > limit {
			t.Errorf("%q: %v, plain text of the same length %v (limit %v)", unit, el, base, limit)
		}
	}
}
