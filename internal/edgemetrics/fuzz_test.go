package edgemetrics

import (
	"bytes"
	"testing"
)

// Every access-log line is hostile input (a client writes the host, the path and, through the app, the
// response headers): parsing never panics, and Stream answers for every record.
func FuzzParseAccessFull(f *testing.F) {
	for _, s := range []string{
		lineHTTPRedirect, lineHTTPSServed, lineHTTPS308, lineHTTPServed, lineHTTP301,
		`{"request":{"host":"api.example.com","uri":"/events","method":"GET"},"duration":600,"status":200,"resp_headers":{"Content-Type":["text/event-stream; charset=utf-8"]}}`,
		`{"request":{"host":"api.example.com:443","uri":"/ws?x=1","method":"CONNECT","remote_addr":"192.0.2.1:5000"},"duration":30,"status":200}`,
		`{"request":{"host":"[2001:db8::1]:443","uri":"/"},"status":101,"resp_headers":{"content-type":[""]}}`,
		`{"resp_headers":{"Content-Type":"x"}}`, `not json`, `{}`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		rec, ok := ParseAccessFull(line)
		_ = rec.Stream()
		_ = rec.EdgeRedirect()
		if !ok && rec != (AccessRecord{}) {
			t.Fatalf("a rejected line returned a record: %+v", rec)
		}
	})
}

// A stored histogram is read back from the database: decoding never panics, a rejected blob leaves the
// histogram empty, and an accepted one is exactly the encoder's form (so it re-encodes to the same bytes).
func FuzzHistogramUnmarshal(f *testing.F) {
	var h Histogram
	for _, ms := range []float64{0.2, 1, 7, 7, 900, 200000} {
		h.Add(ms)
	}
	b, _ := h.MarshalBinary()
	f.Add(b)
	for _, s := range [][]byte{nil, {1}, {2}, {1, 0, 1}, {1, 70, 1}, {1, 71, 1}, {1, 1, 0xff, 0xff, 0xff, 0xff, 0x0f}, {1, 0x80}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, blob []byte) {
		var h Histogram
		if err := h.UnmarshalBinary(blob); err != nil {
			if h != (Histogram{}) {
				t.Fatalf("rejected %x but kept counts", blob)
			}
			return
		}
		out, _ := h.MarshalBinary()
		if !bytes.Equal(out, blob) {
			t.Fatalf("accepted %x, which re-encodes as %x", blob, out)
		}
		if _, ok := h.Quantile(0.95, 1e6); ok != (h.Total() > 0) {
			t.Fatalf("quantile presence disagrees with the total for %x", blob)
		}
	})
}
