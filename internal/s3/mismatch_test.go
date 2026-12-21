package s3

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// schemeClient is a Client for ts's address with insecure as given, on New's own *http.Client
// settings but trusting ts's certificate.
func schemeClient(t *testing.T, ts *httptest.Server, insecure bool) *Client {
	t.Helper()
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{Endpoint: u.Host, Region: "us-east-1", Bucket: "mybucket", AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: testSecret, UsePathStyle: true, Insecure: insecure}, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A store that speaks plain HTTP (MinIO on a private network) with insecure left unset: every
// operation says so, with the way out.
func TestExplainPlainHTTPEndpointWithoutInsecure(t *testing.T) {
	ts := httptest.NewServer(&recorder{})
	defer ts.Close()
	c := schemeClient(t, ts, false)
	if !strings.HasPrefix(c.objectURL("k").String(), "https://") {
		t.Fatal("the client must be asking over HTTPS")
	}
	host := c.Target().Endpoint
	errs := explainOf(t, c, func(err error) {
		s, h := Explain(err, c.Target())
		if s != host+" speaks plain HTTP, but config.yaml expects HTTPS" || h != hPlainHTTP {
			t.Errorf("Explain(%v) = %q / %q", err, s, h)
		}
	})
	// What the client returns: Go's fixed text, at the first step of the check.
	var ce *CheckError
	if err := errs["check"]; !errors.As(err, &ce) || ce.Stage != "list" || !strings.HasSuffix(err.Error(), ": http: server gave HTTP response to HTTPS client") {
		t.Errorf("Check = %v, want a list failure ending in Go's plain-HTTP text", err)
	}
}

// The reverse: insecure: true against a port that speaks HTTPS. A Go server (MinIO is one) answers
// the plain request with a 400 and a fixed line of text, no S3 error.
func TestExplainHTTPSEndpointWithInsecure(t *testing.T) {
	rec := &recorder{}
	ts := httptest.NewUnstartedServer(rec)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused plain request is the point
	ts.StartTLS()
	defer ts.Close()
	c := schemeClient(t, ts, true)
	host := c.Target().Endpoint
	errs := allOps(c)
	errs["check"] = c.Check(context.Background(), "p/", true)
	for op, err := range errs {
		if op == "delete" {
			// Intentional: pinned as it is. Go's server only answers 400 to a plain request whose
			// first bytes are GET, HEAD, POST, PUT or OPTIONS; a DELETE gets the connection closed,
			// which can't be told from any other dropped connection.
			var e *Error
			if errors.As(err, &e) || !errors.Is(err, io.EOF) {
				t.Errorf("delete: %v, want a closed connection", err)
			}
			if s, h := Explain(err, c.Target()); s != sGeneric || h != "" {
				t.Errorf("delete: Explain = %q / %q", s, h)
			}
			continue
		}
		var e *Error
		if !errors.As(err, &e) || e.Status != 400 || e.Code != "" {
			t.Fatalf("%s: %v, want a 400 without a code", op, err)
		}
		if strings.Contains(err.Error(), "HTTPS server") {
			t.Errorf("%s: the error carries the server's text: %q", op, err.Error())
		}
		s, h := Explain(err, c.Target())
		if s != host+" expects HTTPS, but config.yaml has insecure: true" || h != hWantsHTTPS {
			t.Errorf("%s: Explain(%v) = %q / %q", op, err, s, h)
		}
		// The same answer read without the insecure setting is not called a mismatch.
		if s, _ := Explain(err, Target{Endpoint: host}); s != "the storage provider answered 400" {
			t.Errorf("%s: without insecure: Explain = %q", op, s)
		}
	}
	if got := errs["check"].Error(); got != "s3 check: list: s3: list: 400" {
		t.Errorf("Check = %q", got)
	}
	if rec.methods() != "" {
		t.Errorf("the handler saw %q; the plain requests must not reach it", rec.methods())
	}
}

// The refusal of a TLS port is recognised by the fixed line each server sends, on a 400 only.
func TestTLSPortRefusalIsRecognised(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"go", 400, "Client sent an HTTP request to an HTTPS server.\n", true},
		{"nginx", 400, "<html>\r\n<head><title>400 The plain HTTP request was sent to HTTPS port</title></head>\r\n<body><center>The plain HTTP request was sent to HTTPS port</center></body></html>", true},
		{"apache", 400, "<p>Your browser sent a request that this server could not understand.<br />\nReason: You're speaking plain HTTP to an SSL-enabled server port.<br />", true},
		{"another 400", 400, "<html><body>Bad Request</body></html>", false},
		{"an S3 400", 400, "<Error><Code>InvalidRequest</Code></Error>", false},
		{"no body", 400, "", false},
		{"the line on another status", 403, "Client sent an HTTP request to an HTTPS server.\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(canned(tc.status, nil, tc.body))
			defer ts.Close()
			c, _ := testClient(t, ts)
			_, err := c.List(context.Background(), "p/")
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("List = %v, want an *Error", err)
			}
			if e.tlsPort != tc.want {
				t.Errorf("tlsPort = %v, want %v", e.tlsPort, tc.want)
			}
			if txt := err.Error(); strings.ContainsAny(txt, "<>") || strings.Contains(txt, "HTTPS") {
				t.Errorf("the error carries body text: %q", txt)
			}
		})
	}
}

// A port that speaks TLS and is not a Go server answers a plain request with a TLS alert record,
// which net/http reports as a malformed response. (A stand-in listener: it writes the alert bytes
// an OpenSSL-based server sends.)
func TestExplainTLSAlertWithInsecure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46}) // alert: fatal, protocol_version
			}()
		}
	}()
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	c, err := New(Config{Endpoint: ln.Addr().String(), Region: "us-east-1", Bucket: "mybucket", AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: testSecret, UsePathStyle: true, Insecure: true}, hc)
	if err != nil {
		t.Fatal(err)
	}
	_, lerr := c.List(context.Background(), "p/")
	if lerr == nil {
		t.Fatal("List against a TLS alert must fail")
	}
	if s, h := Explain(lerr, c.Target()); s != ln.Addr().String()+" expects HTTPS, but config.yaml has insecure: true" || h != hWantsHTTPS {
		t.Errorf("Explain(%v) = %q / %q", lerr, s, h)
	}
}

// cutBody answers 404 with a declared length it does not deliver, so the body read fails.
func cutBody(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Length", "100")
	w.WriteHeader(http.StatusNotFound)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			conn.Close()
		}
	}
}

// A 404 whose body could not be read is not "no body": nothing is known about what it said.
func TestGetAndDelete404WithAnUnreadableBodyIsNotMissing(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(cutBody))
	defer ts.Close()
	c, _ := testClient(t, ts)
	var e *Error
	if _, _, err := c.Get(context.Background(), "k"); errors.Is(err, ErrNotFound) || !errors.As(err, &e) || e.Status != 404 || e.Code != "" {
		t.Errorf("Get = %v, want *Error 404", err)
	}
	if err := c.Delete(context.Background(), "k"); !errors.As(err, &e) || e.Status != 404 {
		t.Errorf("Delete = %v, want *Error 404", err)
	}
}

// Check reports the step that failed, and a failure of the test delete (refused or transient) is
// always the "delete" step: the caller decides what an undeleted test object means.
func TestCheckReadAndDeleteStages(t *testing.T) {
	slow := canned(503, nil, "<Error><Code>SlowDown</Code></Error>")
	for _, tc := range []struct {
		name, stage string
		status      int
		rec         *recorder
	}{
		{"transient delete failure", "delete", 503, &recorder{del: slow}},
		{"delete answers with a proxy's 404 page", "delete", 404, &recorder{del: canned(404, nil, "<html>not found</html>")}},
		{"transient read failure", "read", 503, &recorder{get: slow}},
		{"read fails, delete fails too", "read", 503, &recorder{get: slow, del: canned(403, nil, denied)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(tc.rec)
			defer ts.Close()
			c, _ := testClient(t, ts)
			err := c.Check(context.Background(), "p/", true)
			var ce *CheckError
			var e *Error
			if !errors.As(err, &ce) || ce.Stage != tc.stage || !errors.As(err, &e) || e.Status != tc.status {
				t.Fatalf("Check = %v, want stage %q wrapping a %d", err, tc.stage, tc.status)
			}
			if tc.rec.methods() != "GET PUT GET DELETE" {
				t.Errorf("requests = %q: the test object's delete must always be tried", tc.rec.methods())
			}
		})
	}
	t.Run("the test object is not there right after the write", func(t *testing.T) {
		rec := &recorder{get: canned(404, nil, "<Error><Code>NoSuchKey</Code></Error>")}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		err := c.Check(context.Background(), "p/", true)
		var ce *CheckError
		if !errors.As(err, &ce) || ce.Stage != "read" || !errors.Is(err, ErrNotFound) {
			t.Fatalf("Check = %v, want a read failure matching ErrNotFound", err)
		}
	})
	t.Run("a read that works is drained and closed", func(t *testing.T) {
		rec := &recorder{get: canned(200, nil, strings.Repeat("x", 1<<20))}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		if err := c.Check(context.Background(), "p/", true); err != nil {
			t.Fatalf("Check = %v", err)
		}
	})
}
