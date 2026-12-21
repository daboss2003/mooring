package s3

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func init() {
	// The read-back retry waits a second in production; the tests of this package don't.
	checkReadRetryWait = 5 * time.Millisecond
}

// A 404 whose body is only white space is a missing object, like a 404 with no body. Any other
// text stays "not an S3 answer".
func TestWhitespaceOnly404IsAMissingObject(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		missing    bool
	}{
		{"no body", "", true},
		{"a newline", "\n", true},
		{"spaces and line ends", " \r\n\t \n", true},
		{"text", " not found \n", false},
		{"a page", "<html>not found</html>", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(canned(404, nil, tc.body))
			defer ts.Close()
			c, _ := testClient(t, ts)
			_, _, gerr := c.Get(context.Background(), "k")
			derr := c.Delete(context.Background(), "k")
			if got := errors.Is(gerr, ErrNotFound); got != tc.missing {
				t.Errorf("Get = %v, missing=%v, want %v", gerr, got, tc.missing)
			}
			if got := derr == nil; got != tc.missing {
				t.Errorf("Delete = %v, want nil=%v", derr, tc.missing)
			}
			if !tc.missing {
				var e *Error
				if !errors.As(gerr, &e) || e.Status != 404 || e.Code != "" {
					t.Errorf("Get = %v, want *Error 404 without a code", gerr)
				}
			}
		})
	}
}

// onceMissing answers the first n object GETs with a NoSuchKey 404, then 200.
func onceMissing(n int32) (http.HandlerFunc, *atomic.Int32) {
	var calls atomic.Int32
	return func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= n {
			canned(404, nil, "<Error><Code>NoSuchKey</Code></Error>")(w, r)
			return
		}
		canned(200, nil, "")(w, r)
	}, &calls
}

// A store that is not read-after-write consistent: the test object is not there at the first
// read. The read is tried once more after a short wait, and only once.
func TestCheckReadsTheTestObjectOnceMore(t *testing.T) {
	if checkReadRetryDelay != time.Second {
		t.Errorf("the wait before the second read is %s, want 1s", checkReadRetryDelay)
	}
	t.Run("there at the second read", func(t *testing.T) {
		get, _ := onceMissing(1)
		rec := &recorder{get: get}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		if err := c.Check(context.Background(), "p/", true); err != nil {
			t.Fatalf("Check = %v, want nil after the second read", err)
		}
		if rec.methods() != "GET PUT GET GET DELETE" {
			t.Errorf("requests = %q", rec.methods())
		}
	})
	t.Run("still missing: one retry, then the read step", func(t *testing.T) {
		get, calls := onceMissing(100)
		rec := &recorder{get: get}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		err := c.Check(context.Background(), "p/", true)
		var ce *CheckError
		if !errors.As(err, &ce) || ce.Stage != "read" || !errors.Is(err, ErrNotFound) {
			t.Fatalf("Check = %v, want a read failure matching ErrNotFound", err)
		}
		if calls.Load() != 2 || rec.methods() != "GET PUT GET GET DELETE" {
			t.Errorf("reads = %d, requests = %q, want two reads and the delete", calls.Load(), rec.methods())
		}
	})
	t.Run("another failure is not retried", func(t *testing.T) {
		rec := &recorder{get: canned(403, nil, denied)}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		if err := c.Check(context.Background(), "p/", true); err == nil || rec.methods() != "GET PUT GET DELETE" {
			t.Errorf("Check = %v, requests = %q", err, rec.methods())
		}
	})
	t.Run("the wait ends with the context", func(t *testing.T) {
		old := checkReadRetryWait
		checkReadRetryWait = time.Hour
		defer func() { checkReadRetryWait = old }()
		get, calls := onceMissing(100)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rec := &recorder{get: func(w http.ResponseWriter, r *http.Request) {
			get(w, r)
			time.AfterFunc(20*time.Millisecond, cancel) // during the wait
		}}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		done := make(chan error, 1)
		go func() { done <- c.Check(ctx, "p/", true) }()
		select {
		case err := <-done:
			var ce *CheckError
			if !errors.As(err, &ce) || ce.Stage != "read" {
				t.Errorf("Check = %v, want the read step", err)
			}
			if calls.Load() != 1 {
				t.Errorf("reads = %d, want 1 (the wait was cut short)", calls.Load())
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Check did not return when its context ended during the wait")
		}
	})
}

// A key that may write but not list: the check goes on to the write test after a denied list, so
// "the key can't list" and "the bucket can't be used" are told apart at the first check.
func TestCheckAfterADeniedList(t *testing.T) {
	deny := canned(403, nil, denied)
	for _, tc := range []struct {
		name    string
		rec     *recorder
		write   bool
		stage   string
		wrote   bool
		methods string
	}{
		{"list denied, the write works", &recorder{list: deny}, true, "list", true, "GET PUT GET DELETE"},
		{"list denied without a code, the write works", &recorder{list: canned(403, nil, "")}, true, "list", true, "GET PUT GET DELETE"},
		{"list denied, the write too", &recorder{list: deny, put: deny}, true, "list", false, "GET PUT"},
		{"list denied, the write works, the read fails", &recorder{list: deny, get: canned(503, nil, "")}, true, "read", false, "GET PUT GET DELETE"},
		{"list denied, the write works, the delete fails", &recorder{list: deny, del: deny}, true, "list", true, "GET PUT GET DELETE"},
		{"list denied, no write test asked for", &recorder{list: deny}, false, "list", false, "GET"},
		{"no bucket: no write test", &recorder{list: canned(404, nil, "<Error><Code>NoSuchBucket</Code></Error>")}, true, "list", false, "GET"},
		{"bad key: no write test", &recorder{list: canned(403, nil, "<Error><Code>InvalidAccessKeyId</Code></Error>")}, true, "list", false, "GET"},
		{"list fails otherwise: no write test", &recorder{list: canned(503, nil, "")}, true, "list", false, "GET"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(tc.rec)
			defer ts.Close()
			c, _ := testClient(t, ts)
			err := c.Check(context.Background(), "p/", tc.write)
			var ce *CheckError
			if !errors.As(err, &ce) || ce.Stage != tc.stage || ce.Wrote != tc.wrote {
				t.Fatalf("Check = %v (%+v), want stage %q wrote=%v", err, ce, tc.stage, tc.wrote)
			}
			if got := tc.rec.methods(); got != tc.methods {
				t.Errorf("requests = %q, want %q", got, tc.methods)
			}
			if tc.stage == "list" {
				var e *Error
				if !errors.As(err, &e) || e.Op != "list" {
					t.Errorf("the list step's error is not the listing's: %v", err)
				}
			}
		})
	}
}

const (
	sCantList = "the key can write to bucket acme-backups but can't list it"
	hCantList = "allow the key to list the bucket (s3:ListBucket) under the configured prefix"
)

func TestExplainAKeyThatWritesButCantList(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		s, h string
	}{
		{"denied, writes work", &CheckError{Stage: "list", Wrote: true, Err: &Error{Op: "list", Status: 403, Code: "AccessDenied"}}, sCantList, hCantList},
		{"denied without a code, writes work", &CheckError{Stage: "list", Wrote: true, Err: &Error{Op: "list", Status: 403}}, sCantList, hCantList},
		{"denied, nothing known about writes", &CheckError{Stage: "list", Err: &Error{Op: "list", Status: 403, Code: "AccessDenied"}}, sAccess, hAccess},
		// Wrote says nothing about any other answer.
		{"another code keeps its sentence", &CheckError{Stage: "list", Wrote: true, Err: &Error{Op: "list", Status: 404, Code: "NoSuchBucket"}}, sNoBucket, hNoBucket},
	} {
		if s, h := Explain(tc.err, explainTarget); s != tc.s || h != tc.h {
			t.Errorf("%s: Explain = %q / %q, want %q / %q", tc.name, s, h, tc.s, tc.h)
		}
	}
}

func TestDenied(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{&Error{Op: "list", Status: 403}, true},
		{&Error{Op: "list", Status: 403, Code: "AccessDenied"}, true},
		{&CheckError{Stage: "list", Err: &Error{Op: "list", Status: 403, Code: "AccessDenied"}}, true},
		{&Error{Op: "list", Status: 403, Code: "InvalidAccessKeyId"}, false},
		{&Error{Op: "list", Status: 403, Code: "SignatureDoesNotMatch"}, false},
		{&Error{Op: "list", Status: 404, Code: "NoSuchBucket"}, false},
		{&Error{Op: "list", Status: 404}, false},
		{errors.New("s3: list: 403"), false},
	} {
		if got := Denied(tc.err); got != tc.want {
			t.Errorf("Denied(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// The scheme mismatch is recognised by net/http's own error value and by the first bytes of what
// the port sent, never by an error's text.
func TestExplainSchemeMismatchIsNotMatchedOnText(t *testing.T) {
	record := func(first string) error {
		var h [5]byte
		copy(h[:], first)
		return &url.Error{Op: "Get", URL: "https://h/b", Err: tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake", RecordHeader: h}}
	}
	for _, tc := range []struct {
		name string
		err  error
		s, h string
	}{
		{"net/http's value", &url.Error{Op: "Get", URL: "https://h/b", Err: http.ErrSchemeMismatch}, sPlainHTTP, hPlainHTTP},
		{"another error with the same text", &url.Error{Op: "Get", URL: "https://h/b", Err: errors.New("http: server gave HTTP response to HTTPS client")}, sGeneric, ""},
		{"a record that starts with HTTP/", record("HTTP/"), sPlainHTTP, hPlainHTTP},
		{"an SSH banner", record("SSH-2"), sNotS3, hNotS3},
		{"an SMTP greeting", record("220 m"), sNotS3, hNotS3},
		{"no record bytes", record(""), sNotS3, hNotS3},
	} {
		if s, h := Explain(tc.err, explainTarget); s != tc.s || h != tc.h {
			t.Errorf("%s: Explain = %q / %q, want %q / %q", tc.name, s, h, tc.s, tc.h)
		}
		// With insecure: true no TLS is spoken: none of these can be the mismatch.
		if s, _ := Explain(tc.err, insecureTarget); s == sPlainHTTP {
			t.Errorf("%s: called a plain-HTTP endpoint with insecure: true", tc.name)
		}
	}
	if hPlainHTTP != "use the endpoint's HTTPS port; for a private store on a trusted network, set insecure: true" {
		t.Errorf("the hint must lead with the HTTPS port: %q", hPlainHTTP)
	}
}

// A port that is neither HTTP nor TLS (an SSH daemon) answers the TLS handshake with its banner:
// it is not said to speak plain HTTP, and insecure: true is not suggested.
func TestExplainAnSSHPortIsNotAPlainHTTPEndpoint(t *testing.T) {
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
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
			}()
		}
	}()
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	c, err := New(Config{Endpoint: ln.Addr().String(), Region: "us-east-1", Bucket: "mybucket", AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: testSecret, UsePathStyle: true}, hc)
	if err != nil {
		t.Fatal(err)
	}
	_, lerr := c.List(context.Background(), "p/")
	if lerr == nil {
		t.Fatal("List against an SSH banner must fail")
	}
	var rec tls.RecordHeaderError
	if !errors.As(lerr, &rec) {
		t.Fatalf("List = %v (%T), want a tls.RecordHeaderError", lerr, lerr)
	}
	s, h := Explain(lerr, c.Target())
	if s != ln.Addr().String()+" didn't answer like an S3 service" || h != hNotS3 {
		t.Errorf("Explain(%v) = %q / %q", lerr, s, h)
	}
	if strings.Contains(s+h, "insecure") || strings.Contains(s, "plain HTTP") {
		t.Errorf("an SSH port got the plain-HTTP sentence: %q / %q", s, h)
	}
}

// The real request against a plain-HTTP port matches net/http's value through the client's
// wrapping.
func TestPlainHTTPEndpointErrorIsErrSchemeMismatch(t *testing.T) {
	ts := httptest.NewServer(&recorder{})
	defer ts.Close()
	c := schemeClient(t, ts, false)
	for op, err := range allOps(c) {
		if !errors.Is(err, http.ErrSchemeMismatch) {
			t.Errorf("%s: %v does not match http.ErrSchemeMismatch", op, err)
		}
	}
}
