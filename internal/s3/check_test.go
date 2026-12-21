package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// canned answers every request with one status, header set and body.
func canned(status int, hdr map[string]string, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// allOps runs each operation once against c and returns the error of each.
func allOps(c *Client) map[string]error {
	ctx := context.Background()
	_, _, gerr := c.Get(ctx, "some/object-key.enc")
	_, lerr := c.List(ctx, "p/")
	return map[string]error{
		"put":    c.Put(ctx, "some/object-key.enc", strings.NewReader("x"), 1, ""),
		"get":    gerr,
		"list":   lerr,
		"delete": c.Delete(ctx, "some/object-key.enc"),
	}
}

// Every operation turns a refused request into an *Error holding the status, the code and the
// region; its text is the status and the code and nothing else from the response.
func TestTypedErrorFromEveryOperation(t *testing.T) {
	body := `<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AuthorizationHeaderMalformed</Code><Message>The authorization header is malformed; the region 'us-east-1' is wrong; expecting 'eu-west-2'</Message><Region>eu-west-2</Region><RequestId>REQ1D0123456789</RequestId><HostId>HOSTIDabcdef</HostId></Error>`
	ts := httptest.NewServer(canned(http.StatusBadRequest, nil, body))
	defer ts.Close()
	c, _ := testClient(t, ts)
	for op, err := range allOps(c) {
		var e *Error
		if !errors.As(err, &e) {
			t.Errorf("%s: error %v (%T) is not an *Error", op, err, err)
			continue
		}
		if e.Op != op || e.Status != 400 || e.Code != "AuthorizationHeaderMalformed" || e.Region != "eu-west-2" {
			t.Errorf("%s: got %+v", op, *e)
		}
		if want := "s3: " + op + ": 400 AuthorizationHeaderMalformed"; err.Error() != want {
			t.Errorf("%s: text = %q, want %q", op, err.Error(), want)
		}
	}
}

func TestErrorText(t *testing.T) {
	for _, tc := range []struct {
		e    Error
		want string
	}{
		{Error{Op: "put", Status: 404, Code: "NoSuchBucket"}, "s3: put: 404 NoSuchBucket"},
		{Error{Op: "list", Status: 403}, "s3: list: 403"},
		{Error{Op: "get", Status: 301, Code: "PermanentRedirect", Region: "eu-west-1"}, "s3: get: 301 PermanentRedirect"},
		// A hand-built value with an unsafe code prints the status alone.
		{Error{Op: "delete", Status: 500, Code: "Bad Code\n\x1b[31m"}, "s3: delete: 500"},
	} {
		if got := tc.e.Error(); got != tc.want {
			t.Errorf("Error() = %q, want %q", got, tc.want)
		}
	}
}

// The endpoint is hostile input: a code or region that is not exactly of the safe shape is dropped,
// and no other part of the body reaches the error.
func TestCodeAndRegionSanitised(t *testing.T) {
	wrap := func(code, region string) string {
		return "<Error><Code>" + code + "</Code><Region>" + region + "</Region><Message>MESSAGE-TEXT</Message></Error>"
	}
	for _, tc := range []struct {
		name, body         string
		hdr                map[string]string
		wantCode, wantRegn string
	}{
		{"plain", wrap("NoSuchBucket", "eu-west-2"), nil, "NoSuchBucket", "eu-west-2"},
		{"every real code shape", wrap("XAmzContentSHA256Mismatch", "us-gov-west-1"), nil, "XAmzContentSHA256Mismatch", "us-gov-west-1"},
		{"surrounding whitespace is trimmed", wrap("\n  SlowDown \n", " eu-west-2\n"), nil, "SlowDown", "eu-west-2"},
		{"64 characters kept", wrap(strings.Repeat("A", 64), strings.Repeat("a", 32)), nil, strings.Repeat("A", 64), strings.Repeat("a", 32)},
		{"65 characters dropped", wrap(strings.Repeat("A", 65), strings.Repeat("a", 33)), nil, "", ""},
		{"huge code", wrap(strings.Repeat("A", 3000), "eu-west-2"), nil, "", "eu-west-2"},
		{"body cut inside the code", "<Error><Code>" + strings.Repeat("A", 9000), nil, "", ""},
		{"unterminated code", "<Error><Region>eu-west-2</Region><Code>NoSuchKey", nil, "", "eu-west-2"},
		{"unterminated region", "<Error><Code>NoSuchKey</Code><Region>eu-west", nil, "NoSuchKey", ""},
		{"spaces", wrap("No Such Bucket", "eu west 2"), nil, "", ""},
		{"newline inside", wrap("NoSuch\nBucket", "eu-\nwest-2"), nil, "", ""},
		{"html", wrap("&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;b&gt;"), nil, "", ""},
		{"cdata html", wrap("<![CDATA[<img src=x>]]>", "<![CDATA[\"'>]]>"), nil, "", ""},
		{"ansi escape", wrap("&#27;[31mAccessDenied", "eu&#27;[0m"), nil, "", ""},
		{"punctuation", wrap("Access.Denied", "eu_west_2"), nil, "", ""},
		{"uppercase region", wrap("AccessDenied", "EU-WEST-2"), nil, "AccessDenied", ""},
		{"unicode", wrap("Accèss", "eu-wést"), nil, "", ""},
		{"markup inside the code", "<Error><Code>NoSuchKey<x/></Code><Region>eu-west-2<y>z</y></Region></Error>", nil, "", ""},
		{"nested code is not the code", "<Error><Detail><Code>Inner</Code></Detail></Error>", nil, "", ""},
		{"first code wins", "<Error><Code>NoSuchKey</Code><Code>NoSuchBucket</Code></Error>", nil, "NoSuchKey", ""},
		{"not xml", "NoSuchBucket eu-west-2", nil, "", ""},
		{"empty body", "", nil, "", ""},
		{"BucketRegion element", "<Error><Code>PermanentRedirect</Code><BucketRegion>ap-south-1</BucketRegion></Error>", nil, "PermanentRedirect", "ap-south-1"},
		{"region header", "<Error><Code>PermanentRedirect</Code></Error>", map[string]string{"x-amz-bucket-region": "eu-central-1"}, "PermanentRedirect", "eu-central-1"},
		{"region header wins over the body", wrap("PermanentRedirect", "eu-west-2"), map[string]string{"x-amz-bucket-region": "eu-central-1"}, "PermanentRedirect", "eu-central-1"},
		{"hostile region header falls back to the body", wrap("PermanentRedirect", "eu-west-2"), map[string]string{"x-amz-bucket-region": "<b>EU</b> west"}, "PermanentRedirect", "eu-west-2"},
		{"hostile header and body", wrap("x y", "x y"), map[string]string{"x-amz-bucket-region": "x y"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(canned(http.StatusBadRequest, tc.hdr, tc.body))
			defer ts.Close()
			c, _ := testClient(t, ts)
			for op, err := range allOps(c) {
				var e *Error
				if !errors.As(err, &e) {
					t.Fatalf("%s: %v is not an *Error", op, err)
				}
				if e.Code != tc.wantCode || e.Region != tc.wantRegn {
					t.Errorf("%s: code %q region %q, want %q %q", op, e.Code, e.Region, tc.wantCode, tc.wantRegn)
				}
				want := "s3: " + op + ": 400"
				if tc.wantCode != "" {
					want += " " + tc.wantCode
				}
				if err.Error() != want {
					t.Errorf("%s: text = %q, want %q", op, err.Error(), want)
				}
			}
		})
	}
}

// Nothing of the body but the code reaches the error text: not the message, the request id, the
// host id, the object key or the bucket.
func TestErrorTextHasNoBodyText(t *testing.T) {
	body := `<Error><Code>AccessDenied</Code><Message>MESSAGE-TEXT for some/object-key.enc</Message><Key>some/object-key.enc</Key><BucketName>mybucket</BucketName><RequestId>REQ1D0123456789</RequestId><HostId>HOSTIDabcdef</HostId></Error>`
	ts := httptest.NewServer(canned(http.StatusForbidden, map[string]string{"x-amz-request-id": "REQ1D0123456789", "x-amz-id-2": "HOSTIDabcdef"}, body))
	defer ts.Close()
	c, _ := testClient(t, ts)
	for op, err := range allOps(c) {
		if err == nil {
			t.Fatalf("%s: expected an error", op)
		}
		for _, bad := range []string{"MESSAGE-TEXT", "object-key", "mybucket", "REQ1D", "HOSTID", "<", ">"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("%s: error text %q holds %q", op, err.Error(), bad)
			}
		}
		s, h := Explain(err, c.Target())
		for _, bad := range []string{"MESSAGE-TEXT", "object-key", "REQ1D", "HOSTID", "<", ">"} {
			if strings.Contains(s+h, bad) {
				t.Errorf("%s: Explain %q / %q holds %q", op, s, h, bad)
			}
		}
	}
}

// An endpoint that echoes a credential or the request's signature in the two fields that are kept
// gets them dropped, whole or in part.
func TestCodeAndRegionNeverCarryCredentials(t *testing.T) {
	const akid = "AKIDEXAMPLE" // testClient's access key id
	alnumSecret := "abcdefghij" + "0123456789" + "abcdefghij" + "0123456789"
	for _, tc := range []struct {
		name   string
		secret string
		code   func(sig string) string
		region func(sig string) string
	}{
		{"access key id as the code", testSecret, func(string) string { return akid }, func(string) string { return "eu-west-2" }},
		{"access key id inside the code", testSecret, func(string) string { return "Denied" + akid + "x" }, nil},
		{"most of the access key id", testSecret, func(string) string { return akid[:9] }, nil},
		{"secret as the code", alnumSecret, func(string) string { return alnumSecret }, func(string) string { return alnumSecret[:32] }},
		{"half the secret", alnumSecret, func(string) string { return alnumSecret[10:30] }, func(string) string { return alnumSecret[5:25] }},
		{"signature as the code", testSecret, func(sig string) string { return sig }, func(sig string) string { return sig[:32] }},
		{"part of the signature", testSecret, func(sig string) string { return sig[20:40] }, func(sig string) string { return sig[3:19] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var sent []string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				auth := r.Header.Get("Authorization")
				_, sig, _ := strings.Cut(auth, "Signature=")
				code, region := tc.code(sig), ""
				if tc.region != nil {
					region = tc.region(sig)
				}
				mu.Lock()
				sent = append(sent, code)
				mu.Unlock()
				w.Header().Set("x-amz-bucket-region", region)
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprintf(w, "<Error><Code>%s</Code><Region>%s</Region><BucketRegion>%s</BucketRegion><Auth>%s</Auth></Error>", code, region, region, auth)
			}))
			defer ts.Close()
			u, _ := url.Parse(ts.URL)
			c, err := New(Config{Endpoint: u.Host, Region: "us-east-1", Bucket: "mybucket", AccessKeyID: akid,
				SecretAccessKey: tc.secret, UsePathStyle: true, Insecure: true}, ts.Client())
			if err != nil {
				t.Fatal(err)
			}
			for op, err := range allOps(c) {
				var e *Error
				if !errors.As(err, &e) {
					t.Fatalf("%s: %v is not an *Error", op, err)
				}
				if e.Code != "" || (tc.region != nil && tc.name != "access key id as the code" && e.Region != "") {
					t.Errorf("%s: kept code %q region %q", op, e.Code, e.Region)
				}
				if err.Error() != "s3: "+op+": 403" {
					t.Errorf("%s: text = %q", op, err.Error())
				}
			}
			if len(sent) != 4 || sent[0] == "" {
				t.Fatalf("the server sent %q", sent)
			}
		})
	}
}

func TestGetMissingObjectAndMissingBucket(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		notFound   bool
		wantCode   string
	}{
		{"NoSuchKey", "<Error><Code>NoSuchKey</Code><Key>k</Key></Error>", true, ""},
		{"NoSuchKey as a provider sends it", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message><Key>k</Key><RequestId>R</RequestId><HostId>H</HostId></Error>\n", true, ""},
		{"NoSuchKey after a byte order mark", "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchKey</Code></Error>", true, ""},
		{"no body", "", true, ""},
		// Strict: a 404 that does not say "no such key" in a whole S3 error document is not a
		// missing object. A proxy's or CDN's error page must never read as "nothing is stored here".
		{"a body that is not xml", "404 page not found", false, ""},
		{"an html error page", "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>", false, ""},
		{"an unparsable code", "<Error><Code>No Such Bucket</Code></Error>", false, ""},
		{"an error without a code", "<Error><Message>gone</Message></Error>", false, ""},
		{"NoSuchKey cut short", "<Error><Code>NoSuchKey</Code><Key>k", false, ""},
		{"NoSuchKey with a wrong closing tag", "<Error><Code>NoSuchKey</Code></Wrong>", false, ""},
		{"NoSuchKey followed by other text", "<Error><Code>NoSuchKey</Code></Error>trailer", false, ""},
		{"NoSuchKey followed by broken markup", "<Error><Code>NoSuchKey</Code></Error><", false, ""},
		{"NoSuchKey twice over", "<Error><Code>NoSuchKey</Code></Error><Error><Code>NoSuchKey</Code></Error>", false, ""},
		{"NoSuchKey under another root", "<html><Code>NoSuchKey</Code></html>", false, ""},
		{"NoSuchKey nested deeper", "<Error><Detail><Code>NoSuchKey</Code></Detail></Error>", false, ""},
		// White space alone is an empty body (a proxy or a store that ends an empty answer with a line end).
		{"only white space", " \n", true, ""},
		{"NoSuchBucket", "<Error><Code>NoSuchBucket</Code><BucketName>mybucket</BucketName></Error>", false, "NoSuchBucket"},
		{"another 404 code", "<Error><Code>NoSuchVersion</Code></Error>", false, "NoSuchVersion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(canned(http.StatusNotFound, nil, tc.body))
			defer ts.Close()
			c, _ := testClient(t, ts)
			body, _, err := c.Get(context.Background(), "v1/2026/11/22/14/web-1-0007.seal.json")
			if body != nil {
				t.Error("a failed Get must not return a body")
			}
			var e *Error
			if tc.notFound {
				if !errors.Is(err, ErrNotFound) || errors.As(err, &e) {
					t.Fatalf("Get = %v, want ErrNotFound and no *Error", err)
				}
				if derr := c.Delete(context.Background(), "k"); derr != nil {
					t.Fatalf("Delete = %v, want nil: the object is already gone", derr)
				}
				return
			}
			// Delete follows the same rule: only "no such key" (or no body) is "already gone".
			var de *Error
			if derr := c.Delete(context.Background(), "k"); !errors.As(derr, &de) || de.Op != "delete" || de.Status != 404 || de.Code != tc.wantCode {
				t.Fatalf("Delete = %v, want *Error 404 %q", derr, tc.wantCode)
			}
			if errors.Is(err, ErrNotFound) {
				t.Fatalf("Get = %v: a 404 %s must not read as a missing object", err, tc.wantCode)
			}
			if !errors.As(err, &e) || e.Op != "get" || e.Status != 404 || e.Code != tc.wantCode {
				t.Fatalf("Get = %v, want *Error 404 %s", err, tc.wantCode)
			}
		})
	}
}

// Delete stays idempotent for a missing object, but a missing bucket is an error.
func TestDeleteMissingBucket(t *testing.T) {
	ts := httptest.NewServer(canned(http.StatusNotFound, nil, "<Error><Code>NoSuchBucket</Code></Error>"))
	defer ts.Close()
	c, _ := testClient(t, ts)
	var e *Error
	if err := c.Delete(context.Background(), "k"); !errors.As(err, &e) || e.Code != "NoSuchBucket" || e.Op != "delete" {
		t.Fatalf("Delete(404 NoSuchBucket) = %v, want *Error", err)
	}
	ts2 := httptest.NewServer(canned(http.StatusNotFound, nil, "<Error><Code>NoSuchKey</Code></Error>"))
	defer ts2.Close()
	c2, _ := testClient(t, ts2)
	if err := c2.Delete(context.Background(), "k"); err != nil {
		t.Fatalf("Delete(404 NoSuchKey) = %v, want nil", err)
	}
}

// defaultClient is a Client on New's own *http.Client (the one with the redirect policy).
func defaultClient(t *testing.T, ts *httptest.Server) *Client {
	t.Helper()
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{Endpoint: u.Host, Region: "us-east-1", Bucket: "mybucket", AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: testSecret, UsePathStyle: true, Insecure: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A redirect is not followed: it reaches the caller as an *Error with the bucket's region, and the
// redirect target never sees a request.
func TestRedirectNotFollowed(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var mu sync.Mutex
			followed := 0
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				followed++
				mu.Unlock()
				_, _ = io.WriteString(w, "<ListBucketResult></ListBucketResult>")
			}))
			defer target.Close()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", target.URL+r.URL.Path)
				w.Header().Set("x-amz-bucket-region", "eu-west-2")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "<Error><Code>PermanentRedirect</Code><Endpoint>elsewhere.example</Endpoint></Error>")
			}))
			defer ts.Close()
			c := defaultClient(t, ts)
			errs := allOps(c)
			errs["check"] = c.Check(context.Background(), "p/", true)
			for op, err := range errs {
				var e *Error
				if !errors.As(err, &e) {
					t.Fatalf("%s: %v is not an *Error", op, err)
				}
				if e.Status != status || e.Code != "PermanentRedirect" || e.Region != "eu-west-2" {
					t.Errorf("%s: got %+v", op, *e)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if followed != 0 {
				t.Errorf("the redirect target received %d requests", followed)
			}
		})
	}
}

// A caller's own *http.Client keeps its redirect policy.
func TestCallerClientKeepsItsRedirectPolicy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "<ListBucketResult><Contents><Key>a</Key><Size>1</Size></Contents></ListBucketResult>")
	}))
	defer target.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/", http.StatusMovedPermanently)
	}))
	defer ts.Close()
	c, _ := testClient(t, ts) // ts.Client(): default policy, follows
	objs, err := c.List(context.Background(), "")
	if err != nil || len(objs) != 1 {
		t.Fatalf("List through a following client = %v, %v", objs, err)
	}
}

// recorder is a fake bucket that records each request and answers per method.
type recorder struct {
	mu   sync.Mutex
	reqs []*http.Request
	list http.HandlerFunc
	put  http.HandlerFunc
	get  http.HandlerFunc // a GET of an object (Check's read of its test object)
	del  http.HandlerFunc
}

const emptyListing = `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>mybucket</Name><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>`

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rec.mu.Lock()
	r.Header.Set("X-Test-Body-Len", fmt.Sprint(len(body)))
	rec.reqs = append(rec.reqs, r)
	rec.mu.Unlock()
	var h http.HandlerFunc
	switch r.Method {
	case http.MethodGet:
		if r.URL.Query().Get("list-type") == "" {
			if h = rec.get; h == nil {
				h = canned(200, nil, "")
			}
			break
		}
		h = rec.list
		if h == nil {
			h = canned(200, nil, emptyListing)
		}
	case http.MethodPut:
		h = rec.put
		if h == nil {
			h = canned(200, nil, "")
		}
	case http.MethodDelete:
		h = rec.del
		if h == nil {
			h = canned(204, nil, "")
		}
	default:
		h = canned(405, nil, "")
	}
	h(w, r)
}

func (rec *recorder) methods() string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	var m []string
	for _, r := range rec.reqs {
		m = append(m, r.Method)
	}
	return strings.Join(m, " ")
}

const denied = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"

func TestCheck(t *testing.T) {
	ctx := context.Background()
	t.Run("all ok", func(t *testing.T) {
		rec := &recorder{}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, host := testClient(t, ts)
		if err := c.Check(ctx, "siem/", true); err != nil {
			t.Fatalf("Check = %v", err)
		}
		if rec.methods() != "GET PUT GET DELETE" {
			t.Fatalf("requests = %s, want list, write, read, delete", rec.methods())
		}
		l, p, g, d := rec.reqs[0], rec.reqs[1], rec.reqs[2], rec.reqs[3]
		if l.URL.EscapedPath() != "/mybucket" || l.URL.RawQuery != "list-type=2&max-keys=1&prefix=siem%2F" {
			t.Errorf("list request = %s?%s", l.URL.EscapedPath(), l.URL.RawQuery)
		}
		const key = "/mybucket/siem/mooring-check/write-test"
		if p.URL.EscapedPath() != key || p.ContentLength != 0 || p.Header.Get("X-Test-Body-Len") != "0" {
			t.Errorf("write request = %s, length %d, body %s bytes", p.URL.EscapedPath(), p.ContentLength, p.Header.Get("X-Test-Body-Len"))
		}
		if g.URL.EscapedPath() != key || g.URL.RawQuery != "" {
			t.Errorf("read request = %s?%s", g.URL.EscapedPath(), g.URL.RawQuery)
		}
		if d.URL.EscapedPath() != key {
			t.Errorf("delete request = %s", d.URL.EscapedPath())
		}
		for _, r := range rec.reqs {
			assertSignedRequest(t, r, host)
		}
	})
	t.Run("read only makes exactly one request", func(t *testing.T) {
		rec := &recorder{put: canned(403, nil, denied), get: canned(403, nil, denied), del: canned(403, nil, denied)}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		if err := c.Check(ctx, "siem/", false); err != nil {
			t.Fatalf("Check = %v", err)
		}
		if rec.methods() != "GET" {
			t.Fatalf("requests = %q, want one GET", rec.methods())
		}
	})
	t.Run("no prefix", func(t *testing.T) {
		rec := &recorder{}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		if err := c.Check(ctx, "", true); err != nil {
			t.Fatalf("Check = %v", err)
		}
		if q := rec.reqs[0].URL.RawQuery; q != "list-type=2&max-keys=1" {
			t.Errorf("list query = %q", q)
		}
		if p := rec.reqs[1].URL.EscapedPath(); p != "/mybucket/mooring-check/write-test" {
			t.Errorf("write path = %q", p)
		}
	})
	for _, tc := range []struct {
		name, stage, methods string
		rec                  *recorder
	}{
		// After a denied list the write test still runs (TestCheckAfterADeniedList).
		{"list fails", "list", "GET PUT", &recorder{list: canned(403, nil, denied), put: canned(403, nil, denied)}},
		{"write fails", "write", "GET PUT", &recorder{put: canned(403, nil, denied)}},
		// Intentional: a failed read still deletes the test object, and is the step reported.
		{"read fails", "read", "GET PUT GET DELETE", &recorder{get: canned(403, nil, denied)}},
		{"read and delete fail", "read", "GET PUT GET DELETE", &recorder{get: canned(403, nil, denied), del: canned(403, nil, denied)}},
		{"delete fails", "delete", "GET PUT GET DELETE", &recorder{del: canned(403, nil, denied)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(tc.rec)
			defer ts.Close()
			c, _ := testClient(t, ts)
			err := c.Check(ctx, "siem/", true)
			var ce *CheckError
			if !errors.As(err, &ce) || ce.Stage != tc.stage {
				t.Fatalf("Check = %v, want a *CheckError at %q", err, tc.stage)
			}
			var e *Error
			if !errors.As(err, &e) || e.Status != 403 || e.Code != "AccessDenied" {
				t.Fatalf("Check = %v, want it to wrap *Error 403 AccessDenied", err)
			}
			// No retry, and no step after the failed one.
			if tc.rec.methods() != tc.methods {
				t.Errorf("requests = %q, want %q", tc.rec.methods(), tc.methods)
			}
			if want := "s3 check: " + tc.stage + ": " + e.Error(); err.Error() != want {
				t.Errorf("text = %q, want %q", err.Error(), want)
			}
		})
	}
	t.Run("a 200 that is not a listing fails the list step", func(t *testing.T) {
		for _, body := range []string{"<html><body>Welcome to nginx</body></html>", "", "ok", "<Error><Code>AccessDenied</Code></Error>"} {
			rec := &recorder{list: canned(200, nil, body)}
			ts := httptest.NewServer(rec)
			c, _ := testClient(t, ts)
			err := c.Check(ctx, "siem/", true)
			ts.Close()
			var ce *CheckError
			if !errors.As(err, &ce) || ce.Stage != "list" || rec.methods() != "GET" {
				t.Fatalf("body %q: Check = %v after %q, want a list failure", body, err, rec.methods())
			}
			if strings.Contains(err.Error(), "nginx") || strings.Contains(err.Error(), "<") {
				t.Errorf("error text carries the body: %q", err.Error())
			}
			if s, h := Explain(err, Target{Bucket: "b", Region: "r", Endpoint: "e.example"}); s != "e.example didn't answer like an S3 service" || h != "check endpoint in config.yaml" {
				t.Errorf("Explain = %q / %q", s, h)
			}
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		rec := &recorder{}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		err := c.Check(cctx, "siem/", true)
		var ce *CheckError
		if !errors.As(err, &ce) || ce.Stage != "list" || !errors.Is(err, context.Canceled) {
			t.Fatalf("Check on a cancelled context = %v", err)
		}
		if rec.methods() != "" {
			t.Errorf("requests = %q, want none", rec.methods())
		}
	})
	t.Run("context cancelled during the write", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		rec := &recorder{put: func(w http.ResponseWriter, r *http.Request) {
			cancel()
			<-r.Context().Done()
		}}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		err := c.Check(cctx, "siem/", true)
		var ce *CheckError
		if !errors.As(err, &ce) || ce.Stage != "write" || !errors.Is(err, context.Canceled) {
			t.Fatalf("Check = %v, want a write failure wrapping context.Canceled", err)
		}
		if rec.methods() != "GET PUT" {
			t.Errorf("requests = %q: no delete and no retry after a cancelled write", rec.methods())
		}
	})
	t.Run("deadline", func(t *testing.T) {
		rec := &recorder{list: func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }}
		ts := httptest.NewServer(rec)
		defer ts.Close()
		c, _ := testClient(t, ts)
		cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := c.Check(cctx, "siem/", true)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
			t.Fatalf("Check past its deadline = %v after %s", err, time.Since(start))
		}
		if rec.methods() != "GET" {
			t.Errorf("requests = %q", rec.methods())
		}
	})
}

func TestCheckErrorUnwrapAndNil(t *testing.T) {
	inner := &Error{Op: "put", Status: 403, Code: "AccessDenied"}
	ce := &CheckError{Stage: "write", Err: inner}
	if !errors.Is(ce, inner) || ce.Unwrap() != error(inner) {
		t.Error("CheckError must unwrap to its cause")
	}
	if got := (&CheckError{Stage: "list"}).Error(); got != "s3 check: list" {
		t.Errorf("a CheckError without a cause prints %q", got)
	}
}

func TestTarget(t *testing.T) {
	c, err := New(Config{Endpoint: "https://s3.eu-west-2.amazonaws.com/", Region: "eu-west-2", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Target(); got != (Target{Bucket: "b", Region: "eu-west-2", Endpoint: "s3.eu-west-2.amazonaws.com"}) {
		t.Errorf("Target = %+v", got)
	}
	c, err = New(Config{Endpoint: "minio.internal:9000", Region: "us-east-1", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s", Insecure: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Target(); got != (Target{Bucket: "b", Region: "us-east-1", Endpoint: "minio.internal:9000", Insecure: true}) {
		t.Errorf("Target = %+v, want it to carry insecure", got)
	}
}

// A listing that is not XML fails without echoing the body (it may hold anything).
func TestListUnparsableBodyNotEchoed(t *testing.T) {
	ts := httptest.NewServer(canned(200, nil, "<AKIDEXAMPLE>oops</WRONG-CLOSE>"))
	defer ts.Close()
	c, _ := testClient(t, ts)
	_, err := c.List(context.Background(), "p/")
	if err == nil || strings.Contains(err.Error(), "AKIDEXAMPLE") || strings.Contains(err.Error(), "WRONG") {
		t.Fatalf("List = %v, want an error without body text", err)
	}
	if s, _ := Explain(err, c.Target()); !strings.HasSuffix(s, " didn't answer like an S3 service") {
		t.Errorf("Explain = %q", s)
	}
}
