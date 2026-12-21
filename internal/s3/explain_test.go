package s3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var explainTarget = Target{Bucket: "acme-backups", Region: "us-east-1", Endpoint: "s3.us-east-1.amazonaws.com"}

// The sentences and hints below are quoted in docs/: change them there too.
const (
	sAccess     = "the access key can't use bucket acme-backups, or the bucket doesn't exist"
	hAccess     = "check the key's policy and the bucket name in config.yaml"
	sThrottle   = "the storage provider is failing or throttling requests"
	hThrottle   = "usually temporary; the request is retried"
	sRegionAny  = "the region or endpoint doesn't match bucket acme-backups"
	hRegionAny  = "check region and endpoint in config.yaml against the bucket's region"
	sRegionEU   = "bucket acme-backups is in region eu-west-2, but config.yaml says us-east-1"
	hRegionEU   = "set region to eu-west-2 in config.yaml, and endpoint to the one for eu-west-2"
	sResolve    = "can't resolve s3.us-east-1.amazonaws.com"
	hResolve    = "check endpoint in config.yaml, and this server's DNS"
	sConnect    = "can't connect to s3.us-east-1.amazonaws.com"
	hConnect    = "check endpoint (and its port) in config.yaml, and that this server can reach it"
	sTLS        = "can't verify s3.us-east-1.amazonaws.com's certificate"
	hTLS        = "check endpoint in config.yaml; insecure: true is only for a private store on a trusted network"
	sTimeout    = "s3.us-east-1.amazonaws.com didn't answer in time"
	hTimeout    = "check endpoint in config.yaml and the network between this server and it"
	sGeneric    = "the S3 request failed"
	sNotS3      = "s3.us-east-1.amazonaws.com didn't answer like an S3 service"
	hNotS3      = "check endpoint in config.yaml"
	sNoBucket   = "bucket acme-backups doesn't exist in us-east-1"
	hNoBucket   = "create the bucket, or fix the name in config.yaml"
	sCantWrite  = "the key can read bucket acme-backups but can't write to it"
	hCantWrite  = "allow the key to write (s3:PutObject) under the configured prefix"
	sCantDelete = "the key can't delete in bucket acme-backups: old copies won't be removed"
	hCantDelete = "allow the key to delete (s3:DeleteObject) under the configured prefix"
	sCantRead   = "the key can write to bucket acme-backups but can't read from it"
	hCantRead   = "allow the key to read (s3:GetObject) under the configured prefix"
	sNoReadBack = "the test object written to bucket acme-backups can't be read back"
	hNoReadBack = "check that the key can read (s3:GetObject) under the configured prefix"
	sTooLarge   = "the backup is larger than 5 GiB, the most one S3 upload can hold"
	hTooLarge   = "keep less data in the volume, or split it across volumes; the copy on this server is kept"
	sPlainHTTP  = "s3.us-east-1.amazonaws.com speaks plain HTTP, but config.yaml expects HTTPS"
	hPlainHTTP  = "use the endpoint's HTTPS port; for a private store on a trusted network, set insecure: true"
	sWantsHTTPS = "s3.us-east-1.amazonaws.com expects HTTPS, but config.yaml has insecure: true"
	hWantsHTTPS = "remove insecure from config.yaml, or use the endpoint's plain-HTTP port"
)

// insecureTarget is explainTarget with insecure: true set.
var insecureTarget = Target{Bucket: "acme-backups", Region: "us-east-1", Endpoint: "s3.us-east-1.amazonaws.com", Insecure: true}

// A scheme mismatch as Go reports it: net/http's value for a plain-HTTP answer to a TLS handshake,
// and its text (it has no value or type) for a TLS alert answering a plain request.
var (
	errHTTPToHTTPS = http.ErrSchemeMismatch
	errTLSAlert    = errors.New(`malformed HTTP response "\x15\x03\x03\x00\x02\x02F"`)
)

func TestExplainMapping(t *testing.T) {
	e := func(status int, code, region string) *Error {
		return &Error{Op: "list", Status: status, Code: code, Region: region}
	}
	for _, tc := range []struct {
		name     string
		err      error
		sentence string
		hint     string
	}{
		{"nil", nil, "", ""},

		// Over the single-upload limit: nothing was sent.
		{"too large", fmt.Errorf("s3: put: %w", ErrTooLarge), sTooLarge, hTooLarge},
		{"too large, wrapped by a check", &CheckError{Stage: "write", Err: fmt.Errorf("s3: put: %w", ErrTooLarge)}, sTooLarge, hTooLarge},

		// The endpoint speaks plain HTTP and insecure is not set.
		{"plain HTTP endpoint", &url.Error{Op: "Get", URL: "https://h/b", Err: errHTTPToHTTPS}, sPlainHTTP, hPlainHTTP},
		{"plain HTTP endpoint, wrapped", &CheckError{Stage: "list", Err: fmt.Errorf("s3: list %q: %w", "p/", &url.Error{Op: "Get", URL: "https://h/b", Err: errHTTPToHTTPS})}, sPlainHTTP, hPlainHTTP},
		{"not a TLS record", &url.Error{Op: "Get", URL: "https://h/b", Err: tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}}, sNotS3, hNotS3},
		{"the plain-HTTP text inside a longer one", errors.New("x: http: server gave HTTP response to HTTPS client"), sGeneric, ""},
		// Intentional: without insecure: true the request went over TLS, so these are not a mismatch.
		{"the HTTPS port's refusal with insecure unset", &Error{Op: "list", Status: 400, tlsPort: true}, "the storage provider answered 400", ""},
		{"a TLS alert with insecure unset", &url.Error{Op: "Get", URL: "https://h/b", Err: errTLSAlert}, sGeneric, ""},

		// A 404 that is not an S3 error (see Get): a web server or a proxy answered.
		{"bare 404", e(404, "", ""), sNotS3, hNotS3},

		// Check's read of its own test object.
		{"check: read denied", &CheckError{Stage: "read", Err: e(403, "AccessDenied", "")}, sCantRead, hCantRead},
		{"check: read bare 403", &CheckError{Stage: "read", Err: e(403, "", "")}, sCantRead, hCantRead},
		{"check: read, the object is not there", &CheckError{Stage: "read", Err: fmt.Errorf("s3: get %q: %w", "k", ErrNotFound)}, sNoReadBack, hNoReadBack},
		{"check: read, provider failing", &CheckError{Stage: "read", Err: e(503, "SlowDown", "")}, sThrottle, hThrottle},

		{"404 NoSuchBucket", e(404, "NoSuchBucket", ""), sNoBucket, hNoBucket},
		{"403 AccessDenied", e(403, "AccessDenied", ""), sAccess, hAccess},
		{"403 AllAccessDisabled", e(403, "AllAccessDisabled", ""), sAccess, hAccess},
		{"bare 403", e(403, "", ""), sAccess, hAccess},
		{"403 InvalidAccessKeyId", e(403, "InvalidAccessKeyId", ""),
			"the provider doesn't know this access_key_id", "check access_key_id and endpoint in config.yaml"},
		{"403 SignatureDoesNotMatch", e(403, "SignatureDoesNotMatch", ""),
			"secret_access_key doesn't match the access key",
			"check secret_access_key in config.yaml; if it is right, switch path_style (true or false)"},
		{"403 RequestTimeTooSkewed", e(403, "RequestTimeTooSkewed", ""),
			"this server's clock is off", "fix time sync on this server (NTP)"},

		{"301 PermanentRedirect with a region", e(301, "PermanentRedirect", "eu-west-2"), sRegionEU, hRegionEU},
		{"400 AuthorizationHeaderMalformed with a region", e(400, "AuthorizationHeaderMalformed", "eu-west-2"), sRegionEU, hRegionEU},
		{"400 IllegalLocationConstraintException with a region", e(400, "IllegalLocationConstraintException", "eu-west-2"), sRegionEU, hRegionEU},
		{"307 TemporaryRedirect with a region", e(307, "TemporaryRedirect", "eu-west-2"), sRegionEU, hRegionEU},
		{"bare 301 with a region", e(301, "", "eu-west-2"), sRegionEU, hRegionEU},
		{"301 PermanentRedirect without a region", e(301, "PermanentRedirect", ""), sRegionAny, hRegionAny},
		{"400 AuthorizationHeaderMalformed without a region", e(400, "AuthorizationHeaderMalformed", ""), sRegionAny, hRegionAny},
		{"400 IllegalLocationConstraintException without a region", e(400, "IllegalLocationConstraintException", ""), sRegionAny, hRegionAny},
		{"bare 307", e(307, "", ""), sRegionAny, hRegionAny},
		{"bare 308", e(308, "", ""), sRegionAny, hRegionAny},
		{"the reported region is the configured one", e(301, "PermanentRedirect", "us-east-1"), sRegionAny, hRegionAny},
		// The region of another error is not a mismatch.
		{"403 AccessDenied with a region", e(403, "AccessDenied", "eu-west-2"), sAccess, hAccess},

		{"503 SlowDown", e(503, "SlowDown", ""), sThrottle, hThrottle},
		{"bare 500", e(500, "", ""), sThrottle, hThrottle},
		{"500 InternalError", e(500, "InternalError", ""), sThrottle, hThrottle},
		{"502 with an unknown code", e(502, "BadGateway", ""), sThrottle, hThrottle},
		{"599", e(599, "", ""), sThrottle, hThrottle},
		{"429", e(429, "TooManyRequests", ""), sThrottle, hThrottle},
		{"400 RequestTimeout", e(400, "RequestTimeout", ""), sThrottle, hThrottle},

		{"another status with a code", e(400, "EntityTooLarge", ""), "the storage provider answered 400 EntityTooLarge", ""},
		{"another status without a code", e(418, "", ""), "the storage provider answered 418", ""},
		{"403 with another code", e(403, "AccountProblem", ""), "the storage provider answered 403 AccountProblem", ""},
		{"499 is not a provider failure", e(499, "", ""), "the storage provider answered 499", ""},
		{"404 NoSuchKey", e(404, "NoSuchKey", ""), "the storage provider answered 404 NoSuchKey", ""},
		{"wrapped *Error", fmt.Errorf("upload: %w", e(404, "NoSuchBucket", "")), sNoBucket, hNoBucket},

		// Check: the step changes what a refusal means.
		{"check: list denied", &CheckError{Stage: "list", Err: e(403, "AccessDenied", "")}, sAccess, hAccess},
		{"check: write denied", &CheckError{Stage: "write", Err: e(403, "AccessDenied", "")}, sCantWrite, hCantWrite},
		{"check: write bare 403", &CheckError{Stage: "write", Err: e(403, "", "")}, sCantWrite, hCantWrite},
		{"check: write AllAccessDisabled", &CheckError{Stage: "write", Err: e(403, "AllAccessDisabled", "")}, sCantWrite, hCantWrite},
		{"check: delete denied", &CheckError{Stage: "delete", Err: e(403, "AccessDenied", "")}, sCantDelete, hCantDelete},
		{"check: delete bare 403", &CheckError{Stage: "delete", Err: e(403, "", "")}, sCantDelete, hCantDelete},
		{"check: wrapped", fmt.Errorf("backups: %w", &CheckError{Stage: "write", Err: e(403, "AccessDenied", "")}), sCantWrite, hCantWrite},
		{"check: write, another refusal", &CheckError{Stage: "write", Err: e(403, "SignatureDoesNotMatch", "")},
			"secret_access_key doesn't match the access key",
			"check secret_access_key in config.yaml; if it is right, switch path_style (true or false)"},
		{"check: list, no bucket", &CheckError{Stage: "list", Err: e(404, "NoSuchBucket", "")}, sNoBucket, hNoBucket},
		{"check: delete, provider failing", &CheckError{Stage: "delete", Err: e(503, "SlowDown", "")}, sThrottle, hThrottle},
		{"check: write, transport", &CheckError{Stage: "write", Err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}}, sResolve, hResolve},
		{"check: no cause", &CheckError{Stage: "list"}, sGeneric, ""},

		// Transport errors, as net/http wraps them.
		{"dns", &url.Error{Op: "Get", URL: "https://h/b", Err: &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "h", IsNotFound: true}}}, sResolve, hResolve},
		{"dns timeout", &net.DNSError{Err: "i/o timeout", Name: "h", IsTimeout: true}, sResolve, hResolve},
		{"refused", &url.Error{Op: "Put", URL: "https://h/b/k", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}}, sConnect, hConnect},
		{"unknown authority", &url.Error{Op: "Get", URL: "https://h/b", Err: x509.UnknownAuthorityError{}}, sTLS, hTLS},
		{"certificate verification", &url.Error{Op: "Get", URL: "https://h/b", Err: &tls.CertificateVerificationError{Err: errors.New("x509: some other failure")}}, sTLS, hTLS},
		{"no system roots", x509.SystemRootsError{}, sTLS, hTLS},
		{"wrong host name", x509.HostnameError{Host: "h"}, sTLS, hTLS},
		{"expired certificate", x509.CertificateInvalidError{Reason: x509.Expired}, sTLS, hTLS},
		{"deadline", &url.Error{Op: "Get", URL: "https://h/b", Err: context.DeadlineExceeded}, sTimeout, hTimeout},
		{"dial timeout", &net.OpError{Op: "dial", Net: "tcp", Err: timeoutErr{}}, sTimeout, hTimeout},
		{"cancelled", &url.Error{Op: "Get", URL: "https://h/b", Err: context.Canceled}, "the S3 request was cancelled", ""},
		{"not an S3 answer", fmt.Errorf("s3: list: %w", errNotS3), sNotS3, hNotS3},
		{"missing object", fmt.Errorf("s3: get %q: %w", "secret/object-key", ErrNotFound), "the object isn't in bucket acme-backups", ""},
		{"anything else", errors.New("boom: secret/object-key <xml>"), sGeneric, ""},
		{"eof", io.ErrUnexpectedEOF, sGeneric, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, h := Explain(tc.err, explainTarget)
			if s != tc.sentence || h != tc.hint {
				t.Errorf("Explain = %q / %q\n            want %q / %q", s, h, tc.sentence, tc.hint)
			}
		})
	}

	// With insecure: true in config.yaml.
	for _, tc := range []struct {
		name     string
		err      error
		sentence string
		hint     string
	}{
		{"the HTTPS port's refusal", &Error{Op: "list", Status: 400, tlsPort: true}, sWantsHTTPS, hWantsHTTPS},
		{"the HTTPS port's refusal, wrapped", &CheckError{Stage: "list", Err: &Error{Op: "list", Status: 400, tlsPort: true}}, sWantsHTTPS, hWantsHTTPS},
		{"a TLS alert for an answer", &url.Error{Op: "Get", URL: "http://h/b", Err: errTLSAlert}, sWantsHTTPS, hWantsHTTPS},
		// Intentional: only an answer that can come from nothing but a TLS port counts.
		{"a bare 400", e(400, "", ""), "the storage provider answered 400", ""},
		{"another malformed response", &url.Error{Op: "Get", URL: "http://h/b", Err: errors.New(`malformed HTTP response "SSH-2.0-OpenSSH"`)}, sGeneric, ""},
		{"an alert-like text inside a longer one", errors.New(`x: malformed HTTP response "\x15\x03\x03"`), sGeneric, ""},
		// Intentional: with insecure: true no TLS is spoken, so Go's HTTPS-client texts mean nothing here.
		{"the plain-HTTP text", &url.Error{Op: "Get", URL: "http://h/b", Err: errHTTPToHTTPS}, sGeneric, ""},
		{"an ordinary refusal is unchanged", e(403, "AccessDenied", ""), sAccess, hAccess},
	} {
		t.Run("insecure: "+tc.name, func(t *testing.T) {
			s, h := Explain(tc.err, insecureTarget)
			if s != tc.sentence || h != tc.hint {
				t.Errorf("Explain = %q / %q\n            want %q / %q", s, h, tc.sentence, tc.hint)
			}
		})
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// A Target with a field unset still gives a whole sentence.
func TestExplainEmptyTarget(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&Error{Status: 404, Code: "NoSuchBucket"}, "the bucket doesn't exist"},
		{&Error{Status: 403}, "the access key can't use the bucket, or the bucket doesn't exist"},
		{&Error{Status: 301, Region: "eu-west-2"}, "the bucket is in region eu-west-2"},
		{&Error{Status: 301}, "the region or endpoint doesn't match the bucket"},
		{&CheckError{Stage: "write", Err: &Error{Status: 403}}, "the key can read the bucket but can't write to it"},
		{&CheckError{Stage: "delete", Err: &Error{Status: 403}}, "the key can't delete in the bucket: old copies won't be removed"},
		{&CheckError{Stage: "read", Err: &Error{Status: 403}}, "the key can write to the bucket but can't read from it"},
		{&CheckError{Stage: "read", Err: ErrNotFound}, "the test object written to the bucket can't be read back"},
		{errHTTPToHTTPS, "the storage endpoint speaks plain HTTP, but config.yaml expects HTTPS"},
		{&net.DNSError{}, "can't resolve the storage endpoint"},
		{&net.OpError{Op: "dial", Err: errors.New("refused")}, "can't connect to the storage endpoint"},
		{x509.UnknownAuthorityError{}, "can't verify the storage endpoint's certificate"},
		{context.DeadlineExceeded, "the storage endpoint didn't answer in time"},
		{errNotS3, "the storage endpoint didn't answer like an S3 service"},
	} {
		if s, _ := Explain(tc.err, Target{}); s != tc.want {
			t.Errorf("Explain(%v) = %q, want %q", tc.err, s, tc.want)
		}
	}
}

// printable reports whether s is printable ASCII only.
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return utf8.ValidString(s)
}

// Hand-built hostile values (Explain is exported, so an *Error need not come from this package's
// parser): the output stays printable and short, and carries nothing of an unsafe field.
func TestExplainHostileErrors(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []string{"a", "Z", "9", "-", " ", "\n", "\r", "\t", "\x00", "\x1b[31m", "\x7f", "<script>", "é", "\u202e", "\xff", "%s", "{{", "SECRET_MARK"}
	junk := func() string {
		var b strings.Builder
		for n := rng.Intn(40); n > 0; n-- {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		if rng.Intn(8) == 0 {
			b.WriteString(strings.Repeat("A", 100+rng.Intn(5000)))
		}
		return b.String()
	}
	codes := []string{"NoSuchBucket", "AccessDenied", "PermanentRedirect", "AuthorizationHeaderMalformed", "SlowDown", "SignatureDoesNotMatch", ""}
	statuses := []int{0, -1, 200, 301, 307, 400, 403, 404, 500, 503, 1 << 40, -1 << 40}
	stages := []string{"", "list", "write", "read", "delete", "\x1b[2J", "SECRET_MARK"}
	for i := 0; i < 5000; i++ {
		e := &Error{Op: junk(), Status: statuses[rng.Intn(len(statuses))], Code: junk(), Region: junk(), tlsPort: rng.Intn(4) == 0}
		if rng.Intn(3) == 0 {
			e.Code = codes[rng.Intn(len(codes))]
		}
		var err error = e
		if st := stages[rng.Intn(len(stages))]; st != "" {
			err = &CheckError{Stage: st, Err: e}
		}
		for _, tg := range []Target{explainTarget, insecureTarget, {Bucket: junk(), Region: junk(), Endpoint: junk(), Insecure: rng.Intn(2) == 0}} {
			s, h := Explain(err, tg)
			if s == "" || !printable(s) || !printable(h) || len(s) > 400 || len(h) > 400 {
				t.Fatalf("Explain(%+v, %+v) = %q / %q", *e, tg, s, h)
			}
			if (tg == explainTarget || tg == insecureTarget) && strings.Contains(s+h, "SECRET_MARK") {
				t.Fatalf("Explain(%+v) = %q / %q carries an unsafe field", *e, s, h)
			}
		}
		if txt := e.Error(); len(txt) > len("s3: ")+len(e.Op)+100 || strings.Contains(strings.TrimPrefix(txt, "s3: "+e.Op), "SECRET_MARK") {
			t.Fatalf("Error() of %+v = %q", *e, txt)
		}
	}
}

// --- transport errors from real requests ---------------------------------------------------

func explainOf(t *testing.T, c *Client, check func(error)) (errs map[string]error) {
	t.Helper()
	errs = allOps(c)
	errs["check"] = c.Check(context.Background(), "p/", true)
	for op, err := range errs {
		if err == nil {
			t.Fatalf("%s: expected an error", op)
		}
		check(err)
	}
	return errs
}

func TestExplainConnectionRefused(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	c, host := testClient(t, ts)
	ts.Close() // nothing listens there any more
	explainOf(t, c, func(err error) {
		s, h := Explain(err, c.Target())
		if s != "can't connect to "+host || h != hConnect {
			t.Errorf("Explain(%v) = %q / %q", err, s, h)
		}
	})
}

func TestExplainUntrustedCertificate(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	ts.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshake is the point
	ts.StartTLS()
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	// Intentional: an *http.Client that does not trust the test server's certificate.
	hc := &http.Client{Transport: &http.Transport{}}
	defer hc.CloseIdleConnections()
	c, err := New(Config{Endpoint: u.Host, Region: "us-east-1", Bucket: "mybucket", AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: testSecret, UsePathStyle: true}, hc)
	if err != nil {
		t.Fatal(err)
	}
	explainOf(t, c, func(err error) {
		s, h := Explain(err, c.Target())
		if s != "can't verify "+u.Host+"'s certificate" || h != hTLS {
			t.Errorf("Explain(%v) = %q / %q", err, s, h)
		}
	})
}

// Intentional: the lookup failure comes from the injected dialer, so no DNS query leaves the box.
func TestExplainUnresolvableHost(t *testing.T) {
	dials := 0
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials++
			host, _, _ := net.SplitHostPort(addr)
			return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
		},
	}}
	c, err := New(Config{Endpoint: "storage.example.invalid", Region: "us-east-1", Bucket: "mybucket", AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: testSecret, UsePathStyle: true, Insecure: true}, hc)
	if err != nil {
		t.Fatal(err)
	}
	explainOf(t, c, func(err error) {
		s, h := Explain(err, c.Target())
		if s != "can't resolve storage.example.invalid" || h != hResolve {
			t.Errorf("Explain(%v) = %q / %q", err, s, h)
		}
	})
	if dials == 0 {
		t.Fatal("the injected dialer was not used")
	}
}

func TestExplainTimeout(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer ts.Close()
	c, host := testClient(t, ts)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.List(ctx, "p/")
	if s, h := Explain(err, c.Target()); s != host+" didn't answer in time" || h != hTimeout {
		t.Errorf("Explain(%v) = %q / %q", err, s, h)
	}
}

// End to end: what Check returns for a bucket whose key may read but not write, or not delete.
func TestExplainCheckStagesEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		rec  *recorder
		s, h string
	}{
		{&recorder{list: canned(404, nil, "<Error><Code>NoSuchBucket</Code></Error>")}, "bucket mybucket doesn't exist in us-east-1", hNoBucket},
		{&recorder{put: canned(403, nil, denied)}, "the key can read bucket mybucket but can't write to it", hCantWrite},
		{&recorder{del: canned(403, nil, denied)}, "the key can't delete in bucket mybucket: old copies won't be removed", hCantDelete},
		{&recorder{get: canned(403, nil, denied)}, "the key can write to bucket mybucket but can't read from it", hCantRead},
		{&recorder{get: canned(404, nil, "<Error><Code>NoSuchKey</Code></Error>")}, "the test object written to bucket mybucket can't be read back", hNoReadBack},
		// A transient failure of the test delete is the delete step's, in the provider-failing words.
		{&recorder{del: canned(503, nil, "<Error><Code>SlowDown</Code></Error>")}, sThrottle, hThrottle},
		{&recorder{list: canned(301, map[string]string{"x-amz-bucket-region": "eu-west-2"}, "<Error><Code>PermanentRedirect</Code></Error>")},
			"bucket mybucket is in region eu-west-2, but config.yaml says us-east-1", hRegionEU},
	} {
		ts := httptest.NewServer(tc.rec)
		c, _ := testClient(t, ts)
		err := c.Check(context.Background(), "p/", true)
		ts.Close()
		if s, h := Explain(err, Target{Bucket: "mybucket", Region: "us-east-1", Endpoint: "e"}); s != tc.s || h != tc.h {
			t.Errorf("Explain(%v) = %q / %q, want %q / %q", err, s, h, tc.s, tc.h)
		}
	}
}
