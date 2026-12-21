package s3

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Error is a refused S3 request: the operation, the HTTP status, and the provider's error code and
// bucket region when the response carried them. Its text holds the status and the code only, never
// the response body.
type Error struct {
	Op     string // "put", "get", "delete", "list"
	Status int
	Code   string // the provider's <Code>, validated ([A-Za-z0-9], short); "" when absent
	Region string // the bucket's region as the provider reported it; "" when absent

	// tlsPort: the answer was a TLS port's fixed refusal of a plain-HTTP request (see Explain).
	tlsPort bool
}

// Error is "s3: <op>: <status>", then the code when there is one: "s3: put: 404 NoSuchBucket".
func (e *Error) Error() string {
	s := "s3: " + e.Op + ": " + strconv.Itoa(e.Status)
	if validCode(e.Code) {
		s += " " + e.Code
	}
	return s
}

// CheckError is a failed Check: the step that failed and why.
type CheckError struct {
	Stage string // "list", "write", "read" or "delete"
	Err   error
	// Wrote, on a "list" failure: the listing was denied, and the write test that followed it
	// worked (the test object was written and read back). The key can upload but not list.
	Wrote bool
	// DeleteErr, with Wrote: deleting the test object failed too (nil: it was deleted). The step
	// reported stays "list".
	DeleteErr error
}

func (e *CheckError) Error() string {
	if e.Err == nil {
		return "s3 check: " + e.Stage
	}
	return "s3 check: " + e.Stage + ": " + e.Err.Error()
}
func (e *CheckError) Unwrap() error { return e.Err }

// Target names a bucket for Explain's sentences.
type Target struct {
	Bucket   string
	Region   string
	Endpoint string
	Insecure bool // the block's insecure setting: requests go over plain HTTP
}

// Target is the bucket this client talks to.
func (c *Client) Target() Target {
	return Target{Bucket: c.cfg.Bucket, Region: c.cfg.Region, Endpoint: c.cfg.Endpoint, Insecure: c.cfg.Insecure}
}

// checkKeySuffix is the object Check writes, reads and deletes, below the prefix. No layout of this
// project reads it: the log archive's keys are under <prefix>v1/, the Mooring-state backups under
// <prefix>mooring-state/, and an app backup is <prefix><id>.mbk.
const checkKeySuffix = "mooring-check/write-test"

func checkKey(prefix string) string { return prefix + checkKeySuffix }

// errNotS3 is a 200 answer that is not a ListObjectsV2 listing (a web server, a proxy's page).
var errNotS3 = errors.New("the response is not an S3 listing")

// maxCheckBody bounds what Check reads of its one-key listing.
const maxCheckBody = 64 << 10

// Check proves the bucket can be used under prefix: one list request (max-keys=1) and, when write
// is set, a zero-byte object written, read back and deleted again under prefix. nil: usable.
// Otherwise a *CheckError naming the failed step.
//
// The steps run in order: "list" (needs only permission to list, and tells a missing bucket, a
// wrong region and a bad key apart), then "write" (PUT of <prefix>mooring-check/write-test, always
// that key), then "read" (GET of that object), then "delete" of it. A failed write stops the
// check, and so does a failed list, with one exception: after a denied list (Denied) the write
// test still runs when write is set, because a key may be allowed to upload without being allowed
// to list. The step reported is then "list" with Wrote set when the object was written and read
// back (DeleteErr then says whether its delete failed), "read" when it was written and the read
// failed, and plain "list" when the write failed too (a missing bucket answers 403 at many providers). A failed read does not stop the check:
// the delete is still sent, so the test object is not left behind, and "read" is the step
// reported whatever the delete did. A "delete" failure (refused or transient) means the test
// object is still in the bucket; the next Check overwrites it. prefix is used as given (no "/" is
// added).
//
// Each request is made once and ctx alone bounds the time, with one exception: a read that finds
// no test object (ErrNotFound) is made a second time after checkReadRetryDelay, for a store that
// does not show an object right after its write. A write that fails after the provider stored the
// object (a timeout) leaves it there.
//
// On a bucket with versioning or object lock, every Check with write set leaves one zero-byte
// noncurrent version of the test object and one delete marker: the delete hides the object, it
// does not remove the version.
func (c *Client) Check(ctx context.Context, prefix string, write bool) error {
	listErr := c.checkList(ctx, prefix)
	if listErr != nil && !(write && Denied(listErr)) {
		return &CheckError{Stage: "list", Err: listErr}
	}
	if !write {
		return nil
	}
	key := checkKey(prefix)
	if err := c.Put(ctx, key, http.NoBody, 0, ""); err != nil {
		if listErr != nil {
			return &CheckError{Stage: "list", Err: listErr}
		}
		return &CheckError{Stage: "write", Err: err}
	}
	readErr := c.checkRead(ctx, key)
	// Intentional: deleted even when the read failed — the object was written, and a key that
	// can't read can usually still delete.
	deleteErr := c.Delete(ctx, key)
	if readErr != nil {
		return &CheckError{Stage: "read", Err: readErr}
	}
	if listErr != nil {
		return &CheckError{Stage: "list", Err: listErr, Wrote: true, DeleteErr: deleteErr}
	}
	if deleteErr != nil {
		return &CheckError{Stage: "delete", Err: deleteErr}
	}
	return nil
}

// Denied reports whether err is the provider denying a request without a better reason: an *Error
// with status 403 and the code AccessDenied or no code. A 403 with another code (an unknown access
// key, a wrong signature, a skewed clock) is not one.
func Denied(err error) bool {
	var e *Error
	if !errors.As(err, &e) || e == nil {
		return false
	}
	return e.Status == http.StatusForbidden && (e.Code == "" || e.Code == "AccessDenied")
}

// checkReadRetryDelay is how long Check waits before its second read of a test object that was not
// there at the first.
const checkReadRetryDelay = time.Second

// checkReadRetryWait is checkReadRetryDelay (shortened in tests).
var checkReadRetryWait = checkReadRetryDelay

// checkRead gets the test object. What it holds is not looked at.
// Intentional: one retry, and only for "not there": a store that is not read-after-write
// consistent answers the first read of a new object with a 404. Every other answer is final.
func (c *Client) checkRead(ctx context.Context, key string) error {
	err := c.checkReadOnce(ctx, key)
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	t := time.NewTimer(checkReadRetryWait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return err
	case <-t.C:
	}
	return c.checkReadOnce(ctx, key)
}

func (c *Client) checkReadOnce(ctx context.Context, key string) error {
	body, _, err := c.Get(ctx, key)
	if err != nil {
		return err
	}
	drainClose(body)
	return nil
}

// checkList asks for one key under prefix and requires a listing back.
func (c *Client) checkList(ctx context.Context, prefix string) error {
	resp, err := c.listRequest(ctx, prefix, "", 1)
	if err != nil {
		return err
	}
	defer drainClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return c.responseError("list", resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCheckBody))
	if err != nil {
		return &opError{op: "list", err: err}
	}
	// Intentional: a 200 alone proves nothing — a web server or a captive portal on a mistyped
	// endpoint answers 200 too. Only a document whose root is ListBucketResult counts.
	d := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := d.Token()
		if err != nil {
			return notS3("list")
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local != "ListBucketResult" {
				return notS3("list")
			}
			return nil
		}
	}
}

// notS3 wraps errNotS3 for op. The body is never quoted: it can hold anything.
func notS3(op string) error { return &opError{op: op, err: errNotS3} }

// opError is "s3: <op>: <err>" without any text from the provider.
type opError struct {
	op  string
	err error
}

func (e *opError) Error() string { return "s3: " + e.op + ": " + e.err.Error() }
func (e *opError) Unwrap() error { return e.err }

// maxErrorBody bounds how much of a refused request's body is read (S3 errors are small XML).
const maxErrorBody = 4 << 10

// responseError builds the *Error for a non-success response. The endpoint is hostile input: of
// the body only <Code>, <Region> and <BucketRegion> are read, each kept only when it has exactly
// the shape of a code or a region, and nothing else of the response reaches the error.
func (c *Client) responseError(op string, resp *http.Response) *Error {
	e, _ := c.refusal(op, resp)
	return e
}

// tlsPortRefusals are the fixed lines a TLS port answers a plain-HTTP request with, on a 400: Go's
// net/http (MinIO and most single-binary stores), nginx and Apache.
var tlsPortRefusals = [][]byte{
	[]byte("Client sent an HTTP request to an HTTPS server"),
	[]byte("The plain HTTP request was sent to HTTPS port"),
	[]byte("speaking plain HTTP to an SSL-enabled server port"),
}

// refusal is responseError, and whether the response says the object does not exist: a 404 with no
// body or only white space for one, or a 404 whose body is one whole S3 error document with the
// code NoSuchKey.
// Intentional: strict. A 404 with any other body (a proxy's or CDN's error page, a document cut
// short or malformed, another code) says nothing about the object, and reading it as "missing"
// would let the log archive write over a seal it could not look at. Such a 404 that still
// mentions NoSuchKey gets an empty Code, so nothing downstream reads it as a missing object.
func (c *Client) refusal(op string, resp *http.Response) (e *Error, noObject bool) {
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	doc := parseErrorBody(bytes.NewReader(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))))
	code, region, bucketRegion := doc.code, doc.region, doc.bucketRegion
	e = &Error{Op: op, Status: resp.StatusCode}
	// Intentional: a value of the right shape can still be a credential the endpoint echoes (it
	// is sent the access key id and the signature with every request), so those are dropped too.
	hide := []string{c.cfg.SecretAccessKey, c.cfg.AccessKeyID}
	if resp.Request != nil {
		if _, sig, ok := strings.Cut(resp.Request.Header.Get("Authorization"), "Signature="); ok {
			hide = append(hide, sig)
		}
	}
	if code = strings.TrimSpace(code); validCode(code) && !echoes(code, hide) {
		e.Code = code
	}
	// The header first: it is the bucket's own region on a redirect; <Region> is the region the
	// provider expected in the signature.
	for _, r := range []string{resp.Header.Get("x-amz-bucket-region"), region, bucketRegion} {
		if r = strings.TrimSpace(r); validRegion(r) && !echoes(r, hide) {
			e.Region = r
			break
		}
	}
	if e.Status == http.StatusBadRequest && e.Code == "" {
		for _, line := range tlsPortRefusals {
			if bytes.Contains(body, line) {
				e.tlsPort = true
				break
			}
		}
	}
	if e.Status == http.StatusNotFound {
		switch {
		case readErr == nil && len(bytes.TrimSpace(body)) == 0:
			noObject = true
		case readErr == nil && doc.whole && e.Code == "NoSuchKey":
			noObject = true
		case e.Code == "NoSuchKey":
			e.Code = ""
		}
	}
	return e, noObject
}

// errorDoc is what parseErrorBody read of an S3 error document.
type errorDoc struct {
	code, region, bucketRegion string
	// whole: the body is one complete, well-formed document whose root element is <Error>, with
	// nothing but white space around it.
	whole bool
}

// parseErrorBody reads the first <Code>, <Region> and <BucketRegion> directly under the root of an
// S3 error document. It returns what it had read when the document ends or stops making sense, so
// a body cut at the read limit still gives the fields before the cut (and is not whole).
func parseErrorBody(r io.Reader) (doc errorDoc) {
	d := xml.NewDecoder(r)
	// Intentional: bytes pass through whatever encoding the document declares; only ASCII is kept.
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var (
		depth  int
		roots  int
		stray  bool // text outside the root, a second root, or a root that is not <Error>
		field  *string
		closed = map[*string]bool{}
	)
	for {
		tok, err := d.Token()
		if err != nil {
			// A field still open was cut short: it is not a whole value.
			if field != nil {
				*field = ""
			}
			// Token returns io.EOF only when every element was closed.
			doc.whole = err == io.EOF && roots == 1 && !stray
			return doc
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				roots++
				if t.Name.Local != "Error" {
					stray = true
				}
			}
			if field != nil {
				// Markup inside the field: not a plain value.
				*field = ""
				closed[field] = true
				field = nil
			}
			if depth == 2 {
				switch t.Name.Local {
				case "Code":
					field = &doc.code
				case "Region":
					field = &doc.region
				case "BucketRegion":
					field = &doc.bucketRegion
				}
				if closed[field] { // only the first of each counts
					field = nil
				}
			}
		case xml.EndElement:
			depth--
			if field != nil {
				closed[field] = true
				field = nil
			}
		case xml.CharData:
			if field != nil {
				*field += string(t)
			} else if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				stray = true
			}
		}
	}
}

// validCode reports whether s has the shape of an S3 error code: 1 to 64 ASCII letters and digits
// (NoSuchBucket, XAmzContentSHA256Mismatch, InvalidAccessKeyId; no S3 code has anything else).
func validCode(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// validRegion reports whether s has the shape of a region name: 1 to 32 of a-z, 0-9 and "-".
func validRegion(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// echoes reports whether v gives away one of secrets: v holds a whole one (of 4 characters or
// more), or v is 8 or more characters taken from one.
func echoes(v string, secrets []string) bool {
	for _, s := range secrets {
		if len(s) >= 4 && strings.Contains(v, s) {
			return true
		}
		if len(v) >= 8 && strings.Contains(s, v) {
			return true
		}
	}
	return false
}
