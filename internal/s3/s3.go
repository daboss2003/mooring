// Package s3 is a MINIMAL, standard-library-only S3 client for pushing encrypted
// backup blobs to S3-compatible object storage (AWS S3, MinIO, Cloudflare R2,
// Backblaze B2). It exists so Mooring can offer off-box backups WITHOUT pulling the
// AWS SDK — or any third-party module — into a security-first project's dependency
// set. Everything here is net/http + crypto/{hmac,sha256} + encoding/{hex,xml}.
//
// Security posture:
//   - Request signing is AWS Signature Version 4, hand-implemented in sign.go and
//     pinned by a known-answer test against the AWS-documented example vectors, so a
//     signing regression fails the build rather than silently corrupting auth.
//   - Uploads use x-amz-content-sha256: UNSIGNED-PAYLOAD, which is valid over TLS and
//     lets Put STREAM the body — the backup is never hashed or buffered in RAM. Upload is a
//     SINGLE PUT (no multipart yet), so Put refuses an object over 5 GiB (ErrTooLarge) before
//     sending anything.
//   - The secret key and the Authorization header are never logged (this package logs
//     nothing at all) and never appear in returned errors.
//   - A refused request is an *Error: the status, plus the provider's error code and bucket
//     region when they have exactly the expected shape. No other text from the endpoint (the
//     response body, a request id) reaches an error.
//   - HTTPS by default; plain http is opt-in (Config.Insecure) for MinIO on a trusted
//     private network.
package s3

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrNotFound is matched (errors.Is) by the error Get returns for a missing object: a 404 that
// says NoSuchKey in a whole S3 error document, or a 404 with no body at all. A missing bucket is
// not a missing object (an *Error, 404 NoSuchBucket), and neither is any other 404.
var ErrNotFound = errors.New("s3: object not found")

// ErrTooLarge is matched (errors.Is) by the error Put returns for an object over the 5 GiB one
// upload can hold. Nothing was sent: it says nothing about the bucket.
var ErrTooLarge = errors.New("s3: object is over the 5 GiB single-upload limit")

// Config describes the target bucket and credentials. UsePathStyle defaults the
// caller toward path-style URLs (https://endpoint/bucket/key), which every
// S3-compatible server understands; virtual-host style is secondary.
type Config struct {
	Endpoint        string // host[:port], e.g. "s3.us-east-1.amazonaws.com" or "minio.example.com:9000"
	Region          string // e.g. "us-east-1"
	Bucket          string
	AccessKeyID     string
	SecretAccessKey string
	UsePathStyle    bool // true (recommended) for MinIO/most S3-compatible; virtual-host when false
	Insecure        bool // allow http:// (MinIO on a private network); default false = https
}

// Object is one listed object.
type Object struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// Client is a signing S3 client bound to one bucket. Safe for concurrent use (it
// holds only immutable config plus an *http.Client).
type Client struct {
	cfg Config
	hc  *http.Client
}

// New validates cfg and returns a Client. A nil hc gets a sane default transport with
// per-phase timeouts (dial/TLS/response-header) but NO whole-request Timeout: a
// multi-GB upload legitimately streams for many minutes, so request cancellation is
// left to the caller's context instead of a blunt deadline that would abort big Puts.
//
// The default client does not follow redirects: S3 answers 301/307 for a bucket in another region,
// and that answer reaches the caller as an *Error carrying the region. (Following could not work
// anyway: the signature covers the host.) A caller's own hc keeps its own redirect policy.
func New(cfg Config, hc *http.Client) (*Client, error) {
	// Tolerate an endpoint pasted with a scheme or trailing slash.
	cfg.Endpoint = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(cfg.Endpoint, "https://"), "http://"), "/")

	switch {
	case cfg.Endpoint == "":
		return nil, errors.New("s3: endpoint required")
	case cfg.Region == "":
		return nil, errors.New("s3: region required")
	case cfg.Bucket == "":
		return nil, errors.New("s3: bucket required")
	case cfg.AccessKeyID == "" || cfg.SecretAccessKey == "":
		return nil, errors.New("s3: access key and secret key required")
	case strings.ContainsAny(cfg.Endpoint, "@/?#\\ \t\r\n"):
		// Credentials or a path in the endpoint would end up in the request URL, and so in errors.
		return nil, errors.New("s3: endpoint must be host[:port] (no credentials, path or query)")
	}

	if hc == nil {
		hc = &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   15 * time.Second,
				ResponseHeaderTimeout: 5 * time.Minute,
				ExpectContinueTimeout: 5 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				MaxIdleConns:          32,
			},
			// No Timeout: uploads stream; the ctx passed to each call cancels them.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Client{cfg: cfg, hc: hc}, nil
}

// singlePutMax is AWS S3's single-PUT object-size ceiling (5 GiB). Larger objects require
// multipart upload, which this client does not implement yet.
const singlePutMax = 5 << 30

// Put uploads exactly size bytes read from r to key. The body is streamed (never fully
// buffered) using UNSIGNED-PAYLOAD signing. contentType may be "". An object over 5 GiB is
// refused before any request with an error matching ErrTooLarge (single PUT only; no multipart
// yet).
func (c *Client) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	if key == "" {
		return errors.New("s3: put: empty key")
	}
	if size < 0 {
		return errors.New("s3: put: negative size")
	}
	// A single PUT is capped at 5 GiB on AWS S3 (S3-compatible stores vary). This client does a
	// single PUT (no multipart yet), so fail early with a clear message rather than a raw 400
	// EntityTooLarge from the server after streaming the whole body.
	if size > singlePutMax {
		return fmt.Errorf("s3: put: %d bytes, over the %d-byte single-PUT limit (multipart upload is not yet implemented): %w", size, int64(singlePutMax), ErrTooLarge)
	}
	u := c.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), r)
	if err != nil {
		return fmt.Errorf("s3: put: %w", err)
	}
	req.URL = u // preserve our exact RawPath encoding (don't trust a re-parse round-trip)
	req.ContentLength = size
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	c.sign(req, unsignedPayload)

	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("s3: put %q: %w", key, err)
	}
	defer drainClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return c.responseError("put", resp)
	}
	return nil
}

// Get streams the object at key. The caller must close the body and must bound how much it reads
// (io.LimitReader): size is the server's Content-Length (-1 when it sent none) and is not checked
// here. The body is returned exactly as stored (no transparent decompression). A missing object
// returns an error matching ErrNotFound: a 404 whose body is a whole S3 error document with the
// code NoSuchKey, or a 404 with no body (providers that send none). Any other 404 is an *Error
// like every other refused request: NoSuchBucket, another code, and a body that is not an S3
// error (a proxy's or CDN's page, a cut or malformed document), which gets an empty Code.
func (c *Client) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if key == "" {
		return nil, 0, errors.New("s3: get: empty key")
	}
	u := c.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, fmt.Errorf("s3: get: %w", err)
	}
	req.URL = u
	c.sign(req, unsignedPayload)
	// Intentional: set after signing so it stays unsigned (proxies may rewrite it). An explicit
	// value also stops net/http from asking for gzip and inflating the body behind our back.
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("s3: get %q: %w", key, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Body, resp.ContentLength, nil
	default:
		defer drainClose(resp.Body)
		e, noObject := c.refusal("get", resp)
		if noObject {
			return nil, 0, fmt.Errorf("s3: get %q: %w", key, ErrNotFound)
		}
		return nil, 0, e
	}
}

// Delete removes key. It is idempotent: a 404 that says the object is already gone (the rule Get
// uses for ErrNotFound: NoSuchKey, or no body) is not an error. Any other 404 is an *Error.
func (c *Client) Delete(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("s3: delete: empty key")
	}
	u := c.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), nil)
	if err != nil {
		return fmt.Errorf("s3: delete: %w", err)
	}
	req.URL = u
	c.sign(req, unsignedPayload)

	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("s3: delete %q: %w", key, err)
	}
	defer drainClose(resp.Body)
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	default:
		e, noObject := c.refusal("delete", resp)
		if noObject {
			return nil
		}
		return e
	}
}

// maxListPage bounds a single ListObjectsV2 XML response so a hostile/broken endpoint
// can't OOM the box. A full 1000-key page is well under this.
const maxListPage = 16 << 20

// maxListPages and maxListObjects bound one List call, so an endpoint that keeps answering
// "truncated" can't make it loop or grow forever. Vars so a test can lower them.
var (
	maxListPages   = 4096
	maxListObjects = 1 << 19
)

// List returns every object under prefix, following ListObjectsV2 continuation tokens
// across as many pages as needed (at most maxListPages pages and maxListObjects objects; past
// either, or on a repeated continuation token, it fails). prefix "" lists the whole bucket.
func (c *Client) List(ctx context.Context, prefix string) ([]Object, error) {
	var out []Object
	token := ""
	for page := 0; ; page++ {
		if page >= maxListPages {
			return nil, fmt.Errorf("s3: list %q: more than %d pages", prefix, maxListPages)
		}
		resp, err := c.listRequest(ctx, prefix, token, 0)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			e := c.responseError("list", resp)
			drainClose(resp.Body)
			return nil, e
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxListPage))
		drainClose(resp.Body)
		if rerr != nil {
			return nil, fmt.Errorf("s3: list %q: read body: %w", prefix, rerr)
		}

		var lr listBucketResult
		if err := xml.Unmarshal(body, &lr); err != nil {
			// Intentional: the parser's message is left out — it quotes element names from the
			// body, which a hostile endpoint chooses.
			return nil, notS3("list")
		}
		if len(out)+len(lr.Contents) > maxListObjects {
			return nil, fmt.Errorf("s3: list %q: more than %d objects", prefix, maxListObjects)
		}
		for _, o := range lr.Contents {
			out = append(out, Object{Key: o.Key, Size: o.Size, LastModified: o.LastModified})
		}
		if lr.IsTruncated && lr.NextContinuationToken != "" {
			if lr.NextContinuationToken == token {
				return nil, fmt.Errorf("s3: list %q: the server repeated its continuation token", prefix)
			}
			token = lr.NextContinuationToken
			continue
		}
		return out, nil
	}
}

// listRequest sends one signed ListObjectsV2 request: prefix and token when set, max-keys when
// maxKeys > 0. The caller closes the body.
func (c *Client) listRequest(ctx context.Context, prefix, token string, maxKeys int) (*http.Response, error) {
	params := [][2]string{{"list-type", "2"}}
	if maxKeys > 0 {
		params = append(params, [2]string{"max-keys", strconv.Itoa(maxKeys)})
	}
	if prefix != "" {
		params = append(params, [2]string{"prefix", prefix})
	}
	if token != "" {
		params = append(params, [2]string{"continuation-token", token})
	}
	u := c.bucketURL()
	u.RawQuery = canonicalQuery(params) // the signed query == the wire query

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("s3: list: %w", err)
	}
	req.URL = u
	c.sign(req, unsignedPayload)

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3: list %q: %w", prefix, err)
	}
	return resp, nil
}

// listBucketResult maps the ListObjectsV2 XML response. encoding/xml matches by local
// element name, so the S3 namespace on <ListBucketResult> is ignored.
type listBucketResult struct {
	XMLName               xml.Name `xml:"ListBucketResult"`
	IsTruncated           bool     `xml:"IsTruncated"`
	NextContinuationToken string   `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string    `xml:"Key"`
		Size         int64     `xml:"Size"`
		LastModified time.Time `xml:"LastModified"` // S3 emits RFC3339, which xml parses natively
	} `xml:"Contents"`
}

// sign stamps x-amz-date + x-amz-content-sha256, computes the SigV4 signature over the
// request, and sets the Authorization header. time.Now().UTC() is the correct clock
// source here: this is a live network client, and SigV4 requires the real wall-clock
// request time (skew beyond ~15m is rejected by S3).
func (c *Client) sign(req *http.Request, payloadHash string) {
	res := computeSigV4(
		req.Method,
		req.URL.EscapedPath(), // our RawPath: AWS-encoded, "/" separators kept
		req.URL.RawQuery,      // already canonical (built by canonicalQuery) or ""
		req.Header,
		req.URL.Host,
		payloadHash,
		c.cfg.AccessKeyID, c.cfg.SecretAccessKey, c.cfg.Region, serviceName,
		time.Now().UTC(),
	)
	auth := algorithm +
		" Credential=" + c.cfg.AccessKeyID + "/" + res.credentialScope +
		", SignedHeaders=" + res.signedHeaders +
		", Signature=" + res.signature
	req.Header.Set("Authorization", auth)
}

// objectURL builds the request URL for an object key. Path-style yields
// scheme://endpoint/bucket/key; virtual-host yields scheme://bucket.endpoint/key. The
// path is AWS-encoded into RawPath (keeping "/" separators) so the wire path is
// byte-identical to what we sign — Go's default path escaper would encode differently.
func (c *Client) objectURL(key string) *url.URL {
	var rawPath string
	if c.cfg.UsePathStyle {
		rawPath = "/" + c.cfg.Bucket + "/" + key
	} else {
		rawPath = "/" + key
	}
	return &url.URL{
		Scheme:  c.scheme(),
		Host:    c.host(),
		Path:    rawPath,
		RawPath: uriEncode(rawPath, false),
	}
}

// bucketURL builds the bucket-level URL used by List (path-style: /bucket; virtual-host: /).
func (c *Client) bucketURL() *url.URL {
	rawPath := "/"
	if c.cfg.UsePathStyle {
		rawPath = "/" + c.cfg.Bucket
	}
	return &url.URL{
		Scheme:  c.scheme(),
		Host:    c.host(),
		Path:    rawPath,
		RawPath: uriEncode(rawPath, false),
	}
}

func (c *Client) scheme() string {
	if c.cfg.Insecure {
		return "http"
	}
	return "https"
}

// host is the Host header / URL host we sign and send. Virtual-host style prepends the
// bucket label.
func (c *Client) host() string {
	if c.cfg.UsePathStyle {
		return c.cfg.Endpoint
	}
	return c.cfg.Bucket + "." + c.cfg.Endpoint
}

// drainClose drains a bounded amount of the body then closes it, so the underlying
// connection can be reused (keep-alive) instead of being torn down.
func drainClose(rc io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(rc, 64<<10))
	_ = rc.Close()
}
