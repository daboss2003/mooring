package s3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// Explain turns an error of this package (or a transport error from one of its requests) into one
// plain sentence for an operator and a hint saying what to do. Neither holds a credential, a
// signed header, a response body, a request id or an object key. A nil err gives two empty strings.
//
// The sentence is built from t (the operator's own settings), the HTTP status, and the provider's
// code and region when they have the validated shape; an error's own text is never copied. For a
// *CheckError the failed step decides what a refusal means: a 403 at "write" is a key that reads
// but can't write, at "read" a key that writes but can't read, at "delete" a key that can't
// delete, and at "list" with Wrote set a key that writes but can't list. t.Insecure decides whether an answer can be a plain-HTTP / HTTPS mismatch. Both start in
// lower case and have no final full stop, so a caller can put them into its own line.
func Explain(err error, t Target) (sentence, hint string) {
	if err == nil {
		return "", ""
	}
	if errors.Is(err, ErrTooLarge) {
		return "the backup is larger than 5 GiB, the most one S3 upload can hold",
			"keep less data in the volume, or split it across volumes; the copy on this server is kept"
	}
	n := newNames(t)
	stage := ""
	var ce *CheckError
	if errors.As(err, &ce) && ce != nil {
		stage = ce.Stage
		if stage == "list" && ce.Wrote {
			stage = stageListWrote
		}
	}
	var e *Error
	if errors.As(err, &e) && e != nil {
		return explainRefusal(e, stage, n)
	}
	if stage == "read" && errors.Is(err, ErrNotFound) {
		return "the test object written to " + n.bucket + " can't be read back",
			"check that the key can read (s3:GetObject) under the configured prefix"
	}
	return explainTransport(err, n)
}

// stageListWrote is the "list" step of a check whose write test worked (CheckError.Wrote).
const stageListWrote = "list, writes work"

// names holds a Target's fields as Explain shows them.
type names struct {
	bucket   string // "bucket X", or "the bucket"
	region   string // "" when unset
	endpoint string // the endpoint, or "the storage endpoint"
	insecure bool   // requests go over plain HTTP
}

func newNames(t Target) names {
	n := names{bucket: "the bucket", region: display(t.Region), endpoint: "the storage endpoint", insecure: t.Insecure}
	if b := display(t.Bucket); b != "" {
		n.bucket = "bucket " + b
	}
	if e := display(t.Endpoint); e != "" {
		n.endpoint = e
	}
	return n
}

// display makes a configured name safe to show: at most 128 bytes, anything that is not a visible
// ASCII character replaced by "?". Real bucket, region and endpoint names are unchanged by it.
func display(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	b := []byte(s)
	for i, c := range b {
		if c <= 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

// explainRefusal is Explain for an answer of the provider. stage is the Check step, "" outside one.
func explainRefusal(e *Error, stage string, n names) (string, string) {
	code := e.Code
	if !validCode(code) {
		code = ""
	}
	switch code {
	case "NoSuchBucket":
		s := n.bucket + " doesn't exist"
		if n.region != "" {
			s += " in " + n.region
		}
		return s, "create the bucket, or fix the name in config.yaml"
	case "InvalidAccessKeyId":
		return "the provider doesn't know this access_key_id", "check access_key_id and endpoint in config.yaml"
	case "SignatureDoesNotMatch":
		return "secret_access_key doesn't match the access key",
			"check secret_access_key in config.yaml; if it is right, switch path_style (true or false)"
	case "RequestTimeTooSkewed":
		return "this server's clock is off", "fix time sync on this server (NTP)"
	case "PermanentRedirect", "TemporaryRedirect", "AuthorizationHeaderMalformed", "IllegalLocationConstraintException":
		return explainRegion(e, n)
	case "SlowDown", "ServiceUnavailable", "InternalError", "RequestTimeout":
		return explainFailing()
	case "AccessDenied", "AllAccessDisabled":
		return explainDenied(stage, n)
	}
	switch {
	case e.tlsPort && n.insecure:
		return explainWantsHTTPS(n)
	case e.Status == 403 && code == "":
		return explainDenied(stage, n)
	case e.Status == 404 && code == "":
		// S3 names what is missing; a 404 that doesn't is a web server's or a proxy's.
		return explainNotS3(n)
	case e.Status == 301 || e.Status == 307 || e.Status == 308:
		return explainRegion(e, n)
	case e.Status == 429 || e.Status >= 500 && e.Status <= 599:
		return explainFailing()
	}
	s := "the storage provider answered " + strconv.Itoa(e.Status)
	if code != "" {
		s += " " + code
	}
	return s, ""
}

// explainDenied is a 403 the provider gave no better reason for.
func explainDenied(stage string, n names) (string, string) {
	switch stage {
	case "write":
		return "the key can read " + n.bucket + " but can't write to it",
			"allow the key to write (s3:PutObject) under the configured prefix"
	case "read":
		return "the key can write to " + n.bucket + " but can't read from it",
			"allow the key to read (s3:GetObject) under the configured prefix"
	case stageListWrote:
		return "the key can write to " + n.bucket + " but can't list it",
			"allow the key to list the bucket (s3:ListBucket) under the configured prefix"
	case "delete":
		return "the key can't delete in " + n.bucket + ": old copies won't be removed",
			"allow the key to delete (s3:DeleteObject) under the configured prefix"
	}
	// Intentional: always hedged — many providers answer 403, not 404, for a bucket that does not
	// exist, so a missing bucket and a refused key can't be told apart here.
	return "the access key can't use " + n.bucket + ", or the bucket doesn't exist",
		"check the key's policy and the bucket name in config.yaml"
}

// explainRegion is a request sent to the wrong region or endpoint for the bucket.
func explainRegion(e *Error, n names) (string, string) {
	r := e.Region
	if !validRegion(r) || r == n.region {
		return "the region or endpoint doesn't match " + n.bucket,
			"check region and endpoint in config.yaml against the bucket's region"
	}
	s := n.bucket + " is in region " + r
	if n.region != "" {
		s += ", but config.yaml says " + n.region
	}
	return s, "set region to " + r + " in config.yaml, and endpoint to the one for " + r
}

func explainFailing() (string, string) {
	return "the storage provider is failing or throttling requests", "usually temporary; the request is retried"
}

func explainNotS3(n names) (string, string) {
	return n.endpoint + " didn't answer like an S3 service", "check endpoint in config.yaml"
}

// explainWantsHTTPS is insecure: true against a port that speaks TLS.
func explainWantsHTTPS(n names) (string, string) {
	return n.endpoint + " expects HTTPS, but config.yaml has insecure: true",
		"remove insecure from config.yaml, or use the endpoint's plain-HTTP port"
}

// tlsAlertPrefix starts Go's text for a plain request answered with a TLS alert record (type 0x15,
// version 3.x). net/http has no error value or type for it ("malformed HTTP response" is built
// with fmt), so it is matched on the innermost error's text. The other direction needs no text:
// see speaksPlainHTTP.
const tlsAlertPrefix = `malformed HTTP response "\x15\x03`

// speaksPlainHTTP reports whether err is a TLS handshake that was answered in plain HTTP:
// net/http's own value for it (http.ErrSchemeMismatch, which http.Client puts in place of the TLS
// error), or the TLS error itself when the bytes it got in place of a record start with "HTTP/".
// Intentional: nothing else. A port that sends anything else in place of a TLS record (an SSH or
// SMTP banner) does not speak HTTP, and must not lead to the insecure setting.
func speaksPlainHTTP(err error) bool {
	if errors.Is(err, http.ErrSchemeMismatch) {
		return true
	}
	var record tls.RecordHeaderError
	return errors.As(err, &record) && string(record.RecordHeader[:]) == "HTTP/"
}

// rootText is the text of the innermost error err wraps ("" when its Error method panics, as a
// hand-built x509 error's does).
func rootText(err error) (text string) {
	defer func() {
		if recover() != nil {
			text = ""
		}
	}()
	for {
		u := errors.Unwrap(err)
		if u == nil {
			return err.Error()
		}
		err = u
	}
}

// explainTransport is Explain for an error that is not an answer of the provider. The error's
// text is not shown: it holds the request URL, and with it the object key.
func explainTransport(err error, n names) (string, string) {
	var (
		dnsErr   *net.DNSError
		opErr    *net.OpError
		netErr   net.Error
		certErr  *tls.CertificateVerificationError
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		roots    x509.SystemRootsError
		record   tls.RecordHeaderError
	)
	switch {
	case errors.Is(err, errNotS3):
		return explainNotS3(n)
	// Intentional: both only on the side of the insecure setting they can happen on — over plain
	// HTTP no TLS is spoken, and over TLS a response is never parsed before the handshake.
	case !n.insecure && speaksPlainHTTP(err):
		// Intentional: the hint leads with the HTTPS port. Someone on the path can answer a TLS
		// handshake in plain HTTP too, and that must not be what turns TLS off.
		return n.endpoint + " speaks plain HTTP, but config.yaml expects HTTPS",
			"use the endpoint's HTTPS port; for a private store on a trusted network, set insecure: true"
	case !n.insecure && errors.As(err, &record):
		// Something that is neither TLS nor HTTP answered the handshake.
		return explainNotS3(n)
	case n.insecure && strings.HasPrefix(rootText(err), tlsAlertPrefix):
		return explainWantsHTTPS(n)
	case errors.Is(err, ErrNotFound):
		return "the object isn't in " + n.bucket, ""
	case errors.As(err, &dnsErr):
		return "can't resolve " + n.endpoint, "check endpoint in config.yaml, and this server's DNS"
	case errors.As(err, &certErr), errors.As(err, &unknown), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &roots):
		return "can't verify " + n.endpoint + "'s certificate",
			"check endpoint in config.yaml; insecure: true is only for a private store on a trusted network"
	case errors.Is(err, context.Canceled):
		return "the S3 request was cancelled", ""
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return n.endpoint + " didn't answer in time",
			"check endpoint in config.yaml and the network between this server and it"
	case errors.As(err, &opErr):
		return "can't connect to " + n.endpoint,
			"check endpoint (and its port) in config.yaml, and that this server can reach it"
	}
	return "the S3 request failed", ""
}
