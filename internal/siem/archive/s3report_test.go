package archive

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/s3"
	"github.com/daboss2003/mooring/internal/siem"
)

// Stand-ins for what a provider's error response and a request carry: none of them may reach an
// alert, the dashboard status or the archive's own event.
const (
	bodyMarker = "PROVIDER-BODY-MARKER"
	credMarker = "CREDENTIAL-MARKER"
)

const explained = "The bucket does not exist. Create it."

// resultRec records Options.Result calls.
type resultRec struct {
	mu  sync.Mutex
	got []error
}

func (r *resultRec) fn(err error) { r.mu.Lock(); r.got = append(r.got, err); r.mu.Unlock() }
func (r *resultRec) all() []error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]error(nil), r.got...)
}

func fixedExplain(asked *[]error) func(error) string {
	return func(err error) string {
		*asked = append(*asked, err)
		return explained
	}
}

// A missing bucket shows at the first request of a segment, the look for an existing seal. It is a
// failing upload: nothing is uploaded, the segment is not recorded, and the operator reads the
// explained sentence.
func TestMissingBucketAtTheSealLookupIsAFailingUpload(t *testing.T) {
	r := newRig(t, 6)
	var asked []error
	res := &resultRec{}
	r.a.opt.Explain, r.a.opt.Result = fixedExplain(&asked), res.fn
	refused := &s3.Error{Op: "get", Status: 404, Code: "NoSuchBucket"}
	r.up.getErr = refused
	r.step()

	if len(r.up.puts) != 0 {
		t.Fatalf("uploaded %v to a bucket that isn't there", r.up.puts)
	}
	if _, done := r.st.archived(r.st.segs[0].Name); done {
		t.Fatal("the segment was recorded as archived")
	}
	if got := r.a.Err(); got != explained {
		t.Errorf("Err() = %q, want the explained sentence", got)
	}
	if len(asked) != 1 || asked[0] != error(refused) {
		t.Errorf("explained %v, want the request's own error", asked)
	}
	if got := res.all(); len(got) != 1 || got[0] != error(refused) {
		t.Errorf("reported %v, want the request's error", got)
	}
	if calls := r.alerts.all(); len(calls) != 0 {
		t.Fatalf("alerts = %+v, want none: a failed S3 request is the bucket's alert, not the archiver's", calls)
	}
	want := "security-log archive: 6 sealed segment(s) not uploaded; uploads failing since " + r.clk.Now().UTC().Format(time.RFC3339) + ": " + explained
	var msgs []string
	for _, ev := range r.st.events {
		if ev.Kind == siem.KindArchiveFailed {
			msgs = append(msgs, ev.Msg)
		}
	}
	if len(msgs) != 1 || msgs[0] != want {
		t.Errorf("archive events = %q, want one: %q", msgs, want)
	}
}

// The provider's text reaches the log only: not the alert, the status or the archive's own event,
// with an Explain or without one.
func TestRefusedUploadNeverShowsTheRawError(t *testing.T) {
	raw := errors.New("s3: put: status 403: <Error><Code>AccessDenied</Code><Message>" + bodyMarker +
		"</Message><AWSAccessKeyId>" + credMarker + "</AWSAccessKeyId></Error>")
	for _, withExplain := range []bool{true, false} {
		r := newRig(t, 6)
		var asked []error
		r.a.opt.Explain = nil
		if withExplain {
			r.a.opt.Explain = fixedExplain(&asked)
		}
		r.up.putErr = func(string) error { return raw }
		r.step()

		if calls := r.alerts.all(); len(calls) != 0 {
			t.Fatalf("explain=%v: alerts = %+v, want none for a failed S3 request", withExplain, calls)
		}
		shown := []string{r.a.Err()}
		for _, ev := range r.st.events {
			if ev.Kind == siem.KindArchiveFailed {
				shown = append(shown, ev.Msg)
				for _, v := range ev.F {
					if s, ok := v.(string); ok {
						shown = append(shown, s)
					}
				}
			}
		}
		if len(shown) < 3 {
			t.Fatalf("explain=%v: no archive event recorded: %v", withExplain, shown)
		}
		for _, text := range shown {
			for _, m := range []string{bodyMarker, credMarker, "<Error>", "<Message>"} {
				if strings.Contains(text, m) {
					t.Errorf("explain=%v: %q reached the operator: %q", withExplain, m, text)
				}
			}
		}
		if r.a.Err() == "" {
			t.Errorf("explain=%v: no status text for a failing upload", withExplain)
		}
		if withExplain && !strings.HasSuffix(shown[1], ": "+explained) {
			t.Errorf("event = %q, want it to end with the explained sentence", shown[1])
		}
		// The technical error is kept in the log.
		if !strings.Contains(r.logs.String(), bodyMarker) {
			t.Errorf("explain=%v: the log lost the technical error:\n%s", withExplain, r.logs.String())
		}
	}
}

// An error of this host (the store, a segment file) is not an S3 failure: it keeps its own words
// and nothing is reported about the bucket.
func TestLocalFailureIsNotExplainedAsS3(t *testing.T) {
	r := newRig(t, 1)
	var asked []error
	res := &resultRec{}
	r.a.opt.Explain, r.a.opt.Result = fixedExplain(&asked), res.fn
	r.st.listErr = errors.New("database is locked")
	r.step()
	if len(asked) != 0 || len(res.all()) != 0 || !strings.Contains(r.a.Err(), "database is locked") {
		t.Errorf("asked=%v reported=%v err=%q", asked, res.all(), r.a.Err())
	}
	r.st.listErr = nil
	r.st.markErr = errors.New("disk full")
	r.clk.add(time.Hour)
	r.step()
	if len(asked) != 0 || !strings.Contains(r.a.Err(), "disk full") {
		t.Errorf("a store error was explained as S3: asked=%v err=%q", asked, r.a.Err())
	}
	for _, e := range res.all() {
		if e != nil {
			t.Errorf("a store error was reported as an S3 failure: %v", e)
		}
	}
}

// Every uploaded segment is reported as a working upload.
func TestUploadedSegmentIsReported(t *testing.T) {
	r := newRig(t, 2)
	res := &resultRec{}
	r.a.opt.Result = res.fn
	r.step()
	got := res.all()
	if len(got) != 2 || got[0] != nil || got[1] != nil {
		t.Errorf("reported %v, want two working uploads", got)
	}
}

// Against a real *s3.Client: a 404 for the seal lookup that is not S3's "no such key" (a proxy's
// or CDN's error page) is not "no seal yet". Nothing is written; the same bucket answering
// NoSuchKey gets the upload.
func TestSealLookup404ThatIsNotS3BlocksTheUpload(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		uploads    bool
	}{
		{"a proxy's error page", "<html><head><title>404 Not Found</title></head><body>Not Found</body></html>", false},
		{"plain text", "404 page not found\n", false},
		{"an S3 error cut short", "<Error><Code>NoSuchKey</Code><Key>", false},
		{"NoSuchKey", "<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>", true},
		{"no body", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var puts int
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				_, _ = io.Copy(io.Discard, req.Body)
				switch req.Method {
				case http.MethodGet:
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, tc.body)
				case http.MethodPut:
					mu.Lock()
					puts++
					mu.Unlock()
				}
			}))
			defer ts.Close()
			client, err := s3.New(s3.Config{Endpoint: strings.TrimPrefix(ts.URL, "http://"), Region: "us-east-1", Bucket: "logs",
				AccessKeyID: "AKID" + "EXAMPLE", SecretAccessKey: "not-a-" + "real-secret", UsePathStyle: true, Insecure: true}, ts.Client())
			if err != nil {
				t.Fatal(err)
			}
			r := newRig(t, 1)
			r.a.opt.Up = client
			r.a.opt.Explain = func(err error) string { s, _ := s3.Explain(err, client.Target()); return s }
			r.step()
			_, archived := r.st.archived(r.st.segs[0].Name)
			mu.Lock()
			defer mu.Unlock()
			if tc.uploads {
				if !archived || puts != 2 || r.a.Err() != "" {
					t.Fatalf("archived=%v puts=%d err=%q; want the segment and its seal uploaded", archived, puts, r.a.Err())
				}
				return
			}
			if archived || puts != 0 {
				t.Fatalf("archived=%v puts=%d: wrote to a bucket whose seal lookup was not answered by S3", archived, puts)
			}
			if want := client.Target().Endpoint + " didn't answer like an S3 service"; r.a.Err() != want {
				t.Errorf("status = %q, want %q", r.a.Err(), want)
			}
		})
	}
}
