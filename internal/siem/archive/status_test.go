package archive

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daboss2003/mooring/internal/s3"
)

// localRec records Options.Local calls.
type localRec struct {
	mu  sync.Mutex
	got []error
}

func (l *localRec) fn(err error) { l.mu.Lock(); l.got = append(l.got, err); l.mu.Unlock() }
func (l *localRec) n() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.got)
}

// A failure on this host stops every upload just as a refused request does: the archiver says it
// is failing, with the reason, and not that a segment is waiting.
func TestLocalFailureIsFailingNotWaiting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(r *rig)
		want   string
	}{
		{"the upload can't be recorded", func(r *rig) { r.st.markErr = errors.New("disk full") }, "record the upload: disk full"},
		{"the store can't list its segments", func(r *rig) { r.st.listErr = errors.New("database is locked") }, "list unarchived segments: database is locked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, 2)
			res, loc := &resultRec{}, &localRec{}
			r.a.opt.Result, r.a.opt.Local = res.fn, loc.fn
			if reason, failing := r.a.Failing(); failing || reason != "" || r.a.Waiting() != "" {
				t.Fatalf("before any step: failing=%v %q waiting=%q", failing, reason, r.a.Waiting())
			}
			tc.break_(r)
			r.step()
			reason, failing := r.a.Failing()
			if !failing || !strings.Contains(reason, tc.want) {
				t.Errorf("Failing() = %q, %v; want failing with %q", reason, failing, tc.want)
			}
			if w := r.a.Waiting(); w != "" {
				t.Errorf("Waiting() = %q: a failure on this host is not a waiting segment", w)
			}
			if loc.n() != 1 {
				t.Errorf("Local was called %d times, want 1", loc.n())
			}
			for _, e := range res.all() {
				if e != nil {
					t.Errorf("a failure on this host was reported as an S3 failure: %v", e)
				}
			}
			// It works again: not failing, nothing waiting.
			r.st.markErr, r.st.listErr = nil, nil
			r.clk.add(time.Hour)
			r.step()
			if reason, failing := r.a.Failing(); failing || reason != "" || r.a.Waiting() != "" {
				t.Errorf("after it works: failing=%v %q waiting=%q", failing, reason, r.a.Waiting())
			}
			if loc.n() != 1 {
				t.Errorf("Local was called %d times in all, want 1", loc.n())
			}
		})
	}
}

// A failed S3 request is failing too, and is the Result hook's, not the Local hook's.
func TestS3FailureIsFailingAndNotLocal(t *testing.T) {
	r := newRig(t, 1)
	res, loc := &resultRec{}, &localRec{}
	r.a.opt.Result, r.a.opt.Local = res.fn, loc.fn
	refused := &s3.Error{Op: "get", Status: 404, Code: "NoSuchBucket"}
	r.up.getErr = refused
	r.step()
	if reason, failing := r.a.Failing(); !failing || reason != echoExplain(refused) {
		t.Errorf("Failing() = %q, %v", reason, failing)
	}
	if loc.n() != 0 || len(res.all()) != 1 {
		t.Errorf("local=%d results=%v, want the Result hook only", loc.n(), res.all())
	}
}

// A segment skipped for a taken key is waiting, and the archive is not failing: the other
// segments are uploaded. While uploads fail as well, the archive is failing and the waiting
// segment keeps its reason for when they work again.
func TestTakenKeyIsWaitingNotFailing(t *testing.T) {
	r := newRig(t, 2)
	stuck := r.st.segs[0]
	taken(r, stuck)
	r.step()
	if reason, failing := r.a.Failing(); failing {
		t.Fatalf("Failing() = %q: one taken key does not stop the uploads", reason)
	}
	w := r.a.Waiting()
	if !strings.Contains(w, "segment "+stuck.Name) || !strings.Contains(w, "already holds a different seal") {
		t.Fatalf("Waiting() = %q, want the stuck segment's reason", w)
	}
	if _, ok := r.st.archived(r.st.segs[1].Name); !ok {
		t.Fatal("the segment after the stuck one was not uploaded")
	}

	// A new segment can't be recorded: failing, for that reason, and the first still waits.
	r.st.mu.Lock()
	r.st.segs = append(r.st.segs, writeSegments(t, r.dir+"/more", t0.Add(5*time.Hour), 1)...)
	r.st.mu.Unlock()
	r.st.markErr = errors.New("disk full")
	r.clk.add(2 * time.Minute)
	r.step()
	reason, failing := r.a.Failing()
	if !failing || !strings.Contains(reason, "disk full") || strings.Contains(reason, "different seal") {
		t.Errorf("Failing() = %q, %v; want the failure on this host", reason, failing)
	}
	if !strings.Contains(r.a.Waiting(), "segment "+stuck.Name) {
		t.Errorf("Waiting() = %q: the stuck segment lost its reason", r.a.Waiting())
	}
}

// Options that can't be used: Run does nothing, so the archive is failing for that reason.
func TestUnusableOptionsAreFailing(t *testing.T) {
	a := newArchiver(Options{}, nil)
	reason, failing := a.Failing()
	if !failing || reason == "" || a.Waiting() != "" {
		t.Errorf("Failing() = %q, %v; Waiting() = %q", reason, failing, a.Waiting())
	}
}
