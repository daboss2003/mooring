package edgemetrics

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clock is a settable test clock, safe for concurrent use.
type clock struct{ ns atomic.Int64 }

func (c *clock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *clock) set(t time.Time)     { c.ns.Store(t.UnixNano()) }
func (c *clock) add(d time.Duration) { c.ns.Add(int64(d)) }

func TestHistogramBound(t *testing.T) {
	for ms := 1.0; ms < 131072; ms *= 1.0003 {
		var h Histogram
		h.Add(ms)
		got, ok := h.Quantile(0.95, math.Inf(1))
		if !ok || math.Abs(got-ms)/ms > HistMaxRelErr+1e-12 {
			t.Fatalf("%.4f ms read back as %.4f (rel %.5f)", ms, got, math.Abs(got-ms)/ms)
		}
		i := HistBucket(ms)
		if i < 1 || i >= histOverflow || ms < histLower(i) || ms >= histLower(i+1) {
			t.Fatalf("%v outside its bucket %d [%v,%v)", ms, i, histLower(i), histLower(i+1))
		}
	}
	// The estimate never reads above the slowest request counted.
	var h Histogram
	for i := 0; i < 1000; i++ {
		h.Add(10)
	}
	if got, _ := h.Quantile(0.95, 10); got != 10 {
		t.Errorf("clamped to max: %v", got)
	}
	// Below 1 ms the estimate is min(1, max).
	var u Histogram
	u.Add(0.2)
	if got, _ := u.Quantile(0.5, 0.2); got != 0.2 {
		t.Errorf("sub-ms: %v", got)
	}
	var u2 Histogram
	u2.Add(0.2)
	u2.Add(0.9)
	if got, _ := u2.Quantile(0.5, 5); got != 1 {
		t.Errorf("sub-ms under a larger max: %v, want 1", got)
	}
	// Above 131.072 s the estimate is the max.
	var o Histogram
	o.Add(500000)
	if got, _ := o.Quantile(0.5, 500000); got != 500000 {
		t.Errorf("overflow: %v", got)
	}
	for _, v := range []float64{math.Inf(1), math.MaxFloat64, 131072} {
		if b := HistBucket(v); b != histOverflow {
			t.Errorf("HistBucket(%v) = %d, want the overflow bucket %d", v, b, histOverflow)
		}
	}
	for _, v := range []float64{math.NaN(), math.Inf(-1), -5, 0, 0.999} {
		if b := HistBucket(v); b != 0 {
			t.Errorf("HistBucket(%v) = %d, want 0", v, b)
		}
	}
	var empty Histogram
	if _, ok := empty.Quantile(0.95, 10); ok {
		t.Error("an empty histogram has no quantile")
	}
	// Nearest rank: 95 fast + 5 slow puts p95 on the 95th (fast) request, p99 on a slow one.
	var r Histogram
	for i := 0; i < 95; i++ {
		r.Add(10)
	}
	for i := 0; i < 5; i++ {
		r.Add(1000)
	}
	if got, _ := r.Quantile(0.95, 1000); math.Abs(got-10)/10 > HistMaxRelErr {
		t.Errorf("p95 = %v, want ≈10", got)
	}
	if got, _ := r.Quantile(0.99, 1000); math.Abs(got-1000)/1000 > HistMaxRelErr {
		t.Errorf("p99 = %v, want ≈1000", got)
	}
}

func TestHistogramMergeSaturates(t *testing.T) {
	var a, b Histogram
	a[3] = math.MaxUint32 - 1
	b[3] = 5
	b[4] = 2
	a.Merge(&b)
	if a[3] != math.MaxUint32 || a[4] != 2 {
		t.Errorf("merge: %v %v", a[3], a[4])
	}
	a.Add(1.1) // bucket 1 … and a full bucket stays full
	a[5] = math.MaxUint32
	a.Add(histLower(5))
	if a[5] != math.MaxUint32 {
		t.Errorf("Add past the limit: %v", a[5])
	}
}

func TestHistogramMarshalRejects(t *testing.T) {
	var h Histogram
	for _, ms := range []float64{0.1, 3, 3, 40, 900, 200000} {
		h.Add(ms)
	}
	h[10] = math.MaxUint32
	b, _ := h.MarshalBinary()
	var back Histogram
	if err := back.UnmarshalBinary(b); err != nil || back != h {
		t.Fatalf("round trip: %v (%v vs %v)", err, back, h)
	}
	if e, _ := (&Histogram{}).MarshalBinary(); len(e) != 1 || e[0] != 1 {
		t.Errorf("empty histogram encodes as %v, want the version byte only", e)
	}
	for _, bad := range [][]byte{
		nil,
		{2},                                  // another version
		{1, 0, 1},                            // gap 0 (a bucket twice)
		{1, 71, 1},                           // gap past the last bucket
		{1, 1, 0},                            // zero count
		{1, 1},                               // count missing
		{1, 0x80},                            // cut varint
		{1, 1, 1, 0},                         // a gap with no count
		{1, 1, 1, 70, 1},                     // bucket 70 (past the end)
		{1, 1, 0xff, 0xff, 0xff, 0xff, 0x7f}, // count above MaxUint32
		{1, 1, 0x80},                         // cut count
		{1, 0x81, 0x00, 1},                   // a gap in more bytes than it needs
		{1, 1, 0x82, 0x80, 0x00},             // a count in more bytes than it needs
	} {
		back = h
		if err := back.UnmarshalBinary(bad); err == nil {
			t.Errorf("accepted %v", bad)
		} else if back != (Histogram{}) {
			t.Errorf("rejected %v but left counts behind", bad)
		}
	}
	// The last bucket is reachable: gap 70 from before the first.
	if err := back.UnmarshalBinary([]byte{1, 70, 1}); err != nil || back[69] != 1 {
		t.Errorf("bucket 69: %v %v", err, back[69])
	}
}

func TestHistoryDrainsClosedMinutesOnce(t *testing.T) {
	var c clock
	c.set(time.Unix(1_800_000_000-1_800_000_000%60+10, 0)) // 10 s into a minute
	h := NewHistory()
	h.now = c.now
	k := Key{App: "shop", Service: "api"}
	h.Record(k, 200, 12, false)
	h.Record(k, 404, 30, false)
	h.Record(k, 503, 5, false)
	h.Record(k, 101, 300000, true)
	if rows, _ := h.Drain(c.now().Add(40*time.Second), false); len(rows) != 0 {
		t.Fatalf("open minute drained: %+v", rows)
	}
	rows, through := h.Drain(c.now().Add(55*time.Second), false)
	if len(rows) != 1 || rows[0].Requests != 4 || rows[0].Status4xx != 1 || rows[0].Status5xx != 1 || rows[0].Hist.Total() != 3 || rows[0].MaxMs != 30 {
		t.Fatalf("rows %+v", rows)
	}
	if rows[0].Minute%60 != 0 || through != rows[0].Minute+60 {
		t.Fatalf("minute %d through %d", rows[0].Minute, through)
	}
	if again, _ := h.Drain(c.now().Add(5*time.Minute), false); len(again) != 0 {
		t.Fatalf("drained twice: %+v", again)
	}
}

func TestHistoryMinuteNeverReopens(t *testing.T) {
	var c clock
	m0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	h := NewHistory()
	h.now = c.now
	k := Key{App: "a", Service: "s"}
	c.set(m0.Add(60*time.Second + 100*time.Millisecond))
	h.Record(k, 200, 1, false) // minute m0+60
	// the writer read its clock just before the boundary
	if rows, _ := h.Drain(m0.Add(59900*time.Millisecond), false); len(rows) != 0 {
		t.Fatalf("open minute drained by a late writer clock: %+v", rows)
	}
	h.Record(k, 200, 1, false)
	c.set(m0.Add(30 * time.Second)) // the wall clock steps back
	h.Record(k, 200, 1, false)
	rows, _ := h.Drain(m0.Add(125*time.Second), false)
	if len(rows) != 1 || rows[0].Minute != m0.Unix()+60 || rows[0].Requests != 3 {
		t.Fatalf("rows %+v", rows)
	}
}

// The race test: Record from many goroutines while the clock moves and a drainer runs. Every request
// is either drained exactly once or counted as dropped.
func TestHistoryConcurrentRecordDrain(t *testing.T) {
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	h := NewHistory()
	h.now = c.now
	const writers, per = 8, 5000
	var wg sync.WaitGroup
	var drained atomic.Uint64
	stop, drainDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(drainDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			rows, _ := h.Drain(c.now(), false)
			for _, r := range rows {
				drained.Add(uint64(r.Requests))
			}
		}
	}()
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			k := Key{App: "a", Service: string(rune('a' + w))}
			for i := 0; i < per; i++ {
				h.Record(k, 200, float64(i%500), i%10 == 0)
				if i%700 == 0 {
					c.add(17 * time.Second)
				}
			}
		}(w)
	}
	wg.Wait()
	close(stop)
	<-drainDone
	rows, _ := h.Drain(c.now().Add(time.Hour), true)
	for _, r := range rows {
		drained.Add(uint64(r.Requests))
	}
	if got := drained.Load() + h.Dropped(); got != writers*per {
		t.Fatalf("drained %d + dropped %d, want %d", drained.Load(), h.Dropped(), writers*per)
	}
}

// A writer that can't keep up loses the oldest closed minutes beyond maxClosedMinutes, counted.
func TestHistoryClosedMinutesBounded(t *testing.T) {
	var c clock
	c.set(time.Unix(1_800_000_000-1_800_000_000%60, 0))
	h := NewHistory()
	h.now = c.now
	k := Key{App: "shop", Service: "api"}
	for m := 0; m < maxClosedMinutes+3; m++ {
		h.Record(k, 200, 1, false)
		h.Record(k, 200, 1, false)
		c.add(time.Minute)
	}
	rows, _ := h.Drain(c.now(), false)
	if len(rows) != maxClosedMinutes || h.Dropped() != 6 {
		t.Fatalf("%d rows, %d dropped; want %d rows, 6 dropped", len(rows), h.Dropped(), maxClosedMinutes)
	}
}

func TestHistoryKeyCap(t *testing.T) {
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	h := NewHistory()
	h.now = c.now
	for i := 0; i <= maxHistoryKeys; i++ {
		h.Record(Key{App: "a", Service: string(rune(0x4e00 + i))}, 200, 1, false)
	}
	if h.Dropped() != 1 {
		t.Fatalf("Dropped = %d, want 1 (the %dth service of the minute)", h.Dropped(), maxHistoryKeys+1)
	}
	// A service already in the minute still records.
	h.Record(Key{App: "a", Service: string(rune(0x4e00))}, 200, 1, false)
	rows, _ := h.Drain(c.now(), true)
	var total uint64
	for _, r := range rows {
		total += uint64(r.Requests)
	}
	if len(rows) != maxHistoryKeys || total != maxHistoryKeys+1 || h.Dropped() != 1 {
		t.Fatalf("%d rows, %d requests, %d dropped", len(rows), total, h.Dropped())
	}
	// The cap is per minute: the next minute has room again.
	c.add(time.Minute)
	h.Record(Key{App: "a", Service: "late"}, 200, 1, false)
	if h.Dropped() != 1 {
		t.Errorf("a new minute must start with room: dropped %d", h.Dropped())
	}
}

// Forget drops an app's minutes in memory and ignores its requests until the tombstone expires.
func TestHistoryForget(t *testing.T) {
	var c clock
	c.set(time.Unix(1_800_000_000-1_800_000_000%60, 0))
	h := NewHistory()
	h.now = c.now
	gone, kept := Key{App: "gone", Service: "api"}, Key{App: "kept", Service: "api"}
	h.Record(gone, 200, 1, false)
	h.Record(kept, 200, 1, false)
	c.add(time.Minute)
	h.Record(gone, 200, 1, false)
	h.Forget("gone", c.now().Add(2*time.Minute))
	h.Record(gone, 200, 1, false)
	c.add(time.Minute)
	rows, _ := h.Drain(c.now(), false)
	for _, r := range rows {
		if r.App == "gone" {
			t.Fatalf("a forgotten app's minute was drained: %+v", r)
		}
	}
	if len(rows) != 1 {
		t.Fatalf("rows %+v, want kept's one minute", rows)
	}
	c.add(2 * time.Minute)
	h.Record(gone, 200, 1, false) // past the tombstone: a new app with the same name records again
	if rows, _ := h.Drain(c.now(), true); len(rows) != 1 || rows[0].App != "gone" {
		t.Fatalf("after the tombstone: %+v", rows)
	}
}

// Non-finite or negative times are recorded without breaking the row's numbers.
func TestHistoryRecordOddDurations(t *testing.T) {
	var c clock
	c.set(time.Unix(1_800_000_000, 0))
	h := NewHistory()
	h.now = c.now
	k := Key{App: "shop", Service: "api"}
	h.Record(k, 200, math.NaN(), false)
	h.Record(k, 200, -3, false)
	h.Record(k, 200, math.Inf(1), false)
	rows, _ := h.Drain(c.now(), true)
	if len(rows) != 1 || rows[0].Requests != 3 || rows[0].Hist.Total() != 3 {
		t.Fatalf("rows %+v", rows)
	}
	r := rows[0]
	if math.IsInf(r.MaxMs, 0) || math.IsNaN(r.MaxMs) || r.Hist[0] != 2 || r.Hist[histOverflow] != 1 {
		t.Errorf("max %v, buckets 0=%d overflow=%d", r.MaxMs, r.Hist[0], r.Hist[histOverflow])
	}
	if q, ok := r.Hist.Quantile(0.99, r.MaxMs); !ok || math.IsInf(q, 0) || math.IsNaN(q) {
		t.Errorf("p99 = %v (%v)", q, ok)
	}
}

func TestHistoryNilSafe(t *testing.T) {
	var h *History
	h.Record(Key{App: "a", Service: "b"}, 200, 1, false)
	h.Forget("a", time.Now())
	if rows, through := h.Drain(time.Now(), true); rows != nil || through != 0 || h.Dropped() != 0 {
		t.Error("a nil History records nothing")
	}
}
