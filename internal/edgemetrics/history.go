package edgemetrics

import (
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"time"
)

// HistBuckets is the number of latency buckets in a Histogram: [0, 1 ms), then four per doubling
// from 1 ms up to 2^17 ms (131.072 s), then [131.072 s, ∞).
const HistBuckets = 2 + histOctaves*histPerOctave

const (
	histOctaves   = 17
	histPerOctave = 4
	histOverflow  = HistBuckets - 1
)

// HistMaxRelErr is the largest relative error of a quantile read from a Histogram for a request
// time from 1 ms to 131.072 s: the estimate is the bucket's geometric middle, at most a factor
// 2^(1/8) from any value in it.
const HistMaxRelErr = 0.0905077326652577 // 2^(1/8) − 1

// histSub holds each quarter-octave's lower edge as a frexp fraction (0.5 × 2^(j/4)).
var histSub = [histPerOctave]float64{0.5, 0.5 * 1.189207115002721, 0.5 * 1.4142135623730951, 0.5 * 1.681792830507429}

// HistBucket returns the bucket that holds a request time in milliseconds.
func HistBucket(ms float64) int {
	if !(ms >= 1) { // also NaN
		return 0
	}
	if math.IsInf(ms, 1) { // Frexp(+Inf) is (+Inf, 0)
		return histOverflow
	}
	frac, exp := math.Frexp(ms) // ms = frac × 2^exp, frac in [0.5, 1)
	if exp > histOctaves {
		return histOverflow
	}
	sub := 0
	for sub+1 < histPerOctave && frac >= histSub[sub+1] {
		sub++
	}
	return 1 + (exp-1)*histPerOctave + sub
}

// histLower is bucket i's lower edge in ms (i ≥ 1).
func histLower(i int) float64 {
	return math.Ldexp(histSub[(i-1)%histPerOctave], (i-1)/histPerOctave+1)
}

// Histogram counts timed requests per latency bucket.
type Histogram [HistBuckets]uint32

// Add counts one request that took ms milliseconds (a negative time counts as 0).
func (h *Histogram) Add(ms float64) {
	if b := &h[HistBucket(ms)]; *b < math.MaxUint32 {
		*b++
	}
}

// Total is the number of requests counted.
func (h *Histogram) Total() uint64 {
	var n uint64
	for _, c := range h {
		n += uint64(c)
	}
	return n
}

// Merge adds o's counts to h (each bucket stops at the uint32 limit).
func (h *Histogram) Merge(o *Histogram) {
	for i, c := range o {
		s := uint64(h[i]) + uint64(c)
		if s > math.MaxUint32 {
			s = math.MaxUint32
		}
		h[i] = uint32(s)
	}
}

// Quantile returns the q-quantile (nearest rank) in ms, never above maxMs (the slowest request the
// counts include). ok is false when h is empty. From 1 ms to 131.072 s it is within HistMaxRelErr of
// the true value; below 1 ms it is min(1, maxMs); above 131.072 s it is maxMs.
func (h *Histogram) Quantile(q, maxMs float64) (float64, bool) {
	n := h.Total()
	if n == 0 {
		return 0, false
	}
	rank := uint64(math.Ceil(q*float64(n) - 1e-9))
	if rank < 1 {
		rank = 1
	}
	if rank > n {
		rank = n
	}
	var cum uint64
	i := 0
	for ; i < HistBuckets; i++ {
		cum += uint64(h[i])
		if cum >= rank {
			break
		}
	}
	var e float64
	switch {
	case i == 0:
		e = 1
	case i >= histOverflow:
		e = maxMs
	default:
		e = math.Sqrt(histLower(i) * histLower(i+1))
	}
	if e > maxMs {
		e = maxMs
	}
	return e, true
}

const histVersion = 1

// MarshalBinary encodes h: a version byte, then for each non-empty bucket the gap from the previous
// one and its count, both unsigned varints. It never fails.
func (h *Histogram) MarshalBinary() ([]byte, error) {
	out := make([]byte, 1, 16)
	out[0] = histVersion
	prev := -1
	for i, c := range h {
		if c == 0 {
			continue
		}
		out = binary.AppendUvarint(out, uint64(i-prev)) // #nosec G115 -- i > prev >= -1 (prev is an earlier index), so the gap is at least 1
		out = binary.AppendUvarint(out, uint64(c))
		prev = i
	}
	return out, nil
}

var errHistogram = errors.New("edgemetrics: malformed latency histogram")

// UnmarshalBinary decodes MarshalBinary's form into h, replacing its counts. It rejects anything
// else (another version, a bucket out of range or repeated, a zero or oversized count, a cut or
// padded varint, a gap with no count) and leaves h empty then.
func (h *Histogram) UnmarshalBinary(b []byte) error {
	*h = Histogram{}
	if len(b) == 0 || b[0] != histVersion {
		return errHistogram
	}
	b = b[1:]
	i := -1
	for len(b) > 0 {
		gap, n := uvarint(b)
		if n <= 0 || gap == 0 || gap > HistBuckets {
			*h = Histogram{}
			return errHistogram
		}
		b = b[n:]
		c, n := uvarint(b)
		if n <= 0 || c == 0 || c > math.MaxUint32 {
			*h = Histogram{}
			return errHistogram
		}
		b = b[n:]
		i += int(gap)
		if i >= HistBuckets {
			*h = Histogram{}
			return errHistogram
		}
		h[i] = uint32(c)
	}
	return nil
}

// uvarint is binary.Uvarint that refuses a padded encoding (a last byte of 0 after the first), so a
// blob it accepts is exactly what MarshalBinary writes.
func uvarint(b []byte) (uint64, int) {
	v, n := binary.Uvarint(b)
	if n > 1 && b[n-1] == 0 {
		return 0, 0
	}
	return v, n
}

// MinuteRow is one service's requests in one minute, as the writer stores it.
type MinuteRow struct {
	Key
	Minute    int64     // the minute's start, unix seconds (a multiple of 60)
	Requests  uint32    // every request, WebSocket and event streams included
	Status4xx uint32    // 4xx responses
	Status5xx uint32    // 5xx responses
	MaxMs     float64   // the slowest timed request; 0 when none
	Hist      Histogram // timed requests only
}

// Timed reports whether the minute had a request with a latency.
func (r *MinuteRow) Timed() bool { return r.Hist.Total() > 0 }

// maxHistoryKeys bounds the services one minute holds (only real edge routes are ever recorded;
// this is the backstop), and maxClosedMinutes the closed minutes kept while the writer can't write.
const (
	maxHistoryKeys   = 1024
	maxClosedMinutes = 10
)

type minuteAcc struct {
	requests, s4xx, s5xx uint32
	maxMs                float64
	hist                 Histogram
}

type closedMinute struct {
	minute int64
	accs   map[Key]*minuteAcc
}

// History records every attributed edge request into per-minute, per-service counters in memory.
// Record is O(1) and only takes h.mu, so the access-log drain never waits on the database; the writer
// (HistoryStore) takes the closed minutes once a minute.
type History struct {
	mu      sync.Mutex
	now     func() time.Time
	minute  int64 // start of the open minute (unix s); 0 before the first Record or Drain
	latest  int64 // the latest time a Record or Drain read (unix s)
	open    map[Key]*minuteAcc
	closed  []closedMinute // oldest first
	stepped []int64        // minutes the clock stepped back in (see Record), oldest first
	gone    map[string]int64
	dropped uint64
}

// NewHistory returns an empty recorder.
func NewHistory() *History {
	return &History{now: time.Now, open: map[Key]*minuteAcc{}, gone: map[string]int64{}}
}

// Record counts one request for k in the minute it is recorded in. A stream (WebSocket or event
// stream) is counted but not timed. A request read at an earlier time than a Record or Drain before it
// (the clock stepped back) goes into the open minute, which then holds requests from more than 60 s:
// the writer never marks that minute measured.
func (h *History) Record(k Key, status int, durMs float64, stream bool) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now().Unix() // Intentional: read under h.mu, so minutes only move forward (see rotateLocked)
	if now < h.latest {
		if n := len(h.stepped); n == 0 || h.stepped[n-1] != h.minute {
			h.stepped = append(h.stepped, h.minute)
		}
	}
	h.latest = max(h.latest, now)
	if until, ok := h.gone[k.App]; ok {
		if now < until {
			return
		}
		delete(h.gone, k.App)
	}
	if m := now - now%60; m > h.minute {
		h.rotateLocked(m)
	}
	a := h.open[k]
	if a == nil {
		if len(h.open) >= maxHistoryKeys {
			h.dropped++
			return
		}
		a = &minuteAcc{}
		h.open[k] = a
	}
	if a.requests < math.MaxUint32 {
		a.requests++
	}
	switch {
	case status >= 500 && status <= 599:
		a.s5xx++
	case status >= 400 && status <= 499:
		a.s4xx++
	}
	if stream {
		return
	}
	if !(durMs >= 0) { // also NaN
		durMs = 0
	}
	durMs = math.Min(durMs, math.MaxFloat64) // +Inf: max_ms stays a number
	a.hist.Add(durMs)
	if durMs > a.maxMs {
		a.maxMs = durMs
	}
}

// rotateLocked closes the open minute (when it has anything) and opens minute m, which is later.
// Minutes never move back (a clock step back keeps recording into the open minute), so each
// (service, minute) is closed at most once.
func (h *History) rotateLocked(m int64) {
	// A stepped minute older than the closed minutes the writer can still mark is forgotten.
	for len(h.stepped) > 0 && h.stepped[0] < m-maxClosedMinutes*60 {
		h.stepped = h.stepped[1:]
	}
	if len(h.open) > 0 {
		h.closed = append(h.closed, closedMinute{minute: h.minute, accs: h.open})
		if over := len(h.closed) - maxClosedMinutes; over > 0 {
			for _, c := range h.closed[:over] {
				for _, a := range c.accs {
					h.dropped += uint64(a.requests)
				}
			}
			h.closed = append(h.closed[:0], h.closed[over:]...)
		}
		h.open = make(map[Key]*minuteAcc, len(h.open))
	}
	h.minute = m
}

// Drain takes every closed minute, and with final the open one too (at shutdown). through is the
// time up to which every recorded request is in rows: the open minute's start, or now with final.
// No minute is ever returned twice. Intentional: it drops the record of the closed minutes the clock
// stepped back in (see Record), so a caller can't tell them from the others; the writer uses drain,
// which returns them. Only tests call Drain.
func (h *History) Drain(now time.Time, final bool) (rows []MinuteRow, through int64) {
	rows, through, _ = h.drain(now, final)
	return rows, through
}

// drain is Drain that also returns the closed minutes the clock stepped back in (see Record), each
// once. The open minute's stays until it closes.
func (h *History) drain(now time.Time, final bool) (rows []MinuteRow, through int64, stepped []int64) {
	if h == nil {
		return nil, 0, nil
	}
	n := now.Unix()
	h.mu.Lock()
	if cur := n - n%60; cur > h.minute {
		h.rotateLocked(cur)
	}
	// Intentional: a Drain time earlier than latest is not a step back: the writer reads its clock
	// before it takes h.mu, so a Record in between can read a later time. A Record after this one
	// reads its time after n was read.
	h.latest = max(h.latest, n)
	i := 0
	for i < len(h.stepped) && h.stepped[i] < h.minute {
		i++
	}
	stepped = append([]int64(nil), h.stepped[:i]...)
	h.stepped = append(h.stepped[:0], h.stepped[i:]...)
	taken := h.closed
	h.closed = nil
	through = h.minute
	if final {
		if len(h.open) > 0 {
			taken = append(taken, closedMinute{minute: h.minute, accs: h.open})
			h.open = map[Key]*minuteAcc{}
		}
		through = max(n, h.minute)
	}
	for app, until := range h.gone {
		if n >= until {
			delete(h.gone, app)
		}
	}
	h.mu.Unlock()
	for _, c := range taken {
		for k, a := range c.accs {
			rows = append(rows, MinuteRow{Key: k, Minute: c.minute, Requests: a.requests,
				Status4xx: a.s4xx, Status5xx: a.s5xx, MaxMs: a.maxMs, Hist: a.hist})
		}
	}
	return rows, through, stepped
}

// Forget drops everything recorded for app and ignores its requests until until: an app's routes
// can still be attributed for a moment after it is deleted (the host index refreshes every 15 s).
func (h *History) Forget(app string, until time.Time) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for k := range h.open {
		if k.App == app {
			delete(h.open, k)
		}
	}
	for _, c := range h.closed {
		for k := range c.accs {
			if k.App == app {
				delete(c.accs, k)
			}
		}
	}
	h.gone[app] = until.Unix()
}

// Dropped is how many requests were not recorded: a minute's requests for services beyond
// maxHistoryKeys, or closed minutes beyond maxClosedMinutes while the writer could not keep up.
func (h *History) Dropped() uint64 {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped
}
