package web

import (
	"net/netip"
	"sync"
	"time"
)

// rateLimiter is a small in-memory fixed-window limiter keyed by client IP. It
// is the general request limiter (pipeline step 4); login brute-force is handled
// separately by the DB-backed lockout (plan §5.2). Deliberately dependency-free
// and self-cleaning so it adds no background goroutine on a tiny box.
// maxWindows hard-caps the live key set so peak memory is bounded regardless of
// intra-interval key cardinality (review #24) — important in trusted-proxy mode
// where the rate-limit key derives from an attacker-rotatable (but allowlisted)
// XFF client value. ~50k entries ≈ a few MB worst case. Every key a caller passes has a bounded
// length (an address, a prefix, or a hash), so the bound on entries is a bound on memory.
const maxWindows = 50_000

type rateLimiter struct {
	mu        sync.Mutex
	windows   map[string]*window
	limit     int
	interval  time.Duration
	max       int // most live keys; a new key is refused while the table holds this many
	lastSweep time.Time
	lastFull  time.Time // the last sweep forced by a full table (fullSweepEvery)
	sweeps    int       // sweepNow calls so far (read by tests)
}

type window struct {
	count int
	reset time.Time
}

func newRateLimiter(limit int, interval time.Duration) *rateLimiter {
	return &rateLimiter{
		windows:   make(map[string]*window),
		limit:     limit,
		interval:  interval,
		max:       maxWindows,
		lastSweep: time.Now(),
	}
}

// limiterKey is the limiter key of a client address inside ip_allowlist: an IPv4 address itself,
// an IPv6 address's /64. One host or site is routinely given a whole /64, so a key per IPv6
// address would give it 2^64 budgets and as many table entries.
// Intentional: operators in one /64 share one budget (300 requests a minute), as operators behind
// one IPv4 NAT address do.
func limiterKey(ip netip.Addr) string { return prefixKey(ip, 64) }

// outsideLimiterKey is the limiter key of a client address outside ip_allowlist: an IPv4 address
// itself, an IPv6 address's /48.
// Intentional: wider than limiterKey. A /48 is what one customer or site is commonly assigned and
// holds 65,536 /64s; keyed by /64, one such holder could fill the outsiders' table by itself and
// every other outside address (a CI runner, GitHub) would be refused as a new key.
func outsideLimiterKey(ip netip.Addr) string { return prefixKey(ip, 48) }

// prefixKey is ip itself for IPv4 and ip's /bits prefix for IPv6.
func prefixKey(ip netip.Addr, bits int) string {
	ip = ip.Unmap()
	if ip.Is6() {
		if p, err := ip.Prefix(bits); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// allow reports whether a request from key may proceed.
func (rl *rateLimiter) allow(key string) bool {
	ok, _ := rl.take(key)
	return ok
}

// fullSweepEvery is the least time between two sweeps forced by a full table.
const fullSweepEvery = time.Second

// take is allow that also reports how many more requests key may make in its current window.
// A window is never removed before it expires, so a key cannot get a new budget by filling the
// table: a full table refuses only keys it does not hold.
func (rl *rateLimiter) take(key string) (ok bool, left int) {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.sweep(now)

	w := rl.windows[key]
	if w == nil || now.After(w.reset) {
		if w == nil && len(rl.windows) >= rl.max {
			// The table is full. Prune expired entries before giving up, but at most once per
			// fullSweepEvery: the prune reads every entry under the lock, and a flood of new
			// keys would otherwise pay for it on every refused request.
			// Intentional: between two prunes a new key is refused even if an entry has just
			// expired; it waits at most fullSweepEvery for room.
			if now.Sub(rl.lastFull) < fullSweepEvery {
				return false, 0
			}
			rl.lastFull = now
			rl.sweepNow(now)
			if len(rl.windows) >= rl.max {
				// Still full of live windows: deny NEW keys under a flood rather
				// than grow unbounded. Previously-seen keys keep their windows.
				return false, 0
			}
		}
		rl.windows[key] = &window{count: 1, reset: now.Add(rl.interval)}
		return true, rl.limit - 1
	}
	if w.count >= rl.limit {
		return false, 0
	}
	w.count++
	return true, rl.limit - w.count
}

// outsideAudit bounds the audit rows that requests from outside ip_allowlist can cause without
// valid credentials: an allowlist refusal, a webhook call with an unknown token, a bad signature or
// a replayed one, a PR webhook call to an app without previews, an API call without a valid
// bearer. Nothing else limits how many of them arrive. Each
// address (outsideLimiterKey) may cause outsideAuditPerAddr rows a minute, and all addresses together
// outsideAuditTotal. A request over either budget gets the same answer; only its row is left out.
type outsideAudit struct {
	perAddr *rateLimiter
	total   *rateLimiter
}

const (
	outsideAuditPerAddr = 5
	outsideAuditTotal   = 60
	// outsideAuditAddrs is the most addresses tracked at once. More than this many distinct
	// addresses in a minute already exceeds outsideAuditTotal many times over.
	outsideAuditAddrs = 4096
)

func newOutsideAudit() *outsideAudit {
	g := &outsideAudit{
		perAddr: newRateLimiter(outsideAuditPerAddr, time.Minute),
		total:   newRateLimiter(outsideAuditTotal, time.Minute),
	}
	g.perAddr.max = outsideAuditAddrs
	g.total.max = 1
	return g
}

// admit reports whether a row for a request from ip may be written. note is text to add to the
// row's detail when it is the last one before a budget runs out ("" otherwise), so the trail
// shows that later requests are missing from it.
func (g *outsideAudit) admit(ip netip.Addr) (ok bool, note string) {
	ok, left := g.perAddr.take(outsideLimiterKey(ip))
	if !ok {
		return false, ""
	}
	ok, all := g.total.take("all")
	if !ok {
		return false, ""
	}
	switch {
	case all == 0:
		return true, "; more refused requests from outside ip_allowlist are not recorded for up to a minute"
	case left == 0:
		return true, "; more from this address are not recorded for up to a minute"
	}
	return true, ""
}

// sweep drops expired windows lazily, at most once per interval (no background
// goroutine). Caller holds mu.
func (rl *rateLimiter) sweep(now time.Time) {
	if now.Sub(rl.lastSweep) < rl.interval {
		return
	}
	rl.sweepNow(now)
}

// sweepNow unconditionally prunes expired windows. Caller holds mu.
func (rl *rateLimiter) sweepNow(now time.Time) {
	for k, w := range rl.windows {
		if now.After(w.reset) {
			delete(rl.windows, k)
		}
	}
	rl.lastSweep = now
	rl.sweeps++
}
