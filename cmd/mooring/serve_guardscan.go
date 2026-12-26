package main

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/edge"
	"github.com/daboss2003/mooring/internal/siem"
	"github.com/daboss2003/mooring/internal/siem/query"
	siemstore "github.com/daboss2003/mooring/internal/siem/store"
	"github.com/daboss2003/mooring/internal/store"
)

// The path guard's one-time upgrade scan. From v0.42.0 the edge answers 404, before the app, for
// guarded paths on every app route, so a path an app served on purpose (a /.nojekyll, an /export.sql
// download) stops working at the upgrade. At the first start the scan reads the last 14 days of
// security logs, newest first, for edge requests the guard now refuses on the route that takes them
// and that the app served (a 2xx answer other than a 204, to a request other than HEAD), and names
// them: WARN lines and one edge_guard_served alert, so the operator can list them in path_guard_allow.
// A path is the one the edge sees (decoded, cleaned, case ignored), counted once per route whatever
// host of a catch-all or spelling asked for it. A path is left out when every size it was answered
// with is one the answers to 3 or more other guarded paths on its route had too (owner decisions
// 2026-12-25 and 2026-12-26): one page answered them all, as an app answering every path with its
// start page does for scanners' probes. The guard_scan settings row records that the scan ran; it
// never runs again on this host.

const (
	guardScanSetting    = "guard_scan"
	kindEdgeGuardServed = "edge_guard_served"
	guardServedTarget   = "edge"
	guardServedDedupe   = "edge:guard-served"
)

// Bounds of the scan.
const (
	guardScanSpan       = 14 * 24 * time.Hour // how far back it reads (guardScanRanges)
	guardScanCountPairs = 10_000              // pairs tracked (hash, route, sizes); past this many, "over"
	guardScanCandidates = 1_000               // pairs whose text is kept for the report
	guardScanPairSizes  = 4                   // answer sizes kept per pair; a pair with more is never left out
	guardScanOtherHosts = 20                  // other hosts of a catch-all counted per candidate
	guardScanSameSize   = 4                   // pairs of one route answered with one size: a start-page size
	guardScanLogPairs   = 20                  // pairs logged one per line
	guardScanAlertPairs = 10                  // pairs the alert names
	guardScanLogText    = 200                 // bytes of one host or path in a log line
	guardScanAlertText  = 100                 // bytes of one host and path in the alert
	guardScanBusyTries  = 5                   // exports tried while the store has no free search slot
	guardScanMaxLine    = 2 << 20             // bytes of one exported event line (the store keeps ≤ 1 MiB)
)

// guardScanRanges are the parts of guardScanSpan the scan reads, newest first, one export each: the
// newest hour, the 2 hours before, then 4, 8, 16, 32, 64 and 128 hours, then the 81 hours left. Within
// one export the store's order holds, oldest first, so a bound met in a range leaves its newest
// requests unread; doubling from the newest hour keeps that range small next to what was read in full
// before it. A segment whose events span the 14 days is read by at most 9 exports (each
// may run again: a busy store, a removed segment).
var guardScanRanges = [...]time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 32 * time.Hour,
	64 * time.Hour, 128 * time.Hour, guardScanSpan - 255*time.Hour}

// Tests change these.
var (
	guardScanRefuses   = edge.GuardRefuses
	guardScanDelay     = time.Minute      // from the start to the scan
	guardScanTimeout   = 10 * time.Minute // the whole scan
	guardScanMaxEvents = 2_000_000        // edge requests examined
	guardScanBusyPause = 15 * time.Second // between exports while the store is busy
)

// The start-log lines.
const (
	guardScanServedMsg  = "path guard: an app served this path in the last 14 days and the edge now answers 404 for it; if the app must serve it, add it to path_guard_allow on the route in mooring.yaml and redeploy"
	guardScanMoreMsg    = "path guard: more paths that apps served in the last 14 days and the edge now answers 404 for"
	guardScanCappedMsg  = "path guard: the scan of the security logs stopped early, so there may be more paths apps served that the edge now answers 404 for"
	guardScanNoneMsg    = "path guard: no app served a path in the last 14 days that the edge now answers 404 for"
	guardScanUnreadMsg  = "path guard: the scan stopped at its bounds before it could read any request from the security logs, so the paths apps served that the edge now answers 404 for are not known; it doesn't run again"
	guardScanLeftOutMsg = "path guard: left out paths whose every answer had the same size as the answers to 3 or more other guarded paths on their route (an app answering every path with one page)"
	guardScanOffMsg     = "path guard: security logs are off, so the paths apps served that the edge now answers 404 for can't be looked up"
	guardScanNotUpMsg   = "path guard: security logs didn't start; the scan for paths apps served that the edge now answers 404 for runs at the next start"
	guardScanFailedMsg  = "path guard: the scan for paths apps served that the edge now answers 404 for didn't finish; it runs again at the next start"
	guardScanAlertFails = "path guard: could not record the alert about paths apps served that the edge now answers 404 for; the scan runs again at the next start"
	guardScanRowFails   = "path guard: could not record that the scan for served paths ran; it runs again at the next start"
)

// guardScanSource is the security-log store as the scan reads it.
type guardScanSource interface {
	Export(ctx context.Context, q query.Query, w io.Writer, maxEvents int) (int, error)
}

// guardScanEdge is what the scan reads of the edge: the stored routes, the cert-only hosts
// (cert_bindings) and the dashboard hostname ("" when not exposed). The edge claims those hosts, as it
// does every host with a route of its own, so a catch-all never serves them; the dashboard hostname is
// no app's.
type guardScanEdge struct {
	routes    func() ([]edge.Route, error)
	certHosts func() []string
	dashboard string
}

// serveGuardScanFor is serve's call at every start: the scan runs only for Mooring's own edge
// (edge.mode managed), the one that guards these paths and logs them.
func serveGuardScanFor(cfg *config.Config, s *securityLogs, db *store.DB, ed guardScanEdge, alerts infraAlerts, log *slog.Logger) {
	if cfg.Edge.Mode != config.EdgeManaged {
		return
	}
	serveGuardScan(s, db, ed, alerts, log)
}

// serveGuardScan is serveGuardScanFor's scan: nothing when the scan ran on this host before; with
// security logs off the scan is recorded as skipped; with them running it runs guardScanDelay after
// the start, in the background on the security logs' workers. The start goes on in every case.
func serveGuardScan(s *securityLogs, db *store.DB, ed guardScanEdge, alerts infraAlerts, log *slog.Logger) {
	ran, err := guardScanRan(context.Background(), db)
	switch {
	case err != nil:
		log.Warn(guardScanFailedMsg, "err", err)
		return
	case ran:
		return
	case s == nil:
		if err := recordGuardScan(db, time.Now(), "skipped: security logs off"); err != nil {
			log.Warn(guardScanRowFails, "err", err)
			return
		}
		log.Info(guardScanOffMsg)
		return
	case s.store == nil || s.workerCtx == nil:
		log.Info(guardScanNotUpMsg) // the stored events are still there for the next start to read
		return
	}
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		// Intentional: a panic is logged, never serve's end. The scan reads request paths, which anyone
		// can send, and a scan that dies writes no row, so it would end serve at every start.
		defer func() {
			if r := recover(); r != nil {
				log.Error(guardScanFailedMsg, "err", fmt.Sprintf("panic: %v", r))
			}
		}()
		t := time.NewTimer(guardScanDelay)
		defer t.Stop()
		select {
		case <-s.workerCtx.Done():
			return
		case <-t.C:
		}
		// Intentional: the scan stops with serve (the workers' context, which close waits for) rather
		// than on a detached context: it writes nothing before it finished, so a scan cut short only
		// runs again at the next start, and a stop never waits for it.
		guardScan(s.workerCtx, s.store, db, ed, alerts, log, time.Now())
	}()
}

// guardScan runs the scan unless the guard_scan row says it ran: it reads the stored routes, scans
// src over the guardScanSpan before now, reports what it found and records the row. A scan that
// can't finish, or whose alert can't be recorded, writes no row: the next start runs it again.
func guardScan(ctx context.Context, src guardScanSource, db *store.DB, ed guardScanEdge, alerts infraAlerts, log *slog.Logger, now time.Time) {
	ran, err := guardScanRan(ctx, db)
	if err != nil {
		log.Warn(guardScanFailedMsg, "err", err)
		return
	}
	if ran {
		return
	}
	rs, err := ed.routes()
	if err != nil {
		log.Warn(guardScanFailedMsg, "err", fmt.Errorf("read the edge routes: %w", err))
		return
	}
	var certHosts []string
	if ed.certHosts != nil {
		certHosts = ed.certHosts()
	}
	found, err := scanGuardServed(ctx, src, newGuardRoutes(rs, certHosts, ed.dashboard), now)
	if err != nil {
		log.Warn(guardScanFailedMsg, "err", err)
		return
	}
	if err := found.report(alerts, log); err != nil {
		log.Warn(guardScanAlertFails, "err", err)
		return
	}
	// Intentional: a scan stopped by its bounds writes the row even when it read nothing (its WARN says
	// so): the next start would stop at the same bounds, after as long again. Segments removed under it
	// before it read anything is no bound: scanGuardServed returns an error then, and no row is written.
	if err := recordGuardScan(db, now, found.outcome()); err != nil {
		log.Warn(guardScanRowFails, "err", err)
	}
}

// guardScanRan reports whether the guard_scan row exists.
func guardScanRan(ctx context.Context, db *store.DB) (bool, error) {
	var v string
	err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, guardScanSetting).Scan(&v)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("read the %s setting: %w", guardScanSetting, err)
	}
	return true, nil
}

// recordGuardScan writes the guard_scan row: the scan's time (RFC 3339) and its outcome.
func recordGuardScan(db *store.DB, at time.Time, outcome string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := db.ExecContext(ctx, upsertSetting, guardScanSetting, at.UTC().Format(time.RFC3339)+" "+outcome)
	return err
}

// scanGuardServed reads the edge requests of [now−guardScanSpan, now) from src into a guardServed,
// newest first (guardScanRanges). It stops at guardScanMaxEvents requests, after guardScanTimeout, at
// the store's own budget for one export or when segments were removed under it, and says which (stop)
// and how much of the span it read; an error means it didn't finish (ctx ended, the store stayed busy
// or failed, or segments were removed before it read a request: the next start runs it again).
func scanGuardServed(ctx context.Context, src guardScanSource, rt *guardRoutes, now time.Time) (*guardServed, error) {
	sctx, cancel := context.WithTimeout(ctx, guardScanTimeout)
	defer cancel()
	g := &guardServed{pairs: map[uint64]*guardPairInfo{}, groups: map[guardGroup]int{}, waiting: map[guardGroup][]uint64{},
		cands: map[uint64]*guardCand{}, routeIDs: map[guardRouteKey]int32{}}
	w := &guardScanLines{line: func(b []byte) { g.examine(rt, b) }}
	to, done := now, 0
	for _, d := range guardScanRanges {
		q := query.Query{Terms: []query.Term{
			{Field: "src", Op: query.OpEq, Value: siem.SrcEdge},
			{Field: "kind", Op: query.OpEq, Value: siem.KindHTTPRequest},
		}, From: to.Add(-d), To: to}
		n, err := g.export(sctx, src, q, w, guardScanMaxEvents-done)
		done += n
		if err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		switch {
		case err == nil && done < guardScanMaxEvents:
			g.full, to = now.Sub(q.From), q.From
			continue
		case err == nil:
			g.stop = guardStopRequests
		case sctx.Err() != nil:
			g.stop = guardStopTime
		case errors.Is(err, siemstore.ErrBudget):
			g.stop = guardStopBudget
		case errors.Is(err, siemstore.ErrSegmentRemoved) && g.examined == 0:
			return nil, err
		case errors.Is(err, siemstore.ErrSegmentRemoved):
			g.stop = guardStopRemoved
		default:
			return nil, err
		}
		g.part = d // what it read of this range is reported, with the stop
		break
	}
	return g, nil
}

// export exports q into w, at most limit events, and returns how many it exported. It tries again
// while the store has no free search slot (guardScanBusyTries exports, guardScanBusyPause apart), and
// once more when a segment was removed under the export: what that one wrote is complete up to the
// removed segment, and the next one leaves it out.
func (g *guardServed) export(ctx context.Context, src guardScanSource, q query.Query, w *guardScanLines, limit int) (int, error) {
	busy, removed, done := 0, false, 0
	g.newest = time.Time{}
	for {
		w.reset()
		n, err := src.Export(ctx, q, w, limit-done)
		done += n
		switch {
		case errors.Is(err, siemstore.ErrBusy) && busy+1 < guardScanBusyTries && ctx.Err() == nil:
			busy++
			t := time.NewTimer(guardScanBusyPause)
			select {
			case <-ctx.Done():
				t.Stop()
				return done, ctx.Err()
			case <-t.C:
			}
		case errors.Is(err, siemstore.ErrSegmentRemoved) && !removed && done < limit:
			removed = true
			// Intentional: the export runs again from just after the newest request examined, not over
			// again, or the requests the first one wrote would be counted twice. The store writes them in
			// capture order, the edge log's: one logged later with an older time (the same nanosecond, or
			// written out of order by Caddy) is missed.
			if !g.newest.Before(q.From) {
				q.From = g.newest.Add(time.Nanosecond)
			}
		default:
			return done, err
		}
	}
}

// guardScanLines is the writer an export streams its NDJSON into: it hands line each whole line.
// A line longer than guardScanMaxLine is dropped.
type guardScanLines struct {
	part []byte
	skip bool // dropping the rest of an overlong line
	line func([]byte)
}

func (w *guardScanLines) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if !w.skip && len(w.part)+len(p) > guardScanMaxLine {
				w.part, w.skip = w.part[:0], true
			}
			if !w.skip {
				w.part = append(w.part, p...)
			}
			break
		}
		switch {
		case w.skip:
			w.skip = false
		case len(w.part) == 0:
			w.line(p[:i])
		case len(w.part)+i <= guardScanMaxLine:
			w.part = append(w.part, p[:i]...)
			w.line(w.part)
		}
		w.part = w.part[:0]
		p = p[i+1:]
	}
	return n, nil
}

// reset drops a line an interrupted export left unfinished.
func (w *guardScanLines) reset() { w.part, w.skip = w.part[:0], false }

// guardCand is the text the report names a pair by: the host of the request it was made at
// (lower-cased, without a port) and the pair's path as the edge cleaned it, each cut to
// guardScanLogText bytes, the app of the route that took it, and the pair's counts.
type guardCand struct {
	host, path, app string
	pair            *guardPairInfo
	hostSum         uint32
}

// others is the number of hosts other than c's the pair was asked for on, at most guardScanOtherHosts:
// a catch-all's, from the pair's first request on.
func (c *guardCand) others() int {
	hosts := c.pair.hosts[:c.pair.nHosts]
	n := len(hosts)
	if slices.Contains(hosts, c.hostSum) {
		n--
	}
	return min(n, guardScanOtherHosts)
}

// otherHosts is " (and N other hosts)" for a pair asked for on more than one host, "" otherwise.
func (c *guardCand) otherHosts() string {
	switch n := c.others(); {
	case n == 0:
		return ""
	case n == 1:
		return " (and 1 other host)"
	case n >= guardScanOtherHosts:
		return " (and " + strconv.Itoa(n) + " or more other hosts)"
	default:
		return " (and " + strconv.Itoa(n) + " other hosts)"
	}
}

// guardPairInfo is what the scan tracks of every pair: its route, its requests, the sizes of its
// answers (sizes of more than 0, at most guardScanPairSizes; varied when there were more) and the
// hosts it was asked for on (their guardScanSum, the first guardScanOtherHosts+1: whichever host
// names the pair, that many others can be counted).
type guardPairInfo struct {
	route    int32
	nHosts   uint8
	varied   bool
	requests int
	n        int
	sizes    [guardScanPairSizes]float64
	hosts    [guardScanOtherHosts + 1]uint32
}

// has reports whether size is one of p's sizes.
func (p *guardPairInfo) has(size float64) bool {
	return slices.Contains(p.sizes[:p.n], size)
}

// seen adds host (its guardScanSum) to p's hosts while there is room.
func (p *guardPairInfo) seen(host uint32) {
	if int(p.nHosts) < len(p.hosts) && !slices.Contains(p.hosts[:p.nHosts], host) {
		p.hosts[p.nHosts] = host
		p.nHosts++
	}
}

// guardGroup is the pairs of one route answered with one size.
type guardGroup struct {
	route int32
	size  float64
}

// guardRouteKey is a route's identity: a catch-all serves every host under its apex with one route.
type guardRouteKey struct {
	app, host, prefix string
	catchAll          bool
}

// guardStop is the bound that stopped the scan before it read the whole span ("" when none).
type guardStop string

const (
	guardStopRequests guardStop = "requests"
	guardStopTime     guardStop = "time"
	guardStopBudget   guardStop = "budget"
	guardStopRemoved  guardStop = "removed"
)

// guardServed is what the scan found: the requests the guard now refuses that the app served. A pair
// is a route and a path as the edge cleaned it, case ignored: one file served on several hosts of a
// catch-all, or asked for under several spellings (/.c, //.c, /./.c, /%2ec), is one pair. Memory is
// bounded: at most guardScanCountPairs pairs (a hash, a route number, a count, guardScanPairSizes
// sizes and guardScanOtherHosts+1 4-byte host sums each, and their groups' counts) and the text of at
// most guardScanCandidates of them (≤ 2 × guardScanLogText bytes each): under 8 MiB.
type guardServed struct {
	pairs    map[uint64]*guardPairInfo // every pair, by guardPairHash, at most guardScanCountPairs
	groups   map[guardGroup]int        // the pairs of each route and size
	waiting  map[guardGroup][]uint64   // the candidates in each group of fewer than guardScanSameSize pairs
	cands    map[uint64]*guardCand     // pairs not left out, with their text, at most guardScanCandidates
	routeIDs map[guardRouteKey]int32
	over     bool          // pairs past guardScanCountPairs were left uncounted
	examined int           // edge requests examined
	newest   time.Time     // the newest request examined by the current export
	stop     guardStop     // the bound that stopped the scan early ("" when it read the whole span)
	full     time.Duration // how far back from the scan's start it read in full
	part     time.Duration // the range it stopped in (stop set): its oldest part was read
}

// capped reports whether the scan stopped at a bound before it had read the whole span.
func (g *guardServed) capped() bool { return g.stop != "" }

// guardScanReq is the part of an exported edge request the scan reads.
type guardScanReq struct {
	TS   time.Time `json:"ts"`
	Src  string    `json:"src"`
	Kind string    `json:"kind"`
	F    struct {
		Method string   `json:"method"`
		Host   string   `json:"host"`
		Path   string   `json:"path"`
		Status *float64 `json:"status"`
		Size   *float64 `json:"size"`
	} `json:"f"`
}

// examine takes one exported event line: an edge request the app served (a 2xx answer other than a
// 204, to a request other than HEAD) whose path the guard now refuses on the route the edge gives it.
func (g *guardServed) examine(rt *guardRoutes, line []byte) {
	g.examined++
	var e guardScanReq
	if json.Unmarshal(line, &e) != nil || e.Src != siem.SrcEdge || e.Kind != siem.KindHTTPRequest || e.F.Status == nil {
		return
	}
	if e.TS.After(g.newest) {
		g.newest = e.TS
	}
	// Intentional: only a 2xx with a page of its own served the path. A 3xx is mostly the edge's own
	// http→https redirect (every plain-HTTP probe got one before v0.42.0) or an app's login redirect, a
	// 304 names no answer of its own, and Caddy logs 0 when nothing was written (the client went away
	// first). A HEAD or a 204 carries no page, and scanners send HEAD probes by the thousand: an app's
	// catch-all page answers them 200 with no size to group them by.
	if s := *e.F.Status; s < 200 || s >= 300 || s == 204 || e.F.Method == "HEAD" {
		return
	}
	host := guardScanHost(e.F.Host)
	p, _, _ := strings.Cut(e.F.Path, "?")
	if host == "" || p == "" {
		return
	}
	r := rt.route(host, p)
	if r == nil || !guardScanRefuses(*r, p) {
		return
	}
	cleaned, ok := guardScanCleanPath(p)
	if !ok {
		return // Go's server answers such a target 400: it never reached an app
	}
	if strings.HasPrefix(cleaned, "/") && edge.GuardTargetRefused(p) && !guardScanRefuses(*r, cleaned) {
		// Intentional: refused only by the dot-segment rule, so named as sent. Resolved, /x/../index.html
		// would be /index.html, a path the guard does not refuse; no allow entry lets the rule's paths
		// through. A spelling of a guarded file (/x/../.env) keeps the cleaned name and joins its pair.
		cleaned = p
	}
	id := g.routeID(r)
	sum := guardPairHash(id, cleaned)
	info := g.pairs[sum]
	if info == nil {
		if len(g.pairs) >= guardScanCountPairs {
			g.over = true
			return
		}
		info = &guardPairInfo{route: id}
		g.pairs[sum] = info
	}
	info.requests++
	hostSum := guardScanSum(host)
	info.seen(hostSum)
	// Intentional: an answer of size 0 counts as no size: it says nothing about the page.
	if e.F.Size != nil && *e.F.Size > 0 && !info.has(*e.F.Size) {
		g.join(sum, info, *e.F.Size)
	}
	// A pair gets its text at a request while it isn't left out and a slot is free: at its first, or
	// after an answer of a size its route's start page didn't have.
	if g.cands[sum] == nil && !g.leftOut(info) && len(g.cands) < guardScanCandidates {
		g.cands[sum] = &guardCand{host: siem.Cut(host, guardScanLogText), path: siem.Cut(cleaned, guardScanLogText), app: r.AppID,
			pair: info, hostSum: hostSum}
		for _, size := range info.sizes[:info.n] {
			if k := (guardGroup{route: info.route, size: size}); g.groups[k] < guardScanSameSize {
				g.waiting[k] = append(g.waiting[k], sum)
			}
		}
	}
}

// join adds size to pair sum's sizes and counts the pair in that size's group. At guardScanSameSize
// pairs the size is a start-page size for good: the group's candidates whose every size now is one let
// their text go, so pairs answered only with start pages take no more than guardScanSameSize−1
// candidates per group at any time.
func (g *guardServed) join(sum uint64, info *guardPairInfo, size float64) {
	if info.n == len(info.sizes) {
		info.varied = true
		return
	}
	info.sizes[info.n] = size
	info.n++
	k := guardGroup{route: info.route, size: size}
	g.groups[k]++
	switch n := g.groups[k]; {
	case n < guardScanSameSize:
		if g.cands[sum] != nil {
			g.waiting[k] = append(g.waiting[k], sum)
		}
	case n == guardScanSameSize:
		for _, h := range g.waiting[k] {
			if g.leftOut(g.pairs[h]) {
				delete(g.cands, h)
			}
		}
		delete(g.waiting, k)
		fallthrough
	default:
		if g.leftOut(info) {
			delete(g.cands, sum)
		}
	}
}

// leftOut reports whether every size a pair was answered with is a start-page size on its route: one
// the answers to guardScanSameSize−1 or more other pairs had too. A pair without a size never is, nor
// one answered with more sizes than are kept.
func (g *guardServed) leftOut(info *guardPairInfo) bool {
	if info.n == 0 || info.varied {
		return false
	}
	for _, size := range info.sizes[:info.n] {
		if g.groups[guardGroup{route: info.route, size: size}] < guardScanSameSize {
			return false
		}
	}
	return true
}

// routeID is r's number in this scan.
func (g *guardServed) routeID(r *edge.Route) int32 {
	k := guardRouteKey{app: r.AppID, host: strings.ToLower(r.Hostname), prefix: r.PathPrefix, catchAll: r.CatchAll}
	id, ok := g.routeIDs[k]
	if !ok {
		id = int32(len(g.routeIDs)) // #nosec G115 -- one per route the edge serves, far below 2^31
		g.routeIDs[k] = id
	}
	return id
}

// guardPairHash is a pair's identity: its route's number and its cleaned path, case ignored (the
// guard and path_guard_allow ignore it).
func guardPairHash(route int32, cleaned string) uint64 {
	b := append(strconv.AppendInt(nil, int64(route), 10), 0)
	h := fnv.New64a()
	_, _ = h.Write(append(b, strings.ToLower(cleaned)...)) // a hash's Write never fails
	return h.Sum64()
}

// guardScanSum is a host's identity in a pair's hosts.
// Intentional: 32 bits keep every pair's hosts to 84 bytes; two hosts sharing a sum (about 1 in 20
// million for a pair's 21, or made so on purpose) only make the "other hosts" count one lower.
func guardScanSum(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s)) // a hash's Write never fails
	return h.Sum32()
}

// guardScanCleanPath is the path of a request target (as sent, without the query) as the edge's path
// matchers see it: decoded, dot segments resolved, slashes merged, a trailing slash kept (Caddy's
// cleanPath, as in internal/edge's guard). False for a target Go's server refuses.
func guardScanCleanPath(raw string) (string, bool) {
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		return "", false
	}
	if u.Opaque != "" {
		// A target without a leading "/" (GET x:dump.sql): the edge refuses every such target, and an
		// app that answered one served what it names, so it is shown as the app received it (dump.sql).
		return u.Opaque, true
	}
	c := path.Clean(u.Path)
	if c != "/" && strings.HasSuffix(u.Path, "/") {
		c += "/"
	}
	return c, true
}

// tally is the number of pairs reported (found) and left out, and the routes of those left out.
func (g *guardServed) tally() (found, left, routes int) {
	rs := map[int32]bool{}
	for _, info := range g.pairs {
		if g.leftOut(info) {
			left++
			rs[info.route] = true
		} else {
			found++
		}
	}
	return found, left, len(rs)
}

// sorted is the candidates by host, then path.
func (g *guardServed) sorted() []*guardCand {
	return slices.SortedFunc(maps.Values(g.cands), func(a, b *guardCand) int {
		return cmp.Or(strings.Compare(a.host, b.host), strings.Compare(a.path, b.path))
	})
}

// outcome is the guard_scan row's outcome: "found N", then ", left out M" and ", capped" when so.
func (g *guardServed) outcome() string {
	found, left, _ := g.tally()
	s := "found " + g.count(found)
	if left > 0 {
		s += ", left out " + strconv.Itoa(left)
	}
	if g.capped() {
		s += ", capped"
	}
	return s
}

// count is n, "over n" when pairs were left uncounted.
func (g *guardServed) count(n int) string {
	if g.over {
		return "over " + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

// report logs what g found (one WARN line per pair up to guardScanLogPairs, one with the rest, one
// INFO line with what was left out, one WARN line when the scan stopped early) and raises the
// edge_guard_served alert; with nothing found there is no alert, and one INFO line unless the scan
// stopped early.
func (g *guardServed) report(alerts infraAlerts, log *slog.Logger) error {
	found, left, routes := g.tally()
	if found == 0 {
		switch {
		case g.capped() && g.examined == 0:
			log.Warn(guardScanUnreadMsg, "why", g.stopWhy(), "requests_examined", 0)
		case g.capped():
			if left > 0 {
				log.Info(guardScanLeftOutMsg, "count", left, "routes", routes)
			}
			log.Warn(guardScanCappedMsg, "why", g.stopWhy(), "read", g.readSpan(), "requests_examined", g.examined)
		case left > 0:
			log.Info(guardScanLeftOutMsg, "count", left, "routes", routes, "requests_examined", g.examined)
		default:
			log.Info(guardScanNoneMsg, "requests_examined", g.examined)
		}
		return nil
	}
	list := g.sorted()
	logged := min(len(list), guardScanLogPairs)
	for _, c := range list[:logged] {
		log.Warn(guardScanServedMsg, "host", guardScanSafe(c.host, guardScanLogText), "path", guardScanSafe(c.path, guardScanLogText),
			"app", guardScanSafe(c.app, guardScanLogText), "requests", c.pair.requests, "other_hosts", c.others())
	}
	if more := found - logged; more > 0 {
		log.Warn(guardScanMoreMsg, "count", more, "at_least", g.over)
	}
	if left > 0 {
		log.Info(guardScanLeftOutMsg, "count", left, "routes", routes)
	}
	if g.capped() {
		log.Warn(guardScanCappedMsg, "why", g.stopWhy(), "read", g.readSpan(), "requests_examined", g.examined)
	}
	_, err := fireInfraOnce(alerts, alert.Outbox{Target: guardServedTarget, Kind: kindEdgeGuardServed, Level: alert.LevelWarning,
		Summary: g.summary(list, found, left), DedupeKey: guardServedDedupe})
	return err
}

// stopWhy is the bound that stopped the scan, as the log and the alert name it.
func (g *guardServed) stopWhy() string {
	switch g.stop {
	case guardStopRequests:
		return "it examines at most " + strconv.Itoa(guardScanMaxEvents) + " requests"
	case guardStopTime:
		return "it runs for at most " + guardScanFor(guardScanTimeout)
	case guardStopBudget:
		return "one read of the security logs stops at 4 GiB"
	case guardStopRemoved:
		return "security-log files were removed while it read them"
	}
	return ""
}

// guardScanFor is d as "N minutes" when it is whole minutes (d otherwise).
func guardScanFor(d time.Duration) string {
	if d%time.Minute != 0 {
		return d.String()
	}
	if d == time.Minute {
		return "1 minute"
	}
	return strconv.Itoa(int(d/time.Minute)) + " minutes"
}

// readSpan is what a scan that stopped early read: the newest hours in full and the oldest part of the
// range it stopped in.
func (g *guardServed) readSpan() string {
	hours := func(d time.Duration) string {
		if n := int(d / time.Hour); n != 1 {
			return strconv.Itoa(n) + " hours"
		}
		return "hour"
	}
	if g.full == 0 {
		return "part of the newest " + hours(g.part)
	}
	return "the newest " + hours(g.full) + " in full and part of the " + hours(g.part) + " before"
}

// summary is the alert's text: up to guardScanAlertPairs of the found pairs, how many more, what to
// do, how many were left out, and whether the scan stopped early. With each pair cut to
// guardScanAlertText bytes it stays under the 2000 characters Discord takes in one message.
func (g *guardServed) summary(list []*guardCand, found, left int) string {
	names := make([]string, 0, guardScanAlertPairs)
	for _, c := range list[:min(len(list), guardScanAlertPairs)] {
		more := c.otherHosts()
		target := c.host + c.path
		if !strings.HasPrefix(c.path, "/") {
			target = c.host + " " + c.path // a target without a leading "/" (guardScanCleanPath)
		}
		names = append(names, guardScanSafe(target, guardScanAlertText-len(more))+more)
	}
	var s string
	if len(names) == 0 {
		// Every candidate's text was let go for pairs left out later (see join).
		what := g.count(found) + " paths"
		if found == 1 && !g.over {
			what = "1 path"
		}
		s = "Since v0.42.0 the edge answers 404 for " + what + " that apps served in the last 14 days (too many paths were found to name them)"
	} else {
		s = "Since v0.42.0 the edge answers 404 for these paths, which apps served in the last 14 days: " + strings.Join(names, ", ")
		if more := found - len(names); more > 0 {
			s += " (and " + g.count(more) + " more)"
		}
	}
	s += ". If an app must serve one, add it to path_guard_allow on that route in mooring.yaml and redeploy."
	switch {
	case left == 1:
		s += " 1 other path is left out: every answer to it had the same size as the answers to 3 or more other guarded paths on its route (an app answering every path with one page)."
	case left > 1:
		s += " " + strconv.Itoa(left) + " other paths are left out: every answer to them had the same size as the answers to 3 or more other guarded paths on their route (an app answering every path with one page)."
	}
	if g.capped() {
		s += " The scan stopped early (" + g.stopWhy() + ") after it read " + g.readSpan() + ", so there may be more; the start log lists what it found."
	}
	return s
}

// guardScanSafe is request text made safe for a log line and an alert: each control or format
// character, line or other non-space separator, invalid UTF-8 and '<', '>', '@' and '`' becomes '?';
// the result is cut to n bytes.
// Intentional: '<', '>', '@' and '`' too, or a request path could notify a Slack or Discord channel
// ("<!channel>", "@everyone"), as detect's alert text guards against.
func guardScanSafe(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= n {
			break
		}
		switch {
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r), r != ' ' && unicode.IsSpace(r),
			r == '<', r == '>', r == '@', r == '`':
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return siem.Cut(b.String(), n)
}

// guardScanHost is a request's Host as the edge's host matcher compares it: lower-cased, without a
// port.
func guardScanHost(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSpace(h))
}

// guardRoutes is the stored routes as the edge picks one for a request.
type guardRoutes struct {
	exact     map[string][]edge.Route // a host's enabled routes, longest path prefix first
	claimed   map[string]bool         // the hosts the edge claims besides the dashboard's (newGuardRoutes)
	apex      map[string][]edge.Route // the enabled catch-all routes of each apex, longest path prefix first
	dashboard string
}

// newGuardRoutes indexes routes as the edge renders them. Claimed, as the renderer's claimed-host
// rule has it: every host with a route of its own (enabled or not) and every cert-only host; a claimed
// host never falls to a catch-all. The dashboard hostname (claimed too) is no app's: its requests go
// to the dashboard, and a route on it is refused (route).
func newGuardRoutes(routes []edge.Route, certHosts []string, dashboard string) *guardRoutes {
	g := &guardRoutes{exact: map[string][]edge.Route{}, claimed: map[string]bool{}, apex: map[string][]edge.Route{},
		dashboard: strings.ToLower(strings.TrimSpace(dashboard))}
	for _, r := range routes {
		h := strings.ToLower(strings.TrimSpace(r.Hostname))
		switch {
		case r.CatchAll:
			if r.Enabled {
				a := strings.TrimPrefix(h, "*.")
				g.apex[a] = append(g.apex[a], r)
			}
		case h != "":
			g.claimed[h] = true
			if r.Enabled {
				g.exact[h] = append(g.exact[h], r)
			}
		}
	}
	for _, h := range certHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			g.claimed[h] = true
		}
	}
	longest := func(a, b edge.Route) int {
		return len(strings.TrimRight(b.PathPrefix, "/")) - len(strings.TrimRight(a.PathPrefix, "/"))
	}
	for _, m := range []map[string][]edge.Route{g.exact, g.apex} {
		for _, rs := range m {
			slices.SortStableFunc(rs, longest)
		}
	}
	return g
}

// route is the route the edge gives a request to host (lower-cased, no port) and rawPath, nil when
// none (and for the dashboard hostname): the host's own routes, else (for a host the edge doesn't
// claim) the catch-all of the apex one label up; of those, the longest path prefix holding the path.
func (g *guardRoutes) route(host, rawPath string) *edge.Route {
	if host == g.dashboard {
		return nil
	}
	rs, ok := g.exact[host]
	if !ok && !g.claimed[host] {
		if i := strings.IndexByte(host, '.'); i > 0 {
			rs = g.apex[host[i+1:]]
		}
	}
	for i := range rs {
		if edge.RouteTakesPath(rs[i], rawPath) {
			return &rs[i]
		}
	}
	return nil
}
