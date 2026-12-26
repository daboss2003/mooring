package respond

import (
	"context"
	"errors"
	"testing"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/blocklist"
	"github.com/daboss2003/mooring/internal/siem"
)

// Block mode (v0.42.0, the default): an automatic block is applied as in enforce mode; a sign-out
// and a recommend-only block are recorded as recommendations.
func TestBlockModeAppliesBlocksRecordsSignOuts(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, siem.ResponseModeBlock)
	if len(e.blocks.lifts) != 0 {
		t.Fatalf("block mode lifted the automatic blocks at open: %v", e.blocks.lifts)
	}
	if st, err := e.r.Status(ctx); err != nil || st.Mode != siem.ResponseModeBlock || st.Effective != siem.ResponseModeBlock {
		t.Fatalf("status %+v %v", st, err)
	}

	e.r.handle(blockReq("203.0.113.7", true))
	x := e.only()
	if x.State != siem.ResponseApplied || x.Target != "203.0.113.7/32" || !x.Automatic || x.Reason != "" {
		t.Fatalf("automatic block %+v", x)
	}
	if reqs := e.blocks.requests(); len(reqs) != 1 || reqs[0].Source != blocklist.SourceAuto || reqs[0].ResponseID != x.ID {
		t.Fatalf("block requests %+v", reqs)
	}
	_, _, audits, _ := e.take()
	if len(audits) != 1 || audits[0].Detail != "action=block target=203.0.113.7/32 state=applied rule=edge.scan duration=1h" {
		t.Fatalf("audit %+v", audits)
	}

	// An automatic sign-out: recorded for the owner as recommend only (block mode doesn't apply it, so
	// the Responses page must not call it automatic), the revoker never asked, no alert, no audit.
	e.r.handle(revokeReq("alice"))
	rs := e.list(siem.ResponseFilter{Action: siem.ResponseRevoke})
	if len(rs) != 1 || rs[0].State != siem.ResponseRecommended || rs[0].Target != "alice" || rs[0].Automatic {
		t.Fatalf("sign-out in block mode %+v, want a recommendation that is not automatic", rs)
	}
	signOut := rs[0].ID
	if len(e.rev.calls) != 0 {
		t.Fatalf("block mode signed an account out: %v", e.rev.calls)
	}
	notes, alerts, audits, events := e.take()
	if len(alerts) != 0 || len(audits) != 0 {
		t.Fatalf("a recommended sign-out alerted or was audited: %+v %+v", alerts, audits)
	}
	if len(notes) != 1 || notes[0].ev.Text != "recommended signing alice out" {
		t.Fatalf("timeline %+v", notes)
	}
	if len(events) != 1 || events[0].F["automatic"] != false || events[0].F["state"] != siem.ResponseRecommended {
		t.Fatalf("siem.response event %+v, want a recommendation with automatic false", events)
	}
	// Asked again while it waits: still recommend only.
	e.r.handle(revokeReq("alice"))
	if rs := e.list(siem.ResponseFilter{Action: siem.ResponseRevoke}); len(rs) != 1 || rs[0].ID != signOut || rs[0].Automatic {
		t.Fatalf("asked again %+v", rs)
	}

	// A recommend-only block stays a recommendation.
	e.r.handle(blockReq("198.51.100.9", false))
	rs = e.list(siem.ResponseFilter{States: []string{siem.ResponseRecommended}, Action: siem.ResponseBlock})
	if len(rs) != 1 || rs[0].Target != "198.51.100.9/32" || rs[0].Automatic {
		t.Fatalf("recommend-only block %+v", rs)
	}
	if n := len(e.blocks.requests()); n != 1 {
		t.Fatalf("%d block requests, want only the automatic one", n)
	}

	// The owner applies the recommended sign-out by hand.
	if err := e.r.Apply(ctx, signOut, "owner"); err != nil {
		t.Fatal(err)
	}
	if len(e.rev.calls) != 1 || e.rev.calls[0] != "alice" {
		t.Fatalf("applied sign-out: revoker calls %v", e.rev.calls)
	}
	_, alerts, _, _ = e.take()
	if len(alerts) != 1 || alerts[0].Level != alert.LevelCritical {
		t.Fatalf("applied sign-out alerts %+v", alerts)
	}
}

// Block mode keeps the hourly cap and the block list's refusals as enforce does.
func TestBlockModeCapAndRefusals(t *testing.T) {
	e := newEnv(t, siem.ResponseModeBlock, func(o *Options) { o.MaxBlocksPerHour = 1 })
	e.blocks.refuse["192.0.2.1/32"] = &blocklist.RefusedError{Code: blocklist.RefuseOldCaddy}
	e.r.handle(blockReq("192.0.2.1", true))
	e.r.handle(blockReq("203.0.113.1", true))
	e.r.handle(blockReq("203.0.113.2", true))
	rs := e.list(siem.ResponseFilter{})
	if len(rs) != 3 || rs[2].State != siem.ResponseRefused || rs[2].Reason != blocklist.RefuseOldCaddy ||
		rs[1].State != siem.ResponseApplied || rs[0].State != siem.ResponseRefused || rs[0].Reason != reasonCap {
		t.Fatalf("responses %+v", rs)
	}
}

// The pause lowers block mode to recommend only or to off, and lifting it goes back to block.
func TestBlockModePause(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, siem.ResponseModeBlock)
	if err := e.r.SetPause(ctx, siem.ResponseModeRecommend, "owner"); err != nil {
		t.Fatal(err)
	}
	e.r.handle(blockReq("203.0.113.7", true))
	if x := e.only(); x.State != siem.ResponseRecommended || !x.Automatic {
		t.Fatalf("paused to recommend: %+v", x)
	}
	if len(e.blocks.requests()) != 0 {
		t.Fatal("paused to recommend, a block was placed")
	}
	// A sign-out stays recommend only: block mode never makes one automatically, paused or not.
	e.r.handle(revokeReq("alice"))
	if rs := e.list(siem.ResponseFilter{Action: siem.ResponseRevoke}); len(rs) != 1 || rs[0].State != siem.ResponseRecommended || rs[0].Automatic {
		t.Fatalf("paused to recommend, sign-out %+v", rs)
	}
	if st, _ := e.r.Status(ctx); st.Mode != siem.ResponseModeBlock || st.Paused != siem.ResponseModeRecommend || st.Effective != siem.ResponseModeRecommend {
		t.Fatalf("status %+v", st)
	}
	e.reopen() // kept across a restart, and nothing lifted at open
	if st, _ := e.r.Status(ctx); st.Effective != siem.ResponseModeRecommend || len(e.blocks.lifts) != 0 {
		t.Fatalf("after restart %+v, lifts %v", st, e.blocks.lifts)
	}

	if err := e.r.SetPause(ctx, siem.ResponseModeOff, "owner"); err != nil {
		t.Fatal(err)
	}
	if len(e.blocks.lifts) != 1 || e.blocks.lifts[0] != "owner automated response paused" {
		t.Fatalf("pause off: lifts %v", e.blocks.lifts)
	}
	e.r.handle(blockReq("198.51.100.9", true))
	if rs := e.list(siem.ResponseFilter{Action: siem.ResponseBlock}); len(rs) != 1 {
		t.Fatalf("paused off recorded %+v", rs)
	}
	if st, _ := e.r.Status(ctx); st.Effective != siem.ResponseModeOff {
		t.Fatalf("status %+v", st)
	}

	if err := e.r.SetPause(ctx, "", "owner"); err != nil {
		t.Fatal(err)
	}
	e.r.handle(blockReq("198.51.100.9", true))
	if rs := e.list(siem.ResponseFilter{Action: siem.ResponseBlock}); len(rs) != 2 || rs[0].State != siem.ResponseApplied {
		t.Fatalf("pause lifted: %+v", rs)
	}
	// A pause can't name block or enforce.
	for _, level := range []string{siem.ResponseModeBlock, siem.ResponseModeEnforce} {
		if err := e.r.SetPause(ctx, level, "owner"); !errors.Is(err, siem.ErrInvalidInput) {
			t.Errorf("pause to %s: %v", level, err)
		}
	}
}

// Enforce still signs accounts out automatically, and recommend mode still only recommends blocks.
func TestBlockModeLeavesEnforceAndRecommend(t *testing.T) {
	e := newEnv(t, siem.ResponseModeEnforce)
	e.r.handle(revokeReq("alice"))
	if x := e.only(); x.State != siem.ResponseApplied || !x.Automatic || len(e.rev.calls) != 1 {
		t.Fatalf("enforce sign-out %+v, calls %v", x, e.rev.calls)
	}
	e = newEnv(t, siem.ResponseModeRecommend)
	e.r.handle(blockReq("203.0.113.7", true))
	if x := e.only(); x.State != siem.ResponseRecommended || !x.Automatic || len(e.blocks.requests()) != 0 {
		t.Fatalf("recommend block %+v", x)
	}
	// Recommend mode keeps a sign-out's kind as the rule asks (what enforce would do).
	e.r.handle(revokeReq("alice"))
	if rs := e.list(siem.ResponseFilter{Action: siem.ResponseRevoke}); len(rs) != 1 || rs[0].State != siem.ResponseRecommended || !rs[0].Automatic {
		t.Fatalf("recommend sign-out %+v", rs)
	}
}

// A block mode revoke whose target can't be an account is refused, recorded as recommend only and
// not audited as one of Mooring's own actions (block mode never signs anyone out by itself).
func TestBlockModeInvalidRevokeTarget(t *testing.T) {
	e := newEnv(t, siem.ResponseModeBlock)
	e.r.handle(revokeReq(" alice"))
	if x := e.only(); x.State != siem.ResponseRefused || x.Reason != reasonInvalidTarget || x.Automatic {
		t.Fatalf("response %+v", x)
	}
	if _, _, audits, _ := e.take(); len(audits) != 0 {
		t.Fatalf("audited %+v", audits)
	}
}

func TestModeRankOrder(t *testing.T) {
	order := []string{siem.ResponseModeOff, siem.ResponseModeRecommend, siem.ResponseModeBlock, siem.ResponseModeEnforce}
	for i := 1; i < len(order); i++ {
		if modeRank(order[i-1]) >= modeRank(order[i]) {
			t.Errorf("modeRank(%s) = %d, not below modeRank(%s) = %d", order[i-1], modeRank(order[i-1]), order[i], modeRank(order[i]))
		}
	}
	if modeRank("bogus") != modeRank(siem.ResponseModeOff) {
		t.Error("an unknown mode must rank as off")
	}
}
