package alertstore

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/daboss2003/mooring/internal/alert"
)

// infraRow is one of Mooring's own alerts (rule 0) as its producer raises it.
type infraRow struct{ target, kind, key string }

// Mooring's own alerts and the server's, each under the target its producer uses. Every target is a valid
// app name.
var mooringOwnAlerts = []infraRow{
	{"backups", "backup", "backup:s3"},
	{"backups", "backup", "backup:volume:shop:data"},
	{"settings", "settings_changed", "settings_changed:7"},
	{"settings", "settings_tampered", "settings:tampered"},
	{"security-logs", "security_log_archive_failed", "security-logs:archive-s3"},
	{"security-logs", "security_log_segment_changed", "security-logs:segment-changed:seg-1"},
	{"security-logs", "security_logs_not_running", "security-logs:not-running"},
	{"security-logs", "security_detection_not_running", "security-logs:detection-not-running"},
	{"security-logs", "security_feeds_not_running", "security-logs:feeds-not-running"},
	{"security-logs", "security_detection", "siem:mooring.login_bruteforce:203.0.113.5"},
	{"security-logs", "security_detection", "siem-rollup:ssh.bruteforce"},
	{"security-logs", "security_detection", "siem-cap:mooring.login_spray"},
	{"security-logs", "security_detection", "siem-acct:mooring.login_new_country:mooring|operator"},
	{"security-logs", "security_incident", "siem-incident:4"},
	{"security-logs", "security_response", "siem-response:9"},
	{"blocklist", "security_blocking", "blocklist:open"},
	{"respond", "security_response", "respond:open"},
	{"caddy", "caddy_build_refused", "caddybin:0123abcd"},
	{"caddy", "caddy_build_refreshed", "caddyrefresh:ok:20000"},
	{"caddy", "caddy_build_refresh_failed", "caddyrefresh:fail:20000"},
	{"caddy", "edge_child_restarted", "stalerestart:caddy:42"},
	{"caddy", "edge_child_stale", "stale:caddy:42:recent"},
	{"edge", "edge_guard_served", "edge:guard-served"},
	{"nginx-l4", "edge_child_restarted", "stalerestart:nginx-l4:43"},
	{"nginx-l4", "edge_child_stale", "stale:nginx-l4:43:check"},
	{"disk", "disk_pressure", "diskgc"},
	{"mooring", "security_update_available", "mooring:advisory:GHSA-aaaa-bbbb-cccc"},
	{"host", "host_vulnerabilities", "hostvuln:0123abcd"},
	{"host", "host_reboot_required", "reboot:0123abcd"},
	// An app's /ops detection with no app is raised under "ops".
	{"ops", "security_detection", "siem:ops:/-/queue:app"},
}

// The alerts Mooring raises about one app under the app's own name, as their producers raise them for app
// "shop".
var appOwnAlerts = []infraRow{
	{"shop", "deploy_problems", "deploy:shop"},
	{"shop", "scheduled_task", "cron:shop:nightly"},
	{"shop", "scheduled_task_skipped", "cron-skipped:shop:nightly"},
	{"shop", "edge_unroutable", "edge:shop.example.com/"},
	{"shop", "edge_route_not_served", "edge-refused:shop.example.com"},
	{"shop", "cert_binding_not_copied", "cert-copy:shop/web/shop.example.com"},
	{"shop", "image_vulnerabilities", "imagevuln:shop:1/2"},
	// The app-level /ops interface's detections (rule "ops:<app>/-/<name>"): its own, its rule's roll-up and
	// its rule's hourly summary.
	{"shop", "security_detection", "siem:ops:shop/-/queue:app"},
	{"shop", "security_detection", "siem-rollup:ops:shop/-/queue"},
	{"shop", "security_detection", "siem-cap:ops:shop/-/queue"},
}

// The alerts Mooring raises about one service of app "shop" ("<app>/<service>").
var serviceOwnAlerts = []infraRow{
	{"shop/web", "crashloop_capped", "selfheal:shop/web"},
	{"shop/web", "scale_refused_no_capacity", "scale:shop/web"},
	{"shop/web", "route_error_rate", "edgeerr:shop.example.com/"},
	{"shop/web", "image_update_available", "imgupdate:shop:web:sha256:00ff"},
	{"shop/web", "security_detection", "siem:ops:shop/web/queue:web"},
}

func raise(t *testing.T, s *Store, rows ...infraRow) {
	t.Helper()
	for _, r := range rows {
		if err := s.EnqueueInfra(context.Background(), alert.Outbox{Target: r.target, Kind: r.kind, Level: alert.LevelWarning,
			Transition: "firing", Summary: r.kind + " on " + r.target, DedupeKey: r.key}); err != nil {
			t.Fatal(err)
		}
	}
}

// infraRows is every rule-0 outbox row, sent or not.
func infraRows(t *testing.T, s *Store) []infraRow {
	t.Helper()
	rows, err := s.db.Query(`SELECT target, kind, dedupe_key FROM alert_outbox WHERE rule_id=0 ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []infraRow
	for rows.Next() {
		var r infraRow
		if err := rows.Scan(&r.target, &r.kind, &r.key); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func deleteApp(t *testing.T, s *Store, slug string) {
	t.Helper()
	if err := s.DeleteApp(context.Background(), slug); err != nil {
		t.Fatal(err)
	}
}

// Deleting an app named like the target of one of Mooring's own alerts keeps that alert: Mooring raises
// them under names an app can have. The app's own alert under the same name goes.
func TestDeleteAppKeepsMooringAlertsUnderTheAppsName(t *testing.T) {
	for _, m := range mooringOwnAlerts {
		t.Run(m.target+"/"+m.kind+"/"+m.key, func(t *testing.T) {
			s := newStore(t)
			own := infraRow{m.target, "deploy_problems", "deploy:" + m.target}
			raise(t, s, m, own)
			// Delivered rows too: the delete doesn't look at delivery.
			if _, err := s.db.Exec(`UPDATE alert_outbox SET sent_at=1`); err != nil {
				t.Fatal(err)
			}
			raise(t, s, m, own)
			deleteApp(t, s, m.target)
			if got, want := infraRows(t, s), []infraRow{m, m}; !slices.Equal(got, want) {
				t.Fatalf("DeleteApp(%q) left %v, want %v", m.target, got, want)
			}
		})
	}
}

// Deleting an app removes each of the alerts Mooring raised about it, under its name or one of its services,
// sent or not. Another app's alerts of the same kinds stay, also for a name the app's is the start of.
func TestDeleteAppRemovesTheAppsOwnAlerts(t *testing.T) {
	for _, a := range append(append([]infraRow{}, appOwnAlerts...), serviceOwnAlerts...) {
		t.Run(a.target+"/"+a.kind+"/"+a.key, func(t *testing.T) {
			s := newStore(t)
			// The app's name comes first in every target and key: the same alert of app "shop-api".
			other := infraRow{strings.Replace(a.target, "shop", "shop-api", 1), a.kind, strings.Replace(a.key, "shop", "shop-api", 1)}
			raise(t, s, a, other)
			if _, err := s.db.Exec(`UPDATE alert_outbox SET sent_at=1`); err != nil {
				t.Fatal(err)
			}
			raise(t, s, a, other)
			deleteApp(t, s, "shop")
			if got, want := infraRows(t, s), []infraRow{other, other}; !slices.Equal(got, want) {
				t.Fatalf("DeleteApp(shop) left %v, want %v", got, want)
			}
		})
	}
}

// The /ops detection key is matched literally: a '_' in the app's name is no LIKE wildcard there either.
func TestDeleteAppMatchesTheOpsDetectionKeyLiterally(t *testing.T) {
	s := newStore(t)
	gone := infraRow{"my_app", "security_detection", "siem:ops:my_app/-/queue:app"}
	kept := infraRow{"my_app", "security_detection", "siem:ops:myxapp/-/queue:app"}
	raise(t, s, gone, kept)
	deleteApp(t, s, "my_app")
	if got := infraRows(t, s); !slices.Equal(got, []infraRow{kept}) {
		t.Fatalf("left %v, want %v", got, []infraRow{kept})
	}
}

// An app named "host": its own alerts go, the ones raised under its name included; the host-level rules'
// state and alerts (target "host") and the server's own alerts stay.
func TestDeleteAppNamedHostRemovesOnlyItsOwnAlerts(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.SaveRule(ctx, alert.Rule{Name: "cpu", Kind: alert.KindHostCPU, Threshold: 90, Level: alert.LevelWarning, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRule(ctx, alert.Rule{Name: "down", Kind: alert.KindContainerDown, Level: alert.LevelWarning, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	rules, err := s.ListRules()
	if err != nil || len(rules) != 2 {
		t.Fatal(rules, err)
	}
	cpu, down := rules[0].ID, rules[1].ID
	if err := s.SaveStates(ctx, []alert.State{
		{RuleID: cpu, Target: alert.HostTarget, Phase: alert.PhaseFiring, Since: 100, Level: alert.LevelWarning, Acked: true},
		{RuleID: down, Target: "host/web", Phase: alert.PhaseFiring, Since: 100, Level: alert.LevelWarning},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueOutbox(ctx, []alert.Outbox{
		{RuleID: cpu, Target: alert.HostTarget, Kind: alert.KindHostCPU, Level: alert.LevelWarning, Transition: "firing", Summary: "hot"},
		{RuleID: down, Target: "host/web", Kind: alert.KindContainerDown, Level: alert.LevelWarning, Transition: "firing", Summary: "down"},
	}); err != nil {
		t.Fatal(err)
	}
	server := []infraRow{{"host", "host_vulnerabilities", "hostvuln:0123abcd"}, {"host", "host_reboot_required", "reboot:0123abcd"}}
	raise(t, s, server...)
	raise(t, s,
		infraRow{"host", "deploy_problems", "deploy:host"},
		infraRow{"host", "scheduled_task", "cron:host:nightly"},
		infraRow{"host", "security_detection", "siem:ops:host/-/queue:app"},
		infraRow{"host/web", "crashloop_capped", "selfheal:host/web"})
	deleteApp(t, s, "host")

	states, err := s.LoadStates()
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 1 || states[0].RuleID != cpu || states[0].Target != alert.HostTarget || !states[0].Acked {
		t.Fatalf("states left %+v, want the host rule's, acknowledged", states)
	}
	pending, err := s.PendingOutbox(100)
	if err != nil {
		t.Fatal(err)
	}
	var ruleRows []string
	for _, p := range pending {
		if p.RuleID != 0 {
			ruleRows = append(ruleRows, p.Target)
		}
	}
	if !slices.Equal(ruleRows, []string{alert.HostTarget}) {
		t.Fatalf("rule alerts left %q, want the host rule's", ruleRows)
	}
	if got := infraRows(t, s); !slices.Equal(got, server) {
		t.Fatalf("Mooring alerts left %v, want %v", got, server)
	}
	if rules, _ := s.ListRules(); len(rules) != 2 {
		t.Fatalf("rules left %+v, want both (neither is scoped to the app)", rules)
	}
}

// A rule scoped to the app goes with its state and alerts; a rule for every app stays, and loses only its
// state and alerts on the app's services.
func TestDeleteAppRemovesItsRulesAndTheirAlerts(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for _, scope := range []string{"shop", ""} {
		if err := s.SaveRule(ctx, alert.Rule{Name: "down " + scope, Kind: alert.KindContainerDown, Scope: scope,
			Level: alert.LevelWarning, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	rules, err := s.ListRules()
	if err != nil || len(rules) != 2 {
		t.Fatal(rules, err)
	}
	scoped, global := rules[0].ID, rules[1].ID
	var states []alert.State
	var outbox []alert.Outbox
	for _, st := range []struct {
		rule   int64
		target string
	}{{scoped, "shop/web"}, {global, "shop/web"}, {global, "shop-api/web"}} {
		states = append(states, alert.State{RuleID: st.rule, Target: st.target, Phase: alert.PhaseFiring, Since: 100, Level: alert.LevelWarning})
		outbox = append(outbox, alert.Outbox{RuleID: st.rule, Target: st.target, Kind: alert.KindContainerDown, Level: alert.LevelWarning,
			Transition: "firing", Summary: "down"})
	}
	if err := s.SaveStates(ctx, states); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueOutbox(ctx, outbox); err != nil {
		t.Fatal(err)
	}
	deleteApp(t, s, "shop")
	if rules, _ := s.ListRules(); len(rules) != 1 || rules[0].ID != global {
		t.Fatalf("rules left %+v, want the rule for every app", rules)
	}
	left, _ := s.LoadStates()
	if len(left) != 1 || left[0].RuleID != global || left[0].Target != "shop-api/web" {
		t.Fatalf("states left %+v", left)
	}
	pending, _ := s.PendingOutbox(100)
	if len(pending) != 1 || pending[0].RuleID != global || pending[0].Target != "shop-api/web" {
		t.Fatalf("outbox left %+v", pending)
	}
}
