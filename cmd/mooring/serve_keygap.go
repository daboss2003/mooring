package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/daboss2003/mooring/internal/alert"
	"github.com/daboss2003/mooring/internal/config"
	"github.com/daboss2003/mooring/internal/rekey"
	"github.com/daboss2003/mooring/internal/secret"
	"github.com/daboss2003/mooring/internal/store"
)

// The key_values_unreadable alert: stored values that don't open with encryption_key, found at a start
// without encryption_key_previous. One alert while what it counts stays the same; when the counts change it
// is resolved and a new one raised; a start that finds none resolves it.
const (
	kindKeyValuesUnreadable = "key_values_unreadable"
	keyGapTarget            = "encryption-key"
	keyGapDedupe            = "keys:unreadable"
	keyGapResolved          = "Every stored value opens with encryption_key again."
	keyGapReplaced          = "The stored values that don't open with encryption_key changed; a new alert has the current count."
)

// The start-log lines of the scan.
const (
	keyGapMsg        = "key change: stored values don't open with encryption_key; if you changed encryption_key, set encryption_key_previous to the old key and restart"
	keyGapFailedMsg  = "key change: could not check that the stored values open with encryption_key"
	keyGapAlertFails = "key change: could not record the alert about stored values that don't open with encryption_key"
)

// keyGapTable is what the scan found in one table.
type keyGapTable struct {
	table  string
	count  int      // values that don't open, older environment versions left out
	older  int      // env_blobs: older versions of an app's environment that don't open
	owners []string // the apps or alert channels they belong to, sorted
}

// keyGap is what scanKeyGap found, per table in the order of the encrypted columns.
type keyGap []keyGapTable

// scanKeyGap reads every encrypted value and returns, per table, those that don't open with encryption_key
// alone (c's current key). It writes nothing.
func scanKeyGap(ctx context.Context, db *store.DB, c *secret.Cipher) (keyGap, error) {
	found, err := rekey.Check(ctx, db, c)
	if err != nil {
		return nil, err
	}
	var g keyGap
	at := map[string]int{}
	for _, u := range found {
		i, ok := at[u.Table]
		if !ok {
			i = len(g)
			at[u.Table] = i
			g = append(g, keyGapTable{table: u.Table})
		}
		// Intentional: an older version of an app's environment is logged, never alerted (owner decision
		// 2026-12-25): deploys use only the newest, and old versions are pruned as new ones are saved.
		if u.Older {
			g[i].older++
		} else {
			g[i].count++
		}
		if !slices.Contains(g[i].owners, u.Owner) {
			g[i].owners = append(g[i].owners, u.Owner)
		}
	}
	for i := range g {
		slices.Sort(g[i].owners)
	}
	return g, nil
}

// alerted is the number of values the alert counts: every one but older environment versions.
func (g keyGap) alerted() int {
	n := 0
	for _, t := range g {
		n += t.count
	}
	return n
}

// older is the number of older environment versions that don't open.
func (g keyGap) older() int {
	n := 0
	for _, t := range g {
		n += t.older
	}
	return n
}

// keyGapReenter is, per table of encrypted values, what the operator enters again when its values open
// with neither key.
var keyGapReenter = map[string]string{
	"app_ops":           "ops interface secrets",
	"env_blobs":         "app environment values",
	"app_config_files":  "config file templates",
	"app_git":           "git credentials, known_hosts and webhook secrets",
	"setup_scripts":     "setup scripts",
	"alert_channels":    "alert channel settings",
	"github_connection": "the GitHub connection",
}

// counts is the tables the alert counts, as table=count, in g's order.
func (g keyGap) counts() []string {
	var per []string
	for _, t := range g {
		if t.count > 0 {
			per = append(per, t.table+"="+strconv.Itoa(t.count))
		}
	}
	return per
}

// summary is the alert's text (and verify-key's line): the count, per table, and what to do: the old key
// as encryption_key_previous, or for values neither key opens, entering them again. "" when the alert
// counts nothing.
func (g keyGap) summary() string {
	n := g.alerted()
	if n == 0 {
		return ""
	}
	var reenter []string
	for _, t := range g {
		if t.count == 0 {
			continue
		}
		what, ok := keyGapReenter[t.table]
		if !ok {
			what = t.table
		}
		reenter = append(reenter, what)
	}
	what := strconv.Itoa(n) + " stored values don't open"
	if n == 1 {
		what = "1 stored value doesn't open"
	}
	return what + " with encryption_key (" + strings.Join(g.counts(), ", ") + "). If you changed encryption_key, set encryption_key_previous to the old key and restart. " +
		"Setting encryption_key_previous can't help for values that neither key opens: enter those again (" + strings.Join(reenter, ", ") + "); " +
		"the start log names the apps and alert channels they belong to."
}

// dedupe is the alert's dedupe key: keyGapDedupe and the counts.
//
// Intentional: the counts are part of the key, unlike the other infra alerts, which keep their first
// text while an outage lasts. This alert says what to enter again, so an open one whose counts are no
// longer what the start found is resolved and the current one raised (owner decision 2026-12-25); a start
// that finds the same counts raises nothing.
func (g keyGap) dedupe() string {
	return keyGapDedupe + ":" + strings.Join(g.counts(), ",")
}

// olderNote is the line about older environment versions that don't open ("" when none).
func (g keyGap) olderNote() string {
	n := g.older()
	if n == 0 {
		return ""
	}
	what := strconv.Itoa(n) + " older environment versions don't open"
	if n == 1 {
		what = "1 older environment version doesn't open"
	}
	return what + " with encryption_key: a rollback to one of them fails. If you changed encryption_key, set encryption_key_previous to the old key and restart."
}

// keyGapCipher is encryption_key alone: the scan never tries another key.
func keyGapCipher(cfg *config.Config) (*secret.Cipher, error) {
	cur, _, err := configKeys(cfg)
	if err != nil {
		return nil, err
	}
	return secret.NewCipher(cur, nil)
}

// serveKeyGap is serve's check, at every start without encryption_key_previous, that every stored
// encrypted value opens with encryption_key: a change of the key made outside the key-change record (an
// older version, a restored database) can leave values under another key while the key check opens.
// One WARN line per table that has such values (table, counts and app or channel names; never a value),
// and the key_values_unreadable alert, once while its counts stay the same, for every value but older
// environment versions (those are only logged). A start that finds none resolves an open alert. The scan writes
// nothing; a scan that fails is one WARN line. The start goes on in every case.
func serveKeyGap(ctx context.Context, cfg *config.Config, db *store.DB, alerts infraAlerts, log *slog.Logger) {
	if cfg.EncryptionKeyPrevious != "" {
		return // the key-change pass has run: it counts what neither key opens
	}
	c, err := keyGapCipher(cfg)
	if err != nil {
		log.Warn(keyGapFailedMsg, "err", err)
		return
	}
	g, err := scanKeyGap(ctx, db, c)
	if err != nil {
		log.Warn(keyGapFailedMsg, "err", err)
		return
	}
	for _, t := range g {
		attrs := []any{"table", t.table, "count", t.count}
		if t.table == "env_blobs" {
			attrs = append(attrs, "older_versions", t.older)
		}
		switch t.table {
		case "github_connection":
		case "alert_channels":
			attrs = append(attrs, "channels", strings.Join(t.owners, ", "))
		default:
			attrs = append(attrs, "apps", strings.Join(t.owners, ", "))
		}
		log.Warn(keyGapMsg, attrs...)
	}
	if err := raiseKeyGapAlert(alerts, g); err != nil {
		log.Warn(keyGapAlertFails, "err", err)
	}
}

// raiseKeyGapAlert makes the open key_values_unreadable alert the one of g: every open one under another
// dedupe key is resolved (with keyGapReplaced, or keyGapResolved when g counts nothing), then g's is
// raised unless it is open already.
func raiseKeyGapAlert(alerts infraAlerts, g keyGap) error {
	if alerts == nil {
		return nil
	}
	s := g.summary()
	key, ended := g.dedupe(), keyGapReplaced
	if s == "" {
		key, ended = "", keyGapResolved
	}
	open, err := alerts.OpenInfraAlerts(context.Background(), kindKeyValuesUnreadable)
	if err != nil {
		return fmt.Errorf("read the open alerts: %w", err)
	}
	for _, k := range slices.Sorted(maps.Keys(open)) {
		if k == key {
			continue
		}
		if _, err := resolveInfraKey(alerts, keyGapTarget, kindKeyValuesUnreadable, k, ended); err != nil {
			return fmt.Errorf("resolve: %w", err)
		}
	}
	if s == "" {
		return nil
	}
	_, err = fireInfraOnce(alerts, alert.Outbox{Target: keyGapTarget, Kind: kindKeyValuesUnreadable, Level: alert.LevelWarning,
		Summary: s, DedupeKey: key})
	return err
}
