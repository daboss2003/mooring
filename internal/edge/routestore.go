package edge

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/daboss2003/mooring/internal/store"
)

// RouteStore persists the declarative app_routes set (Layer 1). The edge config is
// re-rendered as a WHOLE document from this set on every apply (never stored as
// text — SBD-7).
type RouteStore struct {
	db  *store.DB
	log *slog.Logger // nil → slog.Default()
	// warned holds the bad stored guard settings (row id, guard_off, guard_allow) already logged, so
	// List, which every reconcile calls, warns once per value.
	warnMu sync.Mutex
	warned map[string]bool
}

// NewRouteStore builds a RouteStore.
func NewRouteStore(db *store.DB) *RouteStore { return &RouteStore{db: db} }

// SetLogger sets where the store's warnings go (nil → slog.Default()). Call it before the store is used.
func (s *RouteStore) SetLogger(l *slog.Logger) { s.log = l }

func (s *RouteStore) logger() *slog.Logger {
	if s.log != nil {
		return s.log
	}
	return slog.Default()
}

// guardAllowColumn is app_routes.guard_allow for an allow list: a JSON array, "" when it is empty.
func guardAllowColumn(allow []string) (string, error) {
	if len(allow) == 0 {
		return "", nil
	}
	b, err := json.Marshal(allow)
	return string(b), err
}

// ReplaceProject atomically replaces all of one project's routes with the given set
// — the deploy-time op so a repo's mooring.yaml is the source of truth for its edge
// routes. Each route is validated first; a cross-app hostname collision trips the
// UNIQUE(hostname, path_prefix) constraint and fails the whole transaction (nothing
// changes), so a deploy can't hijack another app's hostname. Callers should only
// invoke this when the definition DECLARES routes, so an app whose routes are managed
// in the dashboard (none in mooring.yaml) is never silently wiped.
func (s *RouteStore) ReplaceProject(ctx context.Context, project string, routes []Route) error {
	for i := range routes {
		routes[i].AppID = project
		routes[i].Hostname = strings.ToLower(strings.TrimSpace(routes[i].Hostname))
		routes[i].Upstream = strings.TrimSpace(routes[i].Upstream)
		if routes[i].UpstreamScheme == "" {
			routes[i].UpstreamScheme = "http"
		}
		if err := ValidateRoute(routes[i]); err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Checked inside the transaction so a concurrent claim can't slip between check and insert.
	for _, r := range routes {
		if owner, taken, err := pathOwner(ctx, tx, r.Hostname, r.PathPrefix, project); err != nil {
			return err
		} else if taken {
			return fmt.Errorf("hostname %q path %q is already in use by app %q", r.Hostname, displayPrefix(r.PathPrefix), owner)
		}
		// One catch-all per namespace, server-wide (any path): UNIQUE(hostname, path_prefix) only
		// backstops a same-path collision, so this is the transactional backstop for two apps claiming
		// the same apex on DIFFERENT paths (which the pre-apply check races). Checked in-tx so a
		// concurrent deploy can't interleave.
		if r.CatchAll {
			apex := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.Hostname)), "*.")
			if owner, taken, err := catchAllOwner(ctx, tx, apex, project); err != nil {
				return err
			} else if taken {
				return fmt.Errorf("the catch-all for namespace %q is already owned by app %q", apex, owner)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM app_routes WHERE app_id = ?`, project); err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, r := range routes {
		allow, err := guardAllowColumn(r.GuardAllow)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO app_routes(app_id, hostname, upstream, upstream_scheme, path_prefix, redirect_http, http_plain, hsts, security_headers, enabled, tls_ca, lb, catch_all, guard_off, guard_allow, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.AppID, r.Hostname, r.Upstream, r.UpstreamScheme, r.PathPrefix,
			b2i(!r.PlainHTTP), b2i(r.PlainHTTP), b2i(r.HSTS), b2i(r.SecurityHeaders), b2i(r.Enabled), r.CA, r.LB, b2i(r.CatchAll),
			b2i(r.GuardOff), allow, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Save validates + upserts a route by id (0 = insert). ValidateRoute rejects
// wildcards, control-plane upstreams, and loopback targets before it can persist.
func (s *RouteStore) Save(ctx context.Context, r Route) error {
	r.Hostname = strings.ToLower(strings.TrimSpace(r.Hostname))
	r.Upstream = strings.TrimSpace(r.Upstream)
	if r.UpstreamScheme == "" {
		r.UpstreamScheme = "http"
	}
	if err := ValidateRoute(r); err != nil {
		return err
	}
	if owner, taken, err := pathOwner(ctx, s.db, r.Hostname, r.PathPrefix, r.AppID); err != nil {
		return err
	} else if taken {
		return fmt.Errorf("hostname %q path %q is already in use by app %q", r.Hostname, displayPrefix(r.PathPrefix), owner)
	}
	allow, err := guardAllowColumn(r.GuardAllow)
	if err != nil {
		return err
	}
	if r.id == 0 {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO app_routes(app_id, hostname, upstream, upstream_scheme, path_prefix, redirect_http, http_plain, hsts, security_headers, enabled, tls_ca, lb, catch_all, guard_off, guard_allow, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.AppID, r.Hostname, r.Upstream, r.UpstreamScheme, r.PathPrefix,
			b2i(!r.PlainHTTP), b2i(r.PlainHTTP), b2i(r.HSTS), b2i(r.SecurityHeaders), b2i(r.Enabled), r.CA, r.LB, b2i(r.CatchAll),
			b2i(r.GuardOff), allow, time.Now().Unix())
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE app_routes SET app_id=?, hostname=?, upstream=?, upstream_scheme=?, path_prefix=?, redirect_http=?, http_plain=?, hsts=?, security_headers=?, enabled=?, tls_ca=?, lb=?, catch_all=?, guard_off=?, guard_allow=? WHERE id=?`,
		r.AppID, r.Hostname, r.Upstream, r.UpstreamScheme, r.PathPrefix,
		b2i(!r.PlainHTTP), b2i(r.PlainHTTP), b2i(r.HSTS), b2i(r.SecurityHeaders), b2i(r.Enabled), r.CA, r.LB, b2i(r.CatchAll),
		b2i(r.GuardOff), allow, r.id)
	return err
}

// HostnameOwner reports which OTHER app already claims hostname at an equivalent path prefix,
// so a caller can reject a collision with a clear "already taken" message. Different apps may
// share a hostname on different prefixes; equivalent spellings of one prefix ("" and "/",
// "/api" and "/api/") are the same claim, since the edge matches them identically. Matching is
// case-insensitive on the hostname; exceptProject (the app being deployed) is excluded.
func (s *RouteStore) HostnameOwner(ctx context.Context, hostname, pathPrefix, exceptProject string) (string, bool, error) {
	return pathOwner(ctx, s.db, hostname, pathPrefix, exceptProject)
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func pathOwner(ctx context.Context, q queryRower, hostname, pathPrefix, exceptProject string) (string, bool, error) {
	var owner string
	err := q.QueryRowContext(ctx,
		`SELECT app_id FROM app_routes WHERE hostname = ? AND rtrim(path_prefix, '/') = ? AND app_id <> ? LIMIT 1`,
		strings.ToLower(strings.TrimSpace(hostname)), strings.TrimRight(pathPrefix, "/"), exceptProject).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return owner, true, nil
}

func displayPrefix(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

// List returns all routes (for rendering + the UI).
func (s *RouteStore) List() ([]Route, error) {
	// Intentional: redirect_http is not read. Before the edge redirected, that column was written
	// from a key nothing acted on (0 for almost every route), so a stored 0 says nothing about what
	// the operator wants. The opt-out is http_plain (migration 0045, default 0 = redirect), which is
	// 1 only for a route whose mooring.yaml says redirect_http: false. Writes keep redirect_http as
	// the route's effective value.
	rows, err := s.db.Query(
		`SELECT id, app_id, hostname, upstream, upstream_scheme, path_prefix, http_plain, hsts, security_headers, enabled, tls_ca, lb, catch_all, guard_off, guard_allow FROM app_routes ORDER BY hostname, path_prefix`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Route
	for rows.Next() {
		var r Route
		var plain, hsts, sec, en, catchAll, guardOff int
		var allow string
		if err := rows.Scan(&r.id, &r.AppID, &r.Hostname, &r.Upstream, &r.UpstreamScheme, &r.PathPrefix, &plain, &hsts, &sec, &en, &r.CA, &r.LB, &catchAll, &guardOff, &allow); err != nil {
			return nil, err
		}
		r.PlainHTTP, r.HSTS, r.SecurityHeaders, r.Enabled, r.CatchAll = plain == 1, hsts == 1, sec == 1, en == 1, catchAll == 1
		r.GuardOff = guardOff == 1
		var err error
		if guardOff != 0 && guardOff != 1 {
			err = fmt.Errorf("guard_off is %d", guardOff)
		}
		if allow != "" && err == nil {
			err = json.Unmarshal([]byte(allow), &r.GuardAllow)
			if err == nil && r.GuardOff && len(r.GuardAllow) > 0 {
				err = errors.New("path_guard: false and path_guard_allow together")
			} else if err == nil {
				err = ValidateGuardAllow(r.PathPrefix, r.GuardAllow)
			}
		}
		if err != nil {
			// Intentional: fail closed without failing the render. The write paths never store such a
			// value, so the row was changed outside Mooring; the route is guarded with no allow list
			// (also when guard_off says otherwise), and every other route keeps rendering.
			if s.firstWarning(fmt.Sprintf("%d\x00%d\x00%s", r.id, guardOff, allow)) {
				s.logger().Warn("edge: a stored path guard setting is not valid; the route is guarded with no path_guard_allow until it is saved again (a deploy of its app)",
					"app", r.AppID, "hostname", r.Hostname, "path_prefix", r.PathPrefix, "err", err)
			}
			r.GuardOff, r.GuardAllow = false, nil
		}
		if len(r.GuardAllow) == 0 {
			r.GuardAllow = nil
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CatchAllOwner reports which OTHER app already owns the catch-all for the namespace whose apex is
// `apex` (the catch-all is stored as hostname `*.<apex>`, catch_all=1), so a deploy can enforce
// "one catch-all per namespace, server-wide" with a clear message. exceptProject (the app being
// deployed) is excluded. Unlike HostnameOwner this ignores path_prefix: a namespace has at most one
// catch-all owner regardless of path.
func (s *RouteStore) CatchAllOwner(ctx context.Context, apex, exceptProject string) (string, bool, error) {
	return catchAllOwner(ctx, s.db, apex, exceptProject)
}

// catchAllOwner is CatchAllOwner over any queryRower (the DB for the pre-apply check, or the open
// transaction for the in-tx backstop in ReplaceProject).
func catchAllOwner(ctx context.Context, q queryRower, apex, exceptProject string) (string, bool, error) {
	host := "*." + strings.ToLower(strings.TrimSpace(apex))
	var owner string
	err := q.QueryRowContext(ctx,
		`SELECT app_id FROM app_routes WHERE hostname = ? AND catch_all = 1 AND app_id <> ? LIMIT 1`,
		host, exceptProject).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return owner, true, nil
}

func (s *RouteStore) firstWarning(key string) bool {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	if s.warned[key] {
		return false
	}
	if s.warned == nil {
		s.warned = map[string]bool{}
	}
	s.warned[key] = true
	return true
}

// ID returns a route's row id (for the UI).
func (r Route) ID() int64 { return r.id }

// Delete removes a route by id.
func (s *RouteStore) Delete(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM app_routes WHERE id=?`, id)
	return err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
