package web

import (
	"context"
	"time"

	"github.com/daboss2003/mooring/internal/config"
)

// Live returns the effective config for the keys whose Apply is config.SettingLive or
// config.SettingRevokeLive (v0.37.0): a dashboard save, a restore and a SIGHUP replace it. Every
// other key is read from s.cfg, the config the service started with. CONTRACT (frozen by the main
// thread): read the live keys only through Live, never from s.cfg.
func (s *Server) Live() *config.Config {
	if c := s.live.Load(); c != nil {
		return c
	}
	return s.cfg
}

// settingsSessionTimeout bounds the session cleanup a raised idle timeout runs.
const settingsSessionTimeout = 10 * time.Second

// SetLive replaces the live config (after a save, a restore or a SIGHUP reload). cfg must be a
// validated effective config. The session idle timeout follows it at once (a raise that can't clear
// the sessions already idled out keeps the old timeout, logged).
func (s *Server) SetLive(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if s.sessions != nil {
		ctx, cancel := context.WithTimeout(context.Background(), settingsSessionTimeout)
		err := s.sessions.SetIdleTimeout(ctx, cfg.Session.IdleTimeout.D())
		cancel()
		if err != nil {
			s.log.Warn("session idle timeout not raised; the old one stays until the next change", "err", err)
			// Intentional: Live holds the idle timeout sessions enforce, not the one that could not be
			// applied: the pages' logout watchdog (IdleTimeoutMs) reads it. The other keys apply.
			c := *cfg
			c.Session.IdleTimeout = config.Duration(s.sessions.IdleTimeout())
			cfg = &c
		}
	}
	s.live.Store(cfg)
}

// startGateSettings is server.start_gate as the deploy path uses it: the keys whose Apply is
// config.SettingLive (enabled, deploy_wait, service_settle, rollout_budget, max_settle) from Live,
// the rest (the CPU thresholds, settle_grace, max_wait) as the service started, like the start gate
// itself.
func (s *Server) startGateSettings() config.StartGateSettings {
	out := s.cfg.Server.StartGateSettings()
	live := s.Live().Server.StartGateSettings()
	out.Enabled = live.Enabled
	out.DeployWait, out.ServiceSettle, out.RolloutBudget, out.MaxSettle = live.DeployWait, live.ServiceSettle, live.RolloutBudget, live.MaxSettle
	return out
}

// buildsOneAtATime reports whether a deploy builds its services one at a time on a host with ncpu
// CPUs (server.build_concurrency, live).
func (s *Server) buildsOneAtATime(ncpu int) bool { return s.Live().Server.BuildsOneAtATime(ncpu) }

// buildCacheKeep returns whether a deploy reclaims build cache and the size it keeps
// (server.build_cache_keep_enabled and server.build_cache_keep, live).
func (s *Server) buildCacheKeep() (on bool, keep string) {
	l := s.Live()
	return l.Server.BuildCacheGCOn(), l.Server.BuildCacheKeepSize()
}

// applyProbeWindow is edge.apply_probe_window (live).
func (s *Server) applyProbeWindow() time.Duration { return s.Live().Edge.ApplyProbeWindow.D() }

// catchAllConsent reports whether the namespace whose apex is apex consents to a catch-all route
// (config.CatchAllConsent): the namespace and its consent as the service started, which the live
// settings can only take away (catch_all turned off applies at once; turned on, or a pending domain
// change, at the next start).
func (s *Server) catchAllConsent(apex string) bool {
	return config.CatchAllConsent(s.cfg, s.Live(), apex)
}
