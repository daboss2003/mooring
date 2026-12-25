package web

import (
	"context"
	"errors"
	"sync"
	"time"
)

// svcMetricsKey identifies one cached service-page metrics response.
type svcMetricsKey struct{ App, Service, Range string }

// svcMetricsEntry is one cached response body and when its build started.
type svcMetricsEntry struct {
	body  []byte
	built time.Time
}

// serviceMetricsCache caches the service page's metrics responses per (app, service, range) and lets one build
// run at a time (sem has capacity 1).
type serviceMetricsCache struct {
	sem     chan struct{}
	mu      sync.Mutex
	entries map[svcMetricsKey]svcMetricsEntry
	gen     uint64 // bumped by dropApp: a build that started before is not stored
	now     func() time.Time
	wait    time.Duration
}

const (
	svcMetricsCacheMax = 64               // entries kept; the oldest is evicted
	svcMetricsWait     = 10 * time.Second // the longest a request waits for the build slot
)

// errMetricsBusy: the build slot stayed taken for the whole wait (the handler answers 503 + Retry-After).
var errMetricsBusy = errors.New("metrics busy")

func newServiceMetricsCache() *serviceMetricsCache {
	return &serviceMetricsCache{
		sem:     make(chan struct{}, 1),
		entries: map[svcMetricsKey]svcMetricsEntry{},
		now:     time.Now,
		wait:    svcMetricsWait,
	}
}

// get returns k's body when it was built less than ttl ago, else builds it with the build slot held and
// stores it. A request that waited for the slot looks again first: the build it waited on may be its own key.
func (c *serviceMetricsCache) get(ctx context.Context, k svcMetricsKey, ttl time.Duration, build func(context.Context) ([]byte, error)) ([]byte, error) {
	if c == nil {
		return build(ctx)
	}
	if body, ok := c.fresh(k, ttl); ok {
		return body, nil
	}
	t := time.NewTimer(c.wait)
	select {
	case c.sem <- struct{}{}:
		t.Stop()
	case <-t.C:
		return nil, errMetricsBusy
	case <-ctx.Done():
		t.Stop()
		return nil, ctx.Err()
	}
	defer func() { <-c.sem }()
	if body, ok := c.fresh(k, ttl); ok {
		return body, nil
	}
	c.mu.Lock()
	gen, start := c.gen, c.now()
	c.mu.Unlock()
	body, err := build(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return body, nil // an app was deleted meanwhile: this body may be one of its
	}
	if _, ok := c.entries[k]; !ok && len(c.entries) >= svcMetricsCacheMax {
		var oldest svcMetricsKey
		var at time.Time
		first := true
		for ek, e := range c.entries {
			if first || e.built.Before(at) {
				oldest, at, first = ek, e.built, false
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[k] = svcMetricsEntry{body: body, built: start}
	return body, nil
}

// fresh returns k's body when it was built less than ttl ago (and not in the future: a clock step back
// rebuilds rather than serving an entry for longer than its ttl).
func (c *serviceMetricsCache) fresh(k svcMetricsKey, ttl time.Duration) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[k]
	if !ok {
		return nil, false
	}
	age := c.now().Sub(e.built)
	return e.body, age >= 0 && age < ttl
}

// dropApp forgets app's responses, and any build in progress is not stored (the app was deleted).
func (c *serviceMetricsCache) dropApp(app string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for k := range c.entries {
		if k.App == app {
			delete(c.entries, k)
		}
	}
}
