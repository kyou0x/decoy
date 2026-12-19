// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/decoy/sensors/internal/contract"
)

// Caps are the effective tarpit ceilings.
type Caps struct {
	Enabled       bool
	MaxBytes      int64
	MaxSeconds    int
	MaxConcurrent int
	// Throttle enables simulated 429 responses with Retry-After on deep tarpit pages
	// (DECOY_TARPIT_THROTTLE, default on).
	Throttle bool
}

// CapsFromEnv reads the sensor-side ceilings. Env always wins over config:
// config may only lower a cap.
func CapsFromEnv(getenv func(string) string) Caps {
	c := Caps{
		Enabled: true, MaxBytes: contract.TarpitDefaultMaxBytes,
		MaxSeconds: contract.TarpitDefaultMaxSeconds, MaxConcurrent: contract.TarpitDefaultMaxConcurrent,
		Throttle: true,
	}
	switch strings.ToLower(strings.TrimSpace(getenv(contract.EnvTarpitEnabled))) {
	case "false", "0", "no", "off":
		c.Enabled = false
	}
	switch strings.ToLower(strings.TrimSpace(getenv(contract.EnvTarpitThrottle))) {
	case "false", "0", "no", "off":
		c.Throttle = false
	}
	if v, err := strconv.ParseInt(getenv(contract.EnvTarpitMaxBytes), 10, 64); err == nil && v > 0 {
		c.MaxBytes = v
	}
	if v, err := strconv.Atoi(getenv(contract.EnvTarpitMaxSeconds)); err == nil && v > 0 {
		c.MaxSeconds = v
	}
	if v, err := strconv.Atoi(getenv(contract.EnvTarpitMaxConcurrent)); err == nil && v > 0 {
		c.MaxConcurrent = v
	}
	return c
}

const (
	activeWindow = 2 * time.Minute  // a session counts as concurrent if seen this recently
	sessionIdle  = 30 * time.Minute // idle time after which a session's quota resets
)

// limits are the caps in force for one Admit call.
type limits struct {
	maxBytes int64
	maxDur   time.Duration
	maxConc  int
}

// store keeps tarpit session state. The memory store is per process; the Redis
// store shares state (and so the caps) across sensor replicas.
type store interface {
	admit(key string, now time.Time, lim limits) (Grant, bool)
	record(key string, bytes int64, depth int, now time.Time)
	stats(key string, now time.Time) (bytes int64, elapsedMS int64)
}

// Limiter enforces per-session max bytes / max seconds and the per-sensor
// concurrent-session cap, and the global kill switch.
type Limiter struct {
	env   Caps
	store store
	Now   func() time.Time
}

// NewLimiter builds a limiter from the process environment.
func NewLimiter() *Limiter { return NewLimiterWith(CapsFromEnv(os.Getenv)) }

// NewLimiterWith builds an in-memory limiter with explicit env caps (tests).
func NewLimiterWith(c Caps) *Limiter {
	return &Limiter{env: c, store: newMemoryStore(), Now: time.Now}
}

// DefaultLimiter is shared by every handler of the process.
var DefaultLimiter = NewLimiter()

// Grant is an admitted tarpit response.
type Grant struct {
	Key       string
	Remaining int64         // bytes still allowed for this session
	Budget    time.Duration // wall time still allowed for this session
}

func minPos64(a, b int64) int64 {
	if b > 0 && b < a {
		return b
	}
	return a
}

// Admit decides whether a tarpit response may be served to a session.
// sensorConcurrent is SensorConfig.tarpit_max_concurrent (0 = env only).
func (l *Limiter) Admit(key string, cfg contract.SensorTarpitConfig, sensorConcurrent int) (Grant, bool) {
	if !l.env.Enabled || !cfg.Enabled {
		return Grant{}, false
	}
	lim := limits{
		maxBytes: minPos64(l.env.MaxBytes, cfg.MaxBytes),
		maxDur:   time.Duration(minPos64(int64(l.env.MaxSeconds), int64(cfg.MaxSeconds))) * time.Second,
		maxConc:  int(minPos64(int64(l.env.MaxConcurrent), int64(sensorConcurrent))),
	}
	return l.store.admit(key, l.Now(), lim)
}

// Record adds served bytes and the depth reached to a session.
func (l *Limiter) Record(key string, bytes int64, depth int) {
	l.store.record(key, bytes, depth, l.Now())
}

// Stats returns served bytes and elapsed ms of a session.
func (l *Limiter) Stats(key string) (bytes int64, elapsedMS int64) {
	return l.store.stats(key, l.Now())
}

// SessionKey identifies a tarpit session: source IP plus decoy.
func SessionKey(canaryID, ip string) string { return canaryID + "|" + ip }

// Throttled applies the simulated rate limit (see Throttled) when Caps.Throttle is on.
// A burned source (engagement burn) can be throttled from BurnThrottleMinDepth.
func (l *Limiter) Throttled(seed, key string, depth int, burn bool) (bool, int) {
	if !l.env.Throttle {
		return false, 0
	}
	minDepth := ThrottleMinDepth
	if burn {
		minDepth = BurnThrottleMinDepth
	}
	return ThrottledFrom(seed, key, depth, minDepth, l.Now())
}

// Clock is the limiter's time source (fake export jobs age with it).
func (l *Limiter) Clock() time.Time { return l.Now() }

// Enabled reports whether the tarpit may run at all (kill switch and config).
func (l *Limiter) Enabled(cfg contract.SensorTarpitConfig) bool { return l.env.Enabled && cfg.Enabled }

// --- memory store -------------------------------------------------------------

type sess struct {
	start, last time.Time
	bytes       int64
	maxDepth    int
}

type memoryStore struct {
	mu   sync.Mutex
	sess map[string]*sess
}

func newMemoryStore() *memoryStore { return &memoryStore{sess: map[string]*sess{}} }

func (m *memoryStore) admit(key string, now time.Time, lim limits) (Grant, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	active := 0
	for k, s := range m.sess {
		if now.Sub(s.last) > sessionIdle {
			delete(m.sess, k)
			continue
		}
		if now.Sub(s.last) <= activeWindow && k != key {
			active++
		}
	}
	s, ok := m.sess[key]
	if !ok {
		if active >= lim.maxConc {
			return Grant{}, false
		}
		s = &sess{start: now, last: now}
		m.sess[key] = s
	}
	elapsed := now.Sub(s.start)
	if s.bytes >= lim.maxBytes || elapsed >= lim.maxDur {
		return Grant{}, false
	}
	s.last = now
	return Grant{Key: key, Remaining: lim.maxBytes - s.bytes, Budget: lim.maxDur - elapsed}, true
}

func (m *memoryStore) record(key string, bytes int64, depth int, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sess[key]; s != nil {
		s.bytes += bytes
		s.last = now
		if depth > s.maxDepth {
			s.maxDepth = depth
		}
	}
}

func (m *memoryStore) stats(key string, now time.Time) (int64, int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.sess[key]; s != nil {
		return s.bytes, now.Sub(s.start).Milliseconds()
	}
	return 0, 0
}
