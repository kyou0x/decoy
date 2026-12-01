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
}

// CapsFromEnv reads the sensor-side ceilings. Env always wins over config:
// config may only lower a cap.
func CapsFromEnv(getenv func(string) string) Caps {
	c := Caps{
		Enabled: true, MaxBytes: contract.TarpitDefaultMaxBytes,
		MaxSeconds: contract.TarpitDefaultMaxSeconds, MaxConcurrent: contract.TarpitDefaultMaxConcurrent,
	}
	switch strings.ToLower(strings.TrimSpace(getenv(contract.EnvTarpitEnabled))) {
	case "false", "0", "no", "off":
		c.Enabled = false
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

type sess struct {
	start, last time.Time
	bytes       int64
	maxDepth    int
}

// Limiter enforces per-session max bytes / max seconds and the per-sensor
// concurrent-session cap, and the global kill switch.
type Limiter struct {
	env  Caps
	mu   sync.Mutex
	sess map[string]*sess
	Now  func() time.Time
}

// NewLimiter builds a limiter from the process environment.
func NewLimiter() *Limiter { return NewLimiterWith(CapsFromEnv(os.Getenv)) }

// NewLimiterWith builds a limiter with explicit env caps (tests).
func NewLimiterWith(c Caps) *Limiter {
	return &Limiter{env: c, sess: map[string]*sess{}, Now: time.Now}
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
	maxBytes := minPos64(l.env.MaxBytes, cfg.MaxBytes)
	maxSec := int(minPos64(int64(l.env.MaxSeconds), int64(cfg.MaxSeconds)))
	maxConc := int(minPos64(int64(l.env.MaxConcurrent), int64(sensorConcurrent)))
	now := l.Now()

	l.mu.Lock()
	defer l.mu.Unlock()
	active := 0
	for k, s := range l.sess {
		if now.Sub(s.last) > sessionIdle {
			delete(l.sess, k)
			continue
		}
		if now.Sub(s.last) <= activeWindow && k != key {
			active++
		}
	}
	s, ok := l.sess[key]
	if !ok {
		if active >= maxConc {
			return Grant{}, false
		}
		s = &sess{start: now, last: now}
		l.sess[key] = s
	}
	elapsed := now.Sub(s.start)
	if s.bytes >= maxBytes || elapsed >= time.Duration(maxSec)*time.Second {
		return Grant{}, false
	}
	s.last = now
	return Grant{Key: key, Remaining: maxBytes - s.bytes, Budget: time.Duration(maxSec)*time.Second - elapsed}, true
}

// Record adds served bytes and the depth reached to a session.
func (l *Limiter) Record(key string, bytes int64, depth int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.sess[key]; s != nil {
		s.bytes += bytes
		s.last = l.Now()
		if depth > s.maxDepth {
			s.maxDepth = depth
		}
	}
}

// Stats returns served bytes and elapsed ms of a session.
func (l *Limiter) Stats(key string) (bytes int64, elapsedMS int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.sess[key]; s != nil {
		return s.bytes, l.Now().Sub(s.start).Milliseconds()
	}
	return 0, 0
}

// SessionKey identifies a tarpit session: source IP plus decoy.
func SessionKey(canaryID, ip string) string { return canaryID + "|" + ip }

// Enabled reports whether the tarpit may run at all (kill switch and config).
func (l *Limiter) Enabled(cfg contract.SensorTarpitConfig) bool { return l.env.Enabled && cfg.Enabled }
