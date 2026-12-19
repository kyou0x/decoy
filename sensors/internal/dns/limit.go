// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package dns

import (
	"net/netip"
	"sync"
	"time"
)

const (
	limiterIdle       = time.Minute
	limiterSweepEvery = 30 * time.Second
	// LimiterMaxSources caps the tracked source prefixes; new sources beyond it are refused
	// until idle entries expire (fail closed under a spoofed-source flood).
	LimiterMaxSources = 65536
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a token bucket per source prefix (IPv4 /24, IPv6 /56), the usual response
// rate limiting granularity: spoofed sources inside one network share a budget.
type Limiter struct {
	rate  float64 // tokens per second
	burst float64
	now   func() time.Time

	mu        sync.Mutex
	buckets   map[netip.Prefix]*bucket
	lastSweep time.Time
}

// NewLimiter allows `rate` queries per second per source prefix with bursts of `burst`.
// rate <= 0 disables limiting.
func NewLimiter(rate, burst float64) *Limiter {
	if burst < rate {
		burst = rate
	}
	return &Limiter{rate: rate, burst: burst, now: time.Now, buckets: map[netip.Prefix]*bucket{}}
}

// SourcePrefix is the rate limiting key of a source address.
func SourcePrefix(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	bits := 56
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits)
	return p
}

// Allow spends one token of the source's bucket; false when the source is over its rate.
func (l *Limiter) Allow(ip netip.Addr) bool {
	if l == nil || l.rate <= 0 {
		return true
	}
	key := SourcePrefix(ip)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) >= limiterSweepEvery {
		l.sweep(now)
	}
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= LimiterMaxSources {
			l.sweep(now)
			if len(l.buckets) >= LimiterMaxSources {
				return false
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *Limiter) sweep(now time.Time) {
	l.lastSweep = now
	for k, b := range l.buckets {
		if now.Sub(b.last) >= limiterIdle {
			delete(l.buckets, k)
		}
	}
}
