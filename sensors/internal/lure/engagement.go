// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"net"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/contract"
)

// Per-session engagement strategies (SensorConfig.engagements), applied by source IP.
// They only modulate decoy content: observe serves the plain decoy, burn slows tarpit
// responses down. Env and config caps (bytes, seconds, concurrency, kill switches)
// always apply; exempt sources are never affected.

// BurnDripMax caps the tarpit drip of a burned source: min(config, 4 KiB/s), or
// 4 KiB/s when the config has no drip. Time spent dripping counts against max_seconds.
const BurnDripMax = 4096

// BurnThrottleMinDepth is the depth from which a burned source can get simulated rate
// limits (ThrottleMinDepth for everyone else). DECOY_TARPIT_THROTTLE=false still wins.
const BurnThrottleMinDepth = 2

// Engagements indexes the per-source strategies of a config.
type Engagements struct {
	m map[string]engagement
}

type engagement struct {
	s   contract.EngagementStrategy
	exp time.Time
}

func normIP(ip string) string {
	if p := net.ParseIP(strings.TrimSpace(ip)); p != nil {
		return p.String()
	}
	return ""
}

// NewEngagements keeps the first (most recent) entry per IP; unknown strategies and
// unparsable IPs are skipped.
func NewEngagements(es []contract.SensorEngagement) *Engagements {
	e := &Engagements{m: map[string]engagement{}}
	for _, x := range es {
		switch x.Strategy {
		case contract.EngagementObserve, contract.EngagementAttribute, contract.EngagementBurn:
		default:
			continue
		}
		ip := normIP(x.SrcIP)
		if _, seen := e.m[ip]; ip == "" || seen {
			continue
		}
		e.m[ip] = engagement{s: x.Strategy, exp: x.ExpiresAt.Time}
	}
	return e
}

// Strategy returns the unexpired strategy of a source, or attribute.
func (e *Engagements) Strategy(ip string, now time.Time) contract.EngagementStrategy {
	if e != nil {
		if x, ok := e.m[normIP(ip)]; ok && now.Before(x.exp) {
			return x.s
		}
	}
	return contract.EngagementAttribute
}

// DripRate is the tarpit drip rate (bytes/s, 0 = none) of a response.
func DripRate(cfg contract.SensorTarpitConfig, burn bool) int {
	if !burn {
		return cfg.DripBytesPerSecond
	}
	if cfg.DripBytesPerSecond > 0 {
		return min(cfg.DripBytesPerSecond, BurnDripMax)
	}
	return BurnDripMax
}

// ServedIDs lists the lure ids placed by the given text channels (L3 excluded, as in
// ForChannel), capped at contract.LuresServedMax.
func ServedIDs(d *contract.SensorDecoyConfig, chs ...contract.LureChannel) []string {
	var out []string
	for _, ch := range chs {
		for _, l := range ForChannel(d, ch) {
			if len(out) < contract.LuresServedMax && strings.TrimSpace(l.Text) != "" {
				out = append(out, l.LureID)
			}
		}
	}
	return out
}
