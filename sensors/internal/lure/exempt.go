// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"net"
	"strings"
)

// Exemptions holds parsed lure_exempt_cidrs / lure_exempt_user_agents.
type Exemptions struct {
	nets []*net.IPNet
	uas  []string
}

// NewExemptions parses CIDRs (bare IPs accepted) and UA substrings.
func NewExemptions(cidrs, uas []string) *Exemptions {
	e := &Exemptions{}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			if ip := net.ParseIP(c); ip != nil {
				if ip.To4() != nil {
					c += "/32"
				} else {
					c += "/128"
				}
			}
		}
		if _, n, err := net.ParseCIDR(c); err == nil {
			e.nets = append(e.nets, n)
		}
	}
	for _, u := range uas {
		if u = strings.ToLower(strings.TrimSpace(u)); u != "" {
			e.uas = append(e.uas, u)
		}
	}
	return e
}

// Match reports whether a source IP or user agent is exempt (plain content,
// no lures, no tarpit; events are still logged).
func (e *Exemptions) Match(ip, ua string) bool {
	if e == nil {
		return false
	}
	if p := net.ParseIP(ip); p != nil {
		for _, n := range e.nets {
			if n.Contains(p) {
				return true
			}
		}
	}
	lua := strings.ToLower(ua)
	if lua != "" {
		for _, u := range e.uas {
			if strings.Contains(lua, u) {
				return true
			}
		}
	}
	return false
}
