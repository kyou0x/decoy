// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package registry indexes the active decoys of a pulled SensorConfig.
package registry

import (
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/lure"
)

// Registry is an immutable index of the active decoys.
type Registry struct {
	Version string
	Decoys  []*contract.SensorDecoyConfig

	byHost   map[string]*contract.SensorDecoyConfig
	byCanary map[string]*contract.SensorDecoyConfig
	byToken  map[string]*contract.SensorDecoyConfig
	byAKID   map[string]*contract.SensorDecoyConfig
	tokens   []string

	// Agent deception (docs/spec/agent-deception.md).
	Exempt              *lure.Exemptions
	TarpitMaxConcurrent int
	Engagements         *lure.Engagements
	lureTokens          []lure.TokenEntry

	// High-interaction honeynet: running cells by attacker source (first route wins).
	cells []*contract.HoneynetRoute
	bySrc map[string]*contract.HoneynetRoute
}

// New builds a registry from a config. Non-active decoys are skipped.
func New(cfg contract.SensorConfig) *Registry {
	r := &Registry{
		Version:  cfg.ConfigVersion,
		byHost:   map[string]*contract.SensorDecoyConfig{},
		byCanary: map[string]*contract.SensorDecoyConfig{},
		byToken:  map[string]*contract.SensorDecoyConfig{},
		byAKID:   map[string]*contract.SensorDecoyConfig{},

		Exempt:              lure.NewExemptions(cfg.LureExemptCIDRs, cfg.LureExemptUserAgents),
		TarpitMaxConcurrent: cfg.TarpitMaxConcurrent,
		Engagements:         lure.NewEngagements(cfg.Engagements),
	}
	for i := range cfg.Decoys {
		d := &cfg.Decoys[i]
		if d.Status != contract.DecoyStatusActive {
			continue
		}
		r.Decoys = append(r.Decoys, d)
		r.byCanary[strings.ToLower(d.CanaryID)] = d
		if d.Hostname != nil && *d.Hostname != "" {
			r.byHost[strings.ToLower(*d.Hostname)] = d
		}
		for _, h := range d.TokenSHA256 {
			r.byToken[strings.ToLower(h)] = d
		}
		for _, k := range d.AWSAccessKeyIDs {
			r.byAKID[k] = d
		}
		if d.InstructionCanary != nil && *d.InstructionCanary != "" {
			r.tokens = append(r.tokens, *d.InstructionCanary)
		}
	}
	r.lureTokens = lure.TokensOf(r.Decoys)
	r.bySrc = map[string]*contract.HoneynetRoute{}
	for i := range cfg.HoneynetRoutes {
		route := &cfg.HoneynetRoutes[i]
		r.cells = append(r.cells, route)
		for _, ip := range route.SrcIPs {
			key := normIP(ip)
			if _, taken := r.bySrc[key]; !taken {
				r.bySrc[key] = route
			}
		}
	}
	return r
}

func normIP(ip string) string {
	if p := net.ParseIP(strings.TrimSpace(ip)); p != nil {
		return p.String()
	}
	return strings.TrimSpace(ip)
}

// CellFor returns the unexpired honeynet cell route of a source, or nil.
func (r *Registry) CellFor(ip string, now time.Time) *contract.HoneynetRoute {
	route := r.bySrc[normIP(ip)]
	if route == nil || !now.Before(route.ExpiresAt.Time) {
		return nil
	}
	return route
}

// CellOfContainer finds the cell owning a container by id (full or truncated, at least 12
// hex chars) or by name (`decoy-hn-<key>-<role>`), and returns the route and the role.
func (r *Registry) CellOfContainer(id, name string) (*contract.HoneynetRoute, string) {
	id = strings.ToLower(strings.TrimSpace(id))
	name = strings.TrimPrefix(strings.TrimSpace(name), "/")
	for _, route := range r.cells {
		if len(id) >= 12 {
			for role, cid := range route.Containers {
				c := strings.ToLower(cid)
				if len(c) >= 12 && (strings.HasPrefix(c, id) || strings.HasPrefix(id, c)) {
					return route, role
				}
			}
		}
		if route.ContainerPrefix != "" && strings.HasPrefix(name, route.ContainerPrefix) {
			return route, strings.TrimPrefix(name, route.ContainerPrefix)
		}
	}
	return nil, ""
}

// LureTokens is every L1 token watched by the active decoys.
func (r *Registry) LureTokens() []lure.TokenEntry { return r.lureTokens }

// IsExempt reports whether a source gets plain content (no lures, no tarpit).
func (r *Registry) IsExempt(ip, ua string) bool { return r.Exempt.Match(ip, ua) }

// Engagement is the current strategy of a source IP (attribute when not listed or
// expired). Callers check IsExempt first: exempt sources are never affected.
func (r *Registry) Engagement(ip string) contract.EngagementStrategy {
	return r.Engagements.Strategy(ip, time.Now())
}

// ByHost matches a Host header by exact hostname, then by `<canary_id>.` prefix.
func (r *Registry) ByHost(host string) *contract.SensorDecoyConfig {
	h := canary.StripPort(host)
	if d, ok := r.byHost[h]; ok {
		return d
	}
	if id := canary.FromHost(h); id != "" {
		if d, ok := r.byCanary[id]; ok {
			return d
		}
	}
	return nil
}

func (r *Registry) ByCanary(id string) *contract.SensorDecoyConfig {
	return r.byCanary[strings.ToLower(id)]
}

// ByToken looks a plaintext bearer token up by its sha256.
func (r *Registry) ByToken(token string) *contract.SensorDecoyConfig {
	if token == "" {
		return nil
	}
	return r.byToken[canary.SHA256Hex(token)]
}

func (r *Registry) ByAccessKey(akid string) *contract.SensorDecoyConfig { return r.byAKID[akid] }

// InstructionTokens returns every instruction-canary token of the workspace.
func (r *Registry) InstructionTokens() []string { return r.tokens }

// OfType returns the active decoys of one type.
func (r *Registry) OfType(t contract.DecoyType) []*contract.SensorDecoyConfig {
	var out []*contract.SensorDecoyConfig
	for _, d := range r.Decoys {
		if d.Type == t {
			out = append(out, d)
		}
	}
	return out
}

// MatchCredential checks a username/password against a decoy's credentials.
func MatchCredential(d *contract.SensorDecoyConfig, user, pass string) bool {
	h := canary.SHA256Hex(pass)
	for _, c := range d.Credentials {
		if c.Username == user && strings.EqualFold(c.PasswordSHA256, h) {
			return true
		}
	}
	return false
}

// SettingString reads a string setting.
func SettingString(d *contract.SensorDecoyConfig, key, def string) string {
	if d != nil {
		if v, ok := d.Settings[key].(string); ok && v != "" {
			return v
		}
	}
	return def
}

// SettingBool reads a bool setting.
func SettingBool(d *contract.SensorDecoyConfig, key string) bool {
	if d != nil {
		if v, ok := d.Settings[key].(bool); ok {
			return v
		}
	}
	return false
}

// Instruction returns the decoy's instruction canary token or "".
func Instruction(d *contract.SensorDecoyConfig) string {
	if d != nil && d.InstructionCanary != nil {
		return *d.InstructionCanary
	}
	return ""
}

// Holder is an atomically swappable registry.
type Holder struct{ p atomic.Pointer[Registry] }

func NewHolder() *Holder {
	h := &Holder{}
	h.p.Store(New(contract.SensorConfig{}))
	return h
}

func (h *Holder) Get() *Registry                  { return h.p.Load() }
func (h *Holder) Set(r *Registry)                 { h.p.Store(r) }
func (h *Holder) Apply(cfg contract.SensorConfig) { h.p.Store(New(cfg)) }
