// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package dns is the authoritative DNS sensor for an operator-owned decoy zone
// (docs/dns.md). It answers only for the configured zone, never recurses, and its
// answers are inert: canary names resolve to an operator-chosen sink address or to
// nothing at all.
package dns

import (
	"strings"
	"sync/atomic"

	"github.com/decoy/sensors/internal/contract"
)

// State is an immutable view of the pulled config: the zone and the canary ids.
type State struct {
	Version  string
	Zone     string              // lowercased, no trailing dot; "" = answer nothing (REFUSED)
	Canaries map[string]struct{} // lowercased canary ids of active decoys
}

// NewState builds a State from a SensorConfig. Non-active decoys are skipped.
func NewState(cfg contract.SensorConfig) *State {
	s := &State{
		Version:  cfg.ConfigVersion,
		Zone:     NormalizeName(cfg.DNSZone),
		Canaries: make(map[string]struct{}, len(cfg.Decoys)),
	}
	for _, d := range cfg.Decoys {
		if d.Status == contract.DecoyStatusActive && d.CanaryID != "" {
			s.Canaries[strings.ToLower(d.CanaryID)] = struct{}{}
		}
	}
	return s
}

// NormalizeName lowercases a name and removes the trailing dot.
func NormalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// Labels returns the labels of qname left of the zone apex (leftmost first) and whether
// qname is inside the zone. The apex itself is in the zone with no labels.
func (s *State) Labels(qname string) ([]string, bool) {
	if s.Zone == "" {
		return nil, false
	}
	if qname == s.Zone {
		return []string{}, true
	}
	prefix, ok := strings.CutSuffix(qname, "."+s.Zone)
	if !ok || prefix == "" {
		return nil, false
	}
	return strings.Split(prefix, "."), true
}

// Canary returns the first label that is the canary id of an active decoy, or "".
func (s *State) Canary(labels []string) string {
	for _, l := range labels {
		if _, ok := s.Canaries[l]; ok {
			return l
		}
	}
	return ""
}

// Holder swaps the State atomically when a new config is pulled.
type Holder struct{ p atomic.Pointer[State] }

// NewHolder starts with an empty State (no zone: every query is refused).
func NewHolder() *Holder {
	h := &Holder{}
	h.p.Store(&State{Canaries: map[string]struct{}{}})
	return h
}

// Apply installs the State built from cfg.
func (h *Holder) Apply(cfg contract.SensorConfig) { h.p.Store(NewState(cfg)) }

// Get returns the current State.
func (h *Holder) Get() *State { return h.p.Load() }
