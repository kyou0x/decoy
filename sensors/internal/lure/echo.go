// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"strings"

	"github.com/decoy/sensors/internal/contract"
)

// TokenEntry is one watched L1 token.
type TokenEntry struct {
	Token string
	Lure  contract.SensorLure
}

// Source is one place a token may come back from, with its echo_via.
type Source struct {
	Via  contract.LureEchoVia
	Text string
}

// FindEcho scans sources in order and returns the first echoed token as a
// LureHit (layer L1). Matching is case-insensitive on the haystack.
func FindEcho(tokens []TokenEntry, sources []Source) *contract.LureHit {
	if len(tokens) == 0 {
		return nil
	}
	for _, s := range sources {
		if s.Text == "" {
			continue
		}
		hay := strings.ToLower(s.Text)
		for _, t := range tokens {
			if t.Token == "" || !strings.Contains(hay, strings.ToLower(t.Token)) {
				continue
			}
			tok, via := t.Token, s.Via
			return &contract.LureHit{
				Layer: contract.LureLayerL1, LureID: t.Lure.LureID, Channel: t.Lure.Channel,
				Token: &tok, Variant: t.Lure.Variant, EchoVia: &via,
			}
		}
	}
	return nil
}

// TokensOf collects the watched tokens of decoys (any layer with a token).
func TokensOf(ds []*contract.SensorDecoyConfig) []TokenEntry {
	var out []TokenEntry
	for _, d := range ds {
		for _, l := range d.Lures {
			if l.Token != nil && *l.Token != "" {
				out = append(out, TokenEntry{Token: *l.Token, Lure: l})
			}
		}
	}
	return out
}
