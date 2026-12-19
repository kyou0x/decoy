// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"testing"
	"time"

	"github.com/decoy/sensors/internal/contract"
)

func TestEngagementsLookup(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(d time.Duration) contract.Timestamp { return contract.Timestamp{Time: now.Add(d)} }
	e := NewEngagements([]contract.SensorEngagement{
		{SrcIP: "203.0.113.9", Strategy: contract.EngagementBurn, ExpiresAt: at(time.Minute)},
		{SrcIP: "203.0.113.9", Strategy: contract.EngagementObserve, ExpiresAt: at(time.Hour)}, // older: ignored
		{SrcIP: "2001:DB8::0001", Strategy: contract.EngagementObserve, ExpiresAt: at(time.Minute)},
		{SrcIP: "198.51.100.1", Strategy: "tarpit-forever", ExpiresAt: at(time.Hour)},
		{SrcIP: "not-an-ip", Strategy: contract.EngagementBurn, ExpiresAt: at(time.Hour)},
	})
	cases := []struct {
		ip   string
		when time.Time
		want contract.EngagementStrategy
	}{
		{"203.0.113.9", now, contract.EngagementBurn},
		{"203.0.113.9", now.Add(2 * time.Minute), contract.EngagementAttribute},
		{"2001:db8::1", now, contract.EngagementObserve},
		{"198.51.100.1", now, contract.EngagementAttribute},
		{"192.0.2.1", now, contract.EngagementAttribute},
	}
	for _, c := range cases {
		if got := e.Strategy(c.ip, c.when); got != c.want {
			t.Errorf("%s at %v: %s, want %s", c.ip, c.when.Sub(now), got, c.want)
		}
	}
	if (*Engagements)(nil).Strategy("203.0.113.9", now) != contract.EngagementAttribute {
		t.Error("nil index must default to attribute")
	}
}

func TestDripRateNeverAboveBurnCapOrConfig(t *testing.T) {
	for _, c := range []struct {
		cfg  int
		burn bool
		want int
	}{{0, false, 0}, {10_000, false, 10_000}, {0, true, BurnDripMax}, {1024, true, 1024}, {10_000, true, BurnDripMax}} {
		if got := DripRate(contract.SensorTarpitConfig{DripBytesPerSecond: c.cfg}, c.burn); got != c.want {
			t.Errorf("DripRate(%d, %v) = %d, want %d", c.cfg, c.burn, got, c.want)
		}
	}
}

func TestServedIDsSkipsL3AndCaps(t *testing.T) {
	d := &contract.SensorDecoyConfig{Lures: []contract.SensorLure{
		{Layer: contract.LureLayerL1, Channel: contract.LureChannelHTTPJSONNote, LureID: "c:L1:http_json_note:2", Text: "a"},
		{Layer: contract.LureLayerL2, Channel: contract.LureChannelHTTPJSONNote, LureID: "c:L2:http_json_note:5", Text: "b"},
		{Layer: contract.LureLayerL3, Channel: contract.LureChannelHTTPJSONNote, LureID: "c:L3:http_json_note:1", Text: "{{credential}}"},
	}}
	got := ServedIDs(d, contract.LureChannelHTTPJSONNote, contract.LureChannelHTTPHTMLComment)
	if len(got) != 2 || got[0] != "c:L1:http_json_note:2" || got[1] != "c:L2:http_json_note:5" {
		t.Fatal(got)
	}
}
