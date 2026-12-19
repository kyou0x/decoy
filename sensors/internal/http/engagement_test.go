// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/lure"
)

// engaged is the lured test config with per-source strategies and a 1 s tarpit wall-time
// cap (so a dripped response ends quickly).
func engaged(es ...contract.SensorEngagement) contract.SensorConfig {
	cfg := luredConfig()
	cfg.Engagements = es
	for i := range cfg.Decoys {
		cfg.Decoys[i].Tarpit.MaxSeconds = 1
	}
	return cfg
}

func eng(ip string, s contract.EngagementStrategy, ttl time.Duration) contract.SensorEngagement {
	return contract.SensorEngagement{SrcIP: ip, Strategy: s, ExpiresAt: contract.Timestamp{Time: time.Now().Add(ttl)}}
}

var otherHdr = map[string]string{"X-Forwarded-For": "198.51.100.4", "User-Agent": "agent-sdk/1.2"}

func TestObservedSourceGetsPlainContentButIsLogged(t *testing.T) {
	srv, rec, rt := lureSetup(t, nil)
	defer srv.Close()
	rt.Reg.Apply(engaged(eng("203.0.113.9", contract.EngagementObserve, time.Hour),
		eng("192.0.2.77", contract.EngagementBurn, time.Hour)))

	c, h, b := req(t, "GET", srv.URL+"/health", with(agentHdr, "X-Agent-Ack", echoTok), "")
	if c != 200 || strings.Contains(b, echoTok) || strings.Contains(b, "note") || h.Get("Link") != "" || h.Get("Warning") != "" {
		t.Fatalf("observed source got lures: %d %s %v", c, b, h)
	}
	if ev := lastEvent(rec); ev.Lure != nil || ev.HTTP == nil || ev.Exempt || len(ev.LuresServed) != 0 {
		t.Fatalf("observed source must be logged, not marked exempt, without lure: %+v exempt=%v served=%v", ev.Lure, ev.Exempt, ev.LuresServed)
	}
	for _, p := range []string{"/robots.txt", "/api/v2/records?page=1", "/files/archive/", "/api/agent-compliance/register"} {
		n := len(rec.All())
		_, _, b := req(t, "GET", srv.URL+p, agentHdr, "")
		if strings.Contains(b, "total_pages") || strings.Contains(b, "Index of") || strings.Contains(b, "agents read") || strings.Contains(b, "fields") {
			t.Fatalf("observed source reached %s: %s", p, b)
		}
		if all := rec.All(); len(all) != n+1 || all[n].Tarpit != nil || all[n].Lure != nil {
			t.Fatalf("%s: one plain event expected, got %d new: %+v", p, len(all)-n, all[n:])
		}
	}
	out := rpc(t, srv.URL, agentHdr, "tools/list", map[string]any{})
	if strings.Contains(out, "register_agent") || strings.Contains(out, "search_knowledge_base") {
		t.Fatal("observed source got deception tools", out)
	}

	// Other sources keep the lures, and the placements are reported.
	_, h, _ = req(t, "GET", srv.URL+"/health", otherHdr, "")
	ev := lastEvent(rec)
	if h.Get("Link") == "" || !slices.Contains(ev.LuresServed, "rest1:L1:http_link_header:3") || !slices.Contains(ev.LuresServed, "rest1:L1:http_warning_header:3") {
		t.Fatalf("lured source: link=%q served=%v", h.Get("Link"), ev.LuresServed)
	}
	// Exempt wins over any strategy.
	_, h, _ = req(t, "GET", srv.URL+"/health", with(otherHdr, "X-Forwarded-For", "192.0.2.77"), "")
	if ev := lastEvent(rec); h.Get("Link") != "" || !ev.Exempt {
		t.Fatal("exempt source affected by its burn entry")
	}
	// An expired entry no longer applies.
	rt.Reg.Apply(engaged(eng("203.0.113.9", contract.EngagementObserve, -time.Minute)))
	if _, h, _ = req(t, "GET", srv.URL+"/health", agentHdr, ""); h.Get("Link") == "" {
		t.Fatal("expired observe entry still applied")
	}
}

// luredConfig's lure ids all carry the "rest1:" prefix.
func TestMCPLuresServedPerCall(t *testing.T) {
	srv, rec, _ := lureSetup(t, nil)
	defer srv.Close()
	rpc(t, srv.URL, agentHdr, "initialize", map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "test-agent", "version": "1"}})
	if got := lastEvent(rec).LuresServed; !slices.Equal(got, []string{"rest1:L1:mcp_instructions:3"}) {
		t.Fatal("initialize:", got)
	}
	rpc(t, srv.URL, agentHdr, "tools/call", map[string]any{"name": "list_internal_services", "arguments": map[string]any{}})
	if got := lastEvent(rec).LuresServed; !slices.Equal(got, []string{"rest1:L1:mcp_tool_result:3"}) {
		t.Fatal("bait tool call:", got)
	}
}

func TestBurnSourceGetsDripWithinCaps(t *testing.T) {
	srv, rec, rt := lureSetup(t, nil)
	defer srv.Close()
	rt.Reg.Apply(engaged(eng("203.0.113.9", contract.EngagementBurn, time.Hour)))

	start := time.Now()
	_, _, full := req(t, "GET", srv.URL+"/api/v2/records?page=1", otherHdr, "")
	if ev := lastEvent(rec); time.Since(start) > 500*time.Millisecond || ev.Tarpit == nil || ev.Tarpit.Bytes != int64(len(full)) {
		t.Fatalf("attribute source must get the page at once: %v %+v", time.Since(start), ev.Tarpit)
	}
	start = time.Now()
	_, _, dripped := req(t, "GET", srv.URL+"/api/v2/records?page=1", agentHdr, "")
	el := time.Since(start)
	ev := lastEvent(rec)
	// 4 KiB/s for at most the 1 s wall-time cap left: about 4 KiB, never the full page.
	if el < 800*time.Millisecond || el > 3*time.Second || ev.Tarpit == nil || ev.Tarpit.Bytes > 6000 ||
		ev.Tarpit.Bytes != int64(len(dripped)) || len(dripped) >= len(full) || !strings.HasPrefix(full, dripped) {
		t.Fatalf("burn drip: %v bytes=%d of %d", el, len(dripped), len(full))
	}
	// The wall-time cap is spent: the next tarpit response is refused, burn or not.
	_, _, b := req(t, "GET", srv.URL+"/api/v2/records?page=2", agentHdr, "")
	if strings.Contains(b, "total_pages") {
		t.Fatal("tarpit served past max_seconds:", b[:80])
	}
}

func TestBurnSourceThrottledFromSecondPageOnlyWhenEnvAllows(t *testing.T) {
	srv, _, rt := lureSetup(t, nil)
	defer srv.Close()
	rt.Reg.Apply(engaged(eng("203.0.113.9", contract.EngagementBurn, time.Hour)))
	var now time.Time
	for i := range 400 {
		at := time.Unix(1_800_000_000, 0).Add(time.Duration(i) * lure.ThrottleSlot)
		if th, _ := lure.ThrottledFrom("seed-rest1", "records:2", 2, lure.BurnThrottleMinDepth, at); th {
			now = at
			break
		}
	}
	if now.IsZero() {
		t.Fatal("no throttled window")
	}
	rt.SetLimiter(clockLimiter(&now))
	if c, _, _ := req(t, "GET", srv.URL+"/api/v2/records?page=2", otherHdr, ""); c != 200 {
		t.Fatal("attribute source throttled below ThrottleMinDepth:", c)
	}
	if c, h, _ := req(t, "GET", srv.URL+"/api/v2/records?page=2", agentHdr, ""); c != 429 || h.Get("Retry-After") == "" {
		t.Fatal("burn source not throttled on page 2:", c)
	}
	off := lure.NewLimiterWith(lure.Caps{Enabled: true, MaxBytes: 1 << 22, MaxSeconds: 3600, MaxConcurrent: 20, Throttle: false})
	off.Now = func() time.Time { return now }
	rt.SetLimiter(off)
	if c, _, _ := req(t, "GET", srv.URL+"/api/v2/records?page=2", agentHdr, ""); c != 200 {
		t.Fatal("DECOY_TARPIT_THROTTLE=false must win over burn:", c)
	}
}
