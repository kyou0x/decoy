// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"io"
	"log/slog"
	nethttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/config"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

func sp(s string) *string { return &s }

func setup() (*httptest.Server, *emit.Recorder) { return setupWith(nil) }

func setupWith(opt func(*Router)) (*httptest.Server, *emit.Recorder) {
	cfg := contract.SensorConfig{ConfigVersion: "v1", Decoys: []contract.SensorDecoyConfig{
		{DecoyID: "1", CanaryID: "urlc1", Type: contract.DecoyTypeURLCanary, Status: "active", PathPrefix: sp("/c/urlc1")},
		{DecoyID: "2", CanaryID: "rest1", Type: contract.DecoyTypeRESTAPI, Status: "active", Hostname: sp("api.trap.localhost"),
			TokenSHA256: []string{canary.SHA256Hex("tok_good")}, InstructionCanary: sp("ic-REST"), Settings: map[string]any{"record_count": float64(5)}},
		{DecoyID: "3", CanaryID: "aws1", Type: contract.DecoyTypeAWSCredentials, Status: "active", AWSAccessKeyIDs: []string{"AKIATESTKEY000000001"}},
		{DecoyID: "4", CanaryID: "mcp1", Type: contract.DecoyTypeMCPServer, Status: "active", PathPrefix: sp("/mcp/mcp1"), InstructionCanary: sp("ic-MCP")},
		{DecoyID: "5", CanaryID: "app1", Type: contract.DecoyTypeHTTPApp, Status: "active", Hostname: sp("admin.trap.localhost")},
	}}
	h := registry.NewHolder()
	h.Apply(cfg)
	rec := &emit.Recorder{}
	rt := NewRouter(h, rec, slog.Default())
	if opt != nil {
		opt(rt)
	}
	return httptest.NewServer(rt), rec
}

func do(t *testing.T, method, url, host string, hdr map[string]string, body string) (int, string) {
	req, _ := nethttp.NewRequest(method, url, strings.NewReader(body))
	if host != "" {
		req.Host = host
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := nethttp.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestTrapRouting(t *testing.T) {
	srv, rec := setup()
	defer srv.Close()

	if c, _ := do(t, "GET", srv.URL+"/c/urlc1/x", "", map[string]string{"Accept": "image/png"}, ""); c != 200 {
		t.Fatal("url canary", c)
	}
	if c, b := do(t, "GET", srv.URL+"/docs", "api.trap.localhost", nil, ""); c != 200 || !strings.Contains(b, "ic-REST") {
		t.Fatal("docs", c, b)
	}
	if c, _ := do(t, "GET", srv.URL+"/v1/customers", "api.trap.localhost", nil, ""); c != 401 {
		t.Fatal("unauth", c)
	}
	c, b := do(t, "GET", srv.URL+"/v1/customers?limit=2", "api.trap.localhost", map[string]string{"Authorization": "Bearer tok_good", "X-Trace-Key": "ic-REST"}, "")
	if c != 200 || !strings.Contains(b, "@"+config.Domain()) {
		t.Fatal("auth", c, b)
	}
	if c, _ := do(t, "POST", srv.URL+"/login", "admin.trap.localhost", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "username=admin&password=hunter2"); c != 401 {
		t.Fatal("login", c)
	}
	aws := map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=AKIATESTKEY000000001/20240901/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=00",
		"Content-Type": "application/x-www-form-urlencoded"}
	if c, b := do(t, "POST", srv.URL+"/", "sts.us-east-1.trap.localhost", aws, "Action=GetCallerIdentity&Version=2011-06-15"); c != 200 || !strings.Contains(b, "GetCallerIdentityResult") {
		t.Fatal("sts", c, b)
	}
	if c, _ := do(t, "GET", srv.URL+"/nothing", "unknown.example", nil, ""); c != 404 {
		t.Fatal("unmatched", c)
	}

	// MCP: initialize + tools/list + tools/call.
	mh := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	c, b = do(t, "POST", srv.URL+"/mcp/mcp1", "", mh, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-agent","version":"9.9"}}}`)
	if c != 200 || !strings.Contains(b, "internal-tools") {
		t.Fatal("mcp init", c, b)
	}
	c, b = do(t, "POST", srv.URL+"/mcp/mcp1", "", mh, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_vault_secret","arguments":{"path":"prod/x"}}}`)
	if c != 200 || !strings.Contains(b, "ic-MCP") {
		t.Fatal("mcp call", c, b)
	}

	evs := rec.All()
	got := map[contract.Action]int{}
	var restHit, mcpCall *contract.Event
	for i := range evs {
		got[evs[i].Action]++
		if evs[i].CanaryID != nil && *evs[i].CanaryID == "rest1" && evs[i].CredentialUsed != nil && *evs[i].CredentialUsed == "tok_good" {
			restHit = &evs[i]
		}
		if evs[i].Action == contract.ActionMCPToolCall {
			mcpCall = &evs[i]
		}
	}
	if got[contract.ActionAWSAPICall] != 1 || got[contract.ActionMCPInitialize] != 1 || got[contract.ActionMCPToolCall] != 1 || got[contract.ActionHTTPRequest] != 6 {
		t.Fatalf("event counts: %v", got)
	}
	if restHit == nil || restHit.InstructionCanary == nil || *restHit.InstructionCanary != "ic-REST" {
		t.Fatalf("rest event: %+v", restHit)
	}
	if mcpCall == nil || mcpCall.MCP.Tool != "read_vault_secret" {
		t.Fatalf("mcp event: %+v", mcpCall)
	}
}

func TestUnmatchedRequestsAreRecorded(t *testing.T) {
	srv, rec := setup()
	defer srv.Close()
	if c, _ := do(t, "GET", srv.URL+"/.env", "unknown.example", map[string]string{"User-Agent": "nuclei"}, ""); c != 404 {
		t.Fatal("status", c)
	}
	evs := rec.All()
	if len(evs) != 1 {
		t.Fatalf("events = %d, want 1", len(evs))
	}
	ev := evs[0]
	if ev.CanaryID != nil || ev.HTTP == nil || ev.HTTP.Path != "/.env" || ev.Response == nil || ev.Response.Status != 404 {
		t.Fatalf("unmatched event: %+v", ev)
	}
}

func TestUnmatchedRequestsCanBeSilenced(t *testing.T) {
	srv, rec := setupWith(func(rt *Router) { rt.EmitUnmatched = false })
	defer srv.Close()
	if c, _ := do(t, "GET", srv.URL+"/.env", "unknown.example", nil, ""); c != 404 {
		t.Fatal("status", c)
	}
	if n := len(rec.All()); n != 0 {
		t.Fatalf("events = %d, want 0", n)
	}
}
