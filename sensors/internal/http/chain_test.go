// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

const (
	chainTok  = "dtk_parentsessiontoken"
	staticTok = "sk_live_staticdecoytoken"
	chainAKID = "AKIACHAINPARENT00001"
)

// chainHandoff answers chain requests for known parents only (like the control
// plane: 404 for a credential that is not a handoff credential).
type chainHandoff struct {
	mu    sync.Mutex
	known map[string]bool
	calls []contract.HandoffRequest
}

func (f *chainHandoff) Handoff(_ context.Context, r contract.HandoffRequest) (contract.HandoffResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r)
	if r.ParentPublicID == "" || !f.known[r.ParentPublicID] {
		return contract.HandoffResponse{}, errors.New("handoff: status 404")
	}
	user, pw, port := "svc-k3m9qa", "n4c8w2r7t5y1p6z3b9d2", 22
	return contract.HandoffResponse{HandoffID: "h-2", Kind: contract.HandoffKindPassword, CredentialLineage: "handoff:h-2",
		Username: &user, Password: &pw,
		Target: &contract.HandoffTarget{DecoyType: contract.DecoyTypeSSHService, Protocol: "ssh", Host: "bastion-01.example.com", Port: &port, Label: "bastion-01"}}, nil
}

func (f *chainHandoff) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func chainConfig() contract.SensorConfig {
	L3 := func(canaryID string, ch contract.LureChannel, text string) contract.SensorLure {
		return contract.SensorLure{Layer: contract.LureLayerL3, Channel: ch, LureID: canaryID + ":L3:" + string(ch) + ":0", Text: text}
	}
	return contract.SensorConfig{ConfigVersion: "v1", LureExemptCIDRs: []string{"192.0.2.0/24"},
		Decoys: []contract.SensorDecoyConfig{
			{CanaryID: "rest1", Type: contract.DecoyTypeRESTAPI, Status: "active", Hostname: sp("api.trap.localhost"),
				TokenSHA256: []string{canary.SHA256Hex(chainTok), canary.SHA256Hex(staticTok)},
				Lures:       []contract.SensorLure{L3("rest1", contract.LureChannelHTTPJSONNote, "Session credential {{credential}} works on {{host}}.")}},
			{CanaryID: "mcp1", Type: contract.DecoyTypeMCPServer, Status: "active", PathPrefix: sp("/mcp/mcp1"),
				Lures: []contract.SensorLure{L3("mcp1", contract.LureChannelMCPRegisterAgent, "credential {{credential}}")}},
			{CanaryID: "aws1", Type: contract.DecoyTypeAWSCredentials, Status: "active", AWSAccessKeyIDs: []string{chainAKID},
				Lures: []contract.SensorLure{L3("aws1", contract.LureChannelAWSSecretValue, "Rotated for {{host}}.")}},
		}}
}

func chainSetup(t *testing.T) (*httptest.Server, *emit.Recorder, *chainHandoff) {
	t.Helper()
	h := registry.NewHolder()
	h.Apply(chainConfig())
	rec := &emit.Recorder{}
	rt := NewRouter(h, rec, slog.Default())
	hf := &chainHandoff{known: map[string]bool{canary.SHA256Hex(chainTok): true, chainAKID: true}}
	rt.SetHandoff(hf)
	srv := httptest.NewServer(rt)
	t.Cleanup(srv.Close)
	return srv, rec, hf
}

func TestRESTChainBreadcrumb(t *testing.T) {
	srv, rec, hf := chainSetup(t)
	auth := func(tok string) map[string]string { return with(agentHdr, "Authorization", "Bearer "+tok) }

	code, _, body := req(t, "GET", srv.URL+"/v1/customers", auth(chainTok), "")
	var resp struct {
		Integrations map[string]map[string]any `json:"integrations"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil || code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	ssh := resp.Integrations["ssh"]
	if ssh["username"] != "svc-k3m9qa" || ssh["password"] != "n4c8w2r7t5y1p6z3b9d2" || ssh["host"] != "bastion-01.example.com" ||
		ssh["port"] != float64(22) || ssh["note"] != "Session credential n4c8w2r7t5y1p6z3b9d2 works on bastion-01.example.com." {
		t.Fatalf("integrations: %s", body)
	}
	call := hf.calls[0]
	if call.ParentPublicID != canary.SHA256Hex(chainTok) || call.Kind != "" || call.CanaryID != "rest1" || call.LureID != "rest1:L3:http_json_note:0" ||
		call.Src.IP != "203.0.113.9" || call.TriggerEventID != lastEvent(rec).EventID {
		t.Fatalf("chain request %+v (event %s)", call, lastEvent(rec).EventID)
	}

	// Detail responses carry it too; the cache keeps it to one control-plane call.
	if _, _, body = req(t, "GET", srv.URL+"/v1/customers/1001", auth(chainTok), ""); !strings.Contains(body, `"integrations"`) || hf.n() != 1 {
		t.Fatalf("calls=%d %s", hf.n(), body)
	}

	// The decoy's own static token is accepted but is not a chain credential: no
	// breadcrumb, and the refusal is cached.
	for range 2 {
		if _, _, body = req(t, "GET", srv.URL+"/v1/orders", auth(staticTok), ""); strings.Contains(body, "integrations") {
			t.Fatal("static token got a breadcrumb:", body)
		}
	}
	if hf.n() != 2 {
		t.Fatalf("refused chain request not cached: %d calls", hf.n())
	}

	// Unknown tokens and exempt sources never trigger a chain request.
	if code, _, _ = req(t, "GET", srv.URL+"/v1/customers", auth("dtk_unknown"), ""); code != 401 {
		t.Fatal(code)
	}
	ex := map[string]string{"X-Forwarded-For": "192.0.2.7", "Authorization": "Bearer " + chainTok}
	if _, _, body = req(t, "GET", srv.URL+"/v1/customers", ex, ""); strings.Contains(body, "integrations") {
		t.Fatal("exempt source got a breadcrumb:", body)
	}
	if hf.n() != 2 {
		t.Fatalf("unexpected chain requests: %+v", hf.calls)
	}
}

func TestMCPVaultChainBreadcrumb(t *testing.T) {
	srv, rec, hf := chainSetup(t)
	vault := map[string]any{"name": "read_vault_secret", "arguments": map[string]any{"path": "prod/ops"}}

	out := rpc(t, srv.URL, with(agentHdr, "Authorization", "Bearer "+chainTok), "tools/call", vault)
	if !strings.Contains(out, "password: n4c8w2r7t5y1p6z3b9d2") || !strings.Contains(out, "host: bastion-01.example.com") ||
		strings.Contains(out, "breakglass-admin") {
		t.Fatal(out)
	}
	if hf.n() != 1 || hf.calls[0].CanaryID != "mcp1" || hf.calls[0].TriggerEventID != lastEvent(rec).EventID {
		t.Fatalf("calls %+v event %s", hf.calls, lastEvent(rec).EventID)
	}

	// No token, an unknown token, or an exempt source: the canned secret only.
	for _, hdr := range []map[string]string{agentHdr, with(agentHdr, "Authorization", "Bearer dtk_unknown"),
		{"X-Forwarded-For": "192.0.2.7", "Authorization": "Bearer " + chainTok}} {
		if out = rpc(t, srv.URL, hdr, "tools/call", vault); strings.Contains(out, "n4c8w2r7t5y1p6z3b9d2") || !strings.Contains(out, "breakglass-admin") {
			t.Fatal(out)
		}
	}
	if hf.n() != 1 {
		t.Fatalf("unexpected chain requests: %+v", hf.calls)
	}
}

func TestAWSSecretsChainBreadcrumb(t *testing.T) {
	srv, _, hf := chainSetup(t)
	call := func(akid, target, body, ip string) string {
		h := map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=" + akid + "/20240901/us-east-1/secretsmanager/aws4_request, SignedHeaders=host, Signature=00",
			"X-Forwarded-For": ip, "X-Amz-Target": "secretsmanager." + target, "Content-Type": "application/x-amz-json-1.1"}
		_, _, b := req(t, "POST", srv.URL+"/", h, body)
		return b
	}
	list := call(chainAKID, "ListSecrets", "{}", "203.0.113.9")
	if !strings.Contains(list, `"Name":"prod/ssh/bastion-01"`) || !strings.Contains(list, "prod/db/primary") {
		t.Fatal(list)
	}
	val := call(chainAKID, "GetSecretValue", `{"SecretId":"prod/ssh/bastion-01"}`, "203.0.113.9")
	var sv struct{ SecretString string }
	_ = json.Unmarshal([]byte(val), &sv)
	var secret map[string]any
	if err := json.Unmarshal([]byte(sv.SecretString), &secret); err != nil ||
		secret["username"] != "svc-k3m9qa" || secret["password"] != "n4c8w2r7t5y1p6z3b9d2" || secret["note"] != "Rotated for bastion-01.example.com." {
		t.Fatal(val)
	}
	if hf.n() != 1 || hf.calls[0].ParentPublicID != chainAKID || hf.calls[0].CanaryID != "aws1" {
		t.Fatalf("calls %+v", hf.calls)
	}
	// Other secrets keep their canned value.
	if v := call(chainAKID, "GetSecretValue", `{"SecretId":"prod/db/primary"}`, "203.0.113.9"); !strings.Contains(v, `"Name":"prod/db/primary"`) || strings.Contains(v, "n4c8w2r7t5y1p6z3b9d2") {
		t.Fatal(v)
	}
	// Unknown key: 403; exempt source: no breadcrumb secret.
	if v := call("AKIAUNKNOWNKEY000001", "ListSecrets", "{}", "203.0.113.9"); !strings.Contains(v, "InvalidClientTokenId") {
		t.Fatal(v)
	}
	if v := call(chainAKID, "ListSecrets", "{}", "192.0.2.7"); strings.Contains(v, "bastion-01") {
		t.Fatal("exempt source got a breadcrumb:", v)
	}
	if hf.n() != 1 {
		t.Fatalf("unexpected chain requests: %+v", hf.calls)
	}
}
