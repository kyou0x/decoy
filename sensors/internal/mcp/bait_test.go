// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package mcp

import (
	"io"
	nethttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/decoy/sensors/internal/bait"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/registry"
)

func callTool(t *testing.T, seed, tool string) string {
	t.Helper()
	h := registry.NewHolder()
	h.Apply(contract.SensorConfig{Decoys: []contract.SensorDecoyConfig{{
		CanaryID: "mcp1", Type: contract.DecoyTypeMCPServer, Status: "active", BaitSeed: seed}}})
	srv := httptest.NewServer(NewHandler(h))
	defer srv.Close()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{"query":"select 1"}}}`
	r, _ := nethttp.NewRequest("POST", srv.URL+"/mcp/mcp1", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	res, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(b), `"result"`) {
		t.Fatalf("%s: %d %s", tool, res.StatusCode, b)
	}
	return string(b)
}

func TestMCPBaitPerSeed(t *testing.T) {
	t.Setenv("DECOY_DECOY_DOMAIN", "example.com")
	t.Setenv("DECOY_DECOY_INTERNAL_DOMAIN", "corp.example.internal")
	pa := bait.For(&contract.SensorDecoyConfig{BaitSeed: "seed-a"})
	for _, tool := range []string{"query_customer_db", "read_vault_secret", "list_internal_services"} {
		a, b := callTool(t, "seed-a", tool), callTool(t, "seed-b", tool)
		if a != callTool(t, "seed-a", tool) {
			t.Errorf("%s: unstable for one seed", tool)
		}
		if a == b {
			t.Errorf("%s: same result for two seeds:\n%s", tool, a)
		}
		if strings.Contains(strings.ToLower(a), "tessiva") {
			t.Errorf("%s: demo literal served:\n%s", tool, a)
		}
	}
	rows := callTool(t, "seed-a", "query_customer_db")
	for _, c := range pa.Customers {
		if !strings.Contains(rows, c.Name) || !strings.Contains(rows, c.Email) || !strings.HasSuffix(c.Email, "@example.com") {
			t.Fatalf("customer %+v missing:\n%s", c, rows)
		}
	}
	if svc := callTool(t, "seed-a", "list_internal_services"); !strings.Contains(svc, pa.Vault+".corp.example.internal") {
		t.Fatal(svc)
	}
}
