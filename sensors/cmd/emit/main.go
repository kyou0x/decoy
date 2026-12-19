// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Command emit is a dev tool: it pulls the sensor config and sends a signed
// sample batch to DECOY_API_URL (env DECOY_SENSOR_TOKEN is the signing key).
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/decoy/sensors/internal/client"
	"github.com/decoy/sensors/internal/config"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
)

func main() {
	cl := client.New(client.Options{
		BaseURL: config.Getenv("DECOY_API_URL", "http://localhost:8000"),
		Token:   os.Getenv("DECOY_SENSOR_TOKEN"),
		Kind:    contract.SensorKindTrap, Version: "emit-dev",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg, err := cl.FetchConfig(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(1)
	}
	fmt.Printf("sensor %s config %s decoys=%d\n", cfg.SensorID, cfg.ConfigVersion, len(cfg.Decoys))
	var canaryID *string
	if len(cfg.Decoys) > 0 {
		canaryID = contract.StrPtr(cfg.Decoys[0].CanaryID)
	}
	src := contract.EventSource{IP: "198.51.100.23", Port: 40222}
	e1 := emit.New(contract.ProtocolHTTP, contract.ActionHTTPRequest, src)
	e1.CanaryID = canaryID
	e1.HTTP = &contract.HTTPDetails{Method: "GET", Host: "api.trap.localhost", Path: "/openapi.json", Headers: map[string]string{"User-Agent": "python-httpx/0.27"}}
	e1.Response = &contract.ResponseDetails{Status: 200, LatencyMS: 42}
	e2 := emit.New(contract.ProtocolAWS, contract.ActionAWSAPICall, src)
	e2.CanaryID = canaryID
	// AKIAIOSFODNN7EXAMPLE is AWS's documented example key id; this dev tool emits fake events.
	e2.AWS = &contract.AWSDetails{Service: "sts", Operation: "GetCallerIdentity", AccessKeyID: "AKIAIOSFODNN7EXAMPLE", Region: "us-east-1"} // #nosec G101
	e2.CredentialUsed = contract.StrPtr("AKIAIOSFODNN7EXAMPLE")
	e2.Response = &contract.ResponseDetails{Status: 200, LatencyMS: 55}
	e3 := emit.New(contract.ProtocolMCP, contract.ActionMCPToolCall, src)
	e3.CanaryID = canaryID
	e3.MCP = &contract.MCPDetails{ClientName: "sample-agent", ClientVersion: "1.0", Method: "tools/call", Tool: "read_vault_secret", Arguments: map[string]any{"path": "prod/breakglass"}}
	e3.Response = &contract.ResponseDetails{Status: 0, LatencyMS: 12}

	retry, err := cl.SendBatch(ctx, []contract.Event{e1, e2, e3})
	if err != nil {
		fmt.Fprintf(os.Stderr, "events (retryable=%v): %v\n", retry, err)
		os.Exit(1)
	}
	fmt.Println("sent 3 events")
}
