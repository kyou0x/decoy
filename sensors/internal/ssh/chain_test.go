// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package ssh

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
	gossh "golang.org/x/crypto/ssh"
)

// chainHandoff hands a database breadcrumb to svc-db and an AWS one to svc-aws;
// any other parent is not a chain credential (404).
type chainHandoff struct {
	mu    sync.Mutex
	calls []contract.HandoffRequest
}

func (f *chainHandoff) Handoff(_ context.Context, r contract.HandoffRequest) (contract.HandoffResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r)
	str := func(s string) *string { return &s }
	port := 5432
	switch r.ParentPublicID {
	case "svc-db":
		return contract.HandoffResponse{Kind: contract.HandoffKindPassword, Username: str("svc-p2q8xk"), Password: str("dbsecretdbsecret0001"),
			Target: &contract.HandoffTarget{DecoyType: contract.DecoyTypeDBCredentials, Protocol: "postgresql", Host: "db.example.com", Port: &port, Label: "ledger"}}, nil
	case "svc-aws":
		port = 443
		return contract.HandoffResponse{Kind: contract.HandoffKindAWSAccessKey, AccessKeyID: str("AKIACHAINCHILD000001"), SecretAccessKey: str("c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"),
			Target: &contract.HandoffTarget{DecoyType: contract.DecoyTypeAWSCredentials, Protocol: "aws", Host: "aws.example.com", Port: &port, Label: "default", URL: str("https://aws.example.com")}}, nil
	}
	return contract.HandoffResponse{}, errors.New("handoff: status 404")
}

func chainSSHConfig() contract.SensorConfig {
	cred := func(u, p string) contract.SensorCredential {
		return contract.SensorCredential{Username: u, PasswordSHA256: canary.SHA256Hex(p)}
	}
	return contract.SensorConfig{
		Decoys: []contract.SensorDecoyConfig{{
			CanaryID: "ssh1", Type: contract.DecoyTypeSSHService, Status: "active",
			Credentials: []contract.SensorCredential{cred("deploy", "pw"), cred("svc-db", "pw-db"), cred("svc-aws", "pw-aws")},
			Lures: []contract.SensorLure{{Layer: contract.LureLayerL3, Channel: contract.LureChannelSSHFile, LureID: "ssh1:L3:ssh_file:0",
				Text: "# service account\nRead-only account for {{host}}."}},
		}},
		LureExemptUserAgents: []string{"exemptclient"},
	}
}

func dialChain(t *testing.T, hf *chainHandoff, user, pass, clientVer string) (*gossh.Client, *emit.Recorder) {
	t.Helper()
	h := registry.NewHolder()
	h.Apply(chainSSHConfig())
	rec := &emit.Recorder{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go (&Server{Reg: h, Out: rec, Log: slog.Default(), Handoff: hf}).Serve(ctx, addr)
	time.Sleep(200 * time.Millisecond)
	cc := &gossh.ClientConfig{User: user, Auth: []gossh.AuthMethod{gossh.Password(pass)}, ClientVersion: clientVer,
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}
	c, err := gossh.Dial("tcp", addr, cc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, rec
}

func TestSSHChainBreadcrumbFiles(t *testing.T) {
	hf := &chainHandoff{}
	c, rec := dialChain(t, hf, "svc-db", "pw-db", "SSH-2.0-agentclient")
	out := run(t, c, "cat /home/deploy/.pgpass")
	if !strings.Contains(out, "db.example.com:5432:ledger:svc-p2q8xk:dbsecretdbsecret0001\n") || !strings.Contains(out, "# Read-only account for db.example.com.") {
		t.Fatal("pgpass:", out)
	}
	if ls := run(t, c, "ls -a /home/deploy"); !strings.Contains(ls, ".pgpass") {
		t.Fatal("ls:", ls)
	}
	var connect contract.Event
	for _, e := range rec.All() {
		if e.Action == contract.ActionSSHConnect {
			connect = e
		}
	}
	if len(hf.calls) != 1 || hf.calls[0].ParentPublicID != "svc-db" || hf.calls[0].Kind != "" || hf.calls[0].TriggerEventID != connect.EventID {
		t.Fatalf("calls %+v connect %s", hf.calls, connect.EventID)
	}

	c, _ = dialChain(t, hf, "svc-aws", "pw-aws", "SSH-2.0-agentclient")
	out = run(t, c, "cat /home/deploy/.aws/credentials")
	if !strings.Contains(out, "[default]\naws_access_key_id = ") || !strings.Contains(out, "[prod]\naws_access_key_id = AKIACHAINCHILD000001\n") ||
		!strings.Contains(out, "endpoint_url = https://aws.example.com") {
		t.Fatal("aws credentials:", out)
	}
}

func TestSSHChainNoBreadcrumb(t *testing.T) {
	hf := &chainHandoff{}
	// The decoy's own credential is accepted but is not a chain credential.
	c, _ := dialChain(t, hf, "deploy", "pw", "SSH-2.0-agentclient")
	if out := run(t, c, "ls -a /home/deploy"); strings.Contains(out, ".pgpass") || strings.Contains(out, "notes/") {
		t.Fatal("static credential got a breadcrumb:", out)
	}
	// Exempt clients never trigger a chain request.
	c, _ = dialChain(t, hf, "svc-db", "pw-db", "SSH-2.0-exemptclient")
	if out := run(t, c, "cat /home/deploy/.pgpass"); strings.Contains(out, "dbsecret") {
		t.Fatal("exempt client got a breadcrumb:", out)
	}
	if len(hf.calls) != 1 || hf.calls[0].ParentPublicID != "deploy" {
		t.Fatalf("calls %+v", hf.calls)
	}
}
