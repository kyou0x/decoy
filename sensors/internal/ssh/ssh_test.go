// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package ssh

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/canary"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
	gossh "golang.org/x/crypto/ssh"
)

func TestSSHAuthAndShell(t *testing.T) {
	h := registry.NewHolder()
	h.Apply(contract.SensorConfig{Decoys: []contract.SensorDecoyConfig{{
		CanaryID: "ssh1", Type: contract.DecoyTypeSSHService, Status: "active",
		Credentials: []contract.SensorCredential{{Username: "deploy", PasswordSHA256: canary.SHA256Hex("pw")}},
	}}})
	rec := &emit.Recorder{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&Server{Reg: h, Out: rec, Log: slog.Default()}).Serve(ctx, addr)
	time.Sleep(200 * time.Millisecond)

	n := 0
	cc := &gossh.ClientConfig{User: "deploy", Auth: []gossh.AuthMethod{gossh.RetryableAuthMethod(gossh.PasswordCallback(func() (string, error) { n++; return map[int]string{1: "wrong", 2: "pw"}[n], nil }), 3)},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}
	c, err := gossh.Dial("tcp", addr, cc)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, _ := c.NewSession()
	out, err := s.Output("whoami")
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "deploy" {
		t.Fatalf("out=%q", out)
	}
	time.Sleep(100 * time.Millisecond)
	var auth, cmd int
	for _, e := range rec.All() {
		switch e.Action {
		case contract.ActionSSHAuth:
			auth++
		case contract.ActionSSHCommand:
			cmd++
		}
	}
	if auth != 2 || cmd != 1 {
		t.Fatalf("auth=%d cmd=%d", auth, cmd)
	}
}
