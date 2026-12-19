// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package db

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

func TestStartupCapture(t *testing.T) {
	h := registry.NewHolder()
	h.Apply(contract.SensorConfig{Decoys: []contract.SensorDecoyConfig{{CanaryID: "db1", Type: contract.DecoyTypeDBCredentials, Status: "active", Settings: map[string]any{"username": "app_rw"}}}})
	rec := &emit.Recorder{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&Listener{Reg: h, Out: rec, Log: slog.Default()}).Serve(ctx, addr)
	time.Sleep(100 * time.Millisecond)

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	params := []byte("user\x00app_rw\x00database\x00prod\x00application_name\x00psql\x00\x00")
	msg := make([]byte, 8, 8+len(params))
	binary.BigEndian.PutUint32(msg[0:], uint32(8+len(params)))
	binary.BigEndian.PutUint32(msg[4:], protoV3)
	_, _ = c.Write(append(msg, params...))
	buf := make([]byte, 9)
	if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 'R' {
		t.Fatal("no auth request", err)
	}
	pw := []byte("secret\x00")
	p := make([]byte, 5, 5+len(pw))
	p[0] = 'p'
	binary.BigEndian.PutUint32(p[1:], uint32(4+len(pw)))
	_, _ = c.Write(append(p, pw...))
	resp, _ := io.ReadAll(c)
	if len(resp) == 0 || resp[0] != 'E' {
		t.Fatalf("expected ErrorResponse, got %q", resp)
	}
	evs := rec.All()
	if len(evs) != 1 || evs[0].DB.Username != "app_rw" || evs[0].DB.Database != "prod" || *evs[0].CanaryID != "db1" || *evs[0].CredentialUsed != "app_rw:secret" {
		t.Fatalf("%+v", evs)
	}
}
