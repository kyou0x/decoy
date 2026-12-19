// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package ssh

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
	"github.com/decoy/sensors/internal/registry"
)

func relayServer(upstream string) (*Server, *emit.Recorder) {
	h := registry.NewHolder()
	h.Apply(contract.SensorConfig{HoneynetRoutes: []contract.HoneynetRoute{{
		CellID: "cell-1", SrcIPs: []string{"192.0.2.10"}, SSHUpstream: &upstream,
		ExpiresAt: contract.Timestamp{Time: time.Now().Add(time.Hour)},
	}}})
	rec := &emit.Recorder{}
	return &Server{Reg: h, Out: rec, Log: slog.Default()}, rec
}

func TestRelayFallsBackWhenCellMissing(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	s, rec := relayServer(addr)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if s.relayToCell(a, contract.EventSource{IP: "192.0.2.10"}) {
		t.Fatal("relayed to a cell that refuses connections")
	}
	if len(rec.All()) != 0 {
		t.Fatal("no event expected before the normal SSH flow")
	}
	if s.relayToCell(a, contract.EventSource{IP: "198.51.100.7"}) {
		t.Fatal("unrouted source relayed")
	}
}

func TestRelayPipesToCell(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		c, err := up.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_cell\r\n"))
	}()
	s, rec := relayServer(up.Addr().String())
	client, side := net.Pipe()
	done := make(chan bool, 1)
	go func() { done <- s.relayToCell(side, contract.EventSource{IP: "192.0.2.10"}) }()
	banner := make([]byte, 22)
	if _, err := io.ReadFull(client, banner); err != nil || string(banner) != "SSH-2.0-OpenSSH_cell\r\n" {
		t.Fatalf("banner %q %v", banner, err)
	}
	_ = client.Close()
	if !<-done {
		t.Fatal("relay not taken")
	}
	evs := rec.All()
	if len(evs) != 1 || evs[0].Action != contract.ActionSSHConnect || evs[0].CellID == nil || *evs[0].CellID != "cell-1" {
		t.Fatalf("events %+v", evs)
	}
}
