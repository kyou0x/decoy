// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package ssh

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/emit"
)

// cellDialTimeout keeps the fallback fast when a routed cell is gone.
const cellDialTimeout = 2 * time.Second

// relayToCell hands a routed source's TCP connection to its honeynet cell's SSH server (raw
// relay: the attacker talks to the cell host directly; host telemetry records what happens).
// It returns false, without touching nc, when the source has no live cell or the cell does
// not accept the connection, so the caller serves the normal fake shell instead.
func (s *Server) relayToCell(nc net.Conn, src contract.EventSource) bool {
	route := s.Reg.Get().CellFor(src.IP, time.Now())
	if route == nil || route.SSHUpstream == nil || *route.SSHUpstream == "" {
		return false
	}
	up, err := net.DialTimeout("tcp", *route.SSHUpstream, cellDialTimeout)
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("honeynet cell unreachable, serving the fake shell", "cell", route.CellID, "err", err)
		}
		return false
	}
	start := time.Now()
	ev := emit.New(contract.ProtocolSSH, contract.ActionSSHConnect, src)
	ev.CellID = contract.StrPtr(route.CellID)
	ev.Response = &contract.ResponseDetails{Status: 0}
	s.Out.Emit(ev)

	// The route's TTL bounds the relayed session even if the next config pull is late.
	stop := time.AfterFunc(time.Until(route.ExpiresAt.Time), func() {
		_ = nc.Close()
		_ = up.Close()
	})
	defer stop.Stop()
	pipe(nc, up)
	if s.Log != nil {
		s.Log.Info("honeynet relay closed", "cell", route.CellID, "src", src.IP, "seconds", int(time.Since(start).Seconds()))
	}
	return true
}

// pipe copies both ways until either side closes, then closes both.
func pipe(a, b net.Conn) {
	var once sync.Once
	closeBoth := func() {
		_ = a.Close()
		_ = b.Close()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		once.Do(closeBoth)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		once.Do(closeBoth)
	}()
	wg.Wait()
}
