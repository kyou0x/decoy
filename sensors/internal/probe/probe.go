// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package probe implements the honeynet preflight probe: TCP reachability and path checks.
package probe

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Outcomes. "connected" and "refused" prove a route (a handshake or a reset came back).
const (
	Connected   = "connected"
	Refused     = "refused"
	Timeout     = "timeout"
	Unreachable = "unreachable"
	Failed      = "error"
)

type Target struct {
	Label string // as requested ("ip:port", "gateway:2375")
	Addr  string // dialed address
}

type TargetResult struct {
	Target  string `json:"target"`
	Addr    string `json:"addr"`
	Outcome string `json:"outcome"`
	Error   string `json:"error,omitempty"`
}

type PathResult struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
}

type Report struct {
	Kernel  string         `json:"kernel"`
	Gateway string         `json:"gateway"`
	Targets []TargetResult `json:"targets"`
	Paths   []PathResult   `json:"paths"`
}

// Classify maps a dial error to an outcome.
func Classify(err error) string {
	if err == nil {
		return Connected
	}
	for _, e := range refusedErrnos {
		if errors.Is(err, e) {
			return Refused
		}
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return Unreachable
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return Timeout
	}
	return Failed
}

// Run dials every target concurrently (connections are closed immediately, nothing is sent)
// and stats every path.
func Run(targets []Target, paths []string, timeout time.Duration) Report {
	rep := Report{Targets: make([]TargetResult, len(targets)), Paths: []PathResult{}}
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", t.Addr, timeout)
			if c != nil {
				_ = c.Close()
			}
			r := TargetResult{Target: t.Label, Addr: t.Addr, Outcome: Classify(err)}
			if err != nil {
				r.Error = err.Error()
			}
			rep.Targets[i] = r
		}(i, t)
	}
	wg.Wait()
	for _, p := range paths {
		_, err := os.Lstat(p)
		rep.Paths = append(rep.Paths, PathResult{Path: p, Exists: err == nil})
	}
	return rep
}

// DefaultGateway reads the IPv4 default gateway from a /proc/net/route table ("" if none).
func DefaultGateway(routeFile string) string {
	f, err := os.Open(routeFile) // #nosec G304 -- fixed /proc path
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, binary.LittleEndian.Uint32(raw))
		return ip.String()
	}
	return ""
}
