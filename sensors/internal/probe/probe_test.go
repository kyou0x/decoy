// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package probe

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRunClassifiesOutcomes(t *testing.T) {
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	present := filepath.Join(t.TempDir(), "docker.sock")
	if err := os.WriteFile(present, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rep := Run([]Target{
		{Label: "open", Addr: open.Addr().String()},
		{Label: "closed", Addr: closedAddr},
	}, []string{present, filepath.Join(t.TempDir(), "missing.sock")}, 2*time.Second)

	if rep.Targets[0].Outcome != Connected {
		t.Fatalf("open port: %+v", rep.Targets[0])
	}
	// A refusal proves a route exists: the preflight treats it as reachable.
	if rep.Targets[1].Outcome != Refused {
		t.Fatalf("closed port: %+v", rep.Targets[1])
	}
	if !rep.Paths[0].Exists || rep.Paths[1].Exists {
		t.Fatalf("paths %+v", rep.Paths)
	}
}

func TestDefaultGateway(t *testing.T) {
	table := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t0012A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n" +
		"eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\n"
	path := filepath.Join(t.TempDir(), "route")
	if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	if gw := DefaultGateway(path); gw != "192.168.0.1" {
		t.Fatalf("gateway %q", gw)
	}
	if DefaultGateway(filepath.Join(t.TempDir(), "none")) != "" {
		t.Fatal("missing table must yield no gateway")
	}
}
