// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Command hnprobe is the honeynet preflight probe (`decoy doctor --high-interaction`). It
// runs inside a sandboxed probe container, tries TCP connections and path lookups, and
// prints one JSON line with the outcome of each. It never sends data on a connection.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/decoy/sensors/internal/probe"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	var connects, paths multi
	timeout := flag.Int("timeout", 3, "connect timeout in seconds")
	gwPorts := flag.String("gateway-ports", "", "comma-separated ports to try on the default gateway")
	flag.Var(&connects, "connect", "ip:port to try (repeatable)")
	flag.Var(&paths, "path", "path whose existence to report (repeatable)")
	flag.Parse()

	gw := probe.DefaultGateway("/proc/net/route")
	targets := make([]probe.Target, 0, len(connects))
	for _, c := range connects {
		targets = append(targets, probe.Target{Label: c, Addr: c})
	}
	for _, p := range strings.Split(*gwPorts, ",") {
		if p = strings.TrimSpace(p); p != "" && gw != "" {
			targets = append(targets, probe.Target{Label: "gateway:" + p, Addr: gw + ":" + p})
		}
	}
	report := probe.Run(targets, paths, time.Duration(*timeout)*time.Second)
	report.Gateway = gw
	if b, err := os.ReadFile("/proc/version"); err == nil {
		report.Kernel = strings.TrimSpace(string(b))
	}
	out, _ := json.Marshal(report)
	fmt.Println(string(out))
}
