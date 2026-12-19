// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"os"
	"testing"

	"github.com/decoy/sensors/internal/emit"
)

// The tests drive the router through httptest servers on loopback and set
// X-Forwarded-For to simulate distinct clients, as a trusted front proxy would.
func TestMain(m *testing.M) {
	nets, _ := emit.ParseCIDRs("127.0.0.0/8,::1")
	emit.SetTrustedProxies(nets)
	os.Exit(m.Run())
}
