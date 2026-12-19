// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Package config reads sensor settings from the environment.
package config

import (
	"net"
	"os"
	"time"
)

func Getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// HealthDial dials the port of listen on loopback; used by `healthcheck`.
func HealthDial(listen string) bool {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 2*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Domain is the public org domain used to build decoy emails and hosts.
func Domain() string { return Getenv("DECOY_DECOY_DOMAIN", "corp.example.com") }

// InternalDomain is the internal DNS domain used in decoy service URLs.
func InternalDomain() string { return Getenv("DECOY_DECOY_INTERNAL_DOMAIN", "corp.internal") }
