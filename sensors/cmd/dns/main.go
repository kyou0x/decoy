// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Command dns runs the authoritative DNS sensor for the workspace's decoy zone.
package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/decoy/sensors/internal/client"
	"github.com/decoy/sensors/internal/config"
	"github.com/decoy/sensors/internal/contract"
	dnsd "github.com/decoy/sensors/internal/dns"
)

const version = "0.1.0"

func main() {
	listen := config.Getenv("DECOY_DNS_LISTEN", "0.0.0.0:5353")
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if !config.HealthDial(listen) {
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("sensor", "dns")
	token := os.Getenv("DECOY_SENSOR_TOKEN")
	if token == "" {
		log.Error("DECOY_SENSOR_TOKEN is empty; ingest calls will be rejected")
	}
	holder := dnsd.NewHolder()
	cl := client.New(client.Options{
		BaseURL: config.Getenv("DECOY_API_URL", "http://api:8000"), Token: token,
		Kind: contract.SensorKindDNS, Version: version, Log: log,
		OnConfig: func(cfg contract.SensorConfig) {
			holder.Apply(cfg)
			st := holder.Get()
			if st.Zone == "" {
				log.Warn("no DNS zone set for this workspace; every query is refused")
			}
			log.Info("config applied", "version", cfg.ConfigVersion, "zone", st.Zone, "canaries", len(st.Canaries))
		},
	})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go cl.Run(ctx)

	rate := envFloat(log, "DECOY_DNS_RATE_LIMIT", 20)
	srv := &dnsd.Server{
		State: holder, Out: cl, Log: log,
		Limit: dnsd.NewLimiter(rate, envFloat(log, "DECOY_DNS_RATE_BURST", 2*rate)),
		Answers: dnsd.Answers{
			A:      envAddr(log, "DECOY_DNS_ANSWER_A", true),
			AAAA:   envAddr(log, "DECOY_DNS_ANSWER_AAAA", false),
			NSName: os.Getenv("DECOY_DNS_NS"),
			NSA:    envAddr(log, "DECOY_DNS_NS_A", true),
			NSAAAA: envAddr(log, "DECOY_DNS_NS_AAAA", false),
			TTL:    uint32(envFloat(log, "DECOY_DNS_TTL", 60)),
		},
	}
	log.Info("dns listening", "addr", listen, "version", version, "rate_limit", rate)
	if err := srv.Serve(ctx, listen); err != nil {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}

// envAddr parses an optional IPv4 (v4=true) or IPv6 address; invalid values are ignored.
func envAddr(log *slog.Logger, key string, v4 bool) netip.Addr {
	v := os.Getenv(key)
	if v == "" {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(v)
	if err != nil || a.Unmap().Is4() != v4 {
		log.Error("ignoring invalid address", "env", key, "value", v)
		return netip.Addr{}
	}
	return a.Unmap()
}

func envFloat(log *slog.Logger, key string, def float64) float64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		log.Error("ignoring invalid number", "env", key, "value", v)
		return def
	}
	return f
}
