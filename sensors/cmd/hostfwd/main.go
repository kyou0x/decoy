// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Command hostfwd is the honeynet sensor: it follows Falco or Tetragon JSON output on the
// honeynet host and forwards cell telemetry to the signed ingest API as protocol "host"
// events, attributed to each cell's attacker through the pulled cell routes.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/decoy/sensors/internal/client"
	"github.com/decoy/sensors/internal/config"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/hostfwd"
	"github.com/decoy/sensors/internal/registry"
)

const version = "0.1.0"

func main() {
	path := config.Getenv("DECOY_HOSTFWD_FILE", "/var/log/decoy-honeynet/events.json")
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if _, err := os.Stat(path); err != nil {
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("sensor", "honeynet")
	source := config.Getenv("DECOY_HOSTFWD_SOURCE", "falco")
	parse, ok := hostfwd.ParserFor(source)
	if !ok {
		log.Error("DECOY_HOSTFWD_SOURCE must be falco or tetragon", "value", source)
		os.Exit(2)
	}
	perSec, err := strconv.Atoi(config.Getenv("DECOY_HOSTFWD_MAX_EVENTS_PER_SEC", "50"))
	if err != nil {
		perSec = 50
	}
	token := os.Getenv("DECOY_SENSOR_TOKEN")
	if token == "" {
		log.Error("DECOY_SENSOR_TOKEN is empty; ingest calls will be rejected")
	}
	holder := registry.NewHolder()
	cl := client.New(client.Options{
		BaseURL: config.Getenv("DECOY_API_URL", "http://api:8000"), Token: token,
		Kind: contract.SensorKindHoneynet, Version: version, Log: log,
		OnConfig: func(cfg contract.SensorConfig) {
			holder.Apply(cfg)
			log.Info("config applied", "version", cfg.ConfigVersion, "cells", len(cfg.HoneynetRoutes))
		},
	})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go cl.Run(ctx)

	lim := &hostfwd.Limiter{PerSecond: perSec}
	var unattributed int64
	fromStart := config.Getenv("DECOY_HOSTFWD_FROM_START", "false") == "true"
	log.Info("following host telemetry", "file", path, "source", source, "version", version)
	err = hostfwd.Follow(ctx, path, fromStart, 500*time.Millisecond, func(line []byte) {
		obs, ok := parse(line)
		if !ok {
			return
		}
		ev, ok := hostfwd.ToEvent(obs, holder.Get())
		if !ok {
			unattributed++
			if unattributed%1000 == 1 {
				log.Info("dropping telemetry of containers outside running cells", "count", unattributed)
			}
			return
		}
		if lim.Allow(*ev.CellID, time.Now()) {
			cl.Emit(ev)
		}
	})
	if err != nil && ctx.Err() == nil {
		log.Error("follow", "err", err)
		os.Exit(1)
	}
}
