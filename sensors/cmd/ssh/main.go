// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

// Command ssh runs the SSH honeypot listener.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/decoy/sensors/internal/client"
	"github.com/decoy/sensors/internal/config"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/lure"
	"github.com/decoy/sensors/internal/registry"
	sshd "github.com/decoy/sensors/internal/ssh"
)

const version = "0.1.0"

func main() {
	listen := config.Getenv("DECOY_LISTEN", "0.0.0.0:2222")
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if !config.HealthDial(listen) {
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("sensor", "ssh")
	if err := lure.ConfigureSharedLimiter(os.Getenv, log); err != nil {
		log.Error("tarpit state stays per process", "err", err)
	}
	token := os.Getenv("DECOY_SENSOR_TOKEN")
	if token == "" {
		log.Error("DECOY_SENSOR_TOKEN is empty; ingest calls will be rejected")
	}
	holder := registry.NewHolder()
	cl := client.New(client.Options{
		BaseURL: config.Getenv("DECOY_API_URL", "http://api:8000"), Token: token,
		Kind: contract.SensorKindSSH, Version: version, Log: log,
		OnConfig: func(cfg contract.SensorConfig) {
			holder.Apply(cfg)
			log.Info("config applied", "version", cfg.ConfigVersion, "decoys", len(cfg.Decoys))
		},
	})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go cl.Run(ctx)

	srv := &sshd.Server{Reg: holder, Out: cl, Log: log, Handoff: cl}
	if k := os.Getenv("DECOY_SSH_HOST_KEY"); k != "" {
		srv.HostKeyPEM = []byte(k)
	}
	log.Info("ssh listening", "addr", listen, "version", version)
	if err := srv.Serve(ctx, listen); err != nil {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}
