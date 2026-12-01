// Command trap runs the HTTP, AWS-like, MCP, and DB decoy listeners.
package main

import (
	"context"
	"log/slog"
	"net"
	nethttp "net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/decoy/sensors/internal/client"
	"github.com/decoy/sensors/internal/config"
	"github.com/decoy/sensors/internal/contract"
	"github.com/decoy/sensors/internal/db"
	trapHTTP "github.com/decoy/sensors/internal/http"
	"github.com/decoy/sensors/internal/registry"
)

const version = "0.1.0"

func main() {
	listen := config.Getenv("DECOY_LISTEN", "0.0.0.0:8081")
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if !config.HealthDial(listen) {
			os.Exit(1)
		}
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("sensor", "trap")
	token := os.Getenv("DECOY_SENSOR_TOKEN")
	if token == "" {
		log.Error("DECOY_SENSOR_TOKEN is empty; ingest calls will be rejected")
	}
	holder := registry.NewHolder()
	cl := client.New(client.Options{
		BaseURL: config.Getenv("DECOY_API_URL", "http://api:8000"), Token: token,
		Kind: contract.SensorKindTrap, Version: version, Log: log,
		OnConfig: func(cfg contract.SensorConfig) {
			holder.Apply(cfg)
			log.Info("config applied", "version", cfg.ConfigVersion, "decoys", len(cfg.Decoys))
		},
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go cl.Run(ctx)

	dbAddr := config.Getenv("DECOY_DB_LISTEN", "0.0.0.0:5433")
	go func() {
		l := &db.Listener{Reg: holder, Out: cl, Log: log}
		if err := l.Serve(ctx, dbAddr); err != nil {
			log.Error("db listener", "err", err)
		}
	}()

	router := trapHTTP.NewRouter(holder, cl, log)
	router.SetHandoff(cl)
	srv := &nethttp.Server{
		Addr:              listen,
		Handler:           router,
		ConnContext:       trapHTTP.ConnContext,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sc)
	}()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
	ln = trapHTTP.WrapListener(ln) // records header wire order for JA4H / header_order
	log.Info("trap listening", "http", listen, "db", dbAddr, "version", version)
	if err := srv.Serve(ln); err != nil && err != nethttp.ErrServerClosed {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}
