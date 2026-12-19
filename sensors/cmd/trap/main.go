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
	"github.com/decoy/sensors/internal/emit"
	trapHTTP "github.com/decoy/sensors/internal/http"
	"github.com/decoy/sensors/internal/lure"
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
	proxies, invalid := emit.ParseCIDRs(os.Getenv("DECOY_TRUSTED_PROXY_CIDRS"))
	if len(invalid) > 0 {
		log.Error("ignoring invalid DECOY_TRUSTED_PROXY_CIDRS entries", "entries", invalid)
	}
	emit.SetTrustedProxies(proxies)
	if err := lure.ConfigureSharedLimiter(os.Getenv, log); err != nil {
		log.Error("tarpit state stays per process", "err", err)
	}
	if len(proxies) == 0 {
		log.Info("no trusted proxies; X-Forwarded-For is ignored and the TCP peer is the source")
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
	router.EmitUnmatched = config.Getenv("DECOY_EMIT_UNMATCHED", "true") != "false"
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
