// Gateway subcommand starts only the local rotating HTTP gateway. It is the
// integration point for tools that cannot be rebuilt in Go: point their
// HTTP_PROXY at the listener for plain HTTP, or HTTPS_PROXY for CONNECT, and
// every new upstream connection gets the next exit IP.
package main

import (
	"flag"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

func cmdGateway(args []string) error {
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	configPath := fs.String("config", "", "JSON config (defaults are used when empty)")
	proxiesPath := fs.String("proxies", "proxies.txt", "proxy list file")
	listen := fs.String("listen", "", "gateway listen address (default from config)")
	statsAddr := fs.String("stats", "", "stats listen address (default from config)")
	token := fs.String("token", "", "optional Bearer token for CONNECT")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := omnislash.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	proxies, err := omnislash.LoadProxyFile(*proxiesPath, cfg.DefaultScheme)
	if err != nil {
		return err
	}
	pool, err := omnislash.NewPool(cfg, proxies, nil)
	if err != nil {
		return err
	}
	dialer := omnislash.NewDialer(pool, nil)

	addr := cfg.Gateway.Listen
	if *listen != "" {
		addr = *listen
	}
	if *token != "" {
		cfg.Gateway.Token = *token
	}
	gw, err := omnislash.NewGateway(addr, dialer, cfg.Gateway.Token, nil)
	if err != nil {
		return err
	}
	defer gw.Close()

	ctx, stop := signalContext()
	defer stop()
	if *statsAddr != "" {
		cfg.Stats.Listen = *statsAddr
	}
	logger := newLogger(cfg.LogLevel)
	if cfg.Stats.Listen != "" {
		go func() {
			if err := omnislash.ServeStats(ctx, cfg.Stats.Listen, pool, nil); err != nil {
				logger.Warn("stats server failed", "error", err)
			}
		}()
	}
	logger.Info("omnislash HTTP gateway listening", "addr", gw.Addr(), "proxies", pool.Len())
	return gw.Serve(ctx)
}
