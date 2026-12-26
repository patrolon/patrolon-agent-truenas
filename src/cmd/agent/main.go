// Command agent reads a TrueNAS system for Patrolon Core.
//
//	agent              report to Core
//	agent probe        check the TrueNAS methods and print their field names
//	agent fingerprint  print the SHA-256 of the TrueNAS certificate
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/agent"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/config"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/truenas"
)

// version is set at build time.
var version = "0.0.1"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, out io.Writer) error {
	switch {
	case len(args) == 0:
		return report(ctx, getenv, out)
	case len(args) == 1 && args[0] == "probe":
		return probe(ctx, getenv, out)
	case len(args) == 1 && args[0] == "fingerprint":
		return fingerprint(ctx, getenv, out)
	}
	return errors.New("usage: agent [probe|fingerprint]")
}

func report(ctx context.Context, getenv func(string) string, out io.Writer) error {
	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	var handler slog.Handler = slog.NewJSONHandler(out, opts)
	if cfg.LogFormat == "text" {
		handler = slog.NewTextHandler(out, opts)
	}
	log := slog.New(handler)

	log.Info("agent started", "version", version)
	if err := agent.Run(ctx, cfg, version, log); err != nil {
		return err
	}
	log.Info("agent stopped")
	return nil
}

func probe(ctx context.Context, getenv func(string) string, out io.Writer) error {
	cfg, err := config.LoadTrueNAS(getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	client, err := truenas.Connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer client.Close()
	return truenas.Probe(ctx, client, out)
}

// fingerprint needs the address only: no credentials are read or sent.
func fingerprint(ctx context.Context, getenv func(string) string, out io.Writer) error {
	u, err := config.APIURL(getenv("TRUENAS_URL"))
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	sum, err := truenas.ServerFingerprint(ctx, u)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, sum)
	return err
}
