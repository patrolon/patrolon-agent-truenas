// Package agent wires identity, the TrueNAS collector and the connection to Core.
package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/buffer"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/collector"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/config"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/core"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/uplink"
)

// Run pairs if needed and reports to Core until ctx ends.
func Run(ctx context.Context, cfg config.Config, version string, log *slog.Logger) error {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	if cfg.CoreURL.Scheme == "http" {
		log.Warn("core connection is not encrypted; use https outside a trusted network")
	}
	nas := &collector.TrueNAS{
		Config: cfg.TrueNAS, HostName: cfg.HostName, Log: log,
		CachePath: filepath.Join(cfg.DataDir, "inventory.json"),
	}
	defer nas.Close()
	// Read once before pairing, which needs the name of the NAS.
	first, cancel := context.WithTimeout(ctx, 30*time.Second)
	_, err := nas.Collect(first)
	cancel()
	if err != nil && ctx.Err() == nil {
		log.Warn("first TrueNAS read failed", "error", err)
	}
	name, _ := nas.Host()

	// Redirects would resend the pairing code or signature elsewhere.
	httpClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	api := core.Client{Base: cfg.CoreURL, HTTP: httpClient}
	identity, err := pair(ctx, log, api, cfg, name)
	if err != nil || ctx.Err() != nil {
		return err
	}

	buf, err := buffer.Open(filepath.Join(cfg.DataDir, "buffer"), cfg.BufferMaxBytes)
	if err != nil {
		return fmt.Errorf("buffer: %w", err)
	}

	ws := *cfg.CoreURL
	ws.Scheme = "ws" + strings.TrimPrefix(ws.Scheme, "http")
	ws.Path += "/api/v1/agent/connect"

	link := uplink.New(uplink.Options{
		URL:  ws.String(),
		HTTP: httpClient,
		Token: func(ctx context.Context) (string, error) {
			return api.Token(ctx, identity)
		},
		Hello: func() agentmsg.Hello {
			name, nasVersion := nas.Host()
			labels := map[string]string{}
			if nasVersion != "" {
				labels["truenasVersion"] = nasVersion
			}
			return agentmsg.Hello{AgentVersion: version, Host: domain.Host{
				ID: identity.ID, Name: name, OS: "truenas", Arch: runtime.GOARCH,
				Status: domain.StatusHealthy, LastSeen: time.Now().UTC(), Labels: labels,
			}}
		},
		Buffer:  buf,
		Log:     log,
		Metrics: cfg.TrueNAS.PollInterval, Heartbeat: cfg.HeartbeatInterval,
	})

	var wg sync.WaitGroup
	wg.Go(func() { link.Run(ctx) })
	// Core may slow the polling down, never speed it up: TrueNAS is not to be
	// queried as often as a host is sampled.
	interval := func() time.Duration { return max(cfg.TrueNAS.PollInterval, link.MetricsInterval()) }
	collector.Run(ctx, log, interval, nil, link, nas)
	wg.Wait()
	return nil
}

// pair retries while Core is unreachable and gives up when it refuses.
func pair(ctx context.Context, log *slog.Logger, api core.Client, cfg config.Config, name string) (core.Identity, error) {
	delay := time.Second
	for {
		attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
		id, err := api.LoadOrPair(attempt, cfg.DataDir, name, cfg.PairingCode)
		cancel()
		var status *core.StatusError
		var pathErr *fs.PathError
		switch {
		case err == nil:
			return id, nil
		case ctx.Err() != nil:
			return core.Identity{}, nil
		case errors.Is(err, core.ErrNotPaired), errors.As(err, &pathErr):
			return core.Identity{}, err
		case errors.As(err, &status) && core.Permanent(err):
			return core.Identity{}, fmt.Errorf("pairing refused (the code is single use and short lived): %w", err)
		}
		log.Warn("pairing failed, retrying", "error", err, "retryIn", delay)
		select {
		case <-ctx.Done():
			return core.Identity{}, nil
		case <-time.After(delay):
		}
		delay = min(delay*2, 30*time.Second)
	}
}
