package collector

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/buffer"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/config"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/truenas"
)

// TrueNAS rate limits sign ins, and a refused key does not start working.
const authRetry = 10 * time.Minute

// pollBudget is well under the time collector.Run gives a collection, so that
// a silent NAS is still reported as down.
const pollBudget = 15 * time.Second

// TrueNAS reads the NAS. When it cannot, it reports the system as down together
// with what it last knew, as Core removes whatever a snapshot leaves out.
type TrueNAS struct {
	Config config.TrueNAS
	// HostName overrides the name TrueNAS reports.
	HostName string
	// CachePath keeps the last inventory across restarts.
	CachePath string
	Log       *slog.Logger
	// Now is time.Now unless a test sets it.
	Now func() time.Time
	// Budget is the longest one poll may take; 15 seconds when zero.
	Budget time.Duration

	client  *truenas.Client
	loaded  bool
	retryAt time.Time
	slowAt  time.Time
	last    state
	saved   []byte
	// temps are the latest temperatures by device name.
	temps      map[string]float64
	slowFailed bool
	connFailed bool

	mu   sync.Mutex
	info truenas.SystemInfo
}

// state is the last successful answer of each method.
type state struct {
	System domain.Resource   `json:"system"`
	Pools  []domain.Resource `json:"pools"`
	Drives []domain.Resource `json:"drives"`
	Alerts []domain.Resource `json:"alerts"`
}

// Name implements Collector.
func (*TrueNAS) Name() string { return "truenas" }

// Close ends the connection.
func (t *TrueNAS) Close() {
	if t.client != nil {
		t.client.Close()
		t.client = nil
	}
}

// Host is the name and version of the NAS, as far as they are known.
func (t *TrueNAS) Host() (name, version string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return cmp.Or(t.HostName, t.info.Hostname, t.Config.URL.Hostname()), t.info.Version
}

func (t *TrueNAS) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Collect implements Collector. An unreadable NAS is part of the result, not
// an error.
func (t *TrueNAS) Collect(ctx context.Context) (Batch, error) {
	t.load()
	now := t.now().UTC()
	pollCtx, cancel := context.WithTimeout(ctx, cmp.Or(t.Budget, pollBudget))
	defer cancel()
	status, samples := t.poll(pollCtx, now)
	// Only a shutdown, or a caller that gave up, leaves nothing to report.
	if ctx.Err() != nil {
		return Batch{}, ctx.Err()
	}

	name, _ := t.Host()
	system := t.last.System
	system.Kind, system.ExternalID = domain.KindSystem, domain.SystemExternalID
	system.Name, system.Status = name, status
	if system.Attributes == nil {
		system.Attributes = map[string]string{domain.SystemHostname: name}
	}
	resources := slices.Concat([]domain.Resource{system}, t.last.Pools, t.last.Drives, t.last.Alerts)
	t.save()
	return Batch{Resources: resources, Samples: samples}, nil
}

type reader func(string, func(json.RawMessage) error, ...any) bool

// poll refreshes what is due and reports how well that went.
func (t *TrueNAS) poll(ctx context.Context, now time.Time) (domain.Status, []domain.MetricSample) {
	if t.client != nil && t.client.Err() != nil {
		t.Close()
	}
	if t.client == nil {
		if now.Before(t.retryAt) {
			return domain.StatusDown, nil
		}
		client, err := truenas.Connect(ctx, t.Config)
		if err != nil {
			if errors.Is(err, truenas.ErrAuth) {
				t.retryAt = now.Add(authRetry)
			}
			t.Log.Warn("TrueNAS unreachable", "error", err)
			t.connFailed = true
			return domain.StatusDown, nil
		}
		t.Log.Info("connected to TrueNAS", "recovered", t.connFailed)
		t.client, t.connFailed, t.slowAt = client, false, time.Time{}
	}

	ok, failed := 0, 0
	read := func(method string, apply func(json.RawMessage) error, params ...any) bool {
		if t.client.Err() != nil || ctx.Err() != nil {
			failed++
			return false
		}
		raw, err := t.client.Call(ctx, method, params...)
		// system.info needs a broader role than the rest, so the NAS is fine
		// without it.
		if method == truenas.MethodSystemInfo && truenas.Unauthorized(err) {
			t.forgetSystem()
			t.Log.Debug("system.info is not authorized; version and model are left out")
			return true
		}
		if err == nil {
			err = apply(raw)
		}
		if err != nil {
			failed++
			t.Log.Warn("TrueNAS read failed", "method", method, "error", err)
			// A silent server is not worth keeping the connection to.
			if errors.Is(err, context.DeadlineExceeded) {
				t.client.Abort()
			}
			return false
		}
		ok++
		return true
	}

	// The pools come first: the drives take their pool from the topology.
	var pools []truenas.Pool
	poolsRead := read(truenas.MethodPoolQuery, func(raw json.RawMessage) (err error) {
		if pools, err = truenas.ParsePools(raw); err == nil {
			t.last.Pools = poolResources(pools)
		}
		return err
	})
	if !now.Before(t.slowAt) {
		t.slowFailed = !t.slow(now, read, pools, poolsRead)
		// A failure is tried again after the same pause: a missing role would
		// otherwise be logged on every poll.
		t.slowAt = now.Add(t.Config.SlowInterval)
	}
	read(truenas.MethodAlertList, func(raw json.RawMessage) error {
		alerts, err := truenas.ParseAlerts(raw)
		if err == nil {
			t.last.Alerts = alertResources(alerts)
		}
		return err
	})

	if ctx.Err() != nil || ok == 0 && failed > 0 {
		if t.client != nil {
			// No close handshake: the server may not be answering.
			t.client.Abort()
			t.client = nil
		}
		return domain.StatusDown, nil
	}
	var samples []domain.MetricSample
	if poolsRead {
		samples = poolSamples(pools, now)
	}
	samples = append(samples, t.cachedSamples(now)...)
	t.Log.Debug("TrueNAS read", "methods", ok, "failed", failed, "samples", len(samples))
	if failed > 0 || t.slowFailed {
		return domain.StatusDegraded, samples
	}
	return domain.StatusHealthy, samples
}

// forgetSystem drops what an earlier, broader role had read.
func (t *TrueNAS) forgetSystem() {
	t.last.System = domain.Resource{}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.info = truenas.SystemInfo{}
}

// slow reads what changes rarely and reports whether all of it worked.
func (t *TrueNAS) slow(now time.Time, read reader, pools []truenas.Pool, poolsRead bool) bool {
	infoRead := read(truenas.MethodSystemInfo, func(raw json.RawMessage) error {
		info, err := truenas.ParseSystemInfo(raw)
		if err != nil {
			return err
		}
		t.mu.Lock()
		t.info = info
		t.mu.Unlock()
		t.last.System = systemResource(raw, info, now)
		return nil
	})

	var disks []truenas.Disk
	disksRead := read(truenas.MethodDiskQuery, func(raw json.RawMessage) (err error) {
		disks, err = truenas.ParseDisks(raw)
		return err
	})
	if disksRead {
		var before []domain.Resource
		if !poolsRead {
			before = t.last.Drives
		}
		t.last.Drives = driveResources(disks, pools, before)
	}

	var names []string
	for _, d := range t.last.Drives {
		names = append(names, d.Attributes[domain.DriveName])
	}
	var params []any
	if len(names) > 0 {
		params = []any{names}
	}
	var temps map[string]float64
	tempsRead := read(truenas.MethodDiskTemperatures, func(raw json.RawMessage) (err error) {
		temps, err = truenas.ParseTemperatures(raw)
		return err
	}, params...)
	t.temps = temps
	return infoRead && disksRead && tempsRead
}

// cachedSamples are the values of the slow readings, repeated on every poll so
// that Core sees how long a temperature lasts.
func (t *TrueNAS) cachedSamples(at time.Time) []domain.MetricSample {
	var out []domain.MetricSample
	for _, d := range t.last.Drives {
		if c, ok := t.temps[d.Attributes[domain.DriveName]]; ok {
			out = append(out, domain.MetricSample{
				EntityID: d.ExternalID, At: at,
				Values: map[string]float64{domain.MetricTemperatureCelsius: c},
			})
		}
	}
	booted, err := time.Parse(time.RFC3339, t.last.System.Attributes[domain.SystemBootedAt])
	if err == nil && at.After(booted) {
		out = append(out, domain.MetricSample{
			At:     at,
			Values: map[string]float64{domain.MetricUptimeSeconds: math.Round(at.Sub(booted).Seconds())},
		})
	}
	return out
}

func (t *TrueNAS) load() {
	if t.loaded {
		return
	}
	t.loaded = true
	if t.CachePath == "" {
		return
	}
	data, err := os.ReadFile(t.CachePath)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		err = json.Unmarshal(data, &t.last)
	}
	if err != nil {
		t.Log.Warn("last inventory is unreadable", "error", err)
		t.last = state{}
		return
	}
	t.saved = data
	t.mu.Lock()
	defer t.mu.Unlock()
	t.info.Hostname = t.last.System.Attributes[domain.SystemHostname]
	t.info.Version = t.last.System.Attributes[domain.SystemVersion]
}

func (t *TrueNAS) save() {
	if t.CachePath == "" {
		return
	}
	data, err := json.Marshal(t.last)
	if err == nil && !bytes.Equal(data, t.saved) {
		if err = buffer.WriteFile(t.CachePath, data); err == nil {
			t.saved = data
		}
	}
	if err != nil {
		t.Log.Error("save last inventory", "error", err)
	}
}
