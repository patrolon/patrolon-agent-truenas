// Package collector defines data sources and the loop that polls them.
package collector

import (
	"context"
	"log/slog"
	"time"

	"github.com/patrolon/patrolon-protocol/domain"
)

// Batch is what one collection produced.
type Batch struct {
	// Resources is the complete inventory, or nil when it is not known.
	Resources []domain.Resource
	Samples   []domain.MetricSample
}

// Collector is a data source such as the host or Docker.
type Collector interface {
	Name() string
	Collect(ctx context.Context) (Batch, error)
}

// Sink consumes batches.
type Sink interface {
	Publish(ctx context.Context, b Batch) error
}

// Run polls every collector each interval, and on refresh, until ctx ends.
// Their results are published as one batch. When a collector fails the batch
// carries no inventory, so that its resources are not taken as removed.
func Run(ctx context.Context, log *slog.Logger, interval func() time.Duration, refresh <-chan struct{}, sink Sink, collectors ...Collector) {
	for {
		collect(ctx, log, sink, collectors)
		timer := time.NewTimer(interval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-refresh:
			timer.Stop()
			// Let a burst of container events settle.
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
			select {
			case <-refresh:
			default:
			}
		case <-timer.C:
		}
	}
}

func collect(ctx context.Context, log *slog.Logger, sink Sink, collectors []Collector) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	all := Batch{Resources: []domain.Resource{}}
	complete := true
	for _, c := range collectors {
		b, err := c.Collect(ctx)
		if err != nil {
			log.Error("collect failed", "collector", c.Name(), "error", err)
			complete = false
			continue
		}
		all.Resources = append(all.Resources, b.Resources...)
		all.Samples = append(all.Samples, b.Samples...)
	}
	if !complete {
		all.Resources = nil
	}
	if ctx.Err() != nil {
		return
	}
	if err := sink.Publish(ctx, all); err != nil {
		log.Error("publish failed", "error", err)
	}
}
