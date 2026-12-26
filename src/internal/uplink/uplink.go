// Package uplink keeps the WebSocket to Core and delivers the buffered data.
package uplink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- jitter only
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/envelope"
	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/buffer"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/collector"
)

// Samples per metrics.batch frame.
const maxSamples = 500

// Options configure an Uplink.
type Options struct {
	URL     string // ws(s)://host/api/v1/agent/connect
	HTTP    *http.Client
	Token   func(context.Context) (string, error)
	Hello   func() agentmsg.Hello
	Buffer  *buffer.Buffer
	Log     *slog.Logger
	Metrics time.Duration
	// Heartbeat also drives the liveness ping.
	Heartbeat  time.Duration
	MinBackoff time.Duration
	MaxBackoff time.Duration
	AckTimeout time.Duration
}

// Uplink implements collector.Sink.
type Uplink struct {
	o       Options
	mu      sync.Mutex
	config  agentmsg.Config
	invent  []byte // JSON of the latest inventory.snapshot payload
	changed chan struct{}
	seq     uint64
}

// New fills in defaults for zero durations.
func New(o Options) *Uplink {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&o.Metrics, 10*time.Second)
	def(&o.Heartbeat, 30*time.Second)
	def(&o.MinBackoff, time.Second)
	def(&o.MaxBackoff, time.Minute)
	def(&o.AckTimeout, 30*time.Second)
	// Time based, so it keeps growing across restarts.
	return &Uplink{o: o, changed: make(chan struct{}, 1), seq: uint64(time.Now().UnixMilli())} //nolint:gosec // positive
}

// MetricsInterval is the local default unless Core set one.
func (u *Uplink) MetricsInterval() time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	return interval(u.config.MetricsIntervalSeconds, u.o.Metrics)
}

func (u *Uplink) heartbeatInterval() time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	return interval(u.config.HeartbeatIntervalSeconds, u.o.Heartbeat)
}

func interval(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(min(seconds, 3600)) * time.Second
}

func (u *Uplink) setConfig(c agentmsg.Config) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.config = c
}

// Publish buffers samples and remembers the inventory for sending.
func (u *Uplink) Publish(_ context.Context, b collector.Batch) error {
	if b.Resources != nil {
		data, err := json.Marshal(agentmsg.InventorySnapshot{Resources: b.Resources})
		if err != nil {
			return err
		}
		u.mu.Lock()
		same := bytes.Equal(u.invent, data)
		u.invent = data
		u.mu.Unlock()
		if !same {
			select {
			case u.changed <- struct{}{}:
			default:
			}
		}
	}
	for start := 0; start < len(b.Samples); start += maxSamples {
		data, err := json.Marshal(agentmsg.MetricsBatch{Samples: b.Samples[start:min(start+maxSamples, len(b.Samples))]})
		if err != nil {
			return err
		}
		if err := u.o.Buffer.Put(buffer.Metrics, data); err != nil {
			return err
		}
	}
	return nil
}

// Run connects, and reconnects with jittered backoff, until ctx ends.
func (u *Uplink) Run(ctx context.Context) {
	delay := u.o.MinBackoff
	for ctx.Err() == nil {
		started := time.Now()
		welcomed, err := u.session(ctx)
		if ctx.Err() != nil {
			return
		}
		// Only a session that lasted resets the backoff.
		if welcomed && time.Since(started) > 30*time.Second {
			delay = u.o.MinBackoff
		}
		wait := delay/2 + rand.N(delay/2+1) //nolint:gosec // jitter
		u.o.Log.Warn("disconnected from core", "error", err, "retryIn", wait.Round(time.Millisecond), "buffered", u.o.Buffer.Len())
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		delay = min(delay*2, u.o.MaxBackoff)
	}
}

type session struct {
	u    *Uplink
	conn *websocket.Conn
	// sent holds buffered items that wait for an ack, by frame seq.
	sent      map[uint64]sentItem
	inventory []byte // last snapshot sent
}

type sentItem struct {
	item buffer.Item
	at   time.Time
}

func (s *session) send(ctx context.Context, msgType string, payload any) (uint64, error) {
	s.u.seq++
	e, err := envelope.New(msgType, strconv.FormatUint(s.u.seq, 10), payload)
	if err != nil {
		return 0, err
	}
	e.Seq = s.u.seq
	data, err := json.Marshal(e)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return e.Seq, s.conn.Write(ctx, websocket.MessageText, data)
}

func read(ctx context.Context, conn *websocket.Conn) (envelope.Envelope, error) {
	var e envelope.Envelope
	_, data, err := conn.Read(ctx)
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("frame: %w", err)
	}
	return e, e.Validate()
}

func (u *Uplink) dial(ctx context.Context) (*websocket.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	token, err := u.o.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("token: %w", err)
	}
	conn, res, err := websocket.Dial(ctx, u.o.URL, &websocket.DialOptions{
		HTTPClient:   u.o.HTTP,
		Subprotocols: []string{restapi.Subprotocol, restapi.BearerPrefix + token},
	})
	if res != nil && res.Body != nil {
		defer func() { _ = res.Body.Close() }()
	}
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if conn.Subprotocol() != restapi.Subprotocol {
		_ = conn.CloseNow()
		return nil, errors.New("core did not select the patrolon subprotocol")
	}
	conn.SetReadLimit(1 << 20)
	return conn, nil
}

func (u *Uplink) session(ctx context.Context) (welcomed bool, err error) {
	conn, err := u.dial(ctx)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &session{u: u, conn: conn, sent: map[uint64]sentItem{}}
	defer func() {
		if errors.Is(err, context.Canceled) {
			_ = conn.Close(websocket.StatusGoingAway, "agent stopping")
		}
		_ = conn.CloseNow()
	}()

	// The session context must not cancel reads and writes directly: that
	// would drop the socket before the close frame on shutdown.
	connCtx, connCancel := context.WithCancel(context.WithoutCancel(ctx))
	defer connCancel()

	if _, err := s.send(connCtx, agentmsg.TypeHello, u.o.Hello()); err != nil {
		return false, err
	}
	welcomeCtx, welcomeCancel := context.WithTimeout(ctx, 20*time.Second)
	defer welcomeCancel()
	first, err := read(welcomeCtx, conn)
	if err != nil {
		return false, fmt.Errorf("welcome: %w", err)
	}
	var welcome agentmsg.Welcome
	if first.Type != agentmsg.TypeWelcome || json.Unmarshal(first.Payload, &welcome) != nil {
		return false, rejection(first)
	}
	u.setConfig(welcome.Config)
	u.o.Log.Info("connected to core", "coreVersion", welcome.CoreVersion, "buffered", u.o.Buffer.Len())

	frames := make(chan envelope.Envelope)
	failed := make(chan error, 2)
	go func() {
		for {
			e, err := read(connCtx, conn)
			if err != nil {
				failed <- err
				return
			}
			select {
			case frames <- e:
			case <-ctx.Done():
				// Keep reading so that the close handshake completes.
			}
		}
	}()

	// Ping waits for the reader, so it has its own goroutine.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(u.heartbeatInterval()):
			}
			pingCtx, done := context.WithTimeout(connCtx, 20*time.Second)
			err := conn.Ping(pingCtx)
			done()
			if err != nil && ctx.Err() == nil {
				failed <- fmt.Errorf("ping: %w", err)
				return
			}
		}
	}()

	return true, s.loop(ctx, connCtx, frames, failed)
}

func rejection(e envelope.Envelope) error {
	if e.Error != nil {
		return fmt.Errorf("core rejected the agent: %s: %s", e.Error.Code, e.Error.Message)
	}
	return fmt.Errorf("expected welcome, got %q", e.Type)
}

func (s *session) loop(ctx, connCtx context.Context, frames <-chan envelope.Envelope, failed <-chan error) error {
	u := s.u
	if err := s.sendInventory(connCtx); err != nil {
		return err
	}
	heartbeat := time.NewTimer(u.heartbeatInterval())
	defer heartbeat.Stop()
	check := time.NewTicker(u.o.AckTimeout / 4)
	defer check.Stop()

	// Each round sends at most one buffered item, so acks, inventory and
	// shutdown are handled between them.
	more := make(chan struct{}, 1)
	more <- struct{}{}
	wake := func() {
		select {
		case more <- struct{}{}:
		default:
		}
	}
	for {
		var err error
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err = <-failed:
		case e := <-frames:
			err = s.receive(e)
			wake()
		case <-u.changed:
			err = s.sendInventory(connCtx)
		case <-u.o.Buffer.Ready():
			wake()
		case <-more:
			var sent bool
			if sent, err = s.sendNext(connCtx); sent {
				wake()
			}
		case <-heartbeat.C:
			_, err = s.send(connCtx, agentmsg.TypeHeartbeat, nil)
			heartbeat.Reset(u.heartbeatInterval())
		case <-check.C:
			for _, p := range s.sent {
				if time.Since(p.at) > u.o.AckTimeout {
					return errors.New("no ack from core")
				}
			}
		}
		if err != nil {
			return err
		}
	}
}

// sendInventory sends the snapshot if this session has not seen it yet.
func (s *session) sendInventory(ctx context.Context) error {
	s.u.mu.Lock()
	data := s.u.invent
	s.u.mu.Unlock()
	if data == nil || bytes.Equal(data, s.inventory) {
		return nil
	}
	s.inventory = data
	_, err := s.send(ctx, agentmsg.TypeInventorySnapshot, json.RawMessage(data))
	return err
}

// Buffered frames sent but not yet acknowledged, at most.
const window = 64

func (s *session) sendNext(ctx context.Context) (bool, error) {
	if len(s.sent) >= window {
		return false, nil
	}
	inFlight := map[buffer.Item]bool{}
	for _, p := range s.sent {
		inFlight[p.item] = true
	}
	item, data, ok, err := s.u.o.Buffer.Next(func(i buffer.Item) bool { return inFlight[i] })
	if err != nil || !ok {
		return false, err
	}
	if !json.Valid(data) {
		s.u.o.Log.Error("dropping corrupt buffer entry")
		return true, s.u.o.Buffer.Remove(item)
	}
	msgType := agentmsg.TypeEventsBatch
	if item.Kind == buffer.Metrics {
		msgType = agentmsg.TypeMetricsBatch
		// Core drops samples of resources it does not know yet.
		if err := s.sendInventory(ctx); err != nil {
			return false, err
		}
	}
	seq, err := s.send(ctx, msgType, json.RawMessage(data))
	if err != nil {
		return false, err
	}
	s.sent[seq] = sentItem{item: item, at: time.Now()}
	return true, nil
}

func (s *session) receive(e envelope.Envelope) error {
	switch e.Type {
	case agentmsg.TypeAck:
		var ack agentmsg.Ack
		if err := json.Unmarshal(e.Payload, &ack); err != nil {
			return fmt.Errorf("ack: %w", err)
		}
		for seq, p := range s.sent {
			if seq <= ack.Seq {
				if err := s.u.o.Buffer.Remove(p.item); err != nil {
					return err
				}
				delete(s.sent, seq)
			}
		}
	case agentmsg.TypeConfigUpdate:
		var c agentmsg.Config
		if err := json.Unmarshal(e.Payload, &c); err != nil {
			return fmt.Errorf("config.update: %w", err)
		}
		s.u.setConfig(c)
	case agentmsg.TypeError:
		if e.Error != nil {
			s.u.o.Log.Error("core error", "code", e.Error.Code, "message", e.Error.Message)
		}
	}
	return nil
}
