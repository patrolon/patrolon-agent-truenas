package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/envelope"
	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/config"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/truenas/truenastest"
)

// fakeCore implements pairing, auth and the agent socket as the contract says.
type fakeCore struct {
	t  *testing.T
	mu sync.Mutex

	public   ed25519.PublicKey
	pairings []restapi.PairingRequest
	sessions int
	ack      bool
	frames   []envelope.Envelope
	conn     *websocket.Conn
}

func (f *fakeCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case "/api/v1/pairing":
		var req restapi.PairingRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		key, err := base64.StdEncoding.DecodeString(req.PublicKey)
		if err != nil || !strings.HasPrefix(req.Code, "CODE") || req.Platform != "agent" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.public = key
		f.pairings = append(f.pairings, req)
		f.mu.Unlock()
		reply(restapi.PairingResponse{ID: "agent1"})
	case "/api/v1/auth/challenge":
		reply(restapi.ChallengeResponse{Challenge: "nonce"})
	case "/api/v1/auth/token":
		var req restapi.TokenRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		sig, _ := base64.StdEncoding.DecodeString(req.Signature)
		f.mu.Lock()
		ok := req.ID == "agent1" && ed25519.Verify(f.public, []byte(restapi.ChallengePrefix+"nonce"), sig)
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		reply(restapi.TokenResponse{AccessToken: "tok", ExpiresAt: time.Now().Add(time.Minute)})
	case "/api/v1/agent/connect":
		f.socket(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeCore) socket(w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(r.Header.Get("Sec-WebSocket-Protocol"), restapi.BearerPrefix+"tok") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{restapi.Subprotocol}})
	if err != nil {
		f.t.Error(err)
		return
	}
	defer func() { _ = conn.CloseNow() }()
	f.mu.Lock()
	f.sessions++
	f.conn = conn
	f.mu.Unlock()
	for {
		_, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var e envelope.Envelope
		if err := json.Unmarshal(data, &e); err != nil || e.Validate() != nil || e.Seq == 0 {
			f.t.Errorf("bad frame %s", data)
			return
		}
		f.mu.Lock()
		f.frames = append(f.frames, e)
		ack := f.ack
		f.mu.Unlock()
		switch {
		case e.Type == agentmsg.TypeHello:
			send(r.Context(), conn, agentmsg.TypeWelcome, agentmsg.Welcome{
				CoreVersion: "test", Config: agentmsg.Config{MetricsIntervalSeconds: 1, HeartbeatIntervalSeconds: 1},
			})
		case e.Type != agentmsg.TypeHeartbeat && ack:
			send(r.Context(), conn, agentmsg.TypeAck, agentmsg.Ack{Seq: e.Seq})
		}
	}
}

func (f *fakeCore) frame(msgType string) (envelope.Envelope, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.frames {
		if e.Type == msgType {
			return e, true
		}
	}
	return envelope.Envelope{}, false
}

func TestReportsTrueNASToCore(t *testing.T) {
	nas := truenastest.New(t)
	fake := &fakeCore{t: t, ack: true}
	server := httptest.NewServer(fake)
	defer server.Close()
	coreURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		CoreURL: coreURL, PairingCode: "CODE2345", DataDir: t.TempDir(), BufferMaxBytes: 1 << 20,
		HeartbeatInterval: time.Second,
		TrueNAS: config.TrueNAS{
			URL: nas.URL(), Username: truenastest.Username, APIKey: truenastest.APIKey, Fingerprint: nas.Fingerprint(),
			PollInterval: time.Second, SlowInterval: time.Minute,
		},
	}
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&syncWriter{w: &logs}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, "0.0.1", log) }()
	defer cancel()

	deadline := time.After(10 * time.Second)
	for {
		_, inventory := fake.frame(agentmsg.TypeInventorySnapshot)
		_, metrics := fake.frame(agentmsg.TypeMetricsBatch)
		_, heartbeat := fake.frame(agentmsg.TypeHeartbeat)
		if inventory && metrics && heartbeat {
			break
		}
		select {
		case <-deadline:
			t.Fatal("core did not receive everything")
		case err := <-done:
			t.Fatal("agent ended", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	var hello agentmsg.Hello
	e, _ := fake.frame(agentmsg.TypeHello)
	if err := json.Unmarshal(e.Payload, &hello); err != nil || hello.Host.OS != "truenas" || hello.Host.Name != "nas" {
		t.Errorf("hello %s %v", e.Payload, err)
	}
	var snapshot agentmsg.InventorySnapshot
	e, _ = fake.frame(agentmsg.TypeInventorySnapshot)
	if err := json.Unmarshal(e.Payload, &snapshot); err != nil || len(snapshot.Resources) != 6 ||
		snapshot.Resources[0].Kind != domain.KindSystem {
		t.Errorf("snapshot %s %v", e.Payload, err)
	}
	if fake.pairings[0].Name != "nas" {
		t.Errorf("paired as %q", fake.pairings[0].Name)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, e := range fake.frames {
		if strings.Contains(string(e.Payload), truenastest.APIKey) {
			t.Error("the API key was sent to Core")
		}
	}
	if strings.Contains(logs.String(), truenastest.APIKey) {
		t.Error("the API key was logged")
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func send(ctx context.Context, conn *websocket.Conn, msgType string, payload any) {
	e, err := envelope.New(msgType, "1", payload)
	if err != nil {
		return
	}
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	_ = conn.Write(ctx, websocket.MessageText, data)
}
