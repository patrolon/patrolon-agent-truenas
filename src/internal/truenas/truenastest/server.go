// Package truenastest is a fake TrueNAS JSON-RPC server for tests. The field
// names follow the public API documentation, not a real system.
package truenastest

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"

	"github.com/coder/websocket"
)

// Credentials the server accepts.
const (
	Username = "patrolon"
	APIKey   = "1-test-key-not-secret" //nolint:gosec // accepted by the fake only
)

// Server is the fake. Change Results through Set.
type Server struct {
	mu      sync.Mutex
	http    *httptest.Server
	results map[string]string
	methods []string
	silent  map[string]bool
	errors  map[string]string
	conns   []*websocket.Conn
}

// New starts a TLS server with a self signed certificate.
func New(t testing.TB) *Server {
	s := &Server{results: map[string]string{
		"system.info": `{"hostname":"nas","version":"25.04.2.6","system_product":"Box","uptime_seconds":3600.5}`,
		"pool.query": `[{"id":1,"name":"tank","guid":"1111","status":"ONLINE","status_code":"OK","status_detail":null,
			"healthy":true,"warning":false,"size":1000,"allocated":250,"free":750,"fragmentation":"3","extra_field":{"x":1},
			"scan":{"function":"SCRUB","state":"FINISHED","percentage":100.0,"errors":0,"total_secs_left":null,
				"start_time":{"$date":1750000000000},"end_time":{"$date":1750000600000}},
			"topology":{"data":[{"type":"MIRROR","status":"ONLINE","disk":null,"device":null,
				"stats":{"read_errors":0,"write_errors":0,"checksum_errors":0},
				"children":[{"type":"DISK","status":"ONLINE","disk":"sda","device":"sda1","children":[]},
					{"type":"DISK","status":"ONLINE","disk":"sdb","device":"sdb1","children":[]}]}],
				"cache":[],"log":[],"spare":[],"special":[],"dedup":[]}}]`,
		"disk.query": `[{"identifier":"{serial}SERIAL-A","name":"sda","devname":"sda","serial":"SERIAL-A","model":"WDC",
				"size":500,"type":"HDD","bus":"ATA","rotationrate":7200,"zfs_guid":"2222","pool":null},
			{"identifier":"{serial}SERIAL-B","name":"sdb","devname":"sdb","serial":"SERIAL-B","model":"WDC",
				"size":500,"type":"HDD","bus":"ATA","rotationrate":7200,"zfs_guid":"3333","pool":null},
			{"identifier":"{serial}SERIAL-C","name":"sdc","devname":"sdc","serial":"SERIAL-C","model":"SSD",
				"size":100,"type":"SSD","bus":"ATA","rotationrate":null,"zfs_guid":null,"pool":null}]`,
		"disk.temperatures": `{"sda":34,"sdb":36,"sdc":null}`,
		"alert.list": `[{"id":"a1","uuid":"a1","klass":"ScrubPaused","level":"WARNING",
			"formatted":"Scrub found errors","text":"Scrub of %s found errors","dismissed":false,
			"datetime":{"$date":1750000000000},"last_occurrence":{"$date":1750000000000},
			"args":{"SERIAL-A":1},"key":"[]"}]`,
	}}
	s.http = httptest.NewUnstartedServer(s)
	// Refused handshakes are expected in tests.
	s.http.Config.ErrorLog = log.New(discard{}, "", 0)
	s.http.StartTLS()
	t.Cleanup(func() {
		s.Drop()
		s.http.Close()
	})
	return s
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// URL is the wss:// address of the API.
func (s *Server) URL() *url.URL {
	u, _ := url.Parse(s.http.URL)
	u.Scheme, u.Path = "wss", "/api/current"
	return u
}

// Certificate is the DER form of the server's certificate.
func (s *Server) Certificate() []byte { return s.http.Certificate().Raw }

// Fingerprint is the SHA-256 of the server's certificate.
func (s *Server) Fingerprint() []byte {
	sum := sha256.Sum256(s.http.Certificate().Raw)
	return sum[:]
}

// Set replaces the result of a method; "" makes it fail.
func (s *Server) Set(method, result string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results[method] = result
}

// Fail makes a method answer with an error of that errname.
func (s *Server) Fail(method, errname string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.errors == nil {
		s.errors = map[string]string{}
	}
	s.errors[method] = errname
}

// Silence makes a method go unanswered.
func (s *Server) Silence(method string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.silent == nil {
		s.silent = map[string]bool{}
	}
	s.silent[method] = true
}

// Methods are the methods called so far.
func (s *Server) Methods() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.methods)
}

// Drop closes every connection.
func (s *Server) Drop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_ = c.CloseNow()
	}
	s.conns = nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/current" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	s.mu.Lock()
	s.conns = append(s.conns, conn)
	s.mu.Unlock()
	signedIn := false
	for {
		_, data, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		var req struct {
			ID     int               `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if json.Unmarshal(data, &req) != nil {
			return
		}
		s.mu.Lock()
		s.methods = append(s.methods, req.Method)
		result := s.results[req.Method]
		silent := s.silent[req.Method]
		errname := s.errors[req.Method]
		s.mu.Unlock()
		if silent {
			continue
		}
		reply := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch {
		case req.Method == "auth.login_ex":
			var login map[string]string
			if len(req.Params) == 1 {
				_ = json.Unmarshal(req.Params[0], &login)
			}
			signedIn = login["mechanism"] == "API_KEY_PLAIN" && login["username"] == Username && login["api_key"] == APIKey
			response := "AUTH_ERR"
			if signedIn {
				response = "SUCCESS"
			}
			reply["result"] = map[string]string{"response_type": response}
		case req.Method == "auth.login_with_api_key":
			var key string
			if len(req.Params) == 1 {
				_ = json.Unmarshal(req.Params[0], &key)
			}
			signedIn = key == APIKey
			reply["result"] = signedIn
		case !signedIn || result == "" || errname != "":
			// The reason repeats the parameters, as a careless server might.
			reply["error"] = map[string]any{
				"code": -32001, "message": "Method call error",
				"data": map[string]any{"errname": cmp.Or(errname, "EACCES"), "reason": "refused " + string(data)},
			}
		default:
			reply["result"] = json.RawMessage(result)
		}
		// A notification the client has to skip.
		_ = conn.Write(context.Background(), websocket.MessageText, []byte(`{"jsonrpc":"2.0","method":"collection_update","params":{}}`))
		out, err := json.Marshal(reply)
		if err != nil || conn.Write(context.Background(), websocket.MessageText, out) != nil {
			return
		}
	}
}
