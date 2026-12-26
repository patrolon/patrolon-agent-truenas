// Package truenas reads a TrueNAS SCALE system through its JSON-RPC 2.0
// WebSocket API. It only ever calls the read methods listed in this file.
package truenas

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/config"
)

// The only methods that can be called after signing in.
const (
	MethodSystemInfo       = "system.info"
	MethodPoolQuery        = "pool.query"
	MethodDiskQuery        = "disk.query"
	MethodDiskTemperatures = "disk.temperatures"
	MethodAlertList        = "alert.list"

	// With a user name the first is used, without one the second, which
	// TrueNAS has marked for removal in a later version.
	methodLogin    = "auth.login_ex"
	methodLoginKey = "auth.login_with_api_key"
)

var allowed = []string{MethodSystemInfo, MethodPoolQuery, MethodDiskQuery, MethodDiskTemperatures, MethodAlertList}

// Limits on what is accepted from the server.
const (
	maxFrame    = 8 << 20
	callTimeout = 30 * time.Second
)

// Errors callers act on.
var (
	ErrNotAllowed = errors.New("method is not on the read allowlist")
	ErrAuth       = errors.New("TrueNAS refused the sign in")
	ErrClosed     = errors.New("connection to TrueNAS is closed")
)

// RPCError is an error reply. Server messages are left out: they can repeat
// request parameters.
type RPCError struct {
	Method string
	Code   int
	Name   string // errname, such as ENOTAUTHENTICATED
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("%s: TrueNAS error %d %s", e.Method, e.Code, e.Name)
}

// Unauthorized reports that the API key's roles do not cover err's method.
func Unauthorized(err error) bool {
	var rpc *RPCError
	return errors.As(err, &rpc) && (rpc.Name == "EACCES" || rpc.Name == "EPERM")
}

// Fingerprint formats the SHA-256 of a certificate as colon separated hex.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

// tlsConfig verifies against the system certificates, or, when a fingerprint
// is pinned, accepts exactly that certificate and nothing else.
func tlsConfig(pin []byte) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin == nil {
		return c
	}
	// The chain check is replaced by the stricter pin check below, which runs
	// on every handshake before any data is sent.
	c.InsecureSkipVerify = true //nolint:gosec // nosemgrep: VerifyConnection pins the certificate
	c.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("TrueNAS sent no certificate")
		}
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
			return fmt.Errorf("certificate fingerprint does not match TRUENAS_TLS_FINGERPRINT, got %s",
				Fingerprint(state.PeerCertificates[0].Raw))
		}
		return nil
	}
	return c
}

// ServerFingerprint returns the fingerprint of the certificate at u. It sends
// no credentials; the user compares the value with the one TrueNAS shows.
func ServerFingerprint(ctx context.Context, u *url.URL) (string, error) {
	address := u.Host
	if u.Port() == "" {
		address = net.JoinHostPort(u.Hostname(), "443")
	}
	var seen []byte
	dialer := &tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: u.Hostname(),
		// Only reads the certificate, then closes.
		InsecureSkipVerify: true, //nolint:gosec // nosemgrep: nothing is sent
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) > 0 {
				seen = state.PeerCertificates[0].Raw
			}
			return nil
		},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", err
	}
	_ = conn.Close()
	if seen == nil {
		return "", errors.New("no certificate received")
	}
	return Fingerprint(seen), nil
}

// Client is one signed in connection. It is safe for concurrent use.
type Client struct {
	conn *websocket.Conn
	stop context.CancelFunc

	mu      sync.Mutex
	next    uint64
	pending map[uint64]chan response
	err     error // why the connection ended
}

type request struct {
	JSONRPC string `json:"jsonrpc"`
	ID      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}

type response struct {
	ID     *uint64         `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code int `json:"code"`
		Data struct {
			Name string `json:"errname"`
		} `json:"data"`
	} `json:"error"`
}

var errname = regexp.MustCompile(`^[A-Z0-9_]{1,40}$`)

// Connect dials and signs in with an API key.
func Connect(ctx context.Context, cfg config.TrueNAS) (*Client, error) {
	// Checked again here so that no caller can send the key in the clear.
	if cfg.URL == nil || cfg.URL.Scheme != "wss" {
		return nil, errors.New("TrueNAS connections require wss://")
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	transport := &http.Transport{TLSClientConfig: tlsConfig(cfg.Fingerprint)}
	conn, res, err := websocket.Dial(ctx, cfg.URL.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport: transport,
			// A redirect could lead to an unencrypted address.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	})
	if res != nil && res.Body != nil {
		defer func() { _ = res.Body.Close() }()
	}
	if err != nil {
		return nil, fmt.Errorf("connect to TrueNAS: %w", err)
	}
	conn.SetReadLimit(maxFrame)
	readCtx, stop := context.WithCancel(context.Background())
	c := &Client{conn: conn, stop: stop, pending: map[uint64]chan response{}}
	// The reader also answers the server's pings between calls.
	go c.read(readCtx)

	if err := c.login(ctx, cfg); err != nil {
		c.Abort()
		return nil, err
	}
	return c, nil
}

func (c *Client) login(ctx context.Context, cfg config.TrueNAS) error {
	method, param := methodLoginKey, any(string(cfg.APIKey))
	if cfg.Username != "" {
		method, param = methodLogin, map[string]string{
			"mechanism": "API_KEY_PLAIN",
			"username":  cfg.Username,
			"api_key":   string(cfg.APIKey),
		}
	}
	result, err := c.roundTrip(ctx, method, []any{param})
	if err != nil {
		var rpc *RPCError
		if errors.As(err, &rpc) {
			return fmt.Errorf("%w: %s", ErrAuth, rpc.Error())
		}
		return err
	}
	if method == methodLoginKey {
		var accepted bool
		if err := json.Unmarshal(result, &accepted); err != nil || !accepted {
			return fmt.Errorf("%w: the API key was not accepted", ErrAuth)
		}
		return nil
	}
	var reply struct {
		Type string `json:"response_type"`
	}
	if err := json.Unmarshal(result, &reply); err != nil || reply.Type != "SUCCESS" {
		if !errname.MatchString(reply.Type) {
			reply.Type = "unknown response"
		}
		return fmt.Errorf("%w: %s", ErrAuth, reply.Type)
	}
	return nil
}

// Call runs one allowlisted read method and returns its raw result.
func (c *Client) Call(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	if !slices.Contains(allowed, method) {
		return nil, fmt.Errorf("%w: %q", ErrNotAllowed, method)
	}
	return c.roundTrip(ctx, method, params)
}

func (c *Client) roundTrip(ctx context.Context, method string, params []any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if params == nil {
		params = []any{}
	}
	reply := make(chan response, 1)
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return nil, c.err
	}
	c.next++
	id := c.next
	c.pending[id] = reply
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	var frame bytes.Buffer
	if err := json.NewEncoder(&frame).Encode(request{JSONRPC: "2.0", ID: id, Method: method, Params: params}); err != nil {
		return nil, err
	}
	if err := c.conn.Write(ctx, websocket.MessageText, frame.Bytes()); err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("%s: %w", method, ctx.Err())
	case r, ok := <-reply:
		if !ok {
			return nil, fmt.Errorf("%s: %w", method, c.Err())
		}
		if r.Error != nil {
			e := &RPCError{Method: method, Code: r.Error.Code}
			if errname.MatchString(r.Error.Data.Name) {
				e.Name = r.Error.Data.Name
			}
			return nil, e
		}
		return r.Result, nil
	}
}

func (c *Client) read(ctx context.Context) {
	for {
		_, data, err := c.conn.Read(ctx)
		if err != nil {
			c.fail(fmt.Errorf("%w: %w", ErrClosed, err))
			return
		}
		var r response
		// Notifications have no id and are not used.
		if json.Unmarshal(data, &r) != nil || r.ID == nil {
			continue
		}
		c.mu.Lock()
		reply, ok := c.pending[*r.ID]
		delete(c.pending, *r.ID)
		c.mu.Unlock()
		if ok {
			reply <- r
		}
	}
}

func (c *Client) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
	}
	for id, reply := range c.pending {
		delete(c.pending, id)
		close(reply)
	}
}

// Err is why the connection ended, or nil while it is usable.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Abort ends the connection without waiting for the server.
func (c *Client) Abort() {
	c.fail(ErrClosed)
	_ = c.conn.CloseNow()
	c.stop()
}

// Close ends the connection.
func (c *Client) Close() {
	c.fail(ErrClosed)
	_ = c.conn.Close(websocket.StatusNormalClosure, "")
	c.stop()
}
