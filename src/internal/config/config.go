// Package config loads the agent configuration from the environment.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the local agent configuration.
type Config struct {
	TrueNAS TrueNAS

	CoreURL     *url.URL
	PairingCode string
	DataDir     string
	// HostName overrides the host name TrueNAS reports.
	HostName          string
	BufferMaxBytes    int64
	LogLevel          slog.Level
	LogFormat         string
	HeartbeatInterval time.Duration
}

// TrueNAS is how to reach and read the NAS.
type TrueNAS struct {
	URL *url.URL
	// Username is the owner of the key; empty signs in with the key alone.
	Username string
	APIKey   Secret
	// Fingerprint is the SHA-256 of the pinned certificate, or nil to verify
	// against the system certificates.
	Fingerprint []byte
	// PollInterval is for pools and alerts, SlowInterval for the rest.
	PollInterval time.Duration
	SlowInterval time.Duration
}

// Secret never prints itself.
type Secret string

func (Secret) String() string { return "[redacted]" }

// GoString keeps %#v from printing the value.
func (Secret) GoString() string { return "[redacted]" }

// LogValue keeps slog from printing the value.
func (Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalText keeps encoders from writing the value.
func (Secret) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// DefaultAPIPath is the JSON-RPC endpoint used when the URL names no path.
const DefaultAPIPath = "/api/current"

const maxKeyFile = 4 << 10

func lookup(getenv func(string) string) func(string, string) string {
	return func(key, fallback string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return fallback
	}
}

// Load reads the configuration using getenv, usually os.Getenv.
func Load(getenv func(string) string) (Config, error) {
	def := lookup(getenv)
	c := Config{
		PairingCode:       strings.ToUpper(strings.TrimSpace(getenv("PATROLON_PAIRING_CODE"))),
		DataDir:           def("PATROLON_DATA_DIR", "/var/lib/patrolon"),
		HostName:          getenv("PATROLON_HOST_NAME"),
		BufferMaxBytes:    32 << 20,
		LogFormat:         def("PATROLON_LOG_FORMAT", "json"),
		HeartbeatInterval: 15 * time.Second,
	}
	var err error
	if c.TrueNAS, err = LoadTrueNAS(getenv); err != nil {
		return Config{}, err
	}

	raw := getenv("PATROLON_CORE_URL")
	if raw == "" {
		return Config{}, errors.New("PATROLON_CORE_URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		// The value is not echoed: it may carry credentials.
		return Config{}, errors.New("PATROLON_CORE_URL: want http(s)://host without credentials or query")
	}
	// Plain HTTP exposes the access token and all data to the network, so it
	// needs an explicit yes unless it stays on this machine.
	if u.Scheme == "http" && !loopback(u.Hostname()) && getenv("PATROLON_ALLOW_HTTP") != "true" {
		return Config{}, errors.New("PATROLON_CORE_URL: http to another machine is not encrypted; use https or set PATROLON_ALLOW_HTTP=true")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	c.CoreURL = u

	if v := getenv("PATROLON_LOG_LEVEL"); v != "" {
		if err := c.LogLevel.UnmarshalText([]byte(v)); err != nil {
			return Config{}, fmt.Errorf("PATROLON_LOG_LEVEL: %w", err)
		}
	}
	if c.LogFormat != "json" && c.LogFormat != "text" {
		return Config{}, fmt.Errorf("PATROLON_LOG_FORMAT: want json or text, got %q", c.LogFormat)
	}
	if v := getenv("PATROLON_BUFFER_MAX_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1<<20 {
			return Config{}, fmt.Errorf("PATROLON_BUFFER_MAX_BYTES: want at least 1048576, got %q", v)
		}
		c.BufferMaxBytes = n
	}
	return c, nil
}

// LoadTrueNAS reads only the TRUENAS_* variables, as probe needs no Core.
func LoadTrueNAS(getenv func(string) string) (TrueNAS, error) {
	t := TrueNAS{Username: getenv("TRUENAS_USERNAME")}
	var err error
	if t.URL, err = APIURL(getenv("TRUENAS_URL")); err != nil {
		return TrueNAS{}, err
	}
	if t.APIKey, err = apiKey(getenv); err != nil {
		return TrueNAS{}, err
	}
	if v := getenv("TRUENAS_TLS_FINGERPRINT"); v != "" {
		t.Fingerprint, err = hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(v), ":", ""))
		if err != nil || len(t.Fingerprint) != sha256.Size {
			return TrueNAS{}, errors.New("TRUENAS_TLS_FINGERPRINT: want 64 hex digits (SHA-256), colons allowed")
		}
	}
	for _, d := range []struct {
		key             string
		dst             *time.Duration
		fallback, least time.Duration
	}{
		{"TRUENAS_POLL_INTERVAL", &t.PollInterval, time.Minute, 10 * time.Second},
		{"TRUENAS_SLOW_INTERVAL", &t.SlowInterval, 5 * time.Minute, time.Minute},
	} {
		*d.dst = d.fallback
		if v := getenv(d.key); v != "" {
			got, err := time.ParseDuration(v)
			if err != nil || got < d.least || got > time.Hour {
				return TrueNAS{}, fmt.Errorf("%s: want a duration from %s to 1h, got %q", d.key, d.least, v)
			}
			*d.dst = got
		}
	}
	return t, nil
}

// APIURL accepts wss:// only: TrueNAS revokes an API key that is sent over an
// unencrypted connection.
func APIURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("TRUENAS_URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme != "wss" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		// The value is not echoed: it may carry credentials.
		return nil, errors.New("TRUENAS_URL: want wss://host[:port][/path] without credentials or query; " +
			"ws and http are refused because TrueNAS revokes keys sent unencrypted")
	}
	if strings.Trim(u.Path, "/") == "" {
		u.Path = DefaultAPIPath
	}
	return u, nil
}

// apiKey prefers the file, which does not show up in the environment.
func apiKey(getenv func(string) string) (Secret, error) {
	key := getenv("TRUENAS_API_KEY")
	if path := getenv("TRUENAS_API_KEY_FILE"); path != "" {
		f, err := os.Open(path) //nolint:gosec // configured key file
		if err != nil {
			return "", fmt.Errorf("TRUENAS_API_KEY_FILE: %w", err)
		}
		defer func() { _ = f.Close() }()
		data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
		if err != nil {
			return "", fmt.Errorf("TRUENAS_API_KEY_FILE: %w", err)
		}
		if len(data) > maxKeyFile {
			return "", errors.New("TRUENAS_API_KEY_FILE: file is too large for an API key")
		}
		key = string(data)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return "", errors.New("TRUENAS_API_KEY_FILE or TRUENAS_API_KEY is required")
	}
	return Secret(key), nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
