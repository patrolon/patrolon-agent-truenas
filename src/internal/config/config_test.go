package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(over map[string]string) func(string) string {
	m := map[string]string{
		"TRUENAS_URL": "wss://nas.local", "TRUENAS_USERNAME": "patrolon", "TRUENAS_API_KEY": "1-secret",
		"PATROLON_CORE_URL": "https://core.example",
	}
	for k, v := range over {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestDefaultsAndKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(" 2-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(env(map[string]string{
		"TRUENAS_API_KEY_FILE":    path,
		"TRUENAS_TLS_FINGERPRINT": strings.Repeat("AB:", 31) + "AB",
	}))
	if err != nil {
		t.Fatal(err)
	}
	n := c.TrueNAS
	if n.URL.String() != "wss://nas.local/api/current" || n.APIKey != "2-from-file" || len(n.Fingerprint) != 32 ||
		n.PollInterval.Seconds() != 60 || n.SlowInterval.Minutes() != 5 {
		t.Errorf("got %v %v %v", n.URL, n.PollInterval, n.SlowInterval)
	}
	c, err = Load(env(map[string]string{"TRUENAS_URL": "wss://nas:8443/websocket"}))
	if err != nil || c.TrueNAS.URL.Path != "/websocket" {
		t.Errorf("custom path: %v", err)
	}
}

func TestRejected(t *testing.T) {
	big := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(big, make([]byte, maxKeyFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, over := range map[string]map[string]string{
		"ws":           {"TRUENAS_URL": "ws://nas"},
		"http":         {"TRUENAS_URL": "http://nas"},
		"https":        {"TRUENAS_URL": "https://nas"},
		"credentials":  {"TRUENAS_URL": "wss://u:hunter2@nas"}, //nolint:gosec // a value that must be rejected
		"query":        {"TRUENAS_URL": "wss://nas?key=hunter2"},
		"no url":       {"TRUENAS_URL": ""},
		"no key":       {"TRUENAS_API_KEY": ""},
		"missing file": {"TRUENAS_API_KEY_FILE": "/does/not/exist"},
		"big file":     {"TRUENAS_API_KEY_FILE": big},
		"short pin":    {"TRUENAS_TLS_FINGERPRINT": "abcd"},
		"fast poll":    {"TRUENAS_POLL_INTERVAL": "1s"},
		"core http":    {"PATROLON_CORE_URL": "http://core.example"},
		"no core":      {"PATROLON_CORE_URL": ""},
	} {
		_, err := Load(env(over))
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "1-secret") {
			t.Errorf("%s: secret in %v", name, err)
		}
	}
}

func TestUsernameIsOptional(t *testing.T) {
	c, err := Load(env(map[string]string{"TRUENAS_USERNAME": ""}))
	if err != nil || c.TrueNAS.Username != "" {
		t.Errorf("got %v", err)
	}
}
