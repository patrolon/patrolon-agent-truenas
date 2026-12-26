package truenas

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/config"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/truenas/truenastest"
)

func testConfig(s *truenastest.Server) config.TrueNAS {
	return config.TrueNAS{URL: s.URL(), Username: truenastest.Username, APIKey: truenastest.APIKey, Fingerprint: s.Fingerprint()}
}

func connect(t *testing.T, s *truenastest.Server) *Client {
	t.Helper()
	c, err := Connect(context.Background(), testConfig(s))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestPinnedCertificate(t *testing.T) {
	s := truenastest.New(t)
	for name, pin := range map[string][]byte{"wrong pin": make([]byte, 32), "no pin, self signed": nil} {
		cfg := testConfig(s)
		cfg.Fingerprint = pin
		if _, err := Connect(context.Background(), cfg); err == nil {
			t.Errorf("%s: connected", name)
		}
	}
	if got := s.Methods(); len(got) != 0 {
		t.Fatalf("the key was sent over an untrusted connection: %v", got)
	}
	connect(t, s)

	got, err := ServerFingerprint(context.Background(), s.URL())
	if err != nil {
		t.Fatal(err)
	}
	if want := Fingerprint(s.Certificate()); got != want {
		t.Errorf("fingerprint %s, want %s", got, want)
	}
	if len(s.Methods()) != 1 {
		t.Errorf("reading the fingerprint made calls: %v", s.Methods())
	}
}

func TestOnlyWSS(t *testing.T) {
	s := truenastest.New(t)
	for _, scheme := range []string{"ws", "http", "https"} {
		cfg := testConfig(s)
		cfg.URL.Scheme = scheme
		if _, err := Connect(context.Background(), cfg); err == nil {
			t.Errorf("%s accepted", scheme)
		}
	}
	if len(s.Methods()) != 0 {
		t.Error("a request reached the server")
	}
}

func TestAllowlist(t *testing.T) {
	s := truenastest.New(t)
	c := connect(t, s)
	for _, method := range []string{"system.reboot", "pool.export", "auth.login_ex", "auth.login_with_api_key", "auth.generate_token", "system.info "} {
		if _, err := c.Call(context.Background(), method); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%q: %v", method, err)
		}
	}
	if got := s.Methods(); !slices.Equal(got, []string{methodLogin}) {
		t.Errorf("server saw %v", got)
	}
}

func TestSignInRefusedAndSecrets(t *testing.T) {
	s := truenastest.New(t)
	cfg := testConfig(s)
	cfg.APIKey = "2-wrong-key-value"
	_, err := Connect(context.Background(), cfg)
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v", err)
	}
	printed := fmt.Sprintf("%v %+v %#v %s", cfg, cfg, cfg.APIKey, err)
	if strings.Contains(printed, "wrong-key") {
		t.Errorf("key printed: %s", printed)
	}

	// An error reply must not carry the server's text.
	s.Set(MethodPoolQuery, "")
	_, err = connect(t, s).Call(context.Background(), MethodPoolQuery)
	var rpc *RPCError
	if !errors.As(err, &rpc) || rpc.Name != "EACCES" || strings.Contains(err.Error(), "refused") {
		t.Errorf("got %v", err)
	}
}

func TestClosedConnection(t *testing.T) {
	s := truenastest.New(t)
	c := connect(t, s)
	s.Drop()
	if _, err := c.Call(context.Background(), MethodSystemInfo); err == nil {
		t.Fatal("call succeeded on a dropped connection")
	}
}

func TestOversizedAnswer(t *testing.T) {
	s := truenastest.New(t)
	s.Set(MethodAlertList, `["`+strings.Repeat("x", maxFrame)+`"]`)
	if _, err := connect(t, s).Call(context.Background(), MethodAlertList); err == nil {
		t.Fatal("accepted a frame over the limit")
	}
}

func TestProbePrintsFieldNamesOnly(t *testing.T) {
	s := truenastest.New(t)
	var out strings.Builder
	if err := Probe(context.Background(), connect(t, s), &out); err != nil {
		t.Fatal(err, out.String())
	}
	for _, want := range []string{
		"system.info: OK", "pool.query: OK", "topology.data.children.disk (string)",
		"scan.start_time.$date (number)", "disk.temperatures: OK: object with 3 disks", "serial (string)",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
	for _, value := range []string{"SERIAL", "tank", "sda", "WDC", "25.04", "Scrub found", truenastest.APIKey, truenastest.Username} {
		if strings.Contains(out.String(), value) {
			t.Errorf("value %q printed in\n%s", value, out.String())
		}
	}

	s.Set(MethodDiskQuery, "")
	out.Reset()
	if err := Probe(context.Background(), connect(t, s), &out); err == nil || !strings.Contains(out.String(), "disk.query: FAILED") {
		t.Errorf("failure not reported: %v\n%s", err, out.String())
	}
}

func TestProbeOptionalSystemInfo(t *testing.T) {
	s := truenastest.New(t)
	s.Fail(MethodSystemInfo, "EACCES")
	var out strings.Builder
	if err := Probe(context.Background(), connect(t, s), &out); err != nil ||
		!strings.Contains(out.String(), "system.info: not authorized (optional)") {
		t.Errorf("%v\n%s", err, out.String())
	}

	s.Fail(MethodPoolQuery, "EACCES")
	out.Reset()
	if err := Probe(context.Background(), connect(t, s), &out); err == nil ||
		!strings.Contains(out.String(), "pool.query: FAILED") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func TestSignInWithKeyAlone(t *testing.T) {
	s := truenastest.New(t)
	cfg := testConfig(s)
	cfg.Username = ""
	c, err := Connect(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Call(context.Background(), MethodPoolQuery); err != nil {
		t.Fatal(err)
	}
	if got := s.Methods(); !slices.Equal(got, []string{methodLoginKey, MethodPoolQuery}) {
		t.Errorf("server saw %v", got)
	}

	cfg.APIKey = "2-wrong-key-value"
	_, err = Connect(context.Background(), cfg)
	if !errors.Is(err, ErrAuth) || strings.Contains(err.Error(), "wrong-key") {
		t.Errorf("got %v", err)
	}
}
