package main

import (
	"context"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/truenas/truenastest"
)

func TestCommands(t *testing.T) {
	s := truenastest.New(t)
	env := map[string]string{"TRUENAS_URL": s.URL().String()}
	getenv := func(k string) string { return env[k] }
	ctx := context.Background()

	var out strings.Builder
	if err := run(ctx, []string{"fingerprint"}, getenv, &out); err != nil {
		t.Fatal(err)
	}
	printed := strings.ReplaceAll(strings.TrimSpace(out.String()), ":", "")
	if !strings.EqualFold(printed, hex.EncodeToString(s.Fingerprint())) {
		t.Errorf("fingerprint %q", out.String())
	}

	env["TRUENAS_USERNAME"], env["TRUENAS_API_KEY"] = truenastest.Username, truenastest.APIKey
	env["TRUENAS_TLS_FINGERPRINT"] = strings.TrimSpace(out.String())
	out.Reset()
	if err := run(ctx, []string{"probe"}, getenv, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if strings.Count(out.String(), ": OK") != 5 {
		t.Errorf("probe output:\n%s", out.String())
	}

	if err := run(ctx, []string{"reboot"}, getenv, io.Discard); err == nil {
		t.Error("unknown command accepted")
	}
	if err := run(ctx, nil, getenv, io.Discard); err == nil {
		t.Error("ran without PATROLON_CORE_URL")
	}
}
