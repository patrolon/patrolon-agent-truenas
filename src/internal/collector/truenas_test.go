package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/config"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/truenas"
	"github.com/patrolon/patrolon-agent-truenas/src/internal/truenas/truenastest"
)

func newNAS(t *testing.T, s *truenastest.Server, clock *time.Time) *TrueNAS {
	t.Helper()
	nas := &TrueNAS{
		Config: config.TrueNAS{
			URL: s.URL(), Username: truenastest.Username, APIKey: truenastest.APIKey, Fingerprint: s.Fingerprint(),
			PollInterval: time.Minute, SlowInterval: 5 * time.Minute,
		},
		CachePath: filepath.Join(t.TempDir(), "inventory.json"),
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:       func() time.Time { return *clock },
	}
	t.Cleanup(nas.Close)
	return nas
}

func collectOnce(t *testing.T, nas *TrueNAS) (map[string]domain.Resource, map[string]map[string]float64) {
	t.Helper()
	b, err := nas.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resources := map[string]domain.Resource{}
	for _, r := range b.Resources {
		resources[r.ExternalID] = r
	}
	samples := map[string]map[string]float64{}
	for _, m := range b.Samples {
		samples[m.EntityID] = m.Values
	}
	return resources, samples
}

func count(methods []string, method string) (n int) {
	for _, m := range methods {
		if m == method {
			n++
		}
	}
	return n
}

func TestMapping(t *testing.T) {
	s := truenastest.New(t)
	clock := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	nas := newNAS(t, s, &clock)
	r, m := collectOnce(t, nas)

	if len(r) != 6 {
		t.Fatalf("resources: %v", r)
	}
	system, pool, drive, alert := r["system"], r["pool:tank"], r["drive:SERIAL-A"], r["alert:a1"]
	if system.Status != domain.StatusHealthy || system.Name != "nas" || system.Attributes["version"] != "25.04.2.6" ||
		system.Attributes["bootedAt"] != "2026-01-01T11:00:00Z" {
		t.Errorf("system %+v", system)
	}
	if pool.Kind != domain.KindPool || pool.Attributes["poolHealthy"] != "true" || pool.Attributes["scanErrors"] != "0" ||
		pool.Attributes["scanStartedAt"] == "" || pool.Attributes["statusDetail"] != "" {
		t.Errorf("pool %+v", pool)
	}
	if drive.Name != "sda" || drive.Attributes["pool"] != "tank" || drive.Attributes["driveType"] != "HDD" || r["drive:SERIAL-C"].Attributes["pool"] != "" {
		t.Errorf("drive %+v", drive)
	}
	if alert.Attributes["alertLevel"] != "WARNING" || alert.Attributes["dismissed"] != "false" ||
		alert.Attributes["alertText"] != "Scrub found errors" || alert.Name != "ScrubPaused" {
		t.Errorf("alert %+v", alert)
	}
	if m["pool:tank"]["diskPercent"] != 25 || m["drive:SERIAL-A"]["temperatureCelsius"] != 34 ||
		m["drive:SERIAL-C"] != nil || m[""]["uptimeSeconds"] < 3500 {
		t.Errorf("samples %v", m)
	}

	// The slow methods are not repeated every poll; temperatures are.
	clock = clock.Add(time.Minute)
	_, m = collectOnce(t, nas)
	if m["drive:SERIAL-A"] == nil || count(s.Methods(), truenas.MethodDiskQuery) != 1 || count(s.Methods(), truenas.MethodPoolQuery) != 2 {
		t.Errorf("methods %v", s.Methods())
	}
	clock = clock.Add(5 * time.Minute)
	collectOnce(t, nas)
	if count(s.Methods(), truenas.MethodDiskQuery) != 2 || count(s.Methods(), "auth.login_ex") != 1 {
		t.Errorf("methods %v", s.Methods())
	}
}

func TestOneMethodFails(t *testing.T) {
	s := truenastest.New(t)
	clock := time.Now()
	nas := newNAS(t, s, &clock)
	collectOnce(t, nas)
	s.Set(truenas.MethodPoolQuery, "")
	clock = clock.Add(time.Minute)
	r, m := collectOnce(t, nas)
	if r["system"].Status != domain.StatusDegraded || r["pool:tank"].Name != "tank" || m["pool:tank"] != nil {
		t.Errorf("got %+v %v", r["system"], m)
	}
}

func TestUnreachableKeepsWhatWasKnown(t *testing.T) {
	s := truenastest.New(t)
	clock := time.Now()
	nas := newNAS(t, s, &clock)
	before, _ := collectOnce(t, nas)

	// A restarted agent whose NAS is gone must not remove the resources.
	restarted := newNAS(t, s, &clock)
	restarted.CachePath = nas.CachePath
	restarted.Config.Fingerprint = make([]byte, 32)
	r, m := collectOnce(t, restarted)
	if len(r) != len(before) || r["system"].Status != domain.StatusDown || r["system"].Name != "nas" || len(m) != 0 {
		t.Errorf("got %d resources, system %+v, samples %v", len(r), r["system"], m)
	}

	// The connection is reestablished after a drop.
	s.Drop()
	collectOnce(t, nas)
	clock = clock.Add(time.Minute)
	r, _ = collectOnce(t, nas)
	if r["system"].Status != domain.StatusHealthy {
		t.Errorf("not recovered: %+v", r["system"])
	}
}

func TestRefusedKeyIsNotRetriedAtOnce(t *testing.T) {
	s := truenastest.New(t)
	clock := time.Now()
	nas := newNAS(t, s, &clock)
	nas.Config.APIKey = "wrong"
	for range 3 {
		r, _ := collectOnce(t, nas)
		if len(r) != 1 || r["system"].Status != domain.StatusDown {
			t.Fatalf("got %v", r)
		}
		clock = clock.Add(time.Minute)
	}
	if got := s.Methods(); !slices.Equal(got, []string{"auth.login_ex"}) {
		t.Errorf("signed in %d times", len(got))
	}
	clock = clock.Add(authRetry)
	collectOnce(t, nas)
	if len(s.Methods()) != 2 {
		t.Error("never retried")
	}
}

// A NAS that stops answering must be reported as down, not as last seen.
func TestSilentNASIsReportedDown(t *testing.T) {
	for _, method := range []string{"auth.login_ex", truenas.MethodPoolQuery, truenas.MethodAlertList} {
		s := truenastest.New(t)
		clock := time.Now()
		nas := newNAS(t, s, &clock)
		before, _ := collectOnce(t, nas)

		s.Silence(method)
		if method == "auth.login_ex" {
			s.Drop()
			nas.Close()
		}
		nas.Budget = 500 * time.Millisecond
		clock = clock.Add(time.Minute)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		started := time.Now()
		b, err := nas.Collect(ctx)
		cancel()
		if err != nil || len(b.Resources) != len(before) || b.Resources[0].Status != domain.StatusDown || len(b.Samples) != 0 {
			t.Errorf("%s: %v, %d resources, %d samples", method, err, len(b.Resources), len(b.Samples))
		}
		if took := time.Since(started); took > 3*time.Second {
			t.Errorf("%s: took %v", method, took)
		}
	}
}

func TestUnreadableListRemovesNothing(t *testing.T) {
	s := truenastest.New(t)
	clock := time.Now()
	nas := newNAS(t, s, &clock)
	before, _ := collectOnce(t, nas)
	for _, answer := range []string{`null`, `[null,1]`, `[{"unknown":1}]`} {
		for _, method := range []string{truenas.MethodPoolQuery, truenas.MethodDiskQuery, truenas.MethodAlertList} {
			s.Set(method, answer)
		}
		clock = clock.Add(6 * time.Minute)
		r, _ := collectOnce(t, nas)
		if len(r) != len(before) || r["system"].Status != domain.StatusDegraded {
			t.Errorf("%s: %d resources, system %s", answer, len(r), r["system"].Status)
		}
	}
	// An empty list is a real answer.
	for _, method := range []string{truenas.MethodPoolQuery, truenas.MethodDiskQuery, truenas.MethodAlertList} {
		s.Set(method, `[]`)
	}
	clock = clock.Add(6 * time.Minute)
	if r, _ := collectOnce(t, nas); len(r) != 1 || r["system"].Status != domain.StatusHealthy {
		t.Errorf("empty lists: %v", r)
	}
}

// The narrowest privilege does not cover system.info.
func TestSystemInfoNotAuthorized(t *testing.T) {
	for _, errname := range []string{"EACCES", "EPERM"} {
		s := truenastest.New(t)
		s.Fail(truenas.MethodSystemInfo, errname)
		clock := time.Now()
		nas := newNAS(t, s, &clock)
		r, m := collectOnce(t, nas)
		system := r["system"]
		if len(r) != 6 || system.Status != domain.StatusHealthy || system.Name != "127.0.0.1" ||
			system.Attributes["hostname"] != "127.0.0.1" || system.Attributes["version"] != "" ||
			system.Attributes["model"] != "" || m[""] != nil || m["pool:tank"] == nil {
			t.Errorf("%s: %+v %v", errname, system, m)
		}
		nas.HostName = "attic"
		clock = clock.Add(6 * time.Minute)
		if r, _ := collectOnce(t, nas); r["system"].Name != "attic" || r["system"].Attributes["hostname"] != "attic" {
			t.Errorf("host name: %+v", r["system"])
		}
	}
}

func TestOtherSystemInfoErrorsDegrade(t *testing.T) {
	s := truenastest.New(t)
	s.Fail(truenas.MethodSystemInfo, "EFAULT")
	clock := time.Now()
	if r, _ := collectOnce(t, newNAS(t, s, &clock)); r["system"].Status != domain.StatusDegraded {
		t.Errorf("got %s", r["system"].Status)
	}

	// Being refused everything still means the NAS cannot be read.
	for _, method := range []string{
		truenas.MethodSystemInfo, truenas.MethodPoolQuery, truenas.MethodDiskQuery,
		truenas.MethodDiskTemperatures, truenas.MethodAlertList,
	} {
		s.Fail(method, "EACCES")
	}
	if r, _ := collectOnce(t, newNAS(t, s, &clock)); r["system"].Status != domain.StatusDown {
		t.Errorf("got %s", r["system"].Status)
	}
}

func TestRefusedKeyWithoutUserWaits(t *testing.T) {
	s := truenastest.New(t)
	clock := time.Now()
	nas := newNAS(t, s, &clock)
	nas.Config.Username, nas.Config.APIKey = "", "wrong"
	for range 3 {
		collectOnce(t, nas)
		clock = clock.Add(time.Minute)
	}
	if got := s.Methods(); !slices.Equal(got, []string{"auth.login_with_api_key"}) {
		t.Errorf("signed in %d times", len(got))
	}
}

// disk.query leaves the pool null, so it comes from the topology.
func TestDrivePoolFollowsTopology(t *testing.T) {
	s := truenastest.New(t)
	clock := time.Now()
	nas := newNAS(t, s, &clock)
	collectOnce(t, nas)

	// Kept while the pools cannot be read.
	s.Set(truenas.MethodPoolQuery, "")
	clock = clock.Add(6 * time.Minute)
	if r, _ := collectOnce(t, nas); r["drive:SERIAL-A"].Attributes["pool"] != "tank" {
		t.Errorf("lost the pool: %v", r["drive:SERIAL-A"])
	}

	// A disk that left its pool does not keep it.
	s.Set(truenas.MethodPoolQuery, `[{"name":"tank","topology":{"data":[{"type":"DISK","disk":"sdb"}]}}]`)
	clock = clock.Add(6 * time.Minute)
	r, _ := collectOnce(t, nas)
	if r["drive:SERIAL-A"].Attributes["pool"] != "" || r["drive:SERIAL-B"].Attributes["pool"] != "tank" {
		t.Errorf("drives %v %v", r["drive:SERIAL-A"], r["drive:SERIAL-B"])
	}
}
