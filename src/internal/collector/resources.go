package collector

import (
	"cmp"
	"encoding/json"
	"math"
	"strconv"
	"time"

	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-agent-truenas/src/internal/truenas"
)

// Core drops an external id longer than this.
const maxID = 256

// attributes leaves out what TrueNAS did not report.
func attributes(pairs ...string) map[string]string {
	out := map[string]string{}
	for i := 1; i < len(pairs); i += 2 {
		if pairs[i] != "" {
			out[pairs[i-1]] = pairs[i]
		}
	}
	return out
}

func number(n int64) string {
	if n <= 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func date(t time.Time) string {
	if t.IsZero() || t.Unix() <= 0 {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// systemResource reads the few fields only the resource needs from raw.
func systemResource(raw json.RawMessage, info truenas.SystemInfo, now time.Time) domain.Resource {
	var more struct {
		Model    any `json:"model"`
		Cores    any `json:"cores"`
		Physmem  any `json:"physmem"`
		Boottime any `json:"boottime"`
	}
	// The object was already parsed once; missing fields stay nil.
	_ = json.Unmarshal(raw, &more)
	model, _ := more.Model.(string)
	cores, _ := more.Cores.(float64)
	memory, _ := more.Physmem.(float64)
	var booted time.Time
	if m, ok := more.Boottime.(map[string]any); ok {
		if ms, ok := m["$date"].(float64); ok {
			booted = time.UnixMilli(int64(ms))
		}
	}
	// Rounded, so that it does not change with every reading.
	if booted.IsZero() && info.UptimeSeconds > 0 {
		booted = now.Add(-time.Duration(info.UptimeSeconds * float64(time.Second))).Round(time.Minute)
	}
	if len(model) > maxID {
		model = ""
	}
	return domain.Resource{Attributes: attributes(
		domain.SystemVersion, info.Version,
		domain.SystemHostname, info.Hostname,
		domain.SystemModel, cmp.Or(model, info.Model),
		domain.SystemCores, number(int64(cores)),
		domain.SystemMemoryBytes, number(int64(memory)),
		domain.SystemBootedAt, date(booted),
	)}
}

// poolID uses the pool's name: it is what every TrueNAS version reports.
func poolID(name string) string { return domain.PoolPrefix + name }

func poolResources(pools []truenas.Pool) []domain.Resource {
	var out []domain.Resource
	for _, p := range pools {
		healthy := ""
		if p.Healthy != nil {
			healthy = strconv.FormatBool(*p.Healthy)
		}
		a := attributes(
			domain.PoolStatus, p.Status,
			domain.PoolHealthy, healthy,
			domain.PoolWarning, strconv.FormatBool(p.Warning),
			domain.PoolStatusDetail, p.StatusDetail,
			domain.PoolSizeBytes, number(p.SizeBytes),
			domain.PoolAllocatedBytes, number(p.AllocatedBytes),
			domain.PoolFreeBytes, number(p.FreeBytes),
		)
		if s := p.Scan; s != nil {
			for k, v := range attributes(
				domain.PoolScanFunction, s.Function,
				domain.PoolScanState, s.State,
				domain.PoolScanPercent, strconv.FormatFloat(math.Round(s.Percent), 'f', -1, 64),
				domain.PoolScanErrors, strconv.FormatInt(s.Errors, 10),
				domain.PoolScanStartedAt, date(s.StartedAt),
				domain.PoolScanEndedAt, date(s.EndedAt),
			) {
				a[k] = v
			}
		}
		// Core derives the status from the attributes.
		out = append(out, domain.Resource{
			Kind: domain.KindPool, ExternalID: poolID(p.Name), Name: p.Name,
			Status: domain.StatusUnknown, Attributes: a,
		})
	}
	return out
}

func poolSamples(pools []truenas.Pool, at time.Time) []domain.MetricSample {
	var out []domain.MetricSample
	for _, p := range pools {
		// Allocated and free describe the usable space; size may include more.
		total := p.AllocatedBytes + p.FreeBytes
		if total <= 0 {
			continue
		}
		out = append(out, domain.MetricSample{EntityID: poolID(p.Name), At: at, Values: map[string]float64{
			domain.MetricDiskPercent: 100 * float64(p.AllocatedBytes) / float64(total),
			domain.MetricUsedBytes:   float64(p.AllocatedBytes),
			domain.MetricTotalBytes:  float64(total),
		}})
	}
	return out
}

// driveResources takes the pool of a drive from the topology, as disk.query
// leaves it empty. before is set when the pools could not be read.
func driveResources(disks []truenas.Disk, pools []truenas.Pool, before []domain.Resource) []domain.Resource {
	poolOf := map[string]string{}
	for _, r := range before {
		poolOf[r.Attributes[domain.DriveName]] = r.Attributes[domain.DrivePool]
	}
	for _, p := range pools {
		for _, d := range p.Disks {
			poolOf[d] = p.Name
		}
	}
	seen := map[string]bool{}
	var out []domain.Resource
	for _, d := range disks {
		// The serial stays when device names move. Some enclosures report the
		// same one for every disk.
		id := domain.DrivePrefix + cmp.Or(d.Serial, d.Name)
		if seen[id] {
			id += "-" + d.Name
		}
		if seen[id] || len(id) > maxID {
			continue
		}
		seen[id] = true
		out = append(out, domain.Resource{
			Kind: domain.KindDrive, ExternalID: id, Name: d.Name, Status: domain.StatusHealthy,
			Attributes: attributes(
				domain.DriveName, d.Name,
				domain.DriveModel, d.Model,
				domain.DriveSerial, d.Serial,
				domain.PoolSizeBytes, number(d.SizeBytes),
				domain.DrivePool, cmp.Or(d.Pool, poolOf[d.Name]),
				domain.DriveType, d.Type,
			),
		})
	}
	return out
}

func alertResources(alerts []truenas.Alert) []domain.Resource {
	seen := map[string]bool{}
	var out []domain.Resource
	for _, a := range alerts {
		id := domain.AlertPrefix + a.ID
		if seen[id] || len(id) > maxID {
			continue
		}
		seen[id] = true
		out = append(out, domain.Resource{
			Kind: domain.KindAlert, ExternalID: id, Name: cmp.Or(a.Class, "alert"), Status: domain.StatusUnknown,
			Attributes: attributes(
				domain.AlertLevel, a.Level,
				domain.AlertText, a.Text,
				domain.AlertAt, date(a.At),
				domain.AlertDismissed, strconv.FormatBool(a.Dismissed),
			),
		})
	}
	return out
}
