package truenas

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits on what is kept from an answer.
const (
	maxPools  = 64
	maxDisks  = 512
	maxAlerts = 100
	maxName   = 128
	maxText   = 1000
)

// SystemInfo is what system.info says about the NAS.
type SystemInfo struct {
	Hostname      string
	Version       string
	Model         string
	UptimeSeconds float64
}

// Scan is the last scrub or resilver of a pool.
type Scan struct {
	Function  string
	State     string
	Percent   float64
	Errors    int64
	StartedAt time.Time
	EndedAt   time.Time
}

// Pool is one ZFS pool. A nil Healthy means TrueNAS did not say.
type Pool struct {
	Name           string
	Status         string
	Healthy        *bool
	Warning        bool
	StatusDetail   string
	SizeBytes      int64
	AllocatedBytes int64
	FreeBytes      int64
	Scan           *Scan
	// Disks are the device names in the pool's topology.
	Disks []string
}

// Disk is one physical disk.
type Disk struct {
	Name      string
	Model     string
	Serial    string
	SizeBytes int64
	Pool      string
	Type      string // "HDD" or "SSD"
}

// Alert is one TrueNAS alert.
type Alert struct {
	ID        string
	Class     string
	Level     string
	Text      string
	At        time.Time
	Dismissed bool
}

// object is a decoded answer. Its accessors return the zero value for a field
// that is missing or has another type, so that version differences lose one
// value instead of the whole reading.
type object map[string]any

func (o object) str(key string, limit int) string {
	s, _ := o[key].(string)
	return clip(s, limit)
}

func (o object) number(key string) float64 {
	switch v := o[key].(type) {
	case float64:
		return v
	case string:
		n, _ := strconv.ParseFloat(v, 64)
		return n
	}
	return 0
}

func (o object) int(key string) int64 {
	n := o.number(key)
	if n < 0 || n > 1<<62 {
		return 0
	}
	return int64(n)
}

func (o object) boolean(key string) bool {
	b, _ := o[key].(bool)
	return b
}

func (o object) child(key string) object {
	m, _ := o[key].(map[string]any)
	return m
}

// time reads TrueNAS's {"$date": milliseconds} or an RFC 3339 string.
func (o object) time(key string) time.Time {
	if ms := o.child(key).int("$date"); ms > 0 {
		return time.UnixMilli(ms).UTC()
	}
	t, _ := time.Parse(time.RFC3339, o.str(key, maxName))
	return t.UTC()
}

func clip(s string, limit int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

// usable rejects a list that had entries of which none could be read. Core
// removes what a snapshot leaves out, so that must not pass for an empty list.
func usable(method string, entries, read int) error {
	if entries > 0 && read == 0 {
		return fmt.Errorf("%s: unexpected answer: no entry could be read", method)
	}
	return nil
}

// objects decodes a list and skips entries that are not objects. A null is not
// an empty list.
func objects(method string, raw json.RawMessage) ([]object, error) {
	var list []any
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return nil, fmt.Errorf("%s: unexpected answer: not a list", method)
	}
	out := make([]object, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out, usable(method, len(list), len(out))
}

// ParseSystemInfo reads the answer of system.info.
func ParseSystemInfo(raw json.RawMessage) (SystemInfo, error) {
	var o object
	if err := json.Unmarshal(raw, &o); err != nil || o == nil {
		return SystemInfo{}, fmt.Errorf("%s: unexpected answer: not an object", MethodSystemInfo)
	}
	return SystemInfo{
		Hostname:      o.str("hostname", maxName),
		Version:       o.str("version", maxName),
		Model:         o.str("system_product", maxName),
		UptimeSeconds: o.number("uptime_seconds"),
	}, nil
}

// ParsePools reads the answer of pool.query. Pools without a name are skipped.
func ParsePools(raw json.RawMessage) ([]Pool, error) {
	list, err := objects(MethodPoolQuery, raw)
	if err != nil {
		return nil, err
	}
	var out []Pool
	for _, o := range list {
		p := Pool{
			Name:           o.str("name", maxName),
			Status:         o.str("status", maxName),
			Warning:        o.boolean("warning"),
			StatusDetail:   o.str("status_detail", maxText),
			SizeBytes:      o.int("size"),
			AllocatedBytes: o.int("allocated"),
			FreeBytes:      o.int("free"),
		}
		if p.Name == "" || len(out) == maxPools {
			continue
		}
		if h, ok := o["healthy"].(bool); ok {
			p.Healthy = &h
		}
		if s := o.child("scan"); s != nil && s.str("function", maxName) != "" {
			p.Scan = &Scan{
				Function: s.str("function", maxName), State: s.str("state", maxName),
				Percent: min(max(s.number("percentage"), 0), 100), Errors: s.int("errors"),
				StartedAt: s.time("start_time"), EndedAt: s.time("end_time"),
			}
		}
		for _, group := range o.child("topology") {
			p.Disks = vdevDisks(p.Disks, group, 0)
		}
		slices.Sort(p.Disks)
		p.Disks = slices.Compact(p.Disks)
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Pool) int { return cmp.Compare(a.Name, b.Name) })
	return out, usable(MethodPoolQuery, len(list), len(out))
}

func vdevDisks(found []string, node any, depth int) []string {
	list, _ := node.([]any)
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok || depth > 4 || len(found) >= maxDisks {
			continue
		}
		if name := object(m).str("disk", maxName); name != "" {
			found = append(found, name)
		}
		found = vdevDisks(found, m["children"], depth+1)
	}
	return found
}

// ParseDisks reads the answer of disk.query. Disks without a name are skipped.
func ParseDisks(raw json.RawMessage) ([]Disk, error) {
	list, err := objects(MethodDiskQuery, raw)
	if err != nil {
		return nil, err
	}
	var out []Disk
	for _, o := range list {
		d := Disk{
			Name: o.str("name", maxName), Model: o.str("model", maxName),
			Serial: o.str("serial", maxName), SizeBytes: o.int("size"), Pool: o.str("pool", maxName), Type: o.str("type", maxName),
		}
		if d.Name != "" && len(out) < maxDisks {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b Disk) int { return cmp.Compare(a.Name, b.Name) })
	return out, usable(MethodDiskQuery, len(list), len(out))
}

// ParseTemperatures reads the answer of disk.temperatures, keyed by disk name.
// Disks without a reading are left out.
func ParseTemperatures(raw json.RawMessage) (map[string]float64, error) {
	var o object
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, fmt.Errorf("%s: unexpected answer: not an object", MethodDiskTemperatures)
	}
	out := map[string]float64{}
	for name, v := range o {
		if c, ok := v.(float64); ok && c > -50 && c < 200 && len(out) < maxDisks {
			out[clip(name, maxName)] = c
		}
	}
	return out, nil
}

// ParseAlerts reads the answer of alert.list, newest first.
func ParseAlerts(raw json.RawMessage) ([]Alert, error) {
	list, err := objects(MethodAlertList, raw)
	if err != nil {
		return nil, err
	}
	var out []Alert
	for _, o := range list {
		a := Alert{
			ID:    cmp.Or(o.str("uuid", maxName), o.str("id", maxName)),
			Level: o.str("level", maxName), Class: o.str("klass", maxName),
			Text: cmp.Or(o.str("formatted", maxText), o.str("text", maxText), o.str("klass", maxName)),
			At:   o.time("datetime"), Dismissed: o.boolean("dismissed"),
		}
		if a.ID != "" {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b Alert) int { return cmp.Or(b.At.Compare(a.At), cmp.Compare(a.ID, b.ID)) })
	return out[:min(len(out), maxAlerts)], usable(MethodAlertList, len(list), len(out))
}
