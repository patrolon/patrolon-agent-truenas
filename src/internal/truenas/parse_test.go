package truenas

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParsingToleratesDifferentFields(t *testing.T) {
	pools, err := ParsePools(json.RawMessage(`[1, null, {}, {"name":"b","size":"42","healthy":"yes","scan":null,
		"topology":{"data":"nope","log":[7,{"disk":"sdz"}]}}, {"name":"a","new":[{}]}]`))
	if err != nil || len(pools) != 2 || pools[0].Name != "a" || pools[1].SizeBytes != 42 ||
		pools[1].Healthy != nil || pools[1].Scan != nil || len(pools[1].Disks) != 1 {
		t.Fatalf("pools %+v %v", pools, err)
	}
	disks, err := ParseDisks(json.RawMessage(`[{"name":"sda","size":-1},{"serial":"x"}]`))
	if err != nil || len(disks) != 1 || disks[0].SizeBytes != 0 {
		t.Fatalf("disks %+v %v", disks, err)
	}
	temps, err := ParseTemperatures(json.RawMessage(`{"a":30,"b":null,"c":"hot","d":9000}`))
	if err != nil || len(temps) != 1 {
		t.Fatalf("temperatures %v %v", temps, err)
	}
	alerts, err := ParseAlerts(json.RawMessage(`[{"id":"1","datetime":"2026-01-01T00:00:00Z","klass":"K"},{"level":"INFO"}]`))
	if err != nil || len(alerts) != 1 || alerts[0].Text != "K" || alerts[0].At.IsZero() {
		t.Fatalf("alerts %+v %v", alerts, err)
	}
	if _, err := ParseSystemInfo(json.RawMessage(`[]`)); err == nil {
		t.Error("a list is not system info")
	}
	if _, err := ParsePools(json.RawMessage(`{}`)); err == nil {
		t.Error("an object is not a pool list")
	}
}

func TestLimits(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := range 2 * maxDisks {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"id":"i","name":"` + strings.Repeat("ğ", maxName) + `"}`)
	}
	b.WriteString("]")
	disks, _ := ParseDisks(json.RawMessage(b.String()))
	pools, _ := ParsePools(json.RawMessage(b.String()))
	alerts, _ := ParseAlerts(json.RawMessage(b.String()))
	if len(disks) != maxDisks || len(pools) != maxPools || len(alerts) != maxAlerts || len(disks[0].Name) > maxName {
		t.Errorf("limits: %d %d %d %d", len(disks), len(pools), len(alerts), len(disks[0].Name))
	}
}
