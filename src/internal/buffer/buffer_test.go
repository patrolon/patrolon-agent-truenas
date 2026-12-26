package buffer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func drain(t *testing.T, b *Buffer) string {
	t.Helper()
	var out []string
	for {
		item, data, ok, err := b.Next(func(Item) bool { return false })
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return strings.Join(out, ",")
		}
		out = append(out, string(data))
		if err := b.Remove(item); err != nil {
			t.Fatal(err)
		}
	}
}

func put(t *testing.T, b *Buffer, k Kind, v string) {
	t.Helper()
	if err := b.Put(k, []byte(v)); err != nil {
		t.Fatal(err)
	}
}

func TestOrderSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	b, err := Open(dir, 100)
	if err != nil {
		t.Fatal(err)
	}
	put(t, b, Metrics, "m1")
	put(t, b, Events, "e1")
	put(t, b, Events, "e2")
	if err := os.WriteFile(filepath.Join(dir, "events", ".tmp-x"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err = Open(dir, 100)
	if err != nil {
		t.Fatal(err)
	}
	put(t, b, Events, "e3")
	if got := drain(t, b); got != "e1,e2,e3,m1" {
		t.Fatalf("order = %s", got)
	}
}

func TestEvictsMetricsFirst(t *testing.T) {
	b, err := Open(t.TempDir(), 8)
	if err != nil {
		t.Fatal(err)
	}
	put(t, b, Events, "e1")
	put(t, b, Metrics, "m1")
	put(t, b, Metrics, "m2")
	put(t, b, Events, "e2")
	put(t, b, Events, "e3")
	if got := b.Len(); got != 4 {
		t.Fatalf("len = %d", got)
	}
	put(t, b, Events, "e4")
	put(t, b, Events, "e5")
	if got := drain(t, b); got != "e2,e3,e4,e5" {
		t.Fatalf("kept = %s", got)
	}
}
