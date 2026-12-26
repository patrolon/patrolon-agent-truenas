// Package buffer is a bounded on disk queue of unsent agent data.
package buffer

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kind decides what is dropped first when the buffer is full.
type Kind int

// Kinds, in send and retention priority order.
const (
	Events Kind = iota
	Metrics
)

// Item is one stored batch.
type Item struct {
	Kind Kind
	seq  int64
	size int64
}

// Buffer stores one file per batch.
type Buffer struct {
	mu    sync.Mutex
	dir   string
	max   int64
	size  int64
	last  int64
	items []Item // ordered by kind, then age
	ready chan struct{}
}

var dirNames = [...]string{Events: "events", Metrics: "metrics"}

// Open loads what a previous run left in dir.
func Open(dir string, maxBytes int64) (*Buffer, error) {
	b := &Buffer{dir: dir, max: maxBytes, ready: make(chan struct{}, 1)}
	for kind, name := range dirNames {
		sub := filepath.Join(dir, name)
		if err := os.MkdirAll(sub, 0o700); err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(sub)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			seq, err := strconv.ParseInt(strings.TrimSuffix(e.Name(), ".json"), 10, 64)
			info, ierr := e.Info()
			if err != nil || ierr != nil || !strings.HasSuffix(e.Name(), ".json") {
				_ = os.Remove(filepath.Join(sub, e.Name())) // partial write
				continue
			}
			b.items = append(b.items, Item{Kind: Kind(kind), seq: seq, size: info.Size()})
			b.size += info.Size()
			b.last = max(b.last, seq)
		}
	}
	slices.SortFunc(b.items, compare)
	return b, nil
}

func compare(a, b Item) int {
	return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.seq, b.seq))
}

// Ready signals that an item was added.
func (b *Buffer) Ready() <-chan struct{} { return b.ready }

func (b *Buffer) path(i Item) string {
	return filepath.Join(b.dir, dirNames[i.Kind], strconv.FormatInt(i.seq, 10)+".json")
}

// Put stores data and evicts the oldest metrics, then the oldest events,
// until the buffer fits its limit.
func (b *Buffer) Put(kind Kind, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last = max(b.last+1, time.Now().UnixNano())
	item := Item{Kind: kind, seq: b.last, size: int64(len(data))}
	if err := WriteFile(b.path(item), data); err != nil {
		return err
	}
	at, _ := slices.BinarySearchFunc(b.items, item, compare)
	b.items = slices.Insert(b.items, at, item)
	b.size += item.size
	for b.size > b.max && len(b.items) > 0 {
		victim := slices.IndexFunc(b.items, func(i Item) bool { return i.Kind == Metrics })
		if victim < 0 {
			victim = 0
		}
		if err := b.removeAt(victim); err != nil {
			return err
		}
	}
	select {
	case b.ready <- struct{}{}:
	default:
	}
	return nil
}

// Next returns the first item for which skip is false, events first.
func (b *Buffer) Next(skip func(Item) bool) (Item, []byte, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, item := range b.items {
		if skip(item) {
			continue
		}
		data, err := os.ReadFile(b.path(item))
		if err != nil {
			return Item{}, nil, false, err
		}
		return item, data, true, nil
	}
	return Item{}, nil, false, nil
}

// Remove drops a delivered item. It may already have been evicted.
func (b *Buffer) Remove(item Item) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if at, ok := slices.BinarySearchFunc(b.items, item, compare); ok {
		return b.removeAt(at)
	}
	return nil
}

func (b *Buffer) removeAt(i int) error {
	if err := os.Remove(b.path(b.items[i])); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	b.size -= b.items[i].size
	b.items = slices.Delete(b.items, i, i+1)
	return nil
}

// Len is the number of stored items.
func (b *Buffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.items)
}

// WriteFile replaces path atomically with a file readable by the owner only.
func WriteFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
