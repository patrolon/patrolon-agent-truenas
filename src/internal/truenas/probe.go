package truenas

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Field names look like this; other map keys may be data and are not printed.
var fieldName = regexp.MustCompile(`^\$?[a-z_][a-z0-9_]{0,39}$`)

// Probe calls every allowlisted method and writes whether it works and which
// field names it returns. Values are never written.
func Probe(ctx context.Context, c *Client, w io.Writer) error {
	var disks []string
	failed := 0
	for _, method := range []string{MethodSystemInfo, MethodPoolQuery, MethodDiskQuery, MethodDiskTemperatures, MethodAlertList} {
		var params []any
		if method == MethodDiskTemperatures && len(disks) > 0 {
			params = []any{disks}
		}
		raw, err := c.Call(ctx, method, params...)
		if method == MethodSystemInfo && Unauthorized(err) {
			if _, werr := fmt.Fprintf(w, "%s: not authorized (optional)\n", method); werr != nil {
				return werr
			}
			continue
		}
		if err != nil {
			failed++
			if _, werr := fmt.Fprintf(w, "%s: FAILED: %v\n", method, err); werr != nil {
				return werr
			}
			continue
		}
		if method == MethodDiskQuery {
			parsed, _ := ParseDisks(raw)
			for _, d := range parsed {
				disks = append(disks, d.Name)
			}
		}
		if _, err := fmt.Fprintf(w, "%s: OK: %s\n", method, describe(method, raw)); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d methods failed", failed, len(allowed))
	}
	return nil
}

func describe(method string, raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "unreadable answer"
	}
	// The keys of this answer are disk names.
	if method == MethodDiskTemperatures {
		m, ok := v.(map[string]any)
		if !ok {
			return kind(v)
		}
		kinds := map[string]bool{}
		for _, t := range m {
			kinds[kind(t)] = true
		}
		return fmt.Sprintf("object with %d disks, values: %s", len(m), strings.Join(slices.Sorted(maps.Keys(kinds)), ", "))
	}
	fields := map[string]string{}
	collect(fields, "", v, 0)
	head := kind(v)
	if list, ok := v.([]any); ok {
		head = fmt.Sprintf("list of %d", len(list))
	}
	out := []string{head}
	for _, path := range slices.Sorted(maps.Keys(fields)) {
		out = append(out, "  "+path+" ("+fields[path]+")")
	}
	return strings.Join(out, "\n")
}

func collect(fields map[string]string, prefix string, v any, depth int) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			collect(fields, prefix, item, depth)
		}
	case map[string]any:
		for key, value := range v {
			if !fieldName.MatchString(key) {
				key = "<other>"
			}
			path := prefix + key
			// A null must not hide the type another entry shows.
			if fields[path] == "" || fields[path] == "null" {
				fields[path] = kind(value)
			}
			// Alert arguments are free form and their keys may be data.
			if depth < 4 && key != "args" && key != "key" && key != "<other>" {
				collect(fields, path+".", value, depth+1)
			}
		}
	}
}

func kind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "list"
	default:
		return "object"
	}
}
