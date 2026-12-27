package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestLines(t *testing.T) {
	lines := []struct {
		line, status string
		step, id     uint32
	}{
		{"view", "ready", 0, 0},
		{"1 0 7", "applied", 1, 1},
		{"1 0 7", "replay", 1, 1},
		{"1 1 3", "conflict", 1, 0},
		{"0 0 7", "invalid", 1, 0},
		{"4294967297 0 7", "invalid", 1, 0},
		{"2 256 1", "invalid", 1, 0},
		{"2 1 257", "invalid", 1, 0},
		{"2 -3 -3", "invalid", 1, 0},
		{"2 1 5 unexpected", "invalid", 1, 0},
		{"read 3", "missing", 1, 0},
		{"2 1 5", "applied", 2, 2},
		{"read 1", "found", 2, 1},
		{"stop", "stopped", 2, 0},
		{"3 2 1", "stopped", 2, 0},
		{"2 1 5", "replay", 2, 2},
		{"view", "stopped", 2, 0},
	}
	var buf bytes.Buffer
	var src strings.Builder
	for _, row := range lines {
		src.WriteString(row.line + "\r\n")
	}
	if err := run(strings.NewReader(src.String()), &buf, 3); err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(&buf)
	for i, row := range lines {
		var got result
		if err := d.Decode(&got); err != nil {
			t.Fatal(err)
		}
		if string(got.Status) != row.status || got.Step != row.step || (got.Receipt == nil) != (row.id == 0) || row.id > 0 && got.Receipt.Step != row.id {
			t.Fatal(i, got)
		}
		if got.Step == 2 && (got.Stock[0] != 21 || got.Stock[1] != 18 || got.Stock[2] != 17 || got.Stock[3] != 8) {
			t.Fatal(i, got)
		}
	}
	if err := d.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestBoundedInput(t *testing.T) {
	for _, input := range []string{strings.Repeat("x", 128), strings.Repeat("view\n", 35)} {
		if err := run(strings.NewReader(input), io.Discard, 1); err == nil {
			t.Fatal("oversize stream")
		}
	}
	for _, n := range []int{-1, 0, 1_000_001} {
		if err := run(strings.NewReader("view\n"), io.Discard, n); err == nil {
			t.Fatal("bad limit accepted")
		}
	}
}

func TestTurns(t *testing.T) {
	// The last station feeds the first. A closed circuit can have four
	// balance changes and still end at the original balance.
	var out bytes.Buffer
	if err := run(strings.NewReader("1 0 1\n2 1 1\n3 2 1\n4 3 1\n5 1 2\n"), &out, 4); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `{"status":"full","step":4,"limit":4,"returns":1,"stock":[28,16,12,8],"phase":"full"}`) {
		t.Fatal(out.String())
	}
}
