package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/reviewpair"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

const costSteps = 64

type costFixture struct {
	rules                     *rotation.Rules
	scene, review, plain, mcp []byte
	plainBytes, mcpBytes      int
}

// Prepare one immutable input per transport. Verify actual replies against
// the direct ledger outside the timer. An error reply or a missing text
// representation must never make the measured path appear cheaper.
func prepareCost(t testing.TB) costFixture {
	t.Helper()
	path, report := example(t, "mine-branches.csv", 0)
	rules, err := load(path, report)
	if err != nil || rules.Plan().Profile != "33cb69bcc1e70b81" {
		t.Fatal("unexpected test profile", err)
	}
	scene, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	review, err := readFile(report)
	if err != nil {
		t.Fatal(err)
	}

	var plain, mcp, want bytes.Buffer
	mcp.WriteString(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"local-cost","version":"1"},"capabilities":{}}}` + "\n")
	mcp.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	book, err := rules.New(costSteps)
	if err != nil {
		t.Fatal(err)
	}
	encoder := json.NewEncoder(&want)
	for i := 1; i <= costSteps; i++ {
		fmt.Fprintf(&plain, "%d 1 advance\n", i)
		fmt.Fprintf(&mcp, `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"handover_decide","arguments":{"step":%d,"slot":1,"action":"advance"}}}`+"\n", i, i)
		rec, status := book.Decide(i, 1, "advance")
		if status != rotation.OK || rec.Step != i || rec.Before.Slot != 1 || rec.Action != "advance" {
			t.Fatal("decision did not advance", i, status)
		}
		if err := encoder.Encode(rotation.Result{Status: status, View: book.View(), Receipt: &rec}); err != nil {
			t.Fatal(err)
		}
	}
	end := book.View()
	if end.Step != costSteps || end.Phase != rotation.Exhausted || end.Returns != 0 || end.Archived != 7 {
		t.Fatal("unexpected final view", end)
	}

	var normal, protocol bytes.Buffer
	if err := session(rules, costSteps, false, bytes.NewReader(plain.Bytes()), &normal); err != nil || !bytes.Equal(normal.Bytes(), want.Bytes()) {
		t.Fatal("ordinary session differs from direct decisions", err)
	}
	if err := session(rules, costSteps, true, bytes.NewReader(mcp.Bytes()), &protocol); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(protocol.Bytes(), []byte{'\n'})
	if len(lines) != costSteps+2 || len(lines[len(lines)-1]) != 0 {
		t.Fatal("expected the handshake and 64 replies")
	}
	var init struct {
		Version string `json:"jsonrpc"`
		ID      *int
		Result  struct{ ProtocolVersion string }
	}
	if json.Unmarshal(lines[0], &init) != nil || init.Version != "2.0" || init.ID == nil || *init.ID != 0 || init.Result.ProtocolVersion != "2025-11-25" {
		t.Fatal("missing MCP initialization")
	}
	for i, expected := range bytes.Split(want.Bytes(), []byte{'\n'})[:costSteps] {
		var response struct {
			Version string `json:"jsonrpc"`
			ID      int
			Error   json.RawMessage
			Result  struct {
				IsError    *bool
				Structured json.RawMessage `json:"structuredContent"`
				Content    []struct{ Type, Text string }
			}
		}
		if err := json.Unmarshal(lines[i+1], &response); err != nil {
			t.Fatal(err)
		}
		r := response.Result
		if response.Version != "2.0" || response.ID != i+1 || response.Error != nil || r.IsError == nil || *r.IsError ||
			!bytes.Equal(r.Structured, expected) || len(r.Content) != 1 || r.Content[0].Type != "text" || r.Content[0].Text != string(expected) {
			t.Fatal("MCP result differs from the direct decision", i+1)
		}
	}
	if len(scene) != 2185 || len(review) != 1016 || plain.Len() != 823 || normal.Len() != 34475 || mcp.Len() != 8897 || protocol.Len() != 82684 {
		t.Fatal("fixed benchmark workload changed")
	}
	t.Logf("scenario %d B, review %d B, plain %d → %d B, MCP %d → %d B, %d archives in %d decisions", len(scene), len(review), plain.Len(), normal.Len(), mcp.Len(), protocol.Len(), end.Archived, end.Step)
	return costFixture{rules, scene, review, plain.Bytes(), mcp.Bytes(), normal.Len(), protocol.Len()}
}

func TestRotationCostFixture(t *testing.T) { prepareCost(t) }

// This records exact elapsed time in addition to Go's rounded ns/op. For
// the capture the measured duration is well within the exact integer range.
func costMetrics(b *testing.B, decisions, in, out int) {
	b.ReportMetric(float64(decisions), "decisions/op")
	b.ReportMetric(float64(b.Elapsed().Nanoseconds()), "elapsed-ns")
	b.ReportMetric(float64(in), "input-B/op")
	b.ReportMetric(float64(out), "output-B/op")
}

func BenchmarkRotation(b *testing.B) {
	f := prepareCost(b)
	b.Run("decide64", func(b *testing.B) {
		b.ReportAllocs()
		seed, err := f.rules.New(costSteps)
		if err != nil {
			b.Fatal(err)
		}
		// Book contains fixed arrays and immutable rules. Restore independent
		// copies in blocks so neither initialization nor timer reads occur
		// inside the per-decision loop.
		block := make([]rotation.Book, min(128, b.N))
		b.StopTimer()
		b.ResetTimer()
		for n := 0; n < b.N; {
			books := block[:min(b.N-n, len(block))]
			for i := range books {
				books[i] = *seed
			}
			b.StartTimer()
			for i := range books {
				for step := 1; step <= costSteps; step++ {
					if _, s := books[i].Decide(step, 1, "advance"); s != rotation.OK {
						b.Fatal(s)
					}
				}
			}
			b.StopTimer()
			n += len(books)
		}
		costMetrics(b, costSteps, 0, 0)
	})
	for _, stream := range []struct {
		key      string
		protocol bool
		in       []byte
		out      int
	}{
		{"plain64", false, f.plain, f.plainBytes}, {"mcp64", true, f.mcp, f.mcpBytes},
	} {
		b.Run(stream.key, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				if err := session(f.rules, costSteps, stream.protocol, bytes.NewReader(stream.in), io.Discard); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			costMetrics(b, costSteps, len(stream.in), stream.out)
		})
	}
	b.Run("pair", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for n := 0; n < b.N; n++ {
			// The compute portion of load(path, report), with both inputs in memory.
			if _, err := rotation.Compile(f.scene); err != nil {
				b.Fatal(err)
			}
			if err := reviewpair.Validate(f.scene, f.review); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		costMetrics(b, 0, len(f.scene)+len(f.review), 0)
	})
}
