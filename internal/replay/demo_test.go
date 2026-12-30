package replay

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

func TestBuildDeterminismAndAllSevenSignals(t *testing.T) {
	first, err := Build()
	if err != nil {
		t.Fatalf("first Build: %v", err)
	}
	second, err := Build()
	if err != nil {
		t.Fatalf("second Build: %v", err)
	}
	b1, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("replay.Build() is not deterministic across invocations")
	}
	if len(first.Frames) != 16 || len(first.Captions) != 16 {
		t.Fatalf("got %d frames / %d captions, want 16", len(first.Frames), len(first.Captions))
	}

	last := first.Frames[len(first.Frames)-1]
	if len(last.Active) != 2 {
		t.Fatalf("expected 2 isolated campaigns (ARTEX-01 & SCAN-02), got %d", len(last.Active))
	}
	byID := map[string]engine.CampaignSummary{}
	for _, c := range last.Active {
		byID[c.ID] = c
	}
	artex, ok := byID["ARTEX-01"]
	if !ok {
		t.Fatal("missing ARTEX-01 campaign")
	}
	if artex.WorkerCount != 3 || artex.Depth != 4 || artex.Correlations < 2 {
		t.Fatalf("unexpected ARTEX-01 summary: workers=%d depth=%d corr=%d", artex.WorkerCount, artex.Depth, artex.Correlations)
	}
	scan, ok := byID["SCAN-02"]
	if !ok {
		t.Fatal("missing SCAN-02 campaign")
	}
	if scan.WorkerCount != 1 || scan.Depth != 0 {
		t.Fatalf("unexpected SCAN-02 summary: workers=%d depth=%d", scan.WorkerCount, scan.Depth)
	}
}
