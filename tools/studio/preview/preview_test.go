package preview

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scenario(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "config", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func walk(t *testing.T, raw []byte, index, station int, history string, readOnly bool) Result {
	t.Helper()
	r, err := Preview(raw, index, station, history, readOnly)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestReplayAndCurrentEvidence(t *testing.T) {
	raw := scenario(t, "workshop")
	for _, c := range []struct {
		history, series, ticket string
		count                   int
		active                  bool
	}{
		{"", "", "W-420002", 46, true},
		{"r", "pending", "F-000201", 48, true},
		{"rr", "pending", "F-000202", 49, true},
		{"rra", "accepted", "F-000202", 49, false},
	} {
		r := walk(t, raw, 2, 22, c.history, false)
		if r.Digest != "d5e84ee8708c0783" || r.Active != c.active || r.Root.ID != "W-420002" || r.Root.Series != c.series || r.MaxWrites != 24 {
			t.Fatalf("history %q: %+v", c.history, r)
		}
		first, last := r.Steps[0], r.Steps[len(r.Steps)-1]
		if first.Inventory.Reference != r.Sheet.ID || r.Sheet.ID != "D-0002I22T" || r.Sheet.After != 49 || r.Peer.After != 49 || first.Inventory.Counted != 46 || last.Item.ID != c.ticket || last.Inventory.Counted != c.count {
			t.Fatalf("history %q: %+v", c.history, r)
		}
		if c.history != "" && (r.Latest == nil || r.Latest.Counted != c.count || first.Receipt.Followup != "F-000201" || first.Receipt.Decision != "recheck") {
			t.Fatalf("history %q rewrote a receipt or lost current inventory", c.history)
		}
	}
	// Replaying one branch cannot carry decisions into another.
	r := walk(t, raw, 2, 1, "a", false)
	if len(r.Steps) != 1 || r.Active || r.Steps[0].Receipt.Decision != "accepted" || r.Steps[0].Receipt.Followup != "" || r.Steps[0].Inventory.Pending != 3 {
		t.Fatalf("unexpected manual acceptance %+v", r)
	}
}

func TestPresetsAndLimits(t *testing.T) {
	for _, c := range []struct {
		name                                              string
		batches, tickets, pages, depth, rounds, documents int
	}{
		{"workshop", 96, 192, 32, 24, 12, 9216},
		{"observatory", 24, 48, 8, 8, 3, 768},
		{"reading-room", 4, 8, 2, 3, 0, 48},
	} {
		raw := scenario(t, c.name)
		ids := map[string]bool{}
		for i := 1; i <= c.tickets; i++ {
			r := walk(t, raw, i, 100, "", true)
			if r.Batches != c.batches || r.Tickets != c.tickets || r.Pages != c.pages || r.Depth != c.depth || r.Documents != c.documents || r.Rounds != c.rounds || r.Index != i || r.Station != c.depth || r.Active || r.MaxWrites != 0 || r.Sheet.Next != "" || r.Sheet.Peer != r.Peer.ID || r.Peer.Peer != r.Sheet.ID || ids[r.Root.ID] {
				t.Fatalf("%s #%d %+v", c.name, i, r)
			}
			ids[r.Root.ID] = true
		}
		r := walk(t, raw, -2, -10, "", false)
		if r.Index != 1 || r.Station != 1 || !r.Active {
			t.Fatalf("bad lower bound %+v", r)
		}
		if x := walk(t, raw, 90000, 0, "", false); x.Index != c.tickets || !ids[x.Root.ID] {
			t.Fatalf("bad upper bound %+v", x)
		}
	}
	s := walk(t, scenario(t, "observatory"), 1, 1, "rrrr", false)
	if len(s.Steps) != 4 || s.Latest.Pending != 1 || s.Steps[3].Receipt.Stop != "round_limit" || s.Active || s.Root.Series != "round_limit" {
		t.Fatalf("bad round stop %+v", s)
	}
	w := bytes.Replace(scenario(t, "workshop"), []byte(`"rounds": 12`), []byte(`"rounds": 64`), 1)
	r := walk(t, w, 1, 1, strings.Repeat("r", 24), false)
	if r.Active || len(r.Steps) != 24 || r.Steps[23].Receipt.Stop != "write_limit" {
		t.Fatalf("bad session stop %+v", r)
	}
	var p map[string]any
	if err := json.Unmarshal(scenario(t, "reading-room"), &p); err != nil {
		t.Fatal(err)
	}
	delete(p, "trail")
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	v := walk(t, b, 1, 1, "r", false)
	if v.Sheet != nil || v.Peer != nil || v.Documents != 0 || v.Station != 0 || v.Active || v.Latest != nil || len(v.Steps) != 1 || v.Steps[0].Receipt.Followup != "" {
		t.Fatalf("unexpected optional data %+v", v)
	}
}

func TestRejectInvalidWithoutStaleState(t *testing.T) {
	raw := string(scenario(t, "workshop"))
	for _, c := range []struct {
		body, history string
		readOnly      bool
	}{
		{raw, "ra", true}, {raw, "x", false}, {raw, "ar", false}, {raw, strings.Repeat("r", 25), false},
		{strings.Replace(raw, "{", `{"seed":1,`, 1), "", false}, {raw + "{}", "", false}, {strings.Repeat(" ", 32769), "", false},
	} {
		var x map[string]any
		msg := Encode(c.body, 1, 1, c.history, c.readOnly)
		if err := json.Unmarshal([]byte(msg), &x); err != nil || len(x) != 1 || x["Error"] == nil || x["Error"] == "" {
			t.Fatalf("incomplete rejection %s", msg)
		}
	}
	if got := Encode(raw, 1, 1, "", true); !strings.Contains(got, `"Active":false`) || strings.Contains(got, `"Error":`) {
		t.Fatal("valid read-only preview rejected")
	}
}

func TestPreviewReservesFinalDecision(t *testing.T) {
	for _, tc := range []struct {
		name, history string
		index         int
		want          Forecast
	}{
		{"workshop", "", 2, Forecast{2, 12, 0}},
		{"workshop", "r", 2, Forecast{1, 11, 0}},
		{"workshop", "rr", 2, Forecast{0, 10, 0}},
		{"observatory", "", 1, Forecast{4, 3, 1}},
		{"observatory", "rrr", 1, Forecast{1, 0, 1}},
	} {
		r := walk(t, scenario(t, tc.name), tc.index, 1, tc.history, false)
		if r.Forecast == nil || *r.Forecast != tc.want {
			t.Fatalf("%s %q forecast %+v", tc.name, tc.history, r.Forecast)
		}
	}
	raw := scenario(t, "workshop")
	for _, r := range []Result{walk(t, raw, 1, 2, "", true), walk(t, raw, 2, 2, "rra", false), walk(t, scenario(t, "reading-room"), 1, 1, "", false)} {
		if r.Forecast != nil {
			t.Fatalf("estimate for terminal or unavailable review %+v", r.Forecast)
		}
	}
	raw = bytes.Replace(raw, []byte(`"rounds": 12`), []byte(`"rounds": 64`), 1)
	if f := walk(t, raw, 2, 1, "", false).Forecast; f == nil || f.Available != 23 {
		t.Fatalf("bad write cap %+v", f)
	}
}
