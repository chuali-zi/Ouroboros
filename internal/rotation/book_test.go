package rotation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func fitted(t testing.TB) []byte {
	t.Helper()
	raw, e := os.ReadFile("../../examples/adapt/mine-branches.csv")
	if e != nil {
		t.Fatal(e)
	}
	choices, e := adapt.AnalyzeAll(raw, "auto")
	if e != nil || len(choices) != 2 {
		t.Fatal(e)
	}
	output, e := choices[0].Render(1)
	if e != nil {
		t.Fatal(e)
	}
	return output.Scenario
}
func rules(t testing.TB) *Rules {
	t.Helper()
	raw := fitted(t)
	r, e := Compile(raw)
	clear(raw)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func TestPlanAndStateOwnership(t *testing.T) {
	r := rules(t)
	a, _ := r.New(64)
	b, _ := r.New(64)
	initial := b.View()
	p := a.Execute("plan")
	if p.Status != OK || p.Plan.Profile != "33cb69bcc1e70b81" || len(p.Plan.Stages) != 4 || p.Plan.Stages[2].Station != "泵房记录岗" || p.Plan.Stages[2].Evidence != "复查排水值班记录" {
		t.Fatal(p)
	}
	p.Plan.Lines[0] = "private"
	p.Plan.Stages[0].Title = "private"
	p.View.Jobs[0].Checked = 500
	if strings.Contains(fmt.Sprint(r.Plan()), "private") || !reflect.DeepEqual(a.View(), initial) {
		t.Fatal("shared backing storage escaped")
	}
	for seq := 1; seq <= 4; seq++ {
		rec, status := a.Decide(seq, 1, "advance")
		if status != OK || rec.Before.ID != 1 || rec.Before.Stage != seq || rec.Added != 2 || rec.After.Checked != 0 {
			t.Fatal("transition", rec, status)
		}
	}
	event := a.Execute("read 4")
	if event.Receipt.Kind != "archive" || event.View.Archived != 1 || event.View.Jobs[0].ID != 3 || event.View.Jobs[0].Source != 1 || event.View.Jobs[0].Total != 1 || event.View.Jobs[0].Carried {
		t.Fatal(event)
	}
	// The second visitor sends an item back. This must change the next
	// shift's document count, while preserving the other visitor's result.
	for i, action := range []string{"advance", "return", "advance", "return", "advance", "advance", "advance", "advance"} {
		if _, code := b.Decide(i+1, 1, action); code != OK {
			t.Fatal(code)
		}
	}
	v := b.View()
	if v.Archived != 1 || v.Returns != 2 || v.Jobs[0].Total != 2 || !v.Jobs[0].Carried || v.Jobs[0].Returns != 0 {
		t.Fatal(v)
	}
	if !reflect.DeepEqual(event.View, a.View()) || v.Jobs[1] != initial.Jobs[1] {
		t.Fatal("cross-line or cross-visitor mutation")
	}
	event.Receipt.After.Stage = 5
	if got, s := a.Read(4); s != OK || got.After.Stage != 1 {
		t.Fatal("mutable receipt")
	}
	for i := 0; i < 4; i++ {
		a.Decide(5+i, 1, "advance")
		b.Decide(9+i, 1, "advance")
	}
	// No return during the second shift, so the third job has no carry.
	if a.View().Jobs[0] != b.View().Jobs[0] || b.View().Jobs[0].Carried || a.View().Jobs[0].ID != 5 || a.View().Jobs[0].Source != 3 {
		t.Fatal(a.View(), b.View())
	}
}

func TestWindowBudgetAndReplay(t *testing.T) {
	b, _ := rules(t).New(10)
	before := *b
	for input, status := range map[string]Status{"1 1 return": Start, "2 1 advance": Gap, "1 2 return": Start, "read 1": Missing, "read 0": Invalid, "1 3 advance": Invalid, "-1 1 advance": Invalid, "01 1 advance": Invalid, "１ 1 return": Invalid, "1 1 other": Invalid, "1 1 advance extra": Invalid, "1 1": Invalid, "1 18446744073709551616 advance": Invalid, "": Invalid, strings.Repeat("a", MaxLine+1): Invalid} {
		x := b.Execute(input)
		if x.Status != status || x.Receipt != nil || *b != before {
			t.Fatal(status, x)
		}
	}
	for step := 1; step <= 10; step++ {
		request := fmt.Sprintf("%d 1 advance", step)
		x := b.Execute(request)
		if x.Status != OK || x.Receipt.Step != step {
			t.Fatal(step, x)
		}
		unchanged := *b
		y := b.Execute(request)
		if y.Status != Replayed || *y.Receipt != *x.Receipt || *b != unchanged {
			t.Fatal(step, y)
		}
		for j := 1; j <= step; j++ {
			r, stat := b.Read(j)
			if step-j >= Window {
				if stat != Expired || r.Step != 0 {
					t.Fatal("old receipt still readable", j)
				}
			} else if stat != OK || r.Step != j {
				t.Fatal("lost recent receipt", j)
			}
		}
	}
	end := *b
	for line, want := range map[string]Status{"10 1 return": Conflict, "10 2 advance": Conflict, "2 1 advance": Expired, "3 1 advance": Replayed, "11 1 advance": Exhausted, "stop": Exhausted, "plan": OK, "view": OK, "read 10": OK} {
		if got := b.Execute(line); got.Status != want || got.View.Phase != Exhausted || *b != end {
			t.Fatal(line, want, got)
		}
	}
	c, _ := rules(t).New(2)
	c.Execute("1 2 advance")
	if c.Execute("stop").Status != Stopped || c.Execute("stop").Status != Stopped || c.Execute("1 2 advance").Status != Replayed || c.Execute("2 2 advance").Status != Stopped || c.View().Step != 1 {
		t.Fatal(c.View())
	}
}

func TestCompileBoundary(t *testing.T) {
	raw := fitted(t)
	for _, input := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), raw...), bytes.Replace(raw, []byte("fit-mining-v1"), []byte("UNRECOGNIZED"), 1), bytes.Repeat([]byte("x"), scene.MaxConfigBytes+1), []byte(`{"private":true}`)} {
		if v, e := Compile(input); e != ErrProfile || v != nil {
			t.Fatal(e)
		}
	}
	for _, edit := range []func(*scene.Profile){
		func(p *scene.Profile) { p.Trail = nil }, func(p *scene.Profile) { p.Followup = nil }, func(p *scene.Profile) { p.Inventory = nil },
		func(p *scene.Profile) { p.Trail.Stations = p.Trail.Stations[:2] }, func(p *scene.Profile) { p.Followup.Checks = p.Followup.Checks[:2] },
		func(p *scene.Profile) { p.Inventory.MaxPending = 1 }, func(p *scene.Profile) { p.Inventory.PerCheck = 1 }, func(p *scene.Profile) { p.Lines = p.Lines[:1] },
		func(p *scene.Profile) { p.Cycles = 25 }, func(p *scene.Profile) { p.Trail.Depth-- }, func(p *scene.Profile) { p.Followup.Rounds++ },
		func(p *scene.Profile) {
			for i := 0; i < MaxLines; i++ {
				p.Lines = append(p.Lines, fmt.Sprintf("line-%d", i))
			}
		},
	} {
		var p scene.Profile
		if json.Unmarshal(raw, &p) != nil {
			t.Fatal("read")
		}
		edit(&p)
		b, _ := json.MarshalIndent(p, "", "  ")
		if v, e := Compile(append(b, '\n')); e != ErrProfile || v != nil {
			t.Fatal(e)
		}
	}
	if v, e := (*Rules)(nil).New(2); v != nil || e == nil {
		t.Fatal("nil rules")
	}
	for _, n := range []int{-1, 0, MaxSteps + 1} {
		if v, e := rules(t).New(n); v != nil || e == nil {
			t.Fatal("invalid limit")
		}
	}
}

func TestPartialAndReturn(t *testing.T) {
	b, _ := rules(t).New(20)
	r, _ := b.Decide(1, 2, "advance")
	if r.Kind != "partial" || r.After.Checked != 2 || r.After.Total != 3 {
		t.Fatal(r)
	}
	r, _ = b.Decide(2, 2, "advance")
	if r.Kind != "forward" || r.After.Stage != 2 || r.Added != 1 || r.After.Checked != 0 {
		t.Fatal(r)
	}
	b.Decide(3, 2, "advance")
	r, _ = b.Decide(4, 2, "return")
	if r.Kind != "return" || r.After.Stage != 1 || r.Before.Checked != 2 || r.After.Checked != 0 || r.After.Total != 3 || r.Added != 0 || r.After.Returns != 1 {
		t.Fatal(r)
	}
}

func TestMillionDecisionsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("long path")
	}
	b, _ := rules(t).New(MaxSteps)
	if unsafe.Sizeof(*b) > 65536 {
		t.Fatal("oversize ledger")
	}
	// Exercise 1,000,000 successful decisions without a growing event log.
	// This counts allocations of the transition only, not JSON or views.
	var transitions int
	status := OK
	amount := testing.AllocsPerRun(99, func() {
		for i := 0; i < 10000; i++ {
			transitions++
			if _, status = b.Decide(transitions, 1, "advance"); status != OK {
				break
			}
		}
	})
	if amount != 0 || status != OK || transitions != MaxSteps || b.phase() != Exhausted || b.jobs[0].ID != 1+2*b.archived || b.jobs[0].Source+2 != b.jobs[0].ID {
		t.Fatalf("status=%v transitions=%d allocs=%v", status, transitions, amount)
	}
	t.Logf("state %d bytes, transitions %d, archives %d", unsafe.Sizeof(*b), b.step, b.archived)
}
