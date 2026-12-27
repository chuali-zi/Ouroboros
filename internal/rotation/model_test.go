package rotation_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// Set up real synthetic profiles once, outside the fuzz loop. Derive the
// expected plan from the adapter output, without asking the ledger for it.
type fixture struct {
	rules *rotation.Rules
	plan  rotation.Plan
	seed  uint64
}

func profiles(t testing.TB) []fixture {
	var out []fixture
	for _, c := range []struct {
		industry, assets, stages string
		count, max, batch        int
	}{
		{"矿业", "排水泵", "班次交接 设备巡检 交接归档", 2, 4, 1},
		{"矿业", "排水泵 矿卡 皮带机 破碎机 提升机 电铲 风机", "班次交接 设备巡检 检修复查 交接归档", 8, 8, 2},
		{"仓储物流", "托盘 货架 周转箱 分拣机", "收货登记 上架核对 拣配复核 装箱复核 发运交接", 14, 12, 2},
	} {
		assets, stages := strings.Fields(c.assets), strings.Fields(c.stages)
		var b strings.Builder
		b.WriteString("行业,工单号,设备类型,环节,环节序号,附件数\n")
		for i, asset := range assets {
			for j := 0; j < 3; j++ {
				for k, stage := range stages {
					fmt.Fprintf(&b, "%s,T%d,%s,%s,%d,%d\n", c.industry, 3*i+j, asset, stage, k+1, c.count)
				}
			}
		}
		o, err := adapt.Generate([]byte(b.String()), adapt.Options{Variant: c.count})
		if err != nil {
			t.Fatal(err)
		}
		rules, err := rotation.Compile(o.Scenario)
		if err != nil {
			t.Fatal(err)
		}
		var p scene.Profile
		if err := json.Unmarshal(o.Scenario, &p); err != nil {
			t.Fatal(err)
		}
		if len(p.Lines) != 2*len(assets) || len(p.Stages) != len(stages) || p.Inventory.MaxPending != c.max || p.Inventory.PerCheck != c.batch {
			t.Fatalf("unexpected %s synthetic fixture with %d attachments", c.industry, c.count)
		}
		plan := rotation.Plan{Profile: o.Report.Scenario, Title: p.Title, Lines: p.Lines, MaxPending: c.max, PerCheck: c.batch}
		for i, s := range p.Stages {
			plan.Stages = append(plan.Stages, rotation.Stage{
				Title: stages[i], Station: p.Trail.Stations[i], Check: s.Checks[0], Evidence: s.Checks[1],
			})
		}
		out = append(out, fixture{rules, plan, uint64(p.Seed)})
	}
	return out
}

// Oracle for docs/rotation.md. Use a linear document cursor across the
// entire ticket and a full journal. Do not store a current Job or rotate
// receipts, so an error in either production representation is visible.
type line struct {
	archives, cursor, returns int
	carry                     bool
}

type visitor struct {
	fixture
	book    *rotation.Book
	lines   []line
	journal []rotation.Receipt
	limit   int
	stopped bool
}

func (f fixture) start(t *testing.T, limit int) *visitor {
	b, err := f.rules.New(limit)
	if err != nil {
		t.Fatal(err)
	}
	return &visitor{fixture: f, book: b, lines: make([]line, len(f.plan.Lines)), limit: limit}
}

func (v *visitor) job(slot int) rotation.Job {
	l := v.lines[slot-1]
	id := slot + len(v.lines)*l.archives
	total := 1 + int((v.seed+uint64(l.archives+3*(slot-1)))%uint64(v.plan.MaxPending-1))
	if id == 1 {
		total = v.plan.PerCheck
	}
	if l.carry {
		total++
	}
	return rotation.Job{
		Slot: slot, ID: id, Source: max(0, id-len(v.lines)), Total: total,
		Stage: 1 + l.cursor/total, Checked: l.cursor % total, Returns: l.returns, Carried: l.carry,
	}
}

func (v *visitor) phase() rotation.Status {
	if len(v.journal) == v.limit {
		return rotation.Exhausted
	}
	if v.stopped {
		return rotation.Stopped
	}
	return rotation.Open
}

func (v *visitor) checkView(t *testing.T, cmd string, got rotation.View) {
	archives, returns := 0, 0
	for _, r := range v.journal {
		if r.Action == "return" {
			returns++
		}
		if r.Kind == "archive" {
			archives++
		}
	}
	if got.Phase != v.phase() || got.Limit != v.limit || got.Step != len(v.journal) ||
		got.Archived != archives || got.Returns != returns || len(got.Jobs) != len(v.lines) {
		t.Fatalf("%q: want phase=%s limit=%d step=%d archived=%d returns=%d slots=%d, got %+v",
			cmd, v.phase(), v.limit, len(v.journal), archives, returns, len(v.lines), got)
	}
	for i, job := range got.Jobs {
		if want := v.job(i + 1); job != want {
			t.Fatalf("%q at step %d: want %+v, got %+v", cmd, got.Step, want, job)
		}
	}
}

func (v *visitor) historical(step int) (rotation.Status, *rotation.Receipt) {
	switch {
	case step < 1:
		return rotation.Invalid, nil
	case step > len(v.journal):
		return rotation.Missing, nil
	case step <= len(v.journal)-8:
		return rotation.Expired, nil
	default:
		return rotation.OK, &v.journal[step-1]
	}
}

func (v *visitor) decide(step, slot int, action string) (rotation.Status, *rotation.Receipt) {
	if slot < 1 || slot > len(v.lines) {
		return rotation.Invalid, nil
	}
	status, old := v.historical(step)
	switch status {
	case rotation.OK:
		if old.Action == action && old.Before.Slot == slot {
			return rotation.Replayed, old
		}
		return rotation.Conflict, nil
	case rotation.Missing:
		if step != len(v.journal)+1 {
			return rotation.Gap, nil
		}
	default:
		return status, nil
	}
	if v.phase() != rotation.Open {
		return v.phase(), nil
	}
	j := v.job(slot)
	l := &v.lines[slot-1]
	r := rotation.Receipt{Step: step, Action: action, Before: j}
	if action == "return" {
		if j.Stage == 1 {
			return rotation.Start, nil
		}
		l.cursor = (j.Stage - 2) * j.Total
		l.returns++
		r.Kind = "return"
	} else {
		nextBoundary := j.Stage * j.Total
		r.Added = min(v.plan.PerCheck, nextBoundary-l.cursor)
		l.cursor += r.Added
		switch {
		case l.cursor == len(v.plan.Stages)*j.Total:
			*l = line{archives: l.archives + 1, carry: l.returns > 0}
			r.Kind = "archive"
		case l.cursor == nextBoundary:
			r.Kind = "forward"
		default:
			r.Kind = "partial"
		}
	}
	r.After = v.job(slot)
	v.journal = append(v.journal, r)
	return rotation.OK, &r
}

func (v *visitor) send(t *testing.T, action string, step, slot int) {
	cmd, status := action, rotation.OK
	var receipt *rotation.Receipt
	var plan *rotation.Plan
	switch action {
	case "view":
	case "plan":
		plan = &v.plan
	case "stop":
		v.stopped = true
		status = v.phase()
	case "read":
		cmd = fmt.Sprintf("read %d", step)
		status, receipt = v.historical(step)
	default:
		cmd = fmt.Sprintf("%d %d %s", step, slot, action)
		status, receipt = v.decide(step, slot, action)
	}
	got := v.book.Execute(cmd)
	if got.Status != status || !reflect.DeepEqual(got.Plan, plan) ||
		(got.Receipt == nil) != (receipt == nil) || receipt != nil && *got.Receipt != *receipt {
		t.Fatalf("%q: want %s plan=%+v receipt=%+v, got %s plan=%+v receipt=%+v",
			cmd, status, plan, receipt, got.Status, got.Plan, got.Receipt)
	}
	v.checkView(t, cmd, got.View)
}

func (v *visitor) next(t *testing.T, action string, slot int) {
	v.send(t, action, len(v.journal)+1, slot)
}

func (v *visitor) retry(t *testing.T, age int, changeSlot, changeAction bool) {
	step := len(v.journal) - age
	if step < 1 {
		v.send(t, "read", step, 0)
		return
	}
	r := v.journal[step-1]
	slot, action := r.Before.Slot, r.Action
	if changeSlot {
		slot = 1 + slot%len(v.lines)
	}
	if changeAction {
		if action == "advance" {
			action = "return"
		} else {
			action = "advance"
		}
	}
	v.send(t, action, step, slot)
}

func TestBookModel(t *testing.T) {
	for _, f := range profiles(t) {
		t.Run(fmt.Sprintf("%d-lines", len(f.plan.Lines)), func(t *testing.T) {
			a, b := f.start(t, 2048), f.start(t, 10)
			a.send(t, "plan", 0, 0)
			passes := func(slot int) int {
				return (a.job(slot).Total + f.plan.PerCheck - 1) / f.plan.PerCheck
			}
			advance := func(slot, count int) {
				for i := 0; i < count; i++ {
					a.next(t, "advance", slot)
				}
			}
			// Park every line on the last stage. Exercise refusals with
			// first-stage progress, and returns with no partial progress.
			for slot := 1; slot <= len(a.lines); slot++ {
				n := passes(slot)
				advance(slot, n-1)
				a.next(t, "return", slot)
				advance(slot, 1)
				a.next(t, "return", slot)
				a.retry(t, 0, false, false)
				advance(slot, n*(len(f.plan.Stages)-1))
				b.next(t, "advance", 1)
			}
			// Revisit in reverse. Drop any partial work at the final
			// stage and finish twice. Two returns contribute one extra
			// document for the immediate successor only.
			partial := false
			for slot := len(a.lines); slot > 0; slot-- {
				n := passes(slot)
				if n > 1 {
					advance(slot, 1)
					partial = true
				}
				a.next(t, "return", slot)
				advance(slot, 2*n)
				a.send(t, "view", 0, 0)
				a.retry(t, 0, true, false)
				a.retry(t, 0, false, false)
				advance(slot, passes(slot)*len(f.plan.Stages))
				if j := a.job(slot); j.ID != slot+2*len(a.lines) || j.Carried {
					t.Fatal("incomplete test trace", j)
				}
				b.checkView(t, "other visitor", b.book.View())
			}
			if !partial && len(a.lines) > 2 {
				t.Fatal("fixture did not exercise a partial return")
			}
			for i := 0; i < 10; i++ {
				b.next(t, "advance", 2)
			}
			for _, v := range []*visitor{a, b} {
				for _, action := range []string{"stop", "stop", "plan", "view"} {
					v.send(t, action, 0, 0)
				}
				v.next(t, "advance", 1)
				v.next(t, "return", 1)
				v.send(t, "advance", len(v.journal)+2, 1)
				v.send(t, "read", len(v.journal)+1, 0)
				for age := 0; age <= 9; age++ {
					v.send(t, "read", len(v.journal)-age, 0)
					v.retry(t, age, false, false)
					v.retry(t, age, true, false)
					v.retry(t, age, false, true)
				}
				v.checkView(t, "final", v.book.View())
			}
		})
	}
}

// FuzzBook uses a bounded, replayable bytecode. The first two bytes choose
// a profile and limit. Each remaining byte picks a visitor (bit 7), an
// operand (bits 3..6: line, receipt age or command) and an opcode (bits 0..2).
func FuzzBook(f *testing.F) {
	configs := profiles(f)
	f.Add([]byte{0, 63, 0, 3, 4, 0, 0, 0, 4, 5, 15, 8, 8, 8, 0, 0, 0, 3, 128, 128, 128, 132, 133})
	f.Add([]byte{0, 0, 3, 0, 0, 4, 5, 6, 7, 15, 23, 128, 135})
	f.Add([]byte{1, 9, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 60, 68, 61, 69, 62, 70, 4, 7})
	f.Add([]byte{2, 63, 8, 8, 8, 8, 8, 8, 8, 11, 136, 139, 159, 16, 24, 0, 7, 128, 4, 5, 6})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 3 || len(data) > 130 {
			return
		}
		cfg, limit := configs[int(data[0])%len(configs)], 1+int(data[1])%64
		actors := [2]*visitor{cfg.start(t, limit), cfg.start(t, limit)}
		for _, b := range data[2:] {
			i, operand := int(b>>7), int(b>>3)&15
			v := actors[i]
			slot := 1 + operand%len(v.lines)
			switch b & 7 {
			case 0, 1, 2:
				v.next(t, "advance", slot)
			case 3:
				v.next(t, "return", slot)
			case 4:
				v.retry(t, operand, false, false)
			case 5:
				v.send(t, "read", len(v.journal)-operand, 0)
			case 6:
				v.retry(t, operand, operand%2 == 0, operand%2 != 0)
			case 7:
				switch operand % 8 {
				case 0:
					v.send(t, "stop", 0, 0)
				case 1:
					v.send(t, "plan", 0, 0)
				case 2:
					v.send(t, "view", 0, 0)
				case 3:
					v.send(t, "advance", len(v.journal)+2, slot)
				case 4:
					v.send(t, "read", len(v.journal)+1, 0)
				case 5:
					v.next(t, "advance", len(v.lines)+1)
				case 6:
					v.send(t, "read", 0, 0)
				case 7:
					v.send(t, "advance", 1, slot)
				}
			}
			other := actors[1-i]
			other.checkView(t, "other visitor", other.book.View())
		}
		for _, v := range actors {
			v.checkView(t, "final", v.book.View())
			for step := max(1, len(v.journal)-8); step <= len(v.journal); step++ {
				v.send(t, "read", step, 0)
			}
		}
	})
}
