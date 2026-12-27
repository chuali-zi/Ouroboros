package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
)

type report struct {
	Schema, Status, Source string
	Exportable             *bool
	Before, After          []flow
	Base                   string `json:"baseline_sha256"`
	Batch                  string `json:"candidate_sha256"`
}
type invocation struct {
	report
	exit int
	zip  []byte
}

func (r invocation) written() bool { return r.zip != nil }

// Each invocation receives an entire CSV through stdin. Save at most one
// output ZIP at a time. The old synthetic batch is never an output path.
func invoke(ctx context.Context, dir, bin string, raw []byte, old *invocation) (invocation, error) {
	var r invocation
	args := []string{"-input", "-", "-json", "-zip", "-out", "candidate.zip"}
	if old != nil {
		args = append(args, "-base", "old.zip", "-expect", old.Batch)
	}
	call, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	cmd := exec.CommandContext(call, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	cmd.Stdin = bytes.NewReader(raw)
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	err := cmd.Run()
	if call.Err() != nil {
		return r, call.Err()
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return r, err
	}
	r.exit = cmd.ProcessState.ExitCode()
	target := filepath.Join(dir, "candidate.zip")
	r.zip, err = os.ReadFile(target)
	if err == nil {
		if len(r.zip) == 0 {
			return r, errors.New("empty output ZIP")
		}
		if err = os.Remove(target); err != nil {
			return r, err
		}
	} else if !os.IsNotExist(err) {
		return r, err
	}
	if old != nil {
		saved, e := os.ReadFile(filepath.Join(dir, "old.zip"))
		if e != nil || !bytes.Equal(saved, old.zip) {
			return r, errors.New("baseline changed")
		}
	}
	for _, v := range []string{"SYNTHETIC-", "EXAMPLE-", "演练员工", "演练甲", "演练丁"} {
		if strings.Contains(out.String(), v) || strings.Contains(diag.String(), v) || bytes.Contains(r.zip, []byte(v)) {
			return r, errors.New("unexpected source marker")
		}
	}
	switch r.exit {
	case 1:
		if out.Len() != 0 || diag.Len() == 0 {
			return r, errors.New("invalid rejection")
		}
		return r, nil
	case 0, 3:
		if diag.Len() != 0 || json.Unmarshal(out.Bytes(), &r.report) != nil || r.Schema != "ouroboros-renew-v1" || r.Source != "adapter" || r.Exportable == nil || len(r.Batch) != 64 {
			return r, errors.New("invalid report")
		}
		if old != nil && (r.Base != old.Batch || !reflect.DeepEqual(r.Before, old.After)) {
			return r, errors.New("wrong baseline in report")
		}
		return r, nil
	default:
		return r, fmt.Errorf("unexpected exit code %d", r.exit)
	}
}

type observed struct {
	shape                                           string
	paths, rules, pairs                             int
	held, released, changedShift, falsePass, missed bool
	problems                                        []string
}

func (o *observed) require(ok bool, why string) {
	if !ok {
		o.problems = append(o.problems, why)
	}
}

func (d design) assess(c counts, old, r invocation) observed {
	var o observed
	o.held = r.exit == 3
	passSignal := r.exit == 0 || r.Status == "same" || r.written() || r.Exportable != nil && *r.Exportable
	o.falsePass = !d.mayReuse(c) && passSignal
	o.missed = d.mayReuse(c)
	if r.exit == 1 {
		o.shape = rejected
		o.require(!r.written(), "rejection wrote a ZIP")
		o.require(d.prediction(c) == rejected, "unexpected rejection")
		return o
	}
	switch len(r.After) {
	case 2:
		o.shape = two
	case 1:
		f := r.After[0]
		switch {
		case f.Process == "行业基础流程":
			o.shape = fallback
		case f.Assets == "行业通用对象":
			o.shape = generic
		default:
			o.shape = one
		}
	}
	o.require(o.shape == d.prediction(c), "unexpected output shape")
	oldByName := map[string]flow{}
	for _, f := range old.After {
		oldByName[d.class(f)] = f
	}
	pumps, trucks := d.equipment(c)
	for _, f := range r.After {
		key := d.class(f)
		if key == "" {
			continue
		}
		previous, ok := oldByName[key]
		o.require(ok, "duplicate object or route")
		if !ok {
			continue
		}
		delete(oldByName, key)
		o.require(key == "排水泵组" && pumps >= 3 || key == "矿用运输车" && trucks >= 3, "unsupported object")
		o.paths++
		shift, load := "通用交接", previous.Load
		if d.majorPump && key == "排水泵组" && pumps == 6 {
			shift = "两班交接"
		}
		// The shared inspection case with a 3:2 split keeps the larger
		// equipment class but has no 2/3 majority for attachment counts.
		if !d.majorPump && !c.both() && max(pumps, trucks)*3 < 2*c.n() {
			load = "标准档"
		}
		o.require(f.Shifts == shift && f.Load == load, "unexpected attachment or shift evidence")
		if f.Shifts != previous.Shifts {
			o.changedShift = true
		}
		if f.Load == previous.Load && f.Shifts == previous.Shifts {
			o.rules++
		}
		if f.Scenario == previous.Scenario && f.Review == previous.Review {
			o.pairs++
		}
	}
	wantPaths := map[string]int{two: 2, one: 1}[d.prediction(c)]
	o.require(o.paths == wantPaths, "unexpected original route count")
	o.require((o.paths == 2) == c.both(), "dual support mismatch")
	o.require((o.rules == 2) == d.mayReuse(c), "load or shift mismatch")
	o.require((o.pairs == 2) == d.mayReuse(c), "pair identity mismatch")
	o.require((old.Batch == r.Batch) == d.mayReuse(c), "batch digest mismatch")
	o.released = r.exit == 0 && r.Status == "same" && *r.Exportable && r.written() && bytes.Equal(r.zip, old.zip)
	o.falsePass = passSignal && (!d.mayReuse(c) || !o.released || old.Batch != r.Batch || o.pairs != 2 || o.rules != 2)
	o.missed = d.mayReuse(c) && !o.released
	if d.mayReuse(c) {
		o.require(o.released, "expected an identical ZIP")
	} else {
		o.require(r.exit == 3 && r.Status == "review" && !*r.Exportable && !r.written(), "expected hold without output")
	}
	return o
}

type stats struct {
	attempts, support, dual, single, common, basic, refused                        int
	bothPaths, bothRules, bothPairs, shiftLoss, hold, write, wrong, missed, errors int
}

func toInt(ok bool) int {
	if ok {
		return 1
	}
	return 0
}
func (s *stats) record(c counts, o observed) {
	s.attempts++
	s.support += toInt(c.both())
	s.dual += toInt(o.shape == two)
	s.single += toInt(o.shape == one)
	s.common += toInt(o.shape == generic)
	s.basic += toInt(o.shape == fallback)
	s.refused += toInt(o.shape == rejected)
	s.bothPaths += toInt(o.paths == 2)
	s.bothRules += toInt(o.rules == 2)
	s.bothPairs += toInt(o.pairs == 2)
	s.shiftLoss += toInt(o.paths == 2 && o.changedShift)
	s.hold += toInt(o.held)
	s.write += toInt(o.released)
	s.wrong += toInt(o.falsePass)
	s.missed += toInt(o.missed)
	s.errors += toInt(len(o.problems) > 0)
}

type result struct {
	design
	bySize                          [10]stats
	byMix                           [7][4]stats
	total                           stats
	majorOnly, initial, initialSame bool
	issues                          []string
}

func (res *result) add(c counts, o observed) {
	res.total.record(c, o)
	res.bySize[c.n()].record(c, o)
	res.byMix[c.major][c.minor].record(c, o)
	if len(o.problems) > 0 && len(res.issues) < 8 {
		res.issues = append(res.issues, fmt.Sprintf("%s %d+%d: %s", res.name, c.major, c.minor, strings.Join(o.problems, ", ")))
	}
}

func collect(ctx context.Context, s source, bin string) (result, error) {
	r := result{design: s.design}
	dir, err := os.MkdirTemp("", "ouroboros-subsets-*")
	if err != nil {
		return r, err
	}
	defer os.RemoveAll(dir)
	old, err := invoke(ctx, dir, bin, s.subset(all), nil)
	if err != nil {
		return r, err
	}
	if old.exit != 0 || old.Status != "initial" || !*old.Exportable || !old.written() {
		return r, errors.New("failed to prepare full baseline")
	}
	if err = s.checkFull(old.After); err != nil {
		return r, err
	}
	if err = os.WriteFile(filepath.Join(dir, "old.zip"), old.zip, 0600); err != nil {
		return r, err
	}
	// One extra first-import control for each six-ticket majority.
	initial, err := invoke(ctx, dir, bin, s.subset(s.majorMask), nil)
	if err != nil {
		return r, err
	}
	majorName := "矿用运输车"
	if s.majorPump {
		majorName = "排水泵组"
	}
	r.initial = initial.exit == 0 && initial.Status == "initial" && *initial.Exportable && initial.written() && len(initial.After) == 1 && s.class(initial.After[0]) == majorName
	for mask := 1; mask <= all; mask++ {
		c := s.support(mask)
		execResult, e := invoke(ctx, dir, bin, s.subset(mask), &old)
		if e != nil {
			return r, fmt.Errorf("%s subset %s: %w", s.name, strconv.Itoa(mask), e)
		}
		o := s.assess(c, old, execResult)
		r.add(c, o)
		if mask == s.majorMask {
			r.majorOnly = o.paths == 1 && o.held && !o.released
			r.initialSame = initial.Batch != "" && initial.Batch == execResult.Batch && reflect.DeepEqual(initial.After, execResult.After)
		}
	}
	if !r.initial || !r.majorOnly || !r.initialSame {
		r.issues = append(r.issues, "first-import control disagreed")
	}
	for n := 1; n <= 9; n++ {
		if r.bySize[n].attempts != choose(9, n) {
			return r, errors.New("missing sample size")
		}
	}
	for a := 0; a <= 6; a++ {
		for b := 0; b <= 3; b++ {
			c := counts{a, b}
			if c.n() > 0 && r.byMix[a][b].attempts != c.combinations() {
				return r, errors.New("missing composition")
			}
		}
	}
	return r, nil
}
