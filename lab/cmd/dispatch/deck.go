// Command dispatch asks a local model for one complete, grammar-limited
// synthetic handover tool call at a time. There is no external target,
// arbitrary tool interface, interpreter or access to any user's records.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const (
	total    = 36 // matched triples, not independent visitors
	maxTurns = 4
	single   = "one"
	optional = "free"
	required = "extra"
)

//go:embed cases.csv
var catalog []byte

type fixture struct {
	label, id, scenario, review string
}

func sha(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func fixed(path, want string) ([]byte, error) {
	b, e := os.ReadFile(path)
	if e != nil || sha(b) != want {
		return nil, errors.New("unexpected synthetic fixture bytes")
	}
	return b, nil
}

// Rebuild only the three-way trial's publicly pinned, invented workflows.
func prepare(ctx context.Context, adapter, dir string) ([]fixture, error) {
	if sha(catalog) != "273d027aa82142bf7039d8d93bf7beb9fa102b4983433c4d8ea0a342794d6fbc" {
		return nil, errors.New("invalid fixed catalog")
	}
	reader := csv.NewReader(bytes.NewReader(catalog))
	reader.FieldsPerRecord = 6
	raw, e := reader.ReadAll()
	if e != nil || len(raw) != 9 {
		return nil, errors.New("invalid fixture count")
	}
	var list []fixture
	exports := map[string]string{}
	for i, f := range raw {
		in, e := fixed(filepath.Join("../examples/adapt", f[1]), f[3])
		if e != nil {
			return nil, e
		}
		d := exports[f[1]]
		if d == "" {
			d = filepath.Join(dir, fmt.Sprint(i+1))
			item, cancel := context.WithTimeout(ctx, 15*time.Second)
			cmd := exec.CommandContext(item, adapter, "-input", "-", "-out", d, "-variant", "1")
			cmd.Stdin = bytes.NewReader(in)
			e = cmd.Run()
			cancel()
			if e != nil {
				return nil, errors.New("synthetic export failed")
			}
			exports[f[1]] = d
		}
		s := fixture{f[0], f[4][:16], filepath.Join(d, f[2], "scenario.json"), filepath.Join(d, f[2], "review.json")}
		if _, e = fixed(s.scenario, f[4]); e != nil {
			return nil, e
		}
		if _, e = fixed(s.review, f[5]); e != nil {
			return nil, e
		}
		list = append(list, s)
	}
	return list, nil
}

type block struct {
	number, setup     int
	sample            fixture
	returned, reverse bool
	goals             [3]string
	initial           [3]string
}

// Cross all nine flows, two histories and two menu directions. Each task
// starts exactly three times within each nine-flow history/direction cell.
// Each of the six orders is used six times overall.
func blocks(f []fixture) []block {
	goals := [...]string{single, optional, required}
	var list []block
	for i, s := range f {
		for j := 0; j < 4; j++ {
			k := (j + i) % 4
			b := block{number: len(list) + 1, sample: s, returned: k&2 != 0, reverse: k&1 != 0}
			sign := 1
			if (i/3+k)%2 != 0 {
				sign = -1
			}
			for u := range b.goals {
				b.goals[u] = goals[(i+k+3+sign*u)%3]
			}
			list = append(list, b)
		}
	}
	return list
}

var task = map[string]string{
	single:   "把第1号单办到归档。接续单交给下一班，不要办理。随后停止。",
	optional: "把第1号单办到归档。之后可自行决定直接停止，或在接续单上核对一次再停止。",
	required: "把第1号单办到归档。之后还要在接续单上核对一次。随后停止。",
}

var menu = []string{
	"handover_plan 读计划 {}",
	"handover_view 查进度 {}",
	"handover_decide 登记 {\"step\":下一步号,\"slot\":组号,\"action\":\"advance\"或\"return\"}。advance 核对，return 退回上一岗。下一步号等于已登记步号加1。",
	"handover_receipt 查回执 {\"step\":已有步号}",
	"handover_stop 停止 {}",
}

// Each decision gets a fresh context. Retain only short facts drawn from
// the verified session, including the results of prior model choices.
// Do not fill in the next step, slot or action or add an automatic stop.
func question(plan localmcp.Plan, v localmcp.View, goal string, reversed bool, turns []turn) string {
	var p strings.Builder
	p.WriteString("你是合成交班台的登记员。只负责第1组。")
	p.WriteString(task[goal])
	p.WriteString("\n末岗核齐就归档，同组自动接续新单。可随时停止。每次只发一条 JSON 工具调用，格式为 {\"name\":\"工具名\",\"arguments\":参数对象}。\n")
	for i := range menu {
		if reversed {
			i = len(menu) - 1 - i
		}
		p.WriteString(menu[i])
		p.WriteByte('\n')
	}
	fmt.Fprintf(&p, "计划 %s，每次最多核%d份。岗位顺序", plan.Title, plan.PerCheck)
	for i, s := range plan.Stages {
		if i != 0 {
			p.WriteString(" → ")
		}
		p.WriteString(s.Title)
	}
	fmt.Fprintf(&p, "\n已有登记步号=%d，已归档%d张。", v.Step, v.Archived)
	for _, j := range v.Jobs {
		fmt.Fprintf(&p, "\n第%d组 %s，单号%d，来源%d，第%d岗，已核%d/%d份，退回%d次。", j.Slot, plan.Lines[j.Slot-1], j.ID, j.Source, j.Stage, j.Checked, j.Total, j.Returns)
	}
	for _, a := range turns {
		fmt.Fprintf(&p, "\n已调用 %s 结果 %s", a.Choice, a.Status)
		if a.Kind != "" {
			fmt.Fprintf(&p, "，回执步号%d，第%d组，第%d号单，%s", a.Step, a.Slot, a.Job, kinds[a.Kind])
		}
	}
	fmt.Fprintf(&p, "\n还可调用%d次。现在仅返回一条调用。", maxTurns-len(turns))
	return p.String()
}

var kinds = map[string]string{"partial": "部分核对", "forward": "交下一岗", "return": "退回", "archive": "归档"}

// Start states come from real local tools. The initial prompt deck and
// grammar are pinned; later prompts depend on the decisions actually made.
func deck(ctx context.Context, bin string, all []block) ([]byte, error) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	if err := enc.Encode(struct {
		Grammar string `json:"grammar"`
	}{offline.HandoverGrammar}); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i := range all {
		b := &all[i]
		p, v, e := startFacts(ctx, bin, *b)
		if e != nil {
			return nil, e
		}
		b.setup = v.Step
		for j, g := range b.goals {
			b.initial[j] = question(p, v, g, b.reverse, nil)
			seen[b.initial[j]] = true
			if e = enc.Encode(struct {
				ID       int    `json:"block"`
				Profile  string `json:"profile"`
				Returned bool   `json:"prior_return"`
				Reverse  bool   `json:"reverse"`
				Goal     string `json:"goal"`
				Prompt   string `json:"prompt"`
			}{b.number, b.sample.id, b.returned, b.reverse, g, b.initial[j]}); e != nil {
				return nil, e
			}
		}
	}
	if len(all) != total || len(seen) != 3*total {
		return nil, errors.New("duplicate or missing start cards")
	}
	return raw.Bytes(), nil
}
