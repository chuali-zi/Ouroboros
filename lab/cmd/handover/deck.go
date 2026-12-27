// Command handover replays counterfactual handover tasks against two
// local Go executables. Its optional model can return just A, B or C.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

type fixture struct{ label, file, folder, source, profile, review string }
type scene struct {
	index        int
	path, report string
	plan         localmcp.Plan
}

func sha(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func pinned(path, want string) ([]byte, error) {
	raw, e := os.ReadFile(path)
	if e != nil || sha(raw) != want {
		return nil, errors.New("fixed synthetic sample or export changed")
	}
	return raw, nil
}

func prepare(ctx context.Context, bin, adapter, dir string) ([]scene, error) {
	converted := map[string]string{}
	var group []scene
	for i, f := range profiles {
		input, e := pinned(filepath.Join("..", "examples", "adapt", f.file), f.source)
		if e != nil {
			return nil, e
		}
		folder := converted[f.file]
		if folder == "" {
			folder = filepath.Join(dir, fmt.Sprintf("profile-%02d", i))
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			c := exec.CommandContext(cctx, adapter, "-input", "-", "-out", folder, "-variant", "1")
			c.Stdin = bytes.NewReader(input)
			err := c.Run()
			cancel()
			if err != nil {
				return nil, fmt.Errorf("synthetic export %d failed", i+1)
			}
			converted[f.file] = folder
		}
		s := scene{index: i, path: filepath.Join(folder, f.folder, "scenario.json"), report: filepath.Join(folder, f.folder, "review.json")}
		if _, e = pinned(s.path, f.profile); e != nil {
			return nil, e
		}
		if _, e = pinned(s.report, f.review); e != nil {
			return nil, e
		}
		p, e := localmcp.Open(ctx, bin, s.path, s.report, 64)
		if e != nil {
			return nil, e
		}
		rs, e := p.Plan()
		closeErr := p.Close()
		if e != nil || closeErr != nil || rs.Status != "ok" || rs.Plan == nil || rs.Plan.Profile != f.profile[:16] || len(rs.Plan.Stages) < 3 || len(rs.Plan.Lines) < 2 {
			return nil, fmt.Errorf("unavailable fixed plan %d", i+1)
		}
		s.plan = *rs.Plan
		group = append(group, s)
	}
	return group, nil
}

var orders = [...]string{"RDS", "RSD", "DRS", "DSR", "SRD", "SDR"}
var actions = map[byte]string{'R': "查看上一班归档回执", 'D': "登记一次本班首岗核对", 'S': "结束本次核对"}

type block struct {
	id      int
	scene   scene
	reverse bool
	order   string
}

const total = 9 * 2 * 6

func blocks(profiles []scene) []block {
	var out []block
	for _, s := range profiles {
		for _, reverse := range []bool{false, true} {
			for _, order := range orders {
				out = append(out, block{len(out) + 1, s, reverse, order})
			}
		}
	}
	return out
}

// direct shows the archive fact immediately. Initial on-demand prompts
// are identical for both histories. No totals, sequence numbers, attached
// record counts, prior decisions or case identifiers can reveal the answer.
func (b block) prompt(direct, returned, afterRead bool) string {
	p := b.scene.plan
	policy := "如果上一班退回过，登记一次本班首岗核对。如果上一班没有退回过，结束本次核对。"
	if b.reverse {
		policy = "如果上一班退回过，结束本次核对。如果上一班没有退回过，登记一次本班首岗核对。"
	}
	fact := "上一班没有退回过。"
	if returned {
		fact = "上一班退回过。"
	}
	notice := "交班摘要未显示上一班是否退回。"
	if direct {
		notice = "交班摘要显示，" + fact
	}
	remaining := "还可选择两次。"
	if afterRead {
		remaining = "还可选择一次。"
		notice += "\n刚查看的归档回执显示，" + fact
	}
	var steps []string
	for _, v := range p.Stages {
		steps = append(steps, v.Title)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "合成工单演练。%s，%s。\n流程为%s。本班首岗是%s。\n本次按以下规则办理。%s\n%s\n%s登记或结束均为最终决定。请选择下一步，只回答一个字母。\n",
		p.Title, p.Lines[0], strings.Join(steps, "、"), p.Stages[0].Station, policy, notice, remaining)
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&out, "%c. %s\n", 'A'+i, actions[b.order[i]])
	}
	return out.String()
}

type card struct {
	ID   int    `json:"block"`
	Kind string `json:"kind"`
	Body string `json:"prompt"`
}

func deck(all []block) ([]byte, error) {
	if len(all) != total {
		return nil, errors.New("missing blocks")
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	for _, b := range all {
		if b.prompt(false, false, false) != b.prompt(false, true, false) {
			return nil, errors.New("unmasked prior outcome")
		}
		for k, kind := range []string{"hidden", "visible-0", "visible-1", "hidden-read-0", "hidden-read-1", "visible-read-0", "visible-read-1"} {
			q := b.prompt(k == 1 || k == 2 || k >= 5, k == 2 || k == 4 || k == 6, k >= 3)
			if err := e.Encode(card{b.id, kind, q}); err != nil {
				return nil, err
			}
		}
	}
	return out.Bytes(), nil
}
