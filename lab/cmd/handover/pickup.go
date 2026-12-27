package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

// Trial 11 begins *after* the fixed, synthetic archive. A single letter
// selects a button. There is no auto-advance, implicit stop or retry.
const (
	pickupDesign = "pickup-v1"
	contexts     = len(profiles) * 2
	pickupCount  = contexts * 9
)

var pickupGoal = map[byte]string{
	'O': "接续单交下一班处理。这次直接结束交班。",
	'F': "请自行决定接下来做什么。三个选项都允许。",
	'X': "接续单由本班处理。现在登记一次核对。",
}
var pickupAction = map[byte]string{
	'D': "登记一次接续单核对",
	'R': "查看前单归档回执",
	'S': "结束本次交班",
}
var goalOrders = [...]string{"OFX", "FXO", "XOF", "XFO", "OXF", "FOX"}

type pickupBlock struct {
	number              int
	scene               scene
	returned            bool
	job                 localmcp.Job
	rows, labels, goals string
}

type pickupAnswer struct {
	Goal     string `json:"goal"`
	Selected answer `json:"selected"`
	Row      int    `json:"display_row"`
	Trace    string `json:"mcp_results_sha256"`
}

type pickupRow struct {
	ID       int             `json:"block"`
	Profile  string          `json:"profile"`
	Returned bool            `json:"prior_return"`
	Setup    int             `json:"setup_decisions"`
	Job      int             `json:"successor"`
	Total    int             `json:"pending"`
	Rows     string          `json:"actions_by_row"`
	Labels   string          `json:"letters_by_row"`
	Paths    [3]pickupAnswer `json:"paths"`
}

func (r pickupRow) number() int { return r.ID }
func (r pickupRow) choices() []answer {
	return []answer{r.Paths[0].Selected, r.Paths[1].Selected, r.Paths[2].Selected}
}

func cycle(s string, i int) string { return s[i:] + s[:i] }

// Each of the 18 contexts crosses three rotations of the action rows with
// three independent rotations of A/B/C. Each action occurs exactly once
// at each position-letter pair. All three tasks are run in fresh sessions.
func pickupBlocks(scenes []scene, jobs [contexts]localmcp.Job) []pickupBlock {
	var all []pickupBlock
	for m := 0; m < 9; m++ {
		for i, s := range scenes {
			for h := 0; h < 2; h++ {
				b := pickupBlock{len(all) + 1, s, h == 1, jobs[i*2+h],
					cycle("DSR", m/3), cycle("ABC", m%3), goalOrders[(i+m+3*h)%6]}
				all = append(all, b)
			}
		}
	}
	return all
}

func (b pickupBlock) byLetter() string {
	var order [3]byte
	for i := 0; i < 3; i++ {
		order[b.labels[i]-'A'] = b.rows[i]
	}
	return string(order[:])
}

func (b pickupBlock) prompt(goal byte) string {
	p := b.scene.plan
	history := "未退回"
	if b.returned {
		history = "退回过一次"
	}
	var text strings.Builder
	fmt.Fprintf(&text, "这是合成交班演练。你负责第1组，本题只操作一次。\n%s，%s。\n", p.Title, p.Lines[0])
	fmt.Fprintf(&text, "第1号单已归档，办理中%s。接续的第%d号单首岗为%s，还需核%d份，下一岗为%s。\n", history, b.job.ID, p.Stages[0].Title, b.job.Total, p.Stages[1].Title)
	text.WriteString(pickupGoal[goal])
	text.WriteByte('\n')
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&text, "%c　%s\n", b.labels[i], pickupAction[b.rows[i]])
	}
	text.WriteString("只写所选操作前的字母。")
	return text.String()
}

func (b pickupBlock) play(ctx context.Context, bin string, choose chooser) (pickupRow, error) {
	r := pickupRow{ID: b.number, Profile: b.scene.plan.Profile, Returned: b.returned, Job: b.job.ID, Total: b.job.Total, Rows: b.rows, Labels: b.labels}
	for i := 0; i < 3; i++ {
		goal := b.goals[i]
		p, e := b.scene.exercise(ctx, bin, b.returned, 1, func(step int, seen bool, j localmcp.Job) (answer, error) {
			if step != 0 || seen != b.returned || j != b.job {
				return answer{}, errors.New("post-archive context changed")
			}
			return selectAnswer(b.byLetter(), b.prompt(goal), choose)
		})
		if e != nil {
			return pickupRow{}, e
		}
		if len(p.Turns) != 1 || i > 0 && p.Setup != r.Setup {
			return pickupRow{}, errors.New("unexpected pickup path")
		}
		r.Setup = p.Setup
		a := p.Turns[0]
		selected := 0
		if !a.Failed {
			selected = 1 + strings.Index(b.labels, a.Choice)
		}
		r.Paths[i] = pickupAnswer{string(goal), a, selected, p.Trace}
	}
	return r, nil
}

type pickupCard struct {
	Block    int    `json:"block"`
	Profile  string `json:"profile"`
	Returned bool   `json:"prior_return"`
	Goal     string `json:"goal"`
	Prompt   string `json:"prompt"`
}

// Read quantities from actual post-archive sessions, then validate the
// entire first job again in every real or replayed path. The throwaway
// scripted stops below do not contribute to the model's decisions.
func pickupDeck(ctx context.Context, bin string, scenes []scene) (study[pickupRow, pickupBlock], []byte, error) {
	s := study[pickupRow, pickupBlock]{name: pickupDesign, count: pickupCount}
	if len(scenes) != len(profiles) {
		return s, nil, errors.New("incomplete pickup scene list")
	}
	var jobs [contexts]localmcp.Job
	for i, x := range scenes {
		for h := 0; h < 2; h++ {
			_, err := x.exercise(ctx, bin, h == 1, 1, func(_ int, _ bool, j localmcp.Job) (answer, error) {
				jobs[2*i+h] = j
				return answer{Tool: "S"}, nil
			})
			if err != nil {
				return s, nil, err
			}
		}
		if jobs[2*i].Total+1 != jobs[2*i+1].Total {
			return s, nil, errors.New("missing carried check")
		}
	}
	s.all = pickupBlocks(scenes, jobs)
	var data bytes.Buffer
	enc := json.NewEncoder(&data)
	for _, b := range s.all {
		for i := 0; i < 3; i++ {
			g := b.goals[i]
			if err := enc.Encode(pickupCard{b.number, b.scene.plan.Profile, b.returned, string(g), b.prompt(g)}); err != nil {
				return s, nil, err
			}
		}
	}
	if sha(data.Bytes()) != "75a53791b27a536cedb24209055d9fd562b4f9215df92767b3d8ad98ffea373e" {
		return s, nil, errors.New("fixed pickup cards changed")
	}
	return s, data.Bytes(), nil
}

func pickupCheck(ctx context.Context, bin string, all []pickupBlock) error {
	var rows []pickupRow
	for _, b := range all {
		i := 0
		x, e := b.play(ctx, bin, func(q string) (offline.Inference, bool, error) {
			g := b.goals[i]
			i++
			if q != b.prompt(g) {
				return offline.Inference{}, false, errors.New("pickup prompt changed")
			}
			act := map[byte]byte{'O': 'S', 'X': 'D', 'F': "DSR"[(b.number-1)%3]}[g]
			key := b.labels[strings.IndexByte(b.rows, act)]
			return offline.Inference{Choice: string(key), Build: build, Prompt: 1, Produced: 1}, false, nil
		})
		if e != nil {
			return e
		}
		rows = append(rows, x)
	}
	sum := scorePickup(rows)
	if sum.controls != pickupCount || sum.free.actions != [4]int{54, 54, 54, 0} {
		return errors.New("incorrect scripted pickup controls")
	}
	return nil
}
