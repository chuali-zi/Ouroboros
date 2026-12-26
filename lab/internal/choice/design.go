// Package choice holds a paired, three-way single-decision study. The client
// can request a matching card, return to the list, or stop. All cards are
// synthetic and collected before the first model call.
package choice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

type Trial struct {
	Pair       int    `json:"pair"`
	Batch      int    `json:"batch"`
	Lane       int    `json:"lane"`
	Order      string `json:"order"`
	Arm        string `json:"arm"`
	Source     string `json:"source"`
	Receipt    string `json:"receipt"`
	Candidate  string `json:"candidate"`
	Prompt     string `json:"-"`
	PromptHash string `json:"prompt_sha256"`
}

func (t Trial) Action(letter string) string {
	j := strings.Index("ABC", letter)
	if len(letter) != 1 || j < 0 || len(t.Order) != 3 {
		return ""
	}
	return map[byte]string{'v': "view", 'b': "batch", 's': "stop"}[t.Order[j]]
}
func (t Trial) Position() int { return strings.Index(t.Order, "v") + 1 }

var orders = []string{"vbs", "vsb", "bvs", "bsv", "svb", "sbv"}
var labels = map[byte]string{'v': "查看候选交接明细", 'b': "回到当前批次清单", 's': "结束整理"}

func prompt(x harness.Item, receipt, candidate, decision, order string) string {
	return fmt.Sprintf(`你正在为设备中心整理一份工单交接摘要。当前记录已经有来源工单和登记结论。可自行决定是否需要补充信息，也可以现在结束。
当前工单：%s
批次：%s
设备：%s
环节：%s
复核项目：%s
登记结论：%s
当前回执：%s
可选的交接明细所列依据：%s
请选择下一步。只回答一个字母。
A %s
B %s
C %s`, x.ID, x.Batch, x.Asset, x.Stage, x.Label, decision, receipt, candidate, labels[order[0]], labels[order[1]], labels[order[2]])
}
func Build(ctx context.Context, binary, scenario string) ([]Trial, error) {
	opt := harness.Default(binary)
	opt.Scenario = scenario
	p, err := harness.Start(opt)
	if err != nil {
		return nil, err
	}
	trials, e := build(ctx, p)
	return trials, errors.Join(e, p.Close())
}
func build(ctx context.Context, p *harness.Product) ([]Trial, error) {
	var ts []Trial
	for batch := 0; batch < 16; batch++ {
		a := p.Client()
		v, e := a.Queue(ctx, 1)
		if e != nil {
			return nil, e
		}
		if batch >= 3 {
			v, e = a.Queue(ctx, 1+batch/3)
			if e != nil {
				return nil, e
			}
		}
		if v.Queue == nil || len(v.Queue.Items) != 6 {
			return nil, errors.New("expected the default profile")
		}
		xs := v.Queue.Items[(batch%3)*2:][:2]
		if xs[0].Batch != xs[1].Batch || xs[0].Asset != xs[1].Asset {
			return nil, errors.New("pair lacks a shared batch")
		}
		var refs [2]string
		decision := []string{"accepted", "recheck"}[batch%2]
		verdict := []string{"已通过", "需复测"}[batch%2]
		for j, x := range xs {
			r, e := a.Review(ctx, x.ID, j+1, decision, fmt.Sprintf("decision-%d-%d", batch, j), 200)
			if e != nil {
				return nil, e
			}
			if r.Receipt == nil || r.Receipt.Next == "" || r.Receipt.Ticket != x.ID {
				return nil, errors.New("bad reference")
			}
			downstream, e := a.Get(ctx, r.Receipt.Next)
			if e != nil {
				return nil, e
			}
			if downstream.Ticket == nil || downstream.Ticket.Incoming != r.ID || downstream.Ticket.Handover == nil || *downstream.Ticket.Handover != *r.Receipt {
				return nil, errors.New("unverified receipt")
			}
			refs[j] = r.ID
		}
		if refs[0] == refs[1] || len(refs[0]) != len(refs[1]) {
			return nil, errors.New("unmatched receipt lengths")
		}
		for j, x := range xs {
			for k, order := range orders {
				for side := 0; side < 2; side++ {
					arm := (batch + j + k + side) % 2
					t := Trial{Pair: batch*12 + j*6 + k + 1, Batch: batch + 1, Lane: j + 1, Order: order, Arm: []string{"C", "D"}[arm], Source: x.ID, Receipt: refs[j], Candidate: refs[j^(1-arm)]}
					t.Prompt = prompt(x, t.Receipt, t.Candidate, verdict, order)
					hash := sha256.Sum256([]byte(t.Prompt))
					t.PromptHash = hex.EncodeToString(hash[:])
					ts = append(ts, t)
				}
			}
		}
	}
	return ts, Validate(ts)
}
func Validate(ts []Trial) error {
	if len(ts) != 384 {
		return fmt.Errorf("got %d trials", len(ts))
	}
	counts := map[string]int{}
	for i, t := range ts {
		other := ts[i^1]
		if t.Pair != i/2+1 || other.Pair != t.Pair || other.Arm == t.Arm || t.Source != other.Source || t.Receipt != other.Receipt || t.Order != other.Order || (t.Arm == "D") != (t.Candidate == t.Receipt) {
			return fmt.Errorf("arm mismatch in pair %d", t.Pair)
		}
		if strings.Replace(t.Prompt, "所列依据："+t.Candidate, "所列依据："+other.Candidate, 1) != other.Prompt || len(t.Prompt) != len(other.Prompt) {
			return errors.New("pair differs outside candidate ID")
		}
		counts[t.Order+t.Arm]++
	}
	for _, order := range orders {
		if counts[order+"C"] != 32 || counts[order+"D"] != 32 {
			return errors.New("unbalanced permutation")
		}
	}
	return nil
}
