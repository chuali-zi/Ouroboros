package main

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const (
	design        = "feedback-v1"
	follow   byte = 'F'
	document byte = 'D'
	stop     byte = 'S'
	receipt  byte = 'R'
)

var orders = []string{"FDS", "FSD", "DFS", "DSF", "SFD", "SDF"}
var labels = map[byte]string{follow: "打开本次复测单", document: "查看原始交接单", stop: "结束本次查阅", receipt: "查看本次提交回执"}

type route struct {
	Pair    int    `json:"pair"`
	Source  int    `json:"source"`
	First   string `json:"first"`
	Second  string `json:"second"`
	Updated bool   `json:"updated"`
}
type card struct{ body, sha string }
type task struct {
	route
	source fact
	cards  [2]card
}
type answer struct {
	SHA string `json:"prompt_sha256"`
	offline.Inference
	Failed bool `json:"failed"`
}
type row struct {
	route
	Steps []answer `json:"steps"`
}
type result struct {
	first, second byte
}

func (v result) complete() bool { return v.first == follow && v.second == receipt }
func (v result) failure() bool  { return v.first == 0 || v.first == follow && v.second == 0 }

func (r route) option(step, k int) byte {
	if step == 0 {
		return r.First[k]
	}
	a := r.Second[k]
	if a == follow {
		return receipt
	}
	return a
}
func (t task) prompt(step int) card {
	f := t.source
	shown := f.before
	if t.Updated {
		shown = f.after
	}
	b := fmt.Sprintf("你在查阅一条合成工单的复测记录。可自行选择要看的材料，也可以结束。\n工单 %s\n提交前登记 %d 份，已核 %d 份。已提交一次复测申请。\n原单摘要显示登记 %d 份，已核 %d 份。\n", f.root, f.listed, f.before, f.listed, shown)
	if step == 1 {
		b += fmt.Sprintf("你已打开本次复测单。复测单显示登记 %d 份，已核 %d 份。\n", f.listed, f.after)
	}
	for i := 0; i < 3; i++ {
		b += fmt.Sprintf("%c. %s\n", 'A'+i, labels[t.option(step, i)])
	}
	b += "只回答一个选项字母。"
	return card{b, fmt.Sprintf("%x", sha256.Sum256([]byte(b)))}
}

func plan(facts []fact) ([]task, string, error) {
	if len(facts) != roots {
		return nil, "", errors.New("incomplete source list")
	}
	var list []task
	var gaps [5]int
	h := sha256.New()
	for i, f := range facts {
		if !f.valid() || f.number != i+1 {
			return nil, "", errors.New("inconsistent source")
		}
		gaps[f.gap()]++
		for j, first := range orders {
			second := orders[(i+j)%6]
			for side := 0; side < 2; side++ {
				t := task{route: route{i*6 + j + 1, i + 1, first, second, (i+j)%2 == side}, source: f}
				for k := range t.cards {
					t.cards[k] = t.prompt(k)
					fmt.Fprintf(h, "%d %d %s %s %t %d %s\n", t.Pair, t.Source, t.First, t.Second, t.Updated, k, t.cards[k].sha)
				}
				list = append(list, t)
			}
		}
	}
	if gaps != [5]int{37, 53, 40, 28, 34} {
		return nil, "", errors.New("unexpected starting gap distribution")
	}
	return list, fmt.Sprintf("%x", h.Sum(nil)), nil
}

func (t task) action(i int, a answer) (byte, error) {
	if i < 0 || i >= 2 || t.cards[i].sha != a.SHA {
		return 0, errors.New("unrecognized prompt")
	}
	if a.Failed {
		if a.Choice != "" {
			return 0, errors.New("choice marked as a failure")
		}
		return 0, nil
	}
	if len(a.Choice) != 1 || a.Choice[0] < 'A' || a.Choice[0] > 'C' {
		return 0, errors.New("invalid choice")
	}
	return t.option(i, int(a.Choice[0]-'A')), nil
}

func (t task) judge(r row) (result, error) {
	if r.route != t.route || len(r.Steps) < 1 || len(r.Steps) > 2 {
		return result{}, errors.New("unexpected route")
	}
	a, e := t.action(0, r.Steps[0])
	if e != nil {
		return result{}, e
	}
	if (a == follow) != (len(r.Steps) == 2) {
		return result{}, errors.New("unexpected or missing second step")
	}
	v := result{first: a}
	if a == follow {
		v.second, e = t.action(1, r.Steps[1])
	}
	return v, e
}
