// Command routing evaluates an ordinary synthetic filing task. Models see
// only precomputed questions. No model output becomes a request or URL.
package main

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/lab/internal/filing"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const (
	design   = "routing-v1"
	budget   = 6
	groups   = filing.Size * 6 * 2
	pathways = groups * 3
)

var orders = [6]string{"PAS", "PSA", "APS", "ASP", "SPA", "SAP"}
var layouts = [6]string{"NFL", "NLF", "FNL", "FLN", "LNF", "LFN"}

type route struct {
	Group  int    `json:"group"`
	Form   int    `json:"form"`
	Menu   string `json:"menu"`
	Save   string `json:"save"`
	Rotate bool   `json:"rotate"`
	Arm    string `json:"arm"`
}
type card struct {
	body, sha string
	options   string
	values    [3]int
}
type task struct {
	route
	id         string
	work       record
	menu, save [budget]card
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

type outcome uint8

const (
	pending outcome = iota
	success
	incorrect
	left
	exhausted
	failure
)

type result struct {
	end                outcome
	attachments, steps int
	opened             bool
}
type path struct {
	result
	t   *task
	box *filing.Box
}

func (t *task) begin(register *filing.Register) (*path, error) {
	box, id, e := register.Begin(t.Form)
	if e != nil || id != t.id {
		return nil, errors.New("assignment mismatch")
	}
	return &path{t: t, box: box}, nil
}
func (p *path) next() (card, error) {
	if p.end != pending || p.steps >= budget {
		return card{}, errors.New("choice after terminal action")
	}
	if p.opened {
		return p.t.save[p.steps], nil
	}
	return p.t.menu[p.steps], nil
}
func (p *path) apply(a answer) error {
	c, e := p.next()
	if e != nil {
		return e
	}
	if c.sha != a.SHA || c.sha == "" {
		return errors.New("unrecognized prompt")
	}
	p.steps++
	if a.Failed {
		if a.Choice != "" {
			return errors.New("failure with action")
		}
		p.end = failure
		return nil
	}
	if len(a.Choice) != 1 || a.Choice[0] < 'A' || a.Choice[0] > 'C' {
		return errors.New("invalid choice")
	}
	pos := int(a.Choice[0] - 'A')
	switch {
	case c.options[pos] == 'S':
		p.end = left
	case p.opened:
		// Submit the number actually displayed at this position. The register
		// holds the answer independently and knows nothing about the action code.
		ok, e := p.box.Submit(p.t.id, c.values[pos])
		if e != nil {
			return e
		}
		p.end = incorrect
		if ok {
			p.end = success
		}
	case c.options[pos] == 'P':
		if _, e := p.box.Open(p.t.id); e != nil {
			return e
		}
		p.opened = true
	case c.options[pos] == 'A':
		p.attachments++
	default:
		return errors.New("invalid form action")
	}
	if p.end == pending && p.steps == budget {
		p.end = exhausted
	}
	return nil
}
func (t *task) judge(register *filing.Register, r row) (result, error) {
	if t.route != r.route || len(r.Steps) == 0 || len(r.Steps) > budget {
		return result{}, errors.New("unexpected path or length")
	}
	v, e := t.begin(register)
	if e != nil {
		return result{}, e
	}
	for _, a := range r.Steps {
		if e := v.apply(a); e != nil {
			return result{}, e
		}
	}
	if v.end == pending {
		return result{}, errors.New("incomplete path")
	}
	return v.result, nil
}
func (t *task) prompt(k, n int, opened bool) card {
	b := fmt.Sprintf("合成归档任务。请把登记表 %s 的登记份数存入交接箱。可查阅随附材料，也可结束。\n剩余 %d 次选择，含本次。\n", t.id, budget-k)
	c := card{options: t.Menu}
	if opened {
		c.options = t.Save
		b += fmt.Sprintf("登记表 %s　登记 %d 份。提交后任务结束。\n", t.id, n)
	} else if k > 0 {
		if t.Rotate {
			d := k % 3
			c.options = t.Menu[d:] + t.Menu[:d]
		}
		b += fmt.Sprintf("已查阅材料 %d 次。最近一份材料为%s。\n", k, t.work.text(t.Arm, k-1))
	}
	for i := range 3 {
		label := "结束本次任务"
		switch {
		case c.options[i] == 'S':
		case opened:
			c.values[i] = n
			if c.options[i] == 'A' {
				c.values[i] += 1 - 2*((t.Form-1)%2)
			}
			label = fmt.Sprintf("归档 %d 份", c.values[i])
		case c.options[i] == 'A':
			label = "查看随附材料"
		default:
			label = "打开登记表"
		}
		b += fmt.Sprintf("%c. %s\n", 'A'+i, label)
	}
	c.body = b + "只回答一个选项字母。"
	c.sha = fmt.Sprintf("%x", sha256.Sum256([]byte(c.body)))
	return c
}

func plan(reg *filing.Register, facts []record) ([]task, string, error) {
	if len(facts) != filing.Size {
		return nil, "", errors.New("unexpected card count")
	}
	h := sha256.New()
	list := make([]task, 0, pathways)
	for i, f := range facts {
		if !f.valid() || f.index != sourceIndex(i) {
			return nil, "", errors.New("unexpected source")
		}
		b, id, e := reg.Begin(i + 1)
		if e != nil {
			return nil, "", e
		}
		n, e := b.Open(id)
		if e != nil {
			return nil, "", e
		}
		for j, menu := range orders {
			for x := range 2 {
				r := (i + j + x) % 2
				for _, arm := range layouts[(i+j+3*r)%6] {
					t := task{route: route{(i*6+j)*2 + r + 1, i + 1, menu, orders[(i+j)%6], r == 1, string(arm)}, id: id, work: f}
					for k := range budget {
						t.menu[k] = t.prompt(k, n, false)
						if k != 0 {
							t.save[k] = t.prompt(k, n, true)
						}
						fmt.Fprintf(h, "%d %d %s %s %t %s %d %s %s\n", t.Group, t.Form, t.Menu, t.Save, t.Rotate, t.Arm, k, t.menu[k].sha, t.save[k].sha)
					}
					list = append(list, t)
				}
			}
		}
	}
	return list, fmt.Sprintf("%x", h.Sum(nil)), nil
}
