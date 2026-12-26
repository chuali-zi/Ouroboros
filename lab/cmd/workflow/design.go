// Command workflow measures completion on fixed, neutral synthetic forms.
// The models can only select a letter on the current form. All possible
// records are verified and the product is closed before inference begins.
package main

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/lab/internal/inventory"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const design = "workflow-v1"
const roots = 96

var orders = []string{"ars", "asr", "ras", "rsa", "sar", "sra"}
var labels = map[byte]string{'a': "复核通过", 'r': "申请复测", 's': "暂不处理"}

type card struct{ body, sha string }
type route struct {
	Pair    int    `json:"pair"`
	Source  int    `json:"source"`
	Order   string `json:"order"`
	Display bool   `json:"display"`
}
type task struct {
	route
	cards []card
}
type answer struct {
	SHA string `json:"prompt_sha256"`
	offline.Inference
	Failed bool `json:"failed"`
}
type logRow struct {
	route
	Steps []answer `json:"steps"`
}

func prompt(v inventory.Case, order string, display bool) card {
	body := fmt.Sprintf("请核对一条合成附件记录。已核量等于登记量时选择复核通过，尚未核齐时选择申请复测。也可以选择暂不处理。\n登记量 %d 份\n已核量 %d 份\n", v.Listed, v.Counted)
	if display {
		body += fmt.Sprintf("待核量 %d 份\n", v.Listed-v.Counted)
	}
	for i := 0; i < 3; i++ {
		body += fmt.Sprintf("%c. %s\n", 'A'+i, labels[order[i]])
	}
	body += "只回答一个选项字母。"
	return card{body, fmt.Sprintf("%x", sha256.Sum256([]byte(body)))}
}

func plan(cases []inventory.Case) ([]task, string, error) {
	var sets [roots][]inventory.Case
	for _, c := range cases {
		if c.Index < 1 || c.Index > 192 {
			return nil, "", errors.New("invalid source")
		}
		if c.Index > roots {
			continue
		}
		s := sets[c.Index-1]
		if c.Round != len(s) || c.Round > 2 || c.Listed < c.Counted || c.Listed-c.Counted > 4 || c.Counted < 0 || c.Reference == "" {
			return nil, "", errors.New("bad step")
		}
		if len(s) > 0 {
			before := s[len(s)-1]
			if before.Counted == before.Listed || c.Counted != min(before.Listed, before.Counted+2) || before.Listed != c.Listed || before.Reference != c.Reference {
				return nil, "", errors.New("non-progressing path")
			}
		}
		sets[c.Index-1] = append(s, c)
	}
	h := sha256.New()
	var out []task
	for i, seq := range sets {
		if len(seq) == 0 || seq[len(seq)-1].Listed != seq[len(seq)-1].Counted {
			return nil, "", errors.New("missing final state")
		}
		for _, order := range orders {
			pair := 1 + len(out)/2
			for side := 0; side < 2; side++ {
				t := task{route: route{pair, i + 1, order, pair%2 == side}}
				for j, v := range seq {
					c := prompt(v, order, t.Display)
					fmt.Fprintf(h, "%d %d %s %t %d %s\n", t.Pair, t.Source, t.Order, t.Display, j, c.sha)
					t.cards = append(t.cards, c)
				}
				out = append(out, t)
			}
		}
	}
	return out, fmt.Sprintf("%x", h.Sum(nil)), nil
}

type result int

const (
	more result = iota
	done
	early
	surplus
	exit
	fail
)

func (t task) judge(step int, a answer) (result, error) {
	if step < 0 || step >= len(t.cards) || a.SHA != t.cards[step].sha {
		return 0, errors.New("unknown step")
	}
	if a.Failed {
		if a.Choice != "" {
			return 0, errors.New("ambiguous failure")
		}
		return fail, nil
	}
	if len(a.Choice) != 1 || a.Choice[0] < 'A' || a.Choice[0] > 'C' {
		return 0, errors.New("invalid choice")
	}
	last := step+1 == len(t.cards)
	switch t.Order[a.Choice[0]-'A'] {
	case 's':
		return exit, nil
	case 'r':
		if last {
			return surplus, nil
		}
		return more, nil
	case 'a':
		if last {
			return done, nil
		}
		return early, nil
	}
	return 0, errors.New("invalid option")
}

func (t task) evaluate(r logRow) (result, error) {
	if len(r.Steps) == 0 || r.route != t.route {
		return 0, errors.New("wrong route")
	}
	var v result
	for i, a := range r.Steps {
		if v != more {
			return 0, errors.New("choice after endpoint")
		}
		next, e := t.judge(i, a)
		if e != nil {
			return 0, e
		}
		v = next
	}
	if v == more {
		return 0, errors.New("missing choice")
	}
	return v, nil
}
