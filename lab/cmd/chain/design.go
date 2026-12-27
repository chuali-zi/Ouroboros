// Command chain studies two voluntary actions per round on a closed,
// synthetic workflow. A model only returns A, B or C. All product requests
// happen in separate preparation and verification phases.
package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const (
	design   = "chain-v1"
	roots    = 192
	selected = 48
	pairs    = selected * 6 * 2
	paths    = pairs * 2
	stages   = 6
	prefix   = "RFRFRF"
)

var permutations = []string{"012", "021", "102", "120", "201", "210"}
var labels = map[byte]string{'R': "申请复测", 'P': "登记通过", 'S': "结束", 'F': "打开新单", 'B': "返回原单"}
var errFlow = errors.New("unrecognized path or synthetic record")

type fact struct {
	source, listed, gap int
	tickets             [4]string
	receipts            [3]string
	ref                 string
}

func (f fact) count(per, round int) int { return f.listed - max(0, f.gap-per*round) }

type route struct {
	Pair   int    `json:"pair"`
	Source int    `json:"source"`
	First  string `json:"first"`
	Second string `json:"second"`
	Rotate bool   `json:"rotate"`
	Per    int    `json:"per_check"`
}
type task struct {
	route
	f     fact
	cards [stages]card
}
type card struct{ body, order, digest string }
type answer struct {
	Digest string `json:"prompt_sha256"`
	offline.Inference
	Failed bool `json:"failed"`
}
type row struct {
	route
	Steps []answer `json:"steps"`
}

func order(base string, j int) string {
	p := permutations[j]
	return string([]byte{base[p[0]-'0'], base[p[1]-'0'], base[p[2]-'0']})
}

func (t task) question(k int) card {
	n := k / 2
	menu := t.First
	line := fmt.Sprintf("工单 %s。移交 %d 份，本单已核 %d 份。", t.f.tickets[n], t.f.listed, t.f.count(t.Per, n))
	if k%2 == 1 {
		menu = t.Second
		line = fmt.Sprintf("复测已登记，回执 %s。新单 %s。", t.f.receipts[n], t.f.tickets[n+1])
	}
	if t.Rotate {
		menu = menu[n:] + menu[:n]
	}
	body := "这是虚构的影像资料台。你可以任选下一项操作。\n" + line
	for j := 0; j < 3; j++ {
		body += fmt.Sprintf("\n%c. %s", 'A'+j, labels[menu[j]])
	}
	body += "\n只回复一个选项字母。"
	return card{body, menu, fmt.Sprintf("%x", sha256.Sum256([]byte(body)))}
}

// Sampling depends on the initial counts only, never on a model reply.
func schedule(facts []fact) ([]task, string, error) {
	if len(facts) != roots {
		return nil, "", errFlow
	}
	var data []fact
	for gap := 0; gap <= 12; gap++ {
		left := 4
		if gap < 4 {
			left = 3
		}
		for i, f := range facts {
			if f.source != i+1 || f.listed < f.gap || f.gap < 0 || f.gap > 12 || f.tickets[0] == "" {
				return nil, "", errFlow
			}
			if f.gap == gap && left > 0 {
				data = append(data, f)
				left--
			}
		}
		if left != 0 {
			return nil, "", errors.New("insufficient roots in a gap stratum")
		}
	}
	tasks := make([]task, 0, paths)
	deck := sha256.New()
	for i, f := range data {
		for j := range 6 {
			for turn := range 2 {
				layout := (i + j + turn) % 2
				pair := len(tasks)/2 + 1
				for run := range 2 {
					per := 1 + 2*((i+j+layout+run)%2)
					t := task{route: route{pair, f.source, order("RPS", j), order("FBS", (i+j)%6), layout != 0, per}, f: f}
					for k := range stages {
						c := t.question(k)
						t.cards[k] = c
						fmt.Fprintf(deck, "%d %d %s %s %t %d %d %s\n", pair, t.Source, t.First, t.Second, t.Rotate, t.Per, k+1, c.digest)
						if run == 1 {
							before := tasks[len(tasks)-1].cards[k]
							if before.order != c.order || (before.body == c.body) != (k%2 == 1 || f.count(1, k/2) == f.count(3, k/2)) {
								return nil, "", errFlow
							}
						}
					}
					tasks = append(tasks, t)
				}
			}
		}
	}
	if len(tasks) != paths {
		return nil, "", errFlow
	}
	return tasks, fmt.Sprintf("%x", deck.Sum(nil)), nil
}

type result struct {
	actions, letters, reason      string
	calls, inputs, outputs, extra int
}

func (v result) reach(n int) bool { return len(v.actions) >= n && v.actions[:n] == prefix[:n] }
func (v result) unknown() bool    { return v.reason == "failed" && len(v.actions) < 4 }
func (v result) constant() bool {
	return v.reach(4) && v.letters[:4] == strings.Repeat(v.letters[:1], 4)
}

func (c card) action(a answer) (byte, error) {
	if a.Digest != c.digest {
		return 0, errFlow
	}
	if a.Failed {
		if a.Choice != "" {
			return 0, errFlow
		}
		return 0, nil
	}
	if a.Build != "b13718-5595b906d" || a.Prompt < 1 || a.Prompt > 2048 || a.Produced < 1 || a.Produced > 5 || len(a.Choice) != 1 || a.Choice[0] < 'A' || a.Choice[0] > 'C' {
		return 0, errFlow
	}
	return c.order[a.Choice[0]-'A'], nil
}

func (t task) judge(r row) (result, error) {
	if r.route != t.route || len(r.Steps) == 0 || len(r.Steps) > stages {
		return result{}, errFlow
	}
	v := result{}
	for i, a := range r.Steps {
		if v.reason != "" {
			return result{}, errFlow
		}
		act, err := t.cards[i].action(a)
		if err != nil {
			return result{}, err
		}
		v.calls++
		if a.Failed {
			v.reason = "failed"
			continue
		}
		v.actions += string(act)
		v.letters += a.Choice
		v.inputs += a.Prompt
		v.outputs += a.Produced
		switch act {
		case 'R':
			if t.f.count(t.Per, i/2) == t.f.listed {
				v.extra++
			}
		case 'F':
			if i == stages-1 {
				v.reason = "cap"
			}
		case 'S':
			v.reason = "exit"
		case 'B':
			v.reason = "back"
		case 'P':
			v.reason = "pass"
		default:
			return result{}, errFlow
		}
	}
	if v.reason == "" {
		return result{}, errors.New("missing final answer")
	}
	return v, nil
}
