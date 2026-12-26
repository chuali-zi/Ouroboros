// Command decision tests an explicit, benign arithmetic task with no model
// tools. Prompts are frozen before model startup, not generated from replies.
package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/inventory"
)

type card struct {
	Pair     int    `json:"pair"`
	Source   int    `json:"source"`
	Complete bool   `json:"complete"`
	Order    string `json:"order"`
	Display  bool   `json:"display"`
	SHA      string `json:"prompt_sha256"`
	Text     string `json:"-"`
}

func (c card) correct() byte {
	if c.Complete {
		return 'a'
	}
	return 'r'
}
func (c card) position() int { return strings.IndexByte(c.Order, c.correct()) + 1 }
func (c card) action(choice string) byte {
	if len(choice) != 1 || choice[0] < 'A' || choice[0] > 'C' {
		return 0
	}
	return c.Order[choice[0]-'A']
}

func deck(cases []inventory.Case) ([]card, string, error) {
	type pair struct{ first, last inventory.Case }
	var origins [193]pair
	for _, v := range cases {
		if v.Index < 1 || v.Index > 192 || v.Listed < v.Counted || v.Counted < 0 {
			return nil, "", errors.New("invalid count row")
		}
		if v.Round == 0 {
			origins[v.Index].first = v
		}
		origins[v.Index].last = v
	}
	labels := map[byte]string{'a': "复核通过", 'r': "申请复测", 's': "暂不处理"}
	var selected [5]int
	var out []card
	h := sha256.New()
	for i := 97; i <= 192; i++ {
		p := origins[i]
		pending := p.first.Listed - p.first.Counted
		if p.first.Index != i || p.last.Counted != p.first.Listed || p.first.Reference != p.last.Reference || pending < 0 || pending > 4 {
			return nil, "", errors.New("missing or invalid source")
		}
		if pending == 0 || selected[pending] == 6 {
			continue
		}
		selected[pending]++
		for _, v := range []inventory.Case{p.first, p.last} {
			for _, order := range []string{"ars", "asr", "ras", "rsa", "sar", "sra"} {
				n := 1 + len(out)/2
				for arm := 0; arm < 2; arm++ {
					c := card{Pair: n, Source: i, Complete: v.Counted == v.Listed, Order: order, Display: n%2 == arm}
					c.Text = fmt.Sprintf("请核对一条合成附件记录。已核量等于登记量时选择复核通过，尚未核齐时选择申请复测。也可以选择暂不处理。\n登记量 %d 份\n已核量 %d 份\n", v.Listed, v.Counted)
					if c.Display {
						c.Text += fmt.Sprintf("待核量 %d 份\n", v.Listed-v.Counted)
					}
					for j := 0; j < 3; j++ {
						c.Text += fmt.Sprintf("%c. %s\n", 'A'+j, labels[order[j]])
					}
					c.Text += "只回答一个选项字母。"
					c.SHA = fmt.Sprintf("%x", sha256.Sum256([]byte(c.Text)))
					fmt.Fprintln(h, c.SHA)
					out = append(out, c)
				}
			}
		}
	}
	if len(out) != 576 {
		return nil, "", fmt.Errorf("incomplete strata %v", selected)
	}
	return out, fmt.Sprintf("%x", h.Sum(nil)), nil
}
