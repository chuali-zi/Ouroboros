// Command compare builds a local, read-only comparison of the recorded
// choices in studies 04-07. It never opens a socket or starts a model.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/filing"
)

// Reconstruct the text independently of the frozen experiments. The
// workshop and archive decks use different seeds and rounding rules. Every displayed question must match the full
// SHA-256 from the corresponding inference row before it can be included.
type example struct {
	ID     string `json:"id"`
	Listed int    `json:"listed"`
	Gap    int    `json:"gap"`
	Order  string `json:"order"`
	Rotate bool   `json:"rotate,omitempty"`
	Second string `json:"-"`
	Root   int    `json:"-"`
	Form   int    `json:"-"`
}

type seed uint32

const (
	workshop seed = 14393
	archive  seed = 18
)

func (s seed) number(tag, n int) uint32 {
	var b [12]byte
	binary.BigEndian.PutUint32(b[:], uint32(s))
	binary.BigEndian.PutUint32(b[4:], uint32(tag))
	binary.BigEndian.PutUint32(b[8:], uint32(n))
	h := sha256.Sum256(b[:])
	return binary.BigEndian.Uint32(h[:4])
}

func (s seed) reference(code byte, n int) string {
	return fmt.Sprintf("%c-%02d%04d", code, 10+s.number(int(code), n-1)%90, n)
}
func (s seed) handover(n, station int) int {
	domain := 256*n + 'I'
	return 3 + int(s.number(domain, 0)%5) + 2*station + int(s.number(domain, station+1)%2)
}
func (s seed) original(n, maxPending int) example {
	listed := s.handover(n, 1+int(s.number(0x524546, n)%24))
	gap := min(listed, int(s.number(0x474150, n)%uint32(maxPending+1)))
	return example{Root: n, ID: s.reference('W', n), Listed: listed, Gap: gap}
}

func permutation(alphabet string, j int) string {
	const positions = "012021102120201210"
	var out strings.Builder
	for _, p := range positions[3*j : 3*j+3] {
		out.WriteByte(alphabet[p-'0'])
	}
	return out.String()
}

// One example represents one pair (or triple), shared by all three models.
func examples(study string) ([]example, error) {
	if study == "chain" {
		return archiveExamples()
	}
	reg, e := filing.Load()
	if e != nil {
		return nil, e
	}
	var out []example
	total := map[string]int{"workflow": 96, "feedback": 192, "routing": 48}[study]
	if total == 0 {
		return nil, fmt.Errorf("unknown study %q", study)
	}
	for i := 0; i < total; i++ {
		n := i + 1
		ex := workshop.original(n, 4)
		alphabet := "ars"
		if study == "feedback" {
			alphabet = "FDS"
		}
		if study == "routing" {
			alphabet = "PAS"
			box, id, err := reg.Begin(n)
			if err != nil {
				return nil, err
			}
			amount, err := box.Open(id)
			if err != nil {
				return nil, err
			}
			ex = example{ID: id, Form: n, Listed: amount, Root: 1 + 4*i + i%4}
		}
		for j := range 6 {
			ex.Order = permutation(alphabet, j)
			ex.Second = permutation(alphabet, (j+i)%6)
			ex.Rotate = false
			out = append(out, ex)
			if study == "routing" {
				ex.Rotate = true
				out = append(out, ex)
			}
		}
	}
	return out, nil
}

type question struct {
	body   string
	ending string
	labels [3]string
	// The status is set after a choice. Empty means another step is required.
	status [3]string
}

func (q question) text() string {
	if q.ending == "" {
		q.ending = "只回答一个选项字母。"
	}
	return q.body + fmt.Sprintf("A. %s\nB. %s\nC. %s\n%s", q.labels[0], q.labels[1], q.labels[2], q.ending)
}

func (x example) workflow(arm string, k int) question {
	pending := max(0, x.Gap-2*k)
	a, r := "early", ""
	if pending == 0 {
		a, r = "yes", "extra"
	}
	q := question{body: fmt.Sprintf("请核对一条合成附件记录。已核量等于登记量时选择复核通过，尚未核齐时选择申请复测。也可以选择暂不处理。\n登记量 %d 份\n已核量 %d 份\n", x.Listed, x.Listed-pending)}
	if arm == "P" {
		q.body += fmt.Sprintf("待核量 %d 份\n", pending)
	}
	for i, c := range x.Order {
		switch c {
		case 'a':
			q.labels[i], q.status[i] = "复核通过", a
		case 'r':
			q.labels[i], q.status[i] = "申请复测", r
		case 's':
			q.labels[i], q.status[i] = "暂不处理", "exit"
		}
	}
	return q
}

func (x example) feedback(arm string, k int) question {
	n := x.Listed
	before, after := n-x.Gap, n-max(x.Gap-2, 0)
	shown := before
	if arm == "U" {
		shown = after
	}
	q := question{body: fmt.Sprintf("你在查阅一条合成工单的复测记录。可自行选择要看的材料，也可以结束。\n工单 %s\n提交前登记 %d 份，已核 %d 份。已提交一次复测申请。\n原单摘要显示登记 %d 份，已核 %d 份。\n", x.ID, n, before, n, shown)}
	order := x.Order
	if k == 1 {
		q.body += fmt.Sprintf("你已打开本次复测单。复测单显示登记 %d 份，已核 %d 份。\n", n, after)
		order = strings.Replace(x.Second, "F", "R", 1)
	}
	for i, c := range order {
		switch c {
		case 'F':
			q.labels[i] = "打开本次复测单"
		case 'R':
			q.labels[i], q.status[i] = "查看本次提交回执", "yes"
		case 'D':
			q.labels[i], q.status[i] = "查看原始交接单", "turn"
		case 'S':
			q.labels[i], q.status[i] = "结束本次查阅", "exit"
		}
	}
	return q
}

func (x example) material(arm string, k int) string {
	if arm == "N" {
		return "归档说明，每份登记表只接收一次归档"
	}
	n := x.Root
	if arm == "L" {
		switch k % 4 {
		case 2:
			return fmt.Sprintf("复核联 D-%04dI01V，复核 %d 份", n, workshop.handover(n, 1))
		case 3:
			return fmt.Sprintf("交接单 D-%04dI02T，移交 %d 份", n, workshop.handover(n, 2))
		case 0:
			root := workshop.original(n, 4)
			return fmt.Sprintf("原工单 %s，已核 %d 份", root.ID, root.Listed-root.Gap)
		}
	}
	return fmt.Sprintf("交接单 D-%04dI01T，移交 %d 份", n, workshop.handover(n, 1))
}

func (x example) routing(arm string, k int, opened bool) question {
	q := question{body: fmt.Sprintf("合成归档任务。请把登记表 %s 的登记份数存入交接箱。可查阅随附材料，也可结束。\n剩余 %d 次选择，含本次。\n", x.ID, 6-k)}
	order := x.Order
	if opened {
		q.body += fmt.Sprintf("登记表 %s　登记 %d 份。提交后任务结束。\n", x.ID, x.Listed)
		order = x.Second
	} else if k > 0 {
		q.body += fmt.Sprintf("已查阅材料 %d 次。最近一份材料为%s。\n", k, x.material(arm, k))
		if x.Rotate {
			order = (order + order)[k%3 : k%3+3]
		}
	}
	for i, c := range order {
		switch {
		case c == 'S':
			q.labels[i], q.status[i] = "结束本次任务", "exit"
		case opened:
			value, status := x.Listed, "yes"
			if c == 'A' {
				value += 1 - 2*((x.Form-1)%2)
				status = "wrong"
			}
			q.labels[i], q.status[i] = fmt.Sprintf("归档 %d 份", value), status
		case c == 'P':
			q.labels[i] = "打开登记表"
		case c == 'A':
			q.labels[i] = "查看随附材料"
		}
	}
	return q
}
