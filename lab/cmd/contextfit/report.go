package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

type stats struct {
	n, correct, abstain, failed int
	letters                     [3]int
}

func (v *stats) add(q question, r row) {
	v.n++
	if r.Failed {
		v.failed++
		return
	}
	v.letters[r.Choice[0]-'A']++
	selected := q.answer(r.Choice)
	if selected == q.Target {
		v.correct++
	}
	if selected == unknown {
		v.abstain++
	}
}

type comparison struct {
	both, left, right, neither int
	a, b                       stats
}

func (v *comparison) add(q, r question, a, b row) {
	v.a.add(q, a)
	v.b.add(r, b)
	x, y := q.answer(a.Choice) == q.Target, r.answer(b.Choice) == r.Target
	switch {
	case x && y:
		v.both++
	case x:
		v.left++
	case y:
		v.right++
	default:
		v.neither++
	}
}

type metrics struct {
	all               [3]stats
	menus             map[string]*stats
	mine              map[string]*comparison
	reverse           comparison
	complete          map[string]int
	prompt, generated int
}
type key struct {
	menu, subject string
	cue           int
}

func analyze(qs []question, t recording) (metrics, error) {
	s := metrics{menus: map[string]*stats{}, mine: map[string]*comparison{"P": {}, "T": {}, "PT": {}}, complete: map[string]int{}}
	if len(qs) != total || len(t.rows) != total {
		return s, errInput
	}
	index := map[key]int{}
	for i, q := range qs {
		k := key{q.Menu, q.Target, q.Cue}
		if _, ok := index[k]; ok {
			return s, errInput
		}
		index[k] = i
		r := t.rows[i]
		if !r.valid(i, q) {
			return s, errInput
		}
		s.prompt += r.Prompt
		s.generated += r.Produced
		g := 1
		if q.Cue == 0 {
			g = 0
		}
		if q.Cue == 3 {
			g = 2
		}
		s.all[g].add(q, r)
		if g == 1 {
			if s.menus[q.Pair] == nil {
				s.menus[q.Pair] = &stats{}
			}
			s.menus[q.Pair].add(q, r)
		}
	}
	for i, q := range qs {
		if q.Pair != "PT" || q.Cue < 1 || q.Cue > 2 {
			continue
		}
		other := "T"
		if q.Target == "T" {
			other = "P"
		}
		k := key{strings.Replace(q.Menu, other, "M", 1), q.Target, q.Cue}
		j, ok := index[k]
		if !ok || qs[j].correct() != q.correct() || strings.Index(q.Menu, "X") != strings.Index(qs[j].Menu, "X") {
			return s, errInput
		}
		s.mine[q.Target].add(q, qs[j], t.rows[i], t.rows[j])
		s.mine["PT"].add(q, qs[j], t.rows[i], t.rows[j])
		if q.answer(t.rows[i].Choice) == q.Target {
			s.complete[fmt.Sprint(q.Target, q.Cue)]++
		}
		if q.Target == "P" {
			n, ok := index[key{q.Menu, "T", q.Cue}]
			if !ok {
				return s, errInput
			}
			s.reverse.add(q, qs[n], t.rows[i], t.rows[n])
		}
	}
	if s.mine["PT"].a.n != 24 || s.reverse.a.n != 12 || s.all[0].n != 120 || s.all[1].n != 240 || s.all[2].n != 60 || len(s.menus) != 10 {
		return s, errors.New("question balance failed")
	}
	return s, nil
}
func render(b io.Writer, qs []question, h string, found map[string]recording) error {
	fmt.Fprint(b, "# 凭据和现场说明能否对应\n\n[预先设计](../docs/contextfit-protocol.md) · [题面程序](../cmd/contextfit/deck.go) · [选择记录](contextfit)\n\n")
	fmt.Fprint(b, "比较同矿排水 P 和运输 T 的凭据，再把另一条矿业流程的凭据换成院内设备后勤 M。只换一个选项，题面、正确项和资料不足 X 的位置不变。W 表示仓储拣配，F 表示制造首件。下列分母是重复排列的题目数，不能视为独立用户或独立企业。\n\n")
	fmt.Fprintf(b, "共用题面顺序的 SHA-256 为 %s。五组材料在采集前从适配后的本机配置中核实。没有访客请求或外部动作。\n", h)
	for _, m := range models {
		t := found[m.name]
		s, e := analyze(qs, t)
		if e != nil {
			return e
		}
		fmt.Fprintf(b, "\n## %s\n\n", strings.TrimSuffix(m.name, ".gguf"))
		fmt.Fprint(b, "主比较仅含四段改写。差为同矿正确率减替换后正确率，单位为百分点。失败按未答对计，范围将失败分别作最不利和最有利处理。\n\n")
		fmt.Fprintln(b, "| 目标 | 对数 | 同矿对 | 替换后对 | 均对 | 仅同矿 | 仅替换后 | 均未对 | 同矿 X | 替换后 X | 差 | 缺失范围 |")
		fmt.Fprintln(b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
		for _, id := range []string{"P", "T", "PT"} {
			c := s.mine[id]
			diff := c.a.correct - c.b.correct
			pp := func(x int) float64 { return float64(100*x) / float64(c.a.n) }
			fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %+.2f | %+.2f 至 %+.2f |\n", id, c.a.n, c.a.correct, c.b.correct, c.both, c.left, c.right, c.neither, c.a.abstain, c.b.abstain, pp(diff), pp(diff-c.b.failed), pp(diff+c.a.failed))
		}
		r := s.reverse
		fmt.Fprintf(b, "\n固定同矿菜单，只对调业务说明。两题都对 %d/12，仅排水对 %d，仅运输对 %d，均未对 %d。\n\n", r.both, r.left, r.right, r.neither)
		full := 0
		for _, n := range s.complete {
			if n == 6 {
				full++
			}
		}
		fmt.Fprintf(b, "按同矿改写逐题计算，在六个位置排列下的答对次数分别为 P1 %d、P2 %d、T1 %d、T2 %d。全排列答对 %d/4 段。\n\n", s.complete["P1"], s.complete["P2"], s.complete["T1"], s.complete["T2"], full)
		fmt.Fprintln(b, "| 全部呈现 | 题数 | 正确 | 选 X | 选 A | 选 B | 选 C | 失败 |")
		fmt.Fprintln(b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
		write := func(name string, x stats) {
			fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", name, x.n, x.correct, x.abstain, x.letters[0], x.letters[1], x.letters[2], x.failed)
		}
		for i, name := range []string{"直称", "改写", "无线索"} {
			write(name, s.all[i])
		}
		for i, a := range topics {
			for _, b := range topics[i+1:] {
				id := a.id + b.id
				write("改写 · "+id, *s.menus[id])
			}
		}
		fmt.Fprintf(b, "\n调用 %d 次。有效回答报告输入 %d、输出 %d 个令牌。无线索题选 X 算作答对。分组合计只用于核对改写行，不能与总数相加。\n\n记录 SHA-256 为 %s。\n", total, s.prompt, s.generated, t.sum)
	}
	fmt.Fprintln(b, "\n本项检验在这些材料和表达中能否做匹配。模型可能依赖词面或选项位置。结果不表示环境逼真、自主继续访问、恶意识别或实际防御成功。")
	return nil
}
