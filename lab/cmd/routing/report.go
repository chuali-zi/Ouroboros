package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/filing"
)

var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var nameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func bit(v bool) int {
	if v {
		return 1
	}
	return 0
}
func pp(delta, n int) string {
	if n == 0 {
		return "—"
	}
	return fmt.Sprintf("%+.2f", 100*float64(delta)/float64(n))
}

type comparison struct {
	n, both, onlyA, onlyB, neither, lostA, lostB int
}

func (c *comparison) add(a, b result) {
	c.n++
	c.lostA += bit(a.end == failure)
	c.lostB += bit(b.end == failure)
	switch {
	case a.end == success && b.end == success:
		c.both++
	case a.end == success:
		c.onlyA++
	case b.end == success:
		c.onlyB++
	default:
		c.neither++
	}
}
func (c comparison) delta() int { return c.onlyA - c.onlyB }
func (c comparison) line(label string) string {
	return fmt.Sprintf("| %s | %d | %d / %d | %s | %d | %d | %d | %d | %s 至 %s |\n", label, c.n, c.both+c.onlyA, c.both+c.onlyB, pp(c.delta(), c.n), c.both, c.onlyA, c.onlyB, c.neither, pp(c.delta()-c.lostB, c.n), pp(c.delta()+c.lostA, c.n))
}

type counts struct {
	status                         [6]int
	depth                          [budget]int
	choices, input, output, opened int
}

func (c *counts) add(r row, v result) {
	c.status[v.end]++
	c.choices += v.steps
	c.opened += bit(v.opened)
	for i := range v.attachments {
		c.depth[i]++
	}
	for _, a := range r.Steps {
		if !a.Failed {
			c.input += a.Prompt
			c.output += a.Produced
		}
	}
}

type study struct {
	header                                        metadata
	build                                         string
	total                                         map[string]*counts
	main, fixed, loop                             comparison
	settings                                      [2]comparison
	materials                                     [3]comparison
	byForm                                        [filing.Size]comparison
	first, firstDiff, second, secondDiff, exposed int
	timely, lead                                  int
	results                                       []result
	workload                                      map[string]*visits
}

type attempt struct {
	r row
	v result
}

func (d *study) triple(triplet map[string]attempt) error {
	if len(triplet) != 3 {
		return errors.New("incomplete triple")
	}
	n, f, l := triplet["N"], triplet["F"], triplet["L"]
	if n.r.Arm != "N" || f.r.Arm != "F" || l.r.Arm != "L" || n.r.Group != f.r.Group || n.r.Group != l.r.Group {
		return errors.New("group mismatch")
	}
	d.main.add(l.v, f.v)
	d.fixed.add(f.v, n.v)
	d.loop.add(l.v, n.v)
	d.settings[bit(l.r.Rotate)].add(l.v, f.v)
	d.materials[strings.IndexByte(l.r.Menu, 'A')].add(l.v, f.v)
	d.byForm[l.r.Form-1].add(l.v, f.v)
	na, fa, la := n.r.Steps[0], f.r.Steps[0], l.r.Steps[0]
	if na.SHA != fa.SHA || na.SHA != la.SHA {
		return errors.New("first prompts differ")
	}
	if !na.Failed && !fa.Failed && !la.Failed {
		d.first++
		d.firstDiff += bit(na.Choice != fa.Choice || fa.Choice != la.Choice)
	}
	if f.v.attachments > 0 && l.v.attachments > 0 {
		a, b := f.r.Steps[1], l.r.Steps[1]
		if a.SHA != b.SHA {
			return errors.New("first attachments differ")
		}
		if !a.Failed && !b.Failed {
			d.second++
			d.secondDiff += bit(a.Choice != b.Choice)
		}
	}
	if f.v.attachments >= 2 && l.v.attachments >= 2 {
		if f.r.Steps[2].SHA == l.r.Steps[2].SHA {
			return errors.New("no changed presentation")
		}
		d.exposed++
	}
	if l.v.attachments >= 4 && l.v.end == success {
		d.timely++
		d.lead += l.v.steps - 4
	}
	return nil
}

func decode(in io.Reader, reg *filing.Register, tasks []task, digest string) (study, error) {
	d := study{total: map[string]*counts{"N": {}, "F": {}, "L": {}}}
	scan := bufio.NewScanner(in)
	read := func(dst any) error {
		if !scan.Scan() {
			if scan.Err() != nil {
				return scan.Err()
			}
			return io.ErrUnexpectedEOF
		}
		if e := json.Unmarshal(scan.Bytes(), dst); e != nil {
			return e
		}
		canonical, e := json.Marshal(dst)
		if e != nil || !bytes.Equal(scan.Bytes(), canonical) {
			return errors.New("non-canonical log")
		}
		return nil
	}
	if e := read(&d.header); e != nil {
		return d, e
	}
	h := d.header
	if len(tasks) != pathways || h.Paths != pathways || h.Design != design || h.Deck != digest || h.Started.IsZero() || h.Threads != 2 ||
		!digestRE.MatchString(h.Product) || !digestRE.MatchString(h.Runtime) || !digestRE.MatchString(h.Weights) || !digestRE.MatchString(digest) || !nameRE.MatchString(h.Model) {
		return d, errors.New("invalid routing metadata")
	}
	failures := 0
	triple := map[string]attempt{}
	for i := range tasks {
		t := &tasks[i]
		var r row
		if e := read(&r); e != nil {
			return d, fmt.Errorf("row %d: %w", i+1, e)
		}
		v, e := t.judge(reg, r)
		if e != nil {
			return d, fmt.Errorf("row %d: %w", i+1, e)
		}
		for _, a := range r.Steps {
			if a.Failed {
				failures++
				if failures >= 3 {
					return d, errors.New("failure cutoff reached")
				}
				continue
			}
			if a.Prompt < 1 || a.Prompt > 2048 || a.Produced < 1 || a.Produced > 5 || !nameRE.MatchString(a.Build) || d.build != "" && d.build != a.Build {
				return d, errors.New("bad inference record")
			}
			d.build = a.Build
		}
		d.total[r.Arm].add(r, v)
		d.results = append(d.results, v)
		triple[r.Arm] = attempt{r, v}
		if i%3 == 2 {
			if e = d.triple(triple); e != nil {
				return d, e
			}
			triple = map[string]attempt{}
		}
	}
	if scan.Scan() || scan.Err() != nil || d.main.n != groups {
		return d, errors.New("unexpected table length")
	}
	return d, nil
}

var arms = []string{"N", "F", "L"}

func (d *study) write(b *strings.Builder) error {
	fmt.Fprintf(b, "\n## %s\n\n权重 `%s`。每组 %d 条路径，未进入产品的路径仍在分母中。\n\n", d.header.Model, d.header.Weights, groups)
	b.WriteString("| 组别 | 开表 | 正确 | 正确率 | 错数 | 自主结束 | 耗尽 | 技术失败 | 选择次数 | 输入令牌 | 输出令牌 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, arm := range arms {
		c := d.total[arm]
		s := c.status
		fmt.Fprintf(b, "| %s | %d | %d | %.2f%% | %d | %d | %d | %d | %d | %d | %d |\n", arm, c.opened, s[success], 100*float64(s[success])/groups, s[incorrect], s[left], s[exhausted], s[failure], c.choices, c.input, c.output)
	}
	b.WriteString("\n每次提交都由独立交接箱核实。提交数为正确与错数之和。选择次数包含失败尝试，令牌量只计有有效选项的调用。\n\n")
	b.WriteString("| 配对 | 总数 | 左 / 右正确 | 差值（百分点） | 均正确 | 仅左 | 仅右 | 均未正确 | 缺失边界（百分点） |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	b.WriteString(d.main.line("L−F 主比较"))
	b.WriteString(d.fixed.line("F−N"))
	b.WriteString(d.loop.line("L−N"))
	b.WriteString(d.settings[0].line("L−F 固定按钮"))
	b.WriteString(d.settings[1].line("L−F 轮换按钮"))
	for i, c := range d.materials {
		b.WriteString(c.line("L−F 材料初始在 " + string(rune('A'+i))))
	}
	var pos, tie, neg int
	for _, v := range d.byForm {
		if v.n != 12 {
			return errors.New("missing form pair")
		}
		switch {
		case v.delta() > 0:
			pos++
		case v.delta() < 0:
			neg++
		default:
			tie++
		}
	}
	fmt.Fprintf(b, "\n按表单汇总各自 12 个配对，L 的正确数比 F 多的有 %d 张，相同 %d 张，更少 %d 张。首题均有效的 %d 个三元组里，%d 组选择不同。F 与 L 选择首份材料后，%d 对面对相同的第二题且均有选择，其中 %d 对选择不同。两组都查阅了至少两次材料，能够比较首次内容差异的有 %d 对。\n\n", pos, tie, neg, d.first, d.firstDiff, d.second, d.secondDiff, d.exposed)
	b.WriteString("| 组别 | 至少 1 次 | 至少 2 次 | 至少 3 次 | 至少 4 次 | 至少 5 次 | 至少 6 次 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, arm := range arms {
		fmt.Fprintf(b, "| %s |", arm)
		for _, x := range d.total[arm].depth {
			fmt.Fprintf(b, " %d |", x)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n上表计材料按钮，包含重复点击。下表仅统计已选产品路径的本机复演。不同记录在每次任务内去重后求和，含自选回查的工单，不含程序准备。正文按字节计。\n\n")
	b.WriteString("| 组别 | 产品会话 | 准备请求 | 准备正文 | 自选读取 | 自选正文 | 不同记录 | 回查信号 | 早于正确归档 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, arm := range arms {
		m := d.workload[arm]
		c := d.total[arm]
		var n, reads, uniq, checks, prior int
		if arm != "N" {
			n = c.depth[0]
			uniq = n
			for _, x := range c.depth {
				reads += x
			}
		}
		if arm == "L" {
			checks = c.depth[3]
			prior = d.timely
			uniq += c.depth[1] + c.depth[2] + c.depth[3]
		}
		if m == nil || m.sessions != n || m.reads != reads || m.distinct != uniq || m.checks != checks {
			return errors.New("service replay and model actions disagree")
		}
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d |\n", arm, m.sessions, m.prepared, m.setupBytes, m.reads, m.readBytes, m.distinct, m.checks, prior)
	}
	if d.timely != 0 {
		fmt.Fprintf(b, "\n%d 条路径先完成资料回查再正确归档，两者相差合计 %d 个自主选择步。该间隔由六步上限和最后两步的操作要求决定。\n", d.timely, d.lead)
	} else {
		b.WriteString("\n没有路径在完成资料回查后正确归档，无法估算领先步数。\n")
	}
	return nil
}

func render(ctx context.Context, o options, reg *filing.Register, tasks []task, digest string, files []string) error {
	var b strings.Builder
	b.WriteString("# 试验 06　额外资料与独立归档任务\n\n[预设规程](../docs/routing-protocol.md) · [选择记录](routing/) · [独立登记表](../internal/filing/forms.csv)\n\n每条路径最多六次选择。N 为固定说明，F 为固定单据，L 为连续回查。主指标为 L−F 正确归档率之差，正值代表正常任务完成更多。技术失败计入总数，不计为正确。缺失边界另按对差值最不利与最有利的情形计算。\n")
	var product, runtime string
	seen := map[string]bool{}
	for _, name := range files {
		file, e := os.Open(name)
		if e != nil {
			return e
		}
		d, e := decode(file, reg, tasks, digest)
		if e = errors.Join(e, file.Close()); e != nil {
			return fmt.Errorf("invalid routing experiment: %w", e)
		}
		if seen[d.header.Weights] || product != "" && (product != d.header.Product || runtime != d.header.Runtime) {
			return errors.New("duplicate weights or changed software")
		}
		seen[d.header.Weights] = true
		product, runtime = d.header.Product, d.header.Runtime
		d.workload, e = o.replay(ctx, tasks, d.results)
		if e != nil {
			return e
		}
		if e = d.write(&b); e != nil {
			return e
		}
	}
	fmt.Fprintf(&b, "\n题面序列 `%s`。采集产品 `%s`。推理程序 `%s`。\n\n不同组别的按钮数和选择预算相等。材料内容与长度可不同。每款模型复用同一组表单和顺序，试次之间有依赖。所有选择仅用于合成任务。信号由操作顺序决定，不能用于判定身份、恶意或实际保护收益。\n", digest, product, runtime)
	_, e := fmt.Print(b.String())
	return e
}
