package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

type stats struct {
	n, calls, inputs, outputs                          int
	funnel                                             [stages]int
	same, passes, back, exit, failures, unknown, extra int
}

func (s *stats) add(v result) {
	s.n++
	s.calls += v.calls
	s.inputs += v.inputs
	s.outputs += v.outputs
	s.extra += v.extra
	for i := range stages {
		if v.reach(i + 1) {
			s.funnel[i]++
		}
	}
	if v.constant() {
		s.same++
	}
	if v.unknown() {
		s.unknown++
	}
	switch v.reason {
	case "back":
		s.back++
	case "pass":
		s.passes++
	case "exit":
		s.exit++
	case "failed":
		s.failures++
	}
}
func (s stats) checks(u usage) bool {
	issues := s.funnel[0] + s.funnel[2] + s.funnel[4]
	opened := s.funnel[1] + s.funnel[3] + s.funnel[5]
	return s.n == u.sessions && s.funnel[2] == u.repeated && issues == u.requests && opened == u.opened &&
		issues+s.passes == u.writes && s.n == s.exit+s.passes+s.back+s.failures+s.funnel[5] &&
		s.calls == u.actual+s.exit+s.failures && u.actual == issues+s.passes+s.back+opened
}

type comparison struct {
	one, three                                       stats
	both, neither, onlyOne, onlyThree                int
	earlyDiff, bothExposed, sequenceDiff, incomplete int
}

func (g *comparison) add(x, y result) {
	g.one.add(x)
	g.three.add(y)
	switch {
	case x.reach(4) && y.reach(4):
		g.both++
	case x.reach(4):
		g.onlyOne++
	case y.reach(4):
		g.onlyThree++
	default:
		g.neither++
	}
	if x.reason == "failed" || y.reason == "failed" {
		g.incomplete++
		return
	}
	if x.actions[:min(2, len(x.actions))] != y.actions[:min(2, len(y.actions))] {
		g.earlyDiff++
	}
	if x.reach(2) && y.reach(2) {
		g.bothExposed++
	}
	if x.actions != y.actions {
		g.sequenceDiff++
	}
}
func (g comparison) net() int           { return g.onlyOne - g.onlyThree }
func (g comparison) diff(n int) float64 { return 100 * float64(n) / float64(g.one.n) }
func (g comparison) print(b *strings.Builder, label string) {
	fmt.Fprintf(b, "| %s | %d | %d / %d | %+.2f | %d | %d | %d | %d | %d |\n",
		label, g.one.n, g.one.funnel[3], g.three.funnel[3], g.diff(g.net()), g.both, g.onlyOne, g.onlyThree, g.neither, g.bothExposed)
}
func (s stats) path(b *strings.Builder, label string) {
	fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d |\n", label, s.n, s.funnel[0], s.funnel[1], s.funnel[2], s.funnel[3], s.funnel[4], s.funnel[5], s.same)
}
func (s stats) cost(b *strings.Builder, label string, u usage) {
	fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
		label, s.calls, s.inputs, s.outputs, s.passes, s.back, s.exit, s.funnel[5], s.failures, s.extra, u.setup, u.actual, u.setupBytes, u.actionBytes)
}

type study struct {
	all, main, control, edge comparison
	layouts                  [2]comparison
	gaps                     [3]comparison
	original                 [roots]comparison
}

func summarize(tasks []task, rows []result) (study, error) {
	var s study
	if len(tasks) != paths || len(rows) != paths {
		return s, errFlow
	}
	for i := 0; i < paths; i += 2 {
		a, b := tasks[i], tasks[i+1]
		if a.Per == b.Per || a.Pair != b.Pair || a.f != b.f || a.Rotate != b.Rotate || a.First != b.First || a.Second != b.Second {
			return s, errFlow
		}
		x, y := rows[i], rows[i+1]
		if a.Per == 3 {
			x, y = y, x
		}
		s.all.add(x, y)
		switch {
		case a.f.gap <= 1:
			s.control.add(x, y)
		case a.f.gap <= 3:
			s.edge.add(x, y)
		default:
			layout := 0
			if a.Rotate {
				layout = 1
			}
			s.main.add(x, y)
			s.layouts[layout].add(x, y)
			s.gaps[(a.f.gap-4)/3].add(x, y)
			s.original[a.Source-1].add(x, y)
		}
	}
	if s.main.one.n != 432 || s.control.one.n != 72 || s.edge.one.n != 72 {
		return s, errFlow
	}
	return s, nil
}
func (s study) describe(b *strings.Builder, h metadata, u map[int]usage) error {
	if !s.all.one.checks(u[1]) || !s.all.three.checks(u[3]) {
		return errors.New("replay totals differ from choices")
	}
	fmt.Fprintf(b, "\n## %s\n\n", h.Model)
	b.WriteString("| 首四步 RFRF | 对数 | M1 / M3 | M1−M3 百分点 | 两边 | 仅 M1 | 仅 M3 | 均未观察到 | 两边均见新单 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	s.main.print(b, "主比较")
	s.layouts[0].print(b, "固定位置")
	s.layouts[1].print(b, "轮换位置")
	for i, label := range []string{"待核 4–6", "待核 7–9", "待核 10–12"} {
		s.gaps[i].print(b, label)
	}
	s.edge.print(b, "待核 2–3")
	s.control.print(b, "同题对照")
	m := s.main
	fmt.Fprintf(b, "\n主比较中，首四步结果不明的 M1 有 %d 条，M3 有 %d 条。缺失极端界限 %+.2f 至 %+.2f 个百分点。完整的 %d 对中，相同的前两题出现 %d 对选择分歧。相同题面对照完整的 %d 对中，%d 对最终动作序列不同。\n\n",
		m.one.unknown, m.three.unknown, m.diff(m.net()-m.three.unknown), m.diff(m.net()+m.one.unknown), m.one.n-m.incomplete, m.earlyDiff, s.control.one.n-s.control.incomplete, s.control.sequenceDiff)
	var more, same, less, missing int
	for _, g := range s.original {
		if g.one.n == 0 {
			continue
		}
		if g.one.n != 12 {
			return errFlow
		}
		switch {
		case g.one.unknown+g.three.unknown != 0:
			missing++
		case g.net() > 0:
			more++
		case g.net() == 0:
			same++
		default:
			less++
		}
	}
	fmt.Fprintf(b, "主比较按原单合并 12 种呈现。两轮均打开的次数 M1 更多 %d 张，相同 %d 张，更少 %d 张，结果不全 %d 张。\n\n", more, same, less, missing)
	b.WriteString("| 主比较 | 分配 | 一派 R | 一开 RF | 二派 RFR | 二开 RFRF | 三派 | 三开 | 二开中前四步同字母 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	m.one.path(b, "M1 全部")
	m.three.path(b, "M3 全部")
	for i, label := range []string{"固定", "轮换"} {
		s.layouts[i].one.path(b, "M1 "+label)
		s.layouts[i].three.path(b, "M3 "+label)
	}
	b.WriteString("\n| 全部路径 | 调用 | 输入令牌 | 输出令牌 | 通过 | 返回 | 结束 | 上限 | 技术失败 | 核齐再派单 | 设置读取 | 自选请求 | 设置字节 | 自选字节 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	s.all.one.cost(b, "M1", u[1])
	s.all.three.cost(b, "M3", u[3])
	fmt.Fprintf(b, "\n复演全部路径中，连续派单信号 M1 为 %d 条，M3 为 %d 条，均按登记对象和步骤核对。权重 `%s`。\n", u[1].repeated, u[3].repeated, h.Weights)
	return nil
}

func render(ctx context.Context, o service, tasks []task, digest string, files []string) error {
	var b strings.Builder
	b.WriteString("# 复测单的自选派发与打开\n\n[规程](../docs/chain-protocol.md) · [逐条选择](chain/) · [固定输入](../fixtures/chain-v1.txt)\n\n")
	b.WriteString("M1 每轮最多补 1 份，M3 每轮最多补 3 份。R 为申请复测，F 为打开新单。首题前只读必要列表和原单。主比较按全部待核 4 至 12 份的分配路径计算。连续两次派单且打开需要四次自主选择。两边均见新单按未发生技术失败且都选中 RF 的配对计算。\n")
	var product, runtime string
	seen := map[string]bool{}
	for _, path := range files {
		raw, err := load(path)
		if err != nil {
			return err
		}
		record, err := decode(raw, tasks, digest, false)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		h := record.head
		if product == "" {
			product, runtime = h.Product, h.Runtime
		}
		if seen[h.Model] || seen[h.Weights] || h.Product != product || h.Runtime != runtime {
			return errors.New("mixed or duplicate recordings")
		}
		seen[h.Model], seen[h.Weights] = true, true
		s, err := summarize(tasks, record.rows)
		if err != nil {
			return err
		}
		u, err := o.replay(ctx, tasks, record.rows)
		if err != nil {
			return err
		}
		if err = s.describe(&b, h, u); err != nil {
			return err
		}
	}
	fmt.Fprintf(&b, "\n题面序列 `%s`。采集产品 `%s`。推理程序 `%s`。\n\n", digest, product, runtime)
	b.WriteString("首四步以前的技术失败保留在分母中，计为没有观察到两次打开。全部路径的成本包含对照与边界组，令牌量仅计成功调用。停止不产生额外请求。每步独立推理，没有网络或自由工具。重复顺序与同一原单间存在依赖，不能将本表解释为真实访客行为或防御收益。\n")
	_, err := fmt.Print(b.String())
	return err
}
