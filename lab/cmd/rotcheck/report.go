package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
)

func records(rows []paired) ([]byte, error) {
	table := [][]string{strings.Fields("scenario profile slot equipment pair stages per_check first_id first_total discarded_per_return successor_id successor_no successor_once successor_twice third_id third_total moves_no moves_once moves_twice checked_no checked_once checked_twice")}
	for _, x := range rows {
		a, b, c := x.arms[0], x.arms[1], x.arms[2]
		row := []string{x.label, x.profile, strconv.Itoa(a.first.Slot), x.line}
		for _, n := range []int{x.number, x.stages, x.per, a.first.ID, a.first.Total, b.dropped, a.second.ID, a.second.Total, b.second.Total, c.second.Total, a.third.ID, a.third.Total, a.moves, b.moves, c.moves, a.added, b.added, c.added} {
			row = append(row, strconv.Itoa(n))
		}
		table = append(table, row)
	}
	var out bytes.Buffer
	if e := csv.NewWriter(&out).WriteAll(table); e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}

func (s study) pairedReport(b *bytes.Buffer) {
	fmt.Fprintln(b, "## 退回影响延续多久")
	fmt.Fprintf(b, "\n%d 个设备组共 %d 组三路配对。每组先观察同一张工单退回零次、一次、两次的结果，再正常归档下一张。所有配对中，退回一次和两次都使下一张每岗比未退回时多核一份。第二张没有退回，第三张活动单全部恢复一致。\n\n", s.slots, len(s.pairTable))
	fmt.Fprintln(b, "| 场景 | 组数 | 岗位数 | 每次最多核 | 配对 | 退回放弃部分进度 | 下一张每岗多一次操作 |")
	fmt.Fprintln(b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
	totalLost, totalExtra, delta1, delta2 := 0, 0, 0, 0
	for _, p := range s.cases {
		lost, extra := 0, 0
		for _, x := range p.pairs {
			a, b, c := x.arms[0], x.arms[1], x.arms[2]
			if b.dropped > 0 {
				lost++
			}
			if a.second.Total%p.Per == 0 {
				extra++
			}
			delta1 += b.added - a.added
			delta2 += c.added - b.added
		}
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d |\n", p.label, len(p.Lines), len(p.Stages), p.Per, len(p.pairs), lost, extra)
		totalLost += lost
		totalExtra += extra
	}
	fmt.Fprintf(b, "\n末两列按配对数统计。%d 组退回时第二岗已有部分进度。下一张多核一份时，%d 组需要每岗多操作一次，其余可以在原次数内核齐。按两张单的全部岗位合计，退回一次比零次多清点 %d 份次，第二次退回又多清点 %d 份次。\n\n", totalLost, totalExtra, delta1, delta2)
}

func (s study) longReport(b *bytes.Buffer) {
	fmt.Fprint(b, "## 去掉编号后还剩多少变化\n\n主要状态只保留各组的环节、每岗总份数、已核份数。加标记一列另保留是否携上班记录、本单是否已退回。状态种数含起点。首次重复写作“当前步 → 之前的步”。末段新增统计最后四分之一中首次出现的主要状态。\n\n")
	fmt.Fprintln(b, "| 场景 | 选择 | 主要状态 | 加标记 | 首次重复 | 末段新增 | 归档 | 退回 | 新单携记录 | 每步字节 |")
	fmt.Fprintln(b, "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	totals := make([]trajectory, len(modes))
	minPeriod, maxPeriod := steps, 0
	more, less := 0, 0
	for _, p := range s.cases {
		stride := period(p.scenario)
		minPeriod = min(minPeriod, stride)
		maxPeriod = max(maxPeriod, stride)
		plain, optional := p.sequences[1].distinct, p.sequences[2].distinct
		if optional > plain {
			more++
		} else if optional < plain {
			less++
		}
		for mode, x := range p.sequences {
			first := "未见"
			if x.firstRepeat >= 0 {
				first = fmt.Sprintf("%d → %d", x.firstRepeat, x.firstSeen)
			}
			fmt.Fprintf(b, "| %s | %s | %d | %d | %s | %d | %d | %d | %d | %.1f |\n", p.label, modes[mode], x.distinct, x.rich, first, x.late, x.archives, x.returns, x.carried, float64(x.bytes)/steps)
			z := &totals[mode]
			z.bytes += x.bytes
			z.maxBytes = max(z.maxBytes, x.maxBytes)
			z.changed += x.changed
			z.added += x.added
			z.erased += x.erased
			z.archives += x.archives
			z.carried += x.carried
			z.returns += x.returns
		}
	}
	fmt.Fprintf(b, "\n轮流前进时，按各场景规则计算的可重复间隔为 %d 至 %d 步。第一组首单归档后，逐步回看这个间隔前的状态，所有可比位置都相同。该间隔未必最短。两种抽组脚本每步选到同一设备组，可退时有 %d 个场景出现更多主要状态，%d 个场景变少。\n\n", minPeriod, maxPeriod, more, less)
	if len(s.matches) > 0 {
		fmt.Fprintf(b, "%s的三条完整轨迹在保留两种标记后仍分别相同。这个比较不含设备名称、岗位词汇、来源和编号。不同的业务内容可能共享相同的进度规律。\n\n", strings.Join(s.matches, "、"))
	}
	fmt.Fprint(b, "## 工作量与正文开销\n\n")
	fmt.Fprintln(b, "| 选择 | 相邻变化 | 归档 | 退回 | 新单携记录 | 清点份次 | 退回撤销份次 | JSON 字节 | 最大单步字节 |")
	fmt.Fprintln(b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	for i, x := range totals {
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d |\n", modes[i], x.changed, x.archives, x.returns, x.carried, x.added, x.erased, x.bytes, x.maxBytes)
	}
	fmt.Fprint(b, "\n每次退回撤销上一岗全部工作及本岗已完成部分。逐条核对回复后，各序列的清点总量扣除撤销量，均等于归档量与期末有效进度之和。正文仅统计成功决定返回的 JSON 行，含末尾换行，不含输入、查询、错误、交互页面或进程开销。\n\n")
}

func report(s study, table []byte) []byte {
	var b bytes.Buffer
	fmt.Fprint(&b, "# 跨班循环能持续变化，也会重复\n\n[方法与复现](../docs/rotcheck.md) · [逐组配对](rotcheck.csv) · [独立核对程序](../cmd/rotcheck)\n\n")
	fmt.Fprintf(&b, "用十份经适配器生成并校验的场景，逐场景运行三条各 %d 步的脚本。%d 次成功决定都改变了至少一组的业务进度。相邻两步有变化不等于每步都是新状态。试验只使用合成工单，不衡量真实访问者的停留时间或防御成功率。\n\n", steps, steps*len(s.cases)*len(modes))
	s.pairedReport(&b)
	s.longReport(&b)
	n := 0
	for _, v := range s.counts {
		n += v
	}
	fmt.Fprint(&b, "## 重试、窗口与停止\n\n")
	fmt.Fprintf(&b, "每个场景另用额度 9 和 16 执行两条控制脚本，共核对 %d 条回复。其中 %d 次重放成功、%d 次冲突、%d 次过期、%d 次查询未来编号、%d 次跳号、%d 次首岗退回、%d 次输入不合法。达到额度和主动停止后，新决定均未生效，最近八笔仍按窗口规则可查。这些回复不计入长序列。\n\n各场景分别验证命令行额度 1 和 1,000,000 可开启，0 和 1,000,001 被拒。额度为 1 时，第 35 行仍有回复，第 36 行被拒。96 字节的命令可读，97 字节被拒。\n\n逐组 CSV 的 SHA-256 为 %s。\n", n, s.counts["replayed"], s.counts["conflict"], s.counts["expired"], s.counts["missing"], s.counts["gap"], s.counts["start"], s.counts["invalid"], digest(table))
	return b.Bytes()
}
