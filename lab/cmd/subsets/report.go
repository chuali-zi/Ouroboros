package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
)

func (s stats) singles() int { return s.single + s.common }

func details(rows []result) []byte {
	var out bytes.Buffer
	w := csv.NewWriter(&out)
	w.Write([]string{"design", "n", "majority", "minority", "pumps", "trucks", "combinations", "observed", "prior_both_supported", "prior_shape", "dual", "single", "single_generic", "basic", "rejected", "recovered_both", "retained_rules", "identical_pairs", "lost_shift_with_both", "prior_reusable", "held", "written", "wrong_release", "missed_release", "violations"})
	for _, r := range rows {
		for n := 1; n <= 9; n++ {
			for minor := 0; minor <= 3; minor++ {
				c := counts{n - minor, minor}
				if c.major < 0 || c.major > 6 {
					continue
				}
				p, t := r.equipment(c)
				v := r.byMix[c.major][c.minor]
				fields := []string{r.name}
				for _, x := range []int{n, c.major, c.minor, p, t, c.combinations(), v.attempts, v.support} {
					fields = append(fields, strconv.Itoa(x))
				}
				fields = append(fields, r.prediction(c))
				for _, x := range []int{v.dual, v.singles(), v.common, v.basic, v.refused, v.bothPaths, v.bothRules, v.bothPairs, v.shiftLoss, toInt(r.mayReuse(c)) * v.attempts, v.hold, v.write, v.wrong, v.missed, v.errors} {
					fields = append(fields, strconv.Itoa(x))
				}
				w.Write(fields)
			}
		}
	}
	w.Flush()
	return out.Bytes()
}

func writeRow(buf *bytes.Buffer, title string, s stats) {
	fmt.Fprintf(buf, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n",
		title, s.attempts, s.support, s.dual, s.singles(), s.common, s.basic, s.refused, s.bothPaths, s.bothRules, s.hold, s.write)
}
func yes(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

func markdown(rows []result, raw []byte) []byte {
	var b bytes.Buffer
	a, c := rows[0], rows[1]
	b.WriteString("# 抽八张能保住同矿双流程吗\n\n")
	fmt.Fprintf(&b, "每表从九张完整工单中抽八张，共九种取法。异序表有 **%d/9** 种找回原两条业务线，其中 %d 种可原样沿用旧批。同序异档表有 **%d/9** 种找回原两条业务线，其中 %d 种可原样沿用。\n\n", a.bySize[8].bothPaths, a.bySize[8].write, c.bySize[8].bothPaths, c.bySize[8].write)
	b.WriteString("这两张表的少数类都恰好有三张。漏掉其中任何一张，少数类就失去独立支持。异序表另有三张早班泵单和三张夜班泵单。漏掉一张泵单会使某班只剩两张，即使排水和运输都还在，原先的两班交接也会变成通用交接。\n\n")
	b.WriteString("## 给少数类保留三个名额\n\n")
	b.WriteString("先分清两类工单，固定保留少数类的全部三张，再从六张多数类中选余下的工单。下表列出两份样本各自的组合计数。每格分母是该条件实际包含的组合数。\n\n")
	b.WriteString("| 抽取 | 少数类保留情况 | 异序找回双线 | 同序异档找回双线 | 异序可沿用 | 同序异档可沿用 |\n| ---: | --- | ---: | ---: | ---: | ---: |\n")
	for n := 6; n <= 9; n++ {
		for label := 0; label < 2; label++ {
			u, v, title := a.bySize[n], c.bySize[n], "全部组合"
			if label == 1 {
				if n == 9 {
					continue
				}
				u, v, title = a.byMix[n-3][3], c.byMix[n-3][3], "保留三张"
			}
			fmt.Fprintf(&b, "| %d | %s | %d/%d | %d/%d | %d/%d | %d/%d |\n", n, title, u.bothPaths, u.attempts, v.bothPaths, v.attempts, u.write, u.attempts, v.write, v.attempts)
		}
	}
	b.WriteString("\n抽六张时，六张全取多数类和两类各取三张都是合法的完整工单样本。前者会漏掉一条业务线。后者满足两个设备类别的支持门槛。抽八张时，三种“多数六张、少数两张”的组合都会漏线，六种“多数五张、少数三张”的组合都能找回双线。若要保留异序表里的两班交接，还需单独核对早班和夜班的覆盖。\n\n")
	b.WriteString("## 每个取样规模的实测\n\n两类达标指两类各至少三单。单线包含通用对象单线。原双线要求行业、设备和完整步骤顺序都相同。原规则还要求两条线各自的班次、附件档都相同。可沿用要求本机程序实际写出与旧批字节一致的 ZIP。\n\n")
	for _, r := range rows {
		description := "六张运输单，三张泵单，共用巡检步骤，附件档不同"
		if r.majorPump {
			description = "六张泵单，三张运输单，分别经过排水复核和运输交接"
		}
		fmt.Fprintf(&b, "### %s · %s\n\n", r.name, description)
		b.WriteString("| 抽取 | 组合 | 两类达标 | 双线 | 单线 | 其中通用 | 基础 | 拒绝 | 原双线 | 原规则 | 暂停 | 可沿用 |\n| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for n := 1; n <= 9; n++ {
			writeRow(&b, strconv.Itoa(n), r.bySize[n])
		}
		writeRow(&b, "合计", r.total)
		fmt.Fprintf(&b, "\n找回两条业务线后仍有 %d 组班次变化。两条线的场景和报告逐对都相同的有 %d 组。错误放行 %d 组，漏放 %d 组，未满足核验条件 %d 组。\n\n", r.total.shiftLoss, r.total.bothPairs, r.total.wrong, r.total.missed, r.total.errors)
	}
	b.WriteString("## 同一份六单样本，首批准备与替换旧批\n\n")
	b.WriteString("| 多数类六单 | 无基准时写出单线 | 与九单旧批相比暂停 | 两次候选摘要相同 |\n| --- | --- | --- | --- |\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", r.name, yes(r.initial), yes(r.majorOnly), yes(r.initialSame))
	}
	fmt.Fprintf(&b, "\n两表合计 %d 个非空子集，%d 组写出与旧批相同的候选，%d 组暂停，%d 组拒绝。以上是固定组合的计数，不能当作企业抽样成功率，也不代表已批准部署。见[设计与边界](../docs/subsets.md)和[按构成分层的明细](subsets.csv)。\n\n明细 SHA-256 为 `%s`。\n", a.total.attempts+c.total.attempts, a.total.write+c.total.write, a.total.hold+c.total.hold, a.total.refused+c.total.refused, digest(raw))
	return b.Bytes()
}
