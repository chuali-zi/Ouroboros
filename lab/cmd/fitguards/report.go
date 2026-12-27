package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
)

func (m measured) status() string {
	if m.want != m.kind {
		return "业务差异"
	}
	if m.trial.notice != m.result.notice {
		return "提示差异"
	}
	return "符合"
}

func records(rows []measured) ([]byte, error) {
	table := [][]string{strings.Fields("id area condition format input_sha256 expected actual expected_notice actual_notice scenario_sha256 outcome")}
	for _, x := range rows {
		kind := "csv"
		if x.input[0] == '[' {
			kind = "json"
		}
		table = append(table, []string{x.id, x.family, x.description, kind, digest(x.input), x.want, x.kind, x.trial.notice, x.result.notice, x.hash, x.status()})
	}
	var b bytes.Buffer
	if e := csv.NewWriter(&b).WriteAll(table); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}

type groupStats struct {
	count, ok, decision, note, rejected, multiple int
}

func (g *groupStats) add(m measured) {
	g.count++
	if m.ok() {
		g.ok++
	} else if m.kind != m.want {
		g.decision++
	} else {
		g.note++
	}
	if strings.HasPrefix(m.kind, "拒绝·") {
		g.rejected++
	}
	if strings.Contains(m.kind, "+") {
		g.multiple++
	}
}

func (g groupStats) write(b *bytes.Buffer, label string) {
	fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d |\n", label, g.count, g.ok, g.decision, g.note, g.rejected, g.multiple)
}

func report(rows []measured, csvData []byte, version string) ([]byte, int) {
	totals := groupStats{}
	counts := map[string]*groupStats{}
	var order []string
	for _, m := range rows {
		if counts[m.family] == nil {
			counts[m.family] = new(groupStats)
			order = append(order, m.family)
		}
		counts[m.family].add(m)
		totals.add(m)
	}
	var b bytes.Buffer
	fmt.Fprint(&b, "# 哪些记录能支持一条业务流程\n\n[方法与旧版对照](../docs/fitguards.md) · [全部输入与结果摘要](fitguards.csv) · [独立评测程序](../cmd/fitguards)\n\n")
	fmt.Fprintf(&b, "%s 在 %d 份定向构造的合成输入中有 %d 份符合预先指定的业务结果和复核提示。每份都核对预览和实际导出。拒绝时另试指定第一组，分组时逐组核对设备、流程、附件档和场景摘要。结果仅覆盖这些边界条件，无法估计真实企业数据的误配率。\n\n", version, totals.count, totals.ok)
	fmt.Fprintln(&b, "| 条件 | 输入 | 符合 | 业务差异 | 仅提示差异 | 实际拒绝 | 实际拆成两组 |")
	fmt.Fprintln(&b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
	for _, area := range order {
		counts[area].write(&b, area)
	}
	totals.write(&b, "合计")
	fmt.Fprint(&b, "\n“符合”包括正确拒绝和证据不足时退回基础流程。末两列统计实际行为，可以与前三种判定重叠。\n\n")
	if totals.count == totals.ok {
		fmt.Fprint(&b, "## 容易混淆的对照\n\n")
		fmt.Fprint(&b, "- 同一仓库的入库单和出库单共用编号时停止生成。使用不同分区或全局唯一编号后，只得到基础流程。将三步分别标为同义的工单号、工单编号和 work order id 时，可以恢复收货、拣配、发运三步。\n")
		fmt.Fprint(&b, "- 托盘号和 pallet id 只支持一种字段类别。加入波次号后行业成立。院区、科室的设备值出现井下泵站时停止生成。\n")
		fmt.Fprint(&b, "- 排水复核中混入一张矿卡单也会停止。改为通用巡检时，三张泵单与另外四类各两张单合在一起，只显示泵组并提示范围。无论八张旁类单的附件偏多还是偏少，结果均为标准档。\n")
		fmt.Fprint(&b, "- 三张泵单中一张混入未知设备，只剩两张明确的泵单，另有三张明确的矿卡单时仅显示矿卡。泵单增到四张后两类都有三张明确支持，附件档不同，混合工单仍在时停止拆分。空白设备行没有触发这个限制。\n")
		fmt.Fprint(&b, "- 三个不同的占位符不能支持三张独立工单。两张真单加 N/A 退回基础流程，加 N/A-01 则恢复排水流程。\n\n")
	} else {
		fmt.Fprint(&b, "## 偏离预期的输入\n\n| 输入 | 预期业务 | 实际业务 | 预期提示 | 实际提示 |\n| --- | --- | --- | --- | --- |\n")
		for _, m := range rows {
			if !m.ok() {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", m.id, m.want, m.kind, m.trial.notice, m.result.notice)
			}
		}
		fmt.Fprintln(&b)
	}
	fmt.Fprintf(&b, "明细文件的 SHA-256 为 %s。\n", digest(csvData))
	return b.Bytes(), totals.count - totals.ok
}
