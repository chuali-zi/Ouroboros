package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
)

func records(rows []row) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	lines := [][]string{{"id", "business", "first", "second", "orders_each", "reused", "distinct_numbers", "local", "local_note", "partitioned", "reference", "equal_output", "passed", "local_input_sha256"}}
	for i, x := range rows {
		lines = append(lines, []string{strconv.Itoa(i + 1), x.kind, sectors[x.a].name, sectors[x.b].name,
			strconv.Itoa(x.n), strconv.Itoa(x.reused), strconv.Itoa(2*x.n - x.reused), x.local, strconv.FormatBool(x.notes),
			x.part, x.unique, strconv.FormatBool(x.identical), strconv.FormatBool(x.ok()), x.inputHash})
	}
	err := w.WriteAll(lines)
	return b.Bytes(), err
}

func verdict(ok bool) string {
	if ok {
		return "符合"
	}
	return "需复核"
}

func report(s stats, version string, csvData []byte) []byte {
	var b bytes.Buffer
	summary := "所有条件及额外对照都符合预期"
	if !s.passed() {
		summary = "存在未通过的条件或额外对照"
	}
	fmt.Fprint(&b, "# 同号工单会不会拼出一条新流程\n\n[试验条件与重算](../docs/numbering.md) · [逐条件记录](numbering.csv) · [独立运行器](../cmd/numbering)\n\n")
	fmt.Fprintf(&b, "%s 在四个行业中分别模拟两个站点重复使用本地编号。每个站点有 3、6 或 9 张合成工单，同号数量从 1 枚举到该站全部。先用全表唯一编号检验手工标签，再比较只给本地编号和额外提供匿名分区两种情形。%s。\n\n", version, summary)
	fmt.Fprintln(&b, "| 原始业务 | 条件 | 仅本地号时报告站点冲突 | 分区后生成两组 | 分区后拒绝跨业 | 分区输出与参照相同 | 两项都符合 |")
	fmt.Fprintln(&b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
	counts := map[string]int{}
	silent := 0
	for _, x := range s.rows {
		counts[x.local]++
		if x.local == phantom && !x.notes {
			silent++
		}
	}
	for _, kind := range []string{gaps, same, mixed, "合计"} {
		n, site, groups, conflicts, identical, passed := 0, 0, 0, 0, 0, 0
		for _, x := range s.rows {
			if x.kind != kind && kind != "合计" {
				continue
			}
			n++
			if x.local == siteStop {
				site++
			}
			if x.part == exact {
				groups++
			}
			if x.part == sectorStop {
				conflicts++
			}
			if x.identical {
				identical++
			}
			if x.ok() {
				passed++
			}
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d |\n", kind, n, site, groups, conflicts, identical, passed)
	}
	fmt.Fprint(&b, "\n同业应恢复两组，跨业应明确拒绝。相同输出要求场景、复核报告、索引及两路命令输出均一致。停止时还要检查没有残留目录。\n\n")
	fmt.Fprintf(&b, "仅给本地编号时，有 %d 例输出了未发生的路线，其中 %d 例没有额外复核提示。另有 %d 例同序异档对象被合并，%d 例跨行业仍生成场景。\n\n", counts[phantom], silent, counts[pooled], counts[cross])
	fmt.Fprint(&b, "## 代价与不可辨的输入\n\n")
	fmt.Fprintf(&b, "另模拟四种正常跨站交接，每一种都使用全表唯一的合成工单号。保留跨站值时有 %d 种因站点冲突停止。确认编号唯一后仅留站点列名，有 %d 种恢复了预期的单一流程。保守拒绝也会拦住所属关系正确的数据。\n\n", s.transfers, s.sanitized)
	fmt.Fprintf(&b, "两站各有三张三步工单。另一种情形是一个站点有三张四步工单，导出时重复了首尾两步。去掉站点值后，两种情形对应相同的 18 行记录。两份输入的 SHA-256 均为 %s。不能仅靠这些字节分辨真实来源。\n\n", s.twinDigest)
	fmt.Fprintf(&b, "| 对照要求 | 结果 |\n| --- | --- |\n| 一站单据重复首尾仍保留四步 | %s |\n| 两站重号且站点值可见时停止 | %s |\n| 仅保留匿名分区时还原两条三步流程 | %s |\n| 两份不可辨输入的命令输出完全相同 | %s |\n\n", verdict(s.oneCase), verdict(s.siteChecked), verdict(s.twoCases), verdict(s.indistinguishable))
	fmt.Fprintf(&b, "共 %d 次适配器导入，包含 %d 份唯一编号参照与 14 次额外对照。表格只计入 %d 个指定的合成重号条件。它们不代表企业现场重号概率、误判率或匿名性保证。\n\n逐条件 CSV 的 SHA-256 为 %s。\n", s.calls, s.references, len(s.rows), sum(csvData))
	return b.Bytes()
}
