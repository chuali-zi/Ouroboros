package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

func decision(flows []flow, refusal string) string {
	switch {
	case refusal != "":
		return "拒绝·" + refusal
	case len(flows) == 0:
		return "缺少产物"
	case len(flows) > 1:
		return "多线"
	case flows[0].objects == "" && flows[0].path == "":
		return "通用"
	case flows[0].objects == "" || flows[0].path == "":
		return "局部"
	default:
		return "单线"
	}
}

func labels(flows []flow) string {
	var v []string
	for _, f := range flows {
		if f.objects == "" {
			f.objects = "通用对象"
		}
		if f.path == "" {
			f.path = "基础流程"
		}
		v = append(v, strings.Join([]string{f.objects, f.path, f.load, f.shift}, "/"))
	}
	return strings.Join(v, " + ")
}

func records(all []measurement) ([]byte, error) {
	var out bytes.Buffer
	w := csv.NewWriter(&out)
	rows := [][]string{strings.Fields("id area purpose mode sector_option input_rows input_sha256 expected observed expected_sector observed_sector expected_plan observed_plan output_sha256 profiles same_as_csv_input stable issues")}
	for _, r := range all {
		t := r.test
		var profiles []string
		for _, h := range r.profiles {
			profiles = append(profiles, h[:16])
		}
		rows = append(rows, []string{t.id, t.area, t.reason, r.mode, t.option, strconv.Itoa(r.rows), r.source,
			decision(t.flows, t.refusal), decision(r.flows, r.refusal), t.sector, r.sector, labels(t.flows), labels(r.flows), r.digest,
			strings.Join(profiles, " "), strconv.FormatBool(r.sameInput), strconv.FormatBool(r.stable), strings.Join(r.issues, " / ")})
	}
	if err := w.WriteAll(rows); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type tally struct{ trials, single, multi, partial, blank, rejected, matched int }

func (x *tally) add(r measurement, ok bool) {
	x.trials++
	switch decision(r.flows, r.refusal) {
	case "单线":
		x.single++
	case "多线":
		x.multi++
	case "局部":
		x.partial++
	case "通用":
		x.blank++
	default:
		if r.refusal != "" {
			x.rejected++
		}
	}
	if ok {
		x.matched++
	}
}
func (x tally) line(b *bytes.Buffer, area string) {
	fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", area, x.trials, x.single, x.multi, x.partial, x.blank, x.rejected, x.matched)
}

func report(rows []measurement, csvData []byte, version string) ([]byte, int) {
	var b bytes.Buffer
	var total tally
	groups := map[string]*tally{}
	var areas []string
	problems := map[string][]string{}
	var changed, steady, markers, errAccept, errRefuse, matched, profiles int
	var cross [4][2]int
	profileSet := map[string]bool{}
	var ids, idAccepted, idStable int
	for _, r := range rows {
		if len(r.issues) == 0 {
			matched++
		}
		for _, issue := range r.issues {
			if !slices.Contains(problems[r.test.id], issue) {
				problems[r.test.id] = append(problems[r.test.id], issue)
			}
		}
		if slices.Contains(r.issues, "来源标记进入输出") {
			markers++
		}
		if !r.sameInput {
			if r.mode == "identity" {
				ids++
				if r.refusal == "" {
					idAccepted++
				}
				if r.stable {
					idStable++
				}
			}
			changed++
			if r.stable {
				steady++
			}
		}
	}
	suffixes := []string{"-head", "-force", "-route", "-branch"}
	for _, r := range rows {
		if r.mode != "csv" {
			continue
		}
		t := r.test
		if groups[t.area] == nil {
			groups[t.area] = &tally{}
			areas = append(areas, t.area)
		}
		ok := len(problems[t.id]) == 0
		groups[t.area].add(r, ok)
		total.add(r, ok)
		profiles += len(r.profiles)
		for _, h := range r.profiles {
			profileSet[h] = true
		}
		if t.refusal != "" && r.refusal == "" {
			errAccept++
		}
		if t.refusal == "" && r.refusal != "" {
			errRefuse++
		}
		if t.area == "跨行业" {
			for i, suffix := range suffixes {
				if strings.HasSuffix(t.id, suffix) {
					cross[i][0]++
					if r.refusal == mixed {
						cross[i][1]++
					}
				}
			}
		}
	}
	fmt.Fprint(&b, "# 行业适配与分组边界\n\n[手工标签与重算方法](../docs/fitmatrix.md) · [逐输入结果](fitmatrix.csv) · [评测程序](../cmd/fitmatrix)\n\n")
	fmt.Fprintf(&b, "%s 独立导入 %d 个合成业务条件，每个条件试 %d 种输入。%d 次调用中 %d 次与手工标签和产物约束一致。结果只说明这些已知条件的符合程度，不能估计真实企业准确率、匿名性或防御效果。\n\n", version, total.trials, len(modes), len(rows), matched)
	fmt.Fprint(&b, "## 业务决策\n\n前六个数值列按每个条件的基准 CSV 统计。局部表示对象或流程有一项采用行业默认值，通用表示两项均回退。多线单列统计。最后一列要求这个条件下的全部输入都符合预期。\n\n")
	fmt.Fprintln(&b, "| 条件 | 例数 | 单线 | 多线 | 局部 | 通用 | 拒绝 | 全部符合 |")
	fmt.Fprintln(&b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	for _, name := range areas {
		groups[name].line(&b, name)
	}
	total.line(&b, "合计")
	fmt.Fprintf(&b, "\n基准输入共生成 %d 条场景，按文件内容去重后有 %d 份配置。应停止却放行 %d 例，应生成却停止 %d 例。另核对岗位、前后单据、附件档、补核上限、班次、报告依据、复核提示和多线目录。拒绝需给出预期原因并且不产生输出目录。\n\n", profiles, len(profileSet), errAccept, errRefuse)
	fmt.Fprint(&b, "## 跨行业冲突\n\n四个行业组成 12 对有方向的组合。各做四种基准检查，表中计入明确指出多个行业的拒绝。\n\n")
	fmt.Fprintln(&b, "| 不一致来源 | 例数 | 正确拒绝 |")
	fmt.Fprintln(&b, "| --- | ---: | ---: |")
	for i, name := range []string{"表头与显式行业", "表头与手动选择", "表头与唯一完整路线", "主线与另一行业分支"} {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", name, cross[i][0], cross[i][1])
	}
	fmt.Fprint(&b, "\n## 同业混排与来源替换\n\n每个行业单独导出甲乙两条流程，再把乙线排在前面，将甲乙工单数调整为 6 比 3、6 比 6 和 6 比 15。逐一比较同表场景与单独导出的场景文件。复核报告和索引另行核对。已知分支上限另测 3 至 9 条流程。\n\n")
	fmt.Fprint(&b, "另对四个行业各取一条相同顺序的流程，分别录入两种对象，验证异档时分别生成、同档时保留合并。只有多个对象各自得到充分支持且附件档不同，才要求按对象分组。若此时还有归属模糊、支持不足或附件档不稳定的对象，则要求整体停止。\n\n")
	fmt.Fprint(&b, "另测跨站编号与匿名分区。两站分别用第 1、2、4 步与第 1、3、4 步，要求保留两条三步流程。未声明分区且站点冲突时须停止。明确分区后的所有产物及命令输出逐字节对照全表唯一编号的参照。真实跨站交接也可能触发保守拒绝，表中将这一例按预设的停止规则检查。\n\n")
	fmt.Fprintf(&b, "在 %d 次追加导入中，%d 次与对应基准的输入字节不同，其中 %d 次产物、标准输出和错误输出均未变。其余 %d 次属于重复输入，例如没有数据行的表头不能替换人员。全部调用中有 %d 次在输出中发现合成来源标记。\n\n", len(rows)-total.trials, changed, steady, len(rows)-total.trials-changed, markers)
	fmt.Fprintf(&b, "单独替换工单编号、人员、站点和备注覆盖 %d 份含记录的输入。其中 %d 份生成、%d 份停止，%d 份和各自基准的输出完全相同。\n\n", ids, idAccepted, ids-idAccepted, idStable)
	if len(problems) > 0 {
		fmt.Fprint(&b, "## 需要复核\n\n")
		for _, r := range rows {
			if r.mode == "csv" && len(problems[r.test.id]) > 0 {
				fmt.Fprintf(&b, "- %s　%s\n", r.test.id, strings.Join(problems[r.test.id], "、"))
			}
		}
		fmt.Fprintln(&b)
	}
	fmt.Fprintf(&b, "逐输入 CSV 的 SHA-256 为 %s。\n", digest(csvData))
	return b.Bytes(), len(problems)
}
