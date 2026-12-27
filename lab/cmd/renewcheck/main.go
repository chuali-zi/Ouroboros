// Command renewcheck exercises trusted local executables and fixed public
// examples. It never imports the product or takes a user-supplied dataset.
package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func pairs(flows []flow) string {
	var ids []string
	for _, f := range flows {
		ids = append(ids, f.ScenarioHash+"/"+f.ReviewHash)
	}
	return strings.Join(ids, " ")
}

func descriptors(items []flow) string {
	var labels []string
	for _, f := range items {
		labels = append(labels, f.description())
	}
	return strings.Join(labels, "；")
}

func (r row) preserved() string {
	if r.old == "" {
		return "-"
	}
	return strconv.FormatBool(r.unchanged)
}

func table(rows []row) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write([]string{"id", "condition", "old", "next", "source", "option", "expect_status", "status", "expect_exit", "exit", "expect_links", "links", "expect_quality", "quality", "required_evidence", "expect_export", "written", "old_unchanged", "old_flows", "new_flows", "old_batch_sha256", "new_batch_sha256", "old_pair_sha256", "new_pair_sha256", "errors"})
	for _, r := range rows {
		w.Write([]string{r.id, r.condition, r.old, r.next, r.source, r.mode, r.status, r.statusGot, strconv.Itoa(r.exit()), strconv.Itoa(r.code), r.links, r.linksGot, r.quality, r.qualityGot, r.evidence,
			strconv.FormatBool(r.shouldWrite()), strconv.FormatBool(r.written), r.preserved(), descriptors(r.result.Before), descriptors(r.result.After), r.result.OldHash, r.result.NewHash, pairs(r.result.Before), pairs(r.result.After), strings.Join(r.problems, " | ")})
	}
	w.Flush()
	return b.Bytes()
}

func markdown(rows []row, raw []byte) []byte {
	counts := map[string]int{}
	nWrite, nOld, nUnchanged, unchangedHold, failed := 0, 0, 0, 0, 0
	for _, r := range rows {
		counts[r.statusGot]++
		if r.written {
			nWrite++
		}
		if r.old != "" {
			nOld++
		}
		if r.unchanged {
			nUnchanged++
		}
		if r.statusGot == "review" && r.result.OldHash != "" && r.result.OldHash == r.result.NewHash {
			unchangedHold++
		}
		if len(r.problems) > 0 {
			failed++
		}
	}
	var b bytes.Buffer
	b.WriteString("# 跨批更新复核 · 固定合成条件\n\n")
	fmt.Fprintf(&b, "共 %d 组，%d 组与预期一致，%d 组不符。%d 组有旧批，其中 %d 组复核后旧目录的成员和内容均保持不变。实际写出 %d 个候选目录。\n\n", len(rows), len(rows)-failed, failed, nOld, nUnchanged, nWrite)
	fmt.Fprintf(&b, "| 首批 | 一致 | 仅变体 | 暂停 | 拒绝 |\n| ---: | ---: | ---: | ---: | ---: |\n| %d | %d | %d | %d | %d |\n\n", counts["initial"], counts["same"], counts["variant"], counts["review"], counts["invalid"])
	fmt.Fprintf(&b, "暂停组中有 %d 组新旧合成批次摘要相同。核对 E01 与 E02 可区分普通样本和逐单事件校验，核对 B01 至 B04 可查看跨批序号变化。详见[方法与输入](../docs/renewcheck.md)和[逐组摘要](renewcheck.csv)。\n\n", unchangedHold)
	b.WriteString("表中配对按旧序号 → 新序号表示，0 表示缺席。等号表示场景和报告均相同，R 表示仅报告不同，SR 表示两者均不同。配对后缀对比实际变体的文件。仅变体的判定还需还原旧变体。\n\n")
	b.WriteString("| 编号 | 合成条件 | 预期 | 实测 | 实测配对 | 写出 | 核验 |\n| --- | --- | --- | --- | --- | --- | --- |\n")
	names := strings.NewReplacer("initial", "首批", "same", "一致", "variant", "仅变体", "review", "暂停", "invalid", "拒绝", "changed", "变更", "added", "新增", "missing", "缺席", ">", "→", ":", " ", "/", " ")
	for _, r := range rows {
		write, check := "否", "通过"
		if r.written {
			write = "是"
		}
		if len(r.problems) > 0 {
			check = strings.Join(r.problems, "、")
		}
		var links []string
		for _, l := range strings.Fields(r.linksGot) {
			links = append(links, names.Replace(l))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", r.id, r.condition, names.Replace(r.status), names.Replace(r.statusGot), strings.Join(links, "，"), write, check)
	}
	fmt.Fprintf(&b, "\n明细文件的 SHA-256 为 `%s`。结果只描述这些固定条件，不能推断真实企业的适配率或防御效果。\n", sha(string(raw)))
	return b.Bytes()
}

func compare(path string, data []byte) error {
	stored, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if !bytes.Equal(stored, data) {
		return fmt.Errorf("%s differs from recomputed report", path)
	}
	return nil
}

func run() error {
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	adapter := flag.String("adapter", filepath.Join("..", "bin", "adapt"+suffix), "trusted local adapt executable")
	binary := flag.String("binary", filepath.Join("..", "bin", "renew"+suffix), "trusted local renew executable")
	check := flag.Bool("check", false, "recompute both reports and compare with stored files")
	asCSV := flag.Bool("csv", false, "print CSV instead of Markdown")
	flag.Parse()
	if flag.NArg() != 0 || *check && *asCSV {
		return errors.New("use -check or -csv separately, no positional inputs")
	}
	for _, path := range []*string{binary, adapter} {
		if *path == "" {
			return errors.New("missing local executable")
		}
		abs, err := filepath.Abs(*path)
		if err != nil {
			return err
		}
		*path = abs
	}
	rows, err := measure(*adapter, *binary)
	if err != nil {
		return err
	}
	c := table(rows)
	m := markdown(rows, c)
	if !*check {
		data := m
		if *asCSV {
			data = c
		}
		if _, err = os.Stdout.Write(data); err != nil {
			return err
		}
	}
	fail := false
	for _, r := range rows {
		if len(r.problems) > 0 {
			fail = true
			fmt.Fprintf(os.Stderr, "%s expected %s %s observed %s %s (%s)\n", r.id, r.status, r.links, r.statusGot, r.linksGot, strings.Join(r.problems, ", "))
		}
	}
	if fail {
		return errors.New("business or integrity check failed")
	}
	if *check {
		if err = errors.Join(compare("results/renewcheck.csv", c), compare("results/renewcheck.md", m)); err != nil {
			return err
		}
		fmt.Printf("renewcheck: %d conditions matched both reports\n", len(rows))
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
