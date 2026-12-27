// Command mapcheck compares a local event import to a hand-labelled
// standard CSV. No product packages or external services are required.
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

func hashIfPresent(text string) string {
	if text == "" {
		return ""
	}
	return digest(text)
}

func details(rows []result) []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"id", "condition", "mode", "base", "expected", "actual", "expect_code", "code", "want_flows", "flows", "want_links", "links", "want_quality", "quality", "expect_zip", "wrote_zip", "same_json", "same_zip", "batch_sha256", "zip_sha256", "failures"})
	for _, r := range rows {
		o := r.got
		w.Write([]string{r.id, r.condition, r.mode, r.base, r.status, o.status, strconv.Itoa(r.exit()), strconv.Itoa(o.code), r.labels, o.labels, r.links, o.links, r.quality, o.quality,
			strconv.FormatBool(r.write()), strconv.FormatBool(o.zip != ""), r.jsonSame, r.zipSame, o.p.Batch, hashIfPresent(o.zip), strings.Join(o.problems, " / ")})
	}
	w.Flush()
	return buf.Bytes()
}

func markdown(rows []result, raw []byte) []byte {
	var b bytes.Buffer
	tally := map[string]int{}
	nJSON, equalJSON, nZIP, equalZIP, failed := 0, 0, 0, 0, 0
	for _, r := range rows {
		tally[r.got.status]++
		if r.paired() {
			nJSON++
			if r.jsonSame == "true" {
				equalJSON++
			}
		}
		if r.paired() && r.write() {
			nZIP++
			if r.zipSame == "true" {
				equalZIP++
			}
		}
		if len(r.got.problems) > 0 {
			failed++
		}
	}
	b.WriteString("# 企业编码与标准闭单表对照\n\n")
	fmt.Fprintf(&b, "在 %d 组固定合成条件中，%d 组符合预期，%d 组不符。与标准表成对核验的复核 JSON 有 %d/%d 组逐字节一致，可导出组的完整 ZIP 有 %d/%d 组逐字节一致。\n\n", len(rows), len(rows)-failed, failed, equalJSON, nJSON, equalZIP, nZIP)
	fmt.Fprintf(&b, "| 首批 | 一致 | 仅变体 | 暂停 | 输入拒绝 | 参数拒绝 |\n| ---: | ---: | ---: | ---: | ---: | ---: |\n| %d | %d | %d | %d | %d | %d |\n\n", tally["initial"], tally["same"], tally["variant"], tally["review"], tally["invalid"], tally["usage"])
	b.WriteString("B05 与 B06 检查合成批次一致时仍需暂停的缺值。D10 单列普通导入的兼容行为，文本 NaN 可能被它当成有效编号。实际导入应在源端清理缺值。详见[方法与限制](../docs/mapcheck.md)和[逐组结果](mapcheck.csv)。\n\n")
	b.WriteString("| 编号 | 合成条件 | 预期 | 实测 | 写出 ZIP | 核验 |\n| --- | --- | --- | --- | --- | --- |\n")
	zh := map[string]string{"initial": "首批", "same": "一致", "variant": "仅变体", "review": "暂停", "invalid": "输入拒绝", "usage": "参数拒绝"}
	for _, r := range rows {
		written, check := "否", "通过"
		if r.got.zip != "" {
			written = "是"
		}
		if len(r.got.problems) > 0 {
			check = strings.Join(r.got.problems, "、")
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", r.id, r.condition, zh[r.status], zh[r.got.status], written, check)
	}
	fmt.Fprintf(&b, "\n明细 SHA-256 为 `%s`。实验仅检验已列出的合成输入。正确解析码表仍不能证明企业赋予每个本地码的实际含义。\n", digest(string(raw)))
	return b.Bytes()
}

func compare(path string, data []byte) error {
	original, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if !bytes.Equal(original, data) {
		return fmt.Errorf("%s differs from measured result", path)
	}
	return nil
}

func run() error {
	name := "renew"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := flag.String("binary", filepath.Join("..", "bin", name), "trusted local renew executable")
	asCSV := flag.Bool("csv", false, "print the detailed observations")
	check := flag.Bool("check", false, "recompute and compare both saved results")
	flag.Parse()
	if flag.NArg() != 0 || *path == "" || *check && *asCSV {
		return errors.New("use -csv or -check separately, no positional inputs")
	}
	bin, err := filepath.Abs(*path)
	if err != nil {
		return err
	}
	rows, err := evaluate(bin)
	if err != nil {
		return err
	}
	raw := details(rows)
	md := markdown(rows, raw)
	if !*check {
		data := md
		if *asCSV {
			data = raw
		}
		if _, e := os.Stdout.Write(data); e != nil {
			return e
		}
	}
	var failures []error
	for _, r := range rows {
		if len(r.got.problems) > 0 {
			failures = append(failures, fmt.Errorf("%s expected %s, observed %s: %s", r.id, r.status, r.got.status, strings.Join(r.got.problems, ", ")))
		}
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	if *check {
		if err := errors.Join(compare("results/mapcheck.csv", raw), compare("results/mapcheck.md", md)); err != nil {
			return err
		}
		fmt.Printf("mapcheck: %d conditions matched both reports\n", len(rows))
	}
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
