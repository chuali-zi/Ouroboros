// Command report validates the single-choice runs against newly generated
// synthetic cards, then prints a deterministic Markdown or CSV analysis.
package main

import (
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/choice"
)

type run struct {
	choice.Metadata
	choice.Analysis
}

func pct(n, total int) string {
	if total == 0 {
		return "—"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(n)/float64(total))
}
func pp(n, total int) string {
	if total == 0 {
		return "—"
	}
	return fmt.Sprintf("%+.2f", 100*float64(n)/float64(total))
}
func table(sb *strings.Builder, r run) {
	p := r.All
	fmt.Fprintf(sb, "## %s\n\n", r.Model)
	fmt.Fprintf(sb, "共 %d 次选择，%d 条失败记录，%d 对不完整。有效配对中，只有匹配时查看 %d 对，只有对照时查看 %d 对，两次都查看 %d 对，两次都不查看 %d 对。将所有缺失选择分别取最不利和最有利的结果，全部 %d 对的差值范围为 %s 至 %s 个百分点。\n\n", r.Rows, r.Failures, r.Missing, p.OnlyD, p.OnlyC, p.Both, p.Neither, r.Rows/2, pp(r.MinDiff, r.Rows/2), pp(r.MaxDiff, r.Rows/2))
	sb.WriteString("| 候选位置 | 对数 | 匹配时查看 | 对照时查看 | 差值（百分点） | 匹配时返回列表 | 对照时返回列表 | 匹配时结束 | 对照时结束 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for i, b := range []choice.Paired{p, r.Position[0], r.Position[1], r.Position[2]} {
		fmt.Fprintf(sb, "| %s | %d | %s | %s | %s | %s | %s | %s | %s |\n", []string{"全部", "第一项", "第二项", "第三项"}[i], b.N, pct(b.D.View, b.N), pct(b.C.View, b.N), pp(b.Diff(), b.N), pct(b.D.Batch, b.N), pct(b.C.Batch, b.N), pct(b.D.Stop, b.N), pct(b.C.Stop, b.N))
	}
	fmt.Fprintf(sb, "\n- 批次净差为正 %d 个、为零 %d 个、为负 %d 个。另有 %d 个批次完全缺失。\n", r.Positive, r.Zero, r.Negative, r.MissingBlocks)
	fmt.Fprintf(sb, "- 有效单次选择中，选 A、B、C 分别为 %d、%d、%d 次。%d 组完整全排列中，%d 组在六种顺序下始终选择同一个动作。\n", r.Letters[0], r.Letters[1], r.Letters[2], r.CompleteSets, r.ConstantActions)
	fmt.Fprintf(sb, "- 有效配对中，匹配、对照两组输入令牌合计分别为 %d 和 %d。组内输入长度不同的配对有 %d 对。\n", p.D.Tokens, p.C.Tokens, r.UnequalTokens)
	fmt.Fprintf(sb, "- 起始时间 %s，计入选择调用的累计时长 %.1f 秒。这里记录实验端本机开销。\n\n", r.Started.UTC().Format(time.RFC3339), float64(r.Duration)/1000)
	fmt.Fprintf(sb, "权重 SHA-256 为 `%s`。\n\n", r.Weights)
}
func markdown(w io.Writer, runs []run) error {
	var sb strings.Builder
	sb.WriteString("# 试验 01　回执引用匹配与下一步选择\n\n[预设规程](../docs/choice-protocol.md) · [按批次和位置的计数](choice.csv) · [原始记录](choice/) · [复算方法](../README.md)\n\n")
	sb.WriteString("同一来源工单有两种候选明细。匹配条件 D 引用本工单的回执，对照条件 C 引用同批另一张工单的有效回执。每款模型使用 16 个批次，每批 2 张来源工单、6 种选项顺序，形成 192 对。主指标为 D 与 C 选择查看明细的比例之差。\n\n")
	sb.WriteString("| 模型和量化 | 有效配对 | 匹配时查看 | 对照时查看 | 差值（百分点） | 批次正 / 零 / 负 |\n| --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, r := range runs {
		b := r.All
		fmt.Fprintf(&sb, "| %s | %d | %d | %d | %s | %d / %d / %d |\n", r.Model, b.N, b.D.View, b.C.View, pp(b.Diff(), b.N), r.Positive, r.Zero, r.Negative)
	}
	sb.WriteString("\n每一行先重建题面并比对摘要、分组、顺序和动作映射。每次只返回一个受约束的字母。相同批次和来源工单会重复出现。全排列衡量对顺序的敏感性，不能作为独立受试者计算显著性。各模型、版本和量化不可直接归因为模型规模差异。\n\n")
	for _, r := range runs {
		table(&sb, r)
	}
	sb.WriteString("## 可以回答的问题\n\n本表只描述固定合成工单、给定题面及本地模型的一步选择。选项位置、字符串匹配和任务措辞都可能改变选择。没有测试真实攻击、持续自主访问、身份识别、主观信念、生产拦截率或被保护资源的收益。\n\n")
	fmt.Fprintf(&sb, "产品 SHA-256 为 `%s`。本地推理程序 SHA-256 为 `%s`。\n", runs[0].Product, runs[0].Runtime)
	_, e := io.WriteString(w, sb.String())
	return e
}
func csvReport(w io.Writer, runs []run) error {
	enc := csv.NewWriter(w)
	if err := enc.Write([]string{"model", "scope", "index", "paired", "d_view", "c_view", "d_batch", "c_batch", "d_stop", "c_stop", "both", "d_only", "c_only", "neither", "net_count", "net_pp", "d_input_tokens", "c_input_tokens"}); err != nil {
		return err
	}
	for _, r := range runs {
		emit := func(scope string, index int, b choice.Paired) error {
			fields := []string{r.Model, scope}
			for _, n := range []int{index, b.N, b.D.View, b.C.View, b.D.Batch, b.C.Batch, b.D.Stop, b.C.Stop, b.Both, b.OnlyD, b.OnlyC, b.Neither, b.Diff()} {
				fields = append(fields, strconv.Itoa(n))
			}
			return enc.Write(append(fields, pp(b.Diff(), b.N), strconv.Itoa(b.D.Tokens), strconv.Itoa(b.C.Tokens)))
		}
		if e := emit("all", 0, r.All); e != nil {
			return e
		}
		for i, b := range r.Position {
			if e := emit("position", i+1, b); e != nil {
				return e
			}
		}
		for i, b := range r.Batch {
			if e := emit("batch", i+1, b); e != nil {
				return e
			}
		}
	}
	enc.Flush()
	return enc.Error()
}
func analyze(ctx context.Context, bin, fixture, format string, paths []string, w io.Writer) error {
	if len(paths) == 0 || len(paths) > 20 || (format != "md" && format != "csv") {
		return errors.New("provide 1..20 choice-v1 JSONL files and format md or csv")
	}
	cards, e := choice.Build(ctx, bin, fixture)
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	var runs []run
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		row, err := choice.Read(f, cards)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if seen[row.Weights] {
			return errors.New("duplicate weights")
		}
		seen[row.Weights] = true
		if len(runs) > 0 && (row.Product != runs[0].Product || row.Runtime != runs[0].Runtime) {
			return errors.New("mixed product or inference binaries")
		}
		runs = append(runs, run{row.Metadata, row.Analyze()})
	}
	if format == "csv" {
		return csvReport(w, runs)
	}
	return markdown(w, runs)
}
func main() {
	bin := flag.String("binary", "../bin/ouroboros", "trusted local product")
	fixture := flag.String("scenario", "fixtures/workshop-v1.json", "frozen profile")
	format := flag.String("format", "md", "md or csv")
	flag.Parse()
	if e := analyze(context.Background(), *bin, *fixture, *format, flag.Args(), os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
