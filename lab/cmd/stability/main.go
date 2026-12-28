// Command stability checks the complete series of cumulative observations.
// Only the last row is used for totals and latency estimates.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/journalset"

	"github.com/chuali-zi/Ouroboros/lab/internal/measure"
)

var validName = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

type entry struct {
	name string
	measure.Summary
}

func num(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
func q(n int64) string {
	if n < 0 {
		return "≥100 ms"
	}
	return fmt.Sprintf("<%d", n)
}
func render(out io.Writer, tests []entry, partial bool, archive string) error {
	var b strings.Builder
	title, folder := "本机稳定性与一致性试验", "stability"
	note := ""
	if partial {
		title, folder = "未闭合的服务观测 · 只核对已写入的记录", archive
		note = "本表只反映各自最后一个有效检查点，不确认最终回收。请勿与重启后的试验合并计算连续时长。\n\n"
	}
	fmt.Fprintf(&b, "# %s\n\n[复算说明](../README.md) · [原始观测](%s/)\n\n%s", title, folder, note)
	b.WriteString("每份文件记录一次独立的本机子进程。只取末行累计值。用同一文件内的时间线核对进程标识、计数单调性、事件窗口、过期与占用之和。延迟按读取完响应正文计，包含有意制造的跨会话 404，排除控制台快照。\n\n")
	b.WriteString("| 文件 | 程序 | 时长 | 双会话试次 | 请求 | 资料回查 | 写入闭环 | 幂等重放 | 预期 404 | 末尾占用 |\n| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, t := range tests {
		r := t.Final
		fmt.Fprintf(&b, "| [%s](%s/%s) | %s | %s | %s | %s | %s | %s | %s | %s | %d |\n", t.name, folder, t.name, strings.Fields(r.Product)[1], r.At.Sub(r.Started).Round(time.Second), num(uint64(r.Pairs)), num(r.Steps), num(r.Checks), num(r.Loops), num(r.Replays), num(r.Expected404), r.Occupied)
	}
	b.WriteString("\n## 成本\n\n| 文件 | p50（µs） | p95（µs） | p99（µs） | 最慢（ms） | 最大采样 RSS（MiB） | 快照数 | 最大快照间隔 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, t := range tests {
		r := t.Final
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %.3f | %.2f | %d | %s |\n", t.name, q(r.Median), q(r.P95), q(r.P99), float64(r.Max)/1000, float64(r.PeakRSS)/1024, t.Samples, t.LargestGap.Round(time.Second))
	}
	b.WriteString("\n延迟桶宽 10 微秒，区间上端不含端点。RSS 是产品子进程的物理驻留内存采样值，不含模型、实验运行器和浏览器。记录间隔含每对处理时间。仅完成回收的试验在时长中包含末尾回收等待。各版路径、间隔和预算不同，这些低负荷试验不能用于比较版本速度、估算峰值吞吐或判定防护效果。\n\n## 逐次核对\n")
	for _, t := range tests {
		r := t.Final
		fmt.Fprintf(&b, "\n### %s\n\n- %s\n- %s 至 %s（UTC），末行状态 %s。\n- 会话过期 %s 个，窗口保留 %d 条，覆盖 %s 条。\n", t.name, r.Product, r.Started.UTC().Format("2006-01-02 15:04:05"), r.At.UTC().Format("2006-01-02 15:04:05"), r.Phase, num(r.Expired), r.Ring, num(r.Rotated))
		if r.Bytes > 0 {
			fmt.Fprintf(&b, "- 起点 %d 个，成功正文 %s 字节，读取资料 %s 次，有效写入 %s 笔。\n", r.DistinctOrigins, num(r.Bytes), num(r.Docs), num(r.Reviews))
		}
		if r.Issued > 0 {
			fmt.Fprintf(&b, "- 新派 %s 张，通过 %s 条复测路径，达到上限停止 %s 条，最长 %d 轮。测试会在同一会话创建其他复测单，只沿第一条追踪至终点。\n", num(r.Issued), num(r.Resolved), num(r.Halted), r.Longest)
		}
		if r.Signals > 0 {
			fmt.Fprintf(&b, "- 增量读取并逐条核对 %s 条行为信号。最后保留 %s 条，已轮换 %s 条。独立序号在每对试次后连续，窗口轮换没有造成增量读取缺失。\n", num(r.Signals), num(r.Signals-r.SignalLost), num(r.SignalLost))
		}
		if r.Swept {
			b.WriteString("- 末尾等待所有会话过期，已核对占用归零。\n")
		} else if r.Phase == "finished" {
			b.WriteString("- 本次直接结束进程，没有等待末批会话到期。\n")
		}
		fmt.Fprintf(&b, "- 产品 SHA-256 为 `%s`。\n- 观测文件 SHA-256 为 `%s`。\n", r.SHA, t.Digest)
	}
	_, e := io.WriteString(out, b.String())
	return e
}
func run(paths []string, partial bool, w io.Writer) error {
	if len(paths) == 0 {
		return errors.New("provide at least one cumulative JSONL log")
	}
	var tests []entry
	names := map[string]bool{}
	for _, p := range paths {
		name := filepath.Base(p)
		if !validName.MatchString(name) || names[name] {
			return errors.New("invalid or duplicate filename")
		}
		names[name] = true
		f, e := os.Open(p)
		if e != nil {
			return e
		}
		s, e := measure.Analyze(f, partial)
		_ = f.Close()
		if e != nil {
			return fmt.Errorf("%s: %w", p, e)
		}
		tests = append(tests, entry{name, s})
	}
	var archive string
	if partial {
		var err error
		archive, err = journalset.PartialFolder("service", paths)
		if err != nil {
			return err
		}
	}
	return render(w, tests, partial, archive)
}
func main() {
	partial := flag.Bool("partial", false, "allow a still-running measurement to be inspected")
	flag.Parse()
	if err := run(flag.Args(), *partial, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
