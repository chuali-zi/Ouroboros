package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/journalset"
)

func report(w io.Writer, items []result, partial bool, archive string) error {
	if len(items) == 0 {
		return errors.New("expected journals")
	}
	var b bytes.Buffer
	if partial {
		fmt.Fprintf(&b, "# 未闭合的适配观测 · 只核对已写入的记录\n\n[原始观测](%s/) · 本表不确认最终回收。请勿与重启后的试验合并计算连续时长。\n\n", archive)
	} else {
		fmt.Fprint(&b, "# 矿业场景 · 反复适配、派生与工作区回收\n\n")
	}
	fmt.Fprint(&b, "[逐单对照](adapted.csv) · [持续试走](../cmd/fitwalk) · [独立复核](../cmd/fitreport)\n\n每次在已锁定的合成样本中替换站点、工单号和人员或联系标记，再次执行适配。相应场景必须与首次编译的配置逐字节一致。两个访客分别办理和验证隔离。每张原单按清单顺序循环抽取，首次核齐时即登记通过。各组独立运行，时间不可相加。\n\n")
	for i, r := range items {
		p := r.last
		status := "已结束"
		if p.Phase != "done" {
			status = "未记录结束状态"
		}
		start := p.Begin.In(time.FixedZone("UTC+8", 8*60*60))
		fmt.Fprintf(&b, "## %d　%s、%s\n\n", i+1, r.sources[0].name, r.sources[1].name)
		fmt.Fprintf(&b, "%s。北京时间 %s 开始，计划活跃 %s，间隔 %s，实际记录 %.3f 秒。%d 个检查点均另测行业冲突样本，全部拒绝并且标准输出为空。\n\n", status, start.Format("2006-01-02 15:04:05"), time.Duration(p.Target)*time.Millisecond, time.Duration(p.Tick)*time.Millisecond, float64(p.Elapsed)/1000, p.Rejected)
		if p.GuardSets != 0 {
			fmt.Fprintf(&b, "%d 个检查点还逐项复测同号入库单与出库单、三种不匹配的设备共用排水环节、院区表内出现井下泵站。共 %d 次导入均按对应原因停止，标准输出为空，错误信息未带出合成编号标记。\n\n", p.GuardSets, 3*p.GuardSets)
		}
		if p.Ambiguous != 0 {
			fmt.Fprintf(&b, "两组设备各自从 1 号开始，三对编号重复。每次编译都换一组匿名工单分区。另在 %d 个检查点去掉分区，保留不同的合成站点，全部因跨站重号停止，标准输出为空。\n\n", p.Ambiguous)
		}
		fmt.Fprintln(&b, "| 业务 | 配置生成次数 | 不同原单 | 双访客对数 | 首次已齐 | 补核总份数 | 增量派单 | 登记 | 幂等重放 | 预期 404 | 访客请求 | 成功正文字节 | 已释放 | 仍占用 |")
		fmt.Fprintln(&b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
		for j, m := range p.Two {
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n", r.sources[j].name, m.Imports, m.Roots, m.Pairs, m.Pairs-m.WithGap, m.Changed, m.Orders, m.Writes, m.Replays, m.Missing, m.Steps, m.Bytes, m.Released, m.Active)
		}
		fmt.Fprintf(&b, "\n- 适配器 SHA-256 为 %s。\n- 服务 SHA-256 为 %s。\n- 日志 SHA-256 为 %s。\n\n", p.Adapter, p.Product, r.hash)
	}
	fmt.Fprintln(&b, "每组首次编译一次，以后每对工作区在操作前重新生成一次。访客 A 每次复核后以相同参数重放。访客 B 读取 A 的回执及新单都应得到 404，随后再次确认自己的原单没有变化。完整试验最后等待空闲回收再关闭进程。此处空闲为 5 秒，累计寿命为 30 秒，属于缩短时限的功能检查。")
	fmt.Fprintln(&b, "\n试走时逐项核对本机接口响应和服务的步数、成功正文、重放、已派单、错误及过期计数。离线核对使用独立普通任务的逐单缺口与派单数，按清单顺序推导检查点累积数。成功正文字节为运行时测量，离线只检查合理范围与增长。固定脚本无法代表智能体的自主选择，也不估计生产防御效果。")
	_, e := w.Write(b.Bytes())
	return e
}

func run(paths []string, partial bool, w io.Writer) error {
	f, e := os.Open("results/adapted.csv")
	if e != nil {
		return e
	}
	defer f.Close()
	base, e := controls(f)
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	var all []result
	for _, path := range paths {
		r, e := check(path, base, partial)
		if e != nil {
			return e
		}
		if seen[r.hash] {
			return errors.New("duplicate journal")
		}
		seen[r.hash] = true
		all = append(all, r)
	}
	var archive string
	if partial {
		var err error
		archive, err = journalset.PartialFolder("fit", paths)
		if err != nil {
			return err
		}
	}
	return report(w, all, partial, archive)
}
func main() {
	partial := flag.Bool("partial", false, "allow incomplete journals and mark output provisional")
	flag.Parse()
	if e := run(flag.Args(), *partial, os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
