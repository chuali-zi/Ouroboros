// Command dropcheck validates a renewal decision against a real execution
// on every physical one-order omission. It does not use product packages.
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

func table(rows []observation) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write([]string{"id", "condition", "base", "tickets", "structures", "normal", "same_export", "different_export", "held", "rejected", "review_only", "manual_state", "reference", "observed", "want_flags", "flags", "decision", "exit", "zip", "failures"})
	for _, o := range rows {
		t, r := o.spec, o.ref
		structures := "-"
		if r.n() != 0 {
			structures = strconv.Itoa(t.structures())
		}
		w.Write([]string{t.id, t.condition, t.base, strconv.Itoa(len(t.items)), structures, o.normalStatus, strconv.Itoa(r.equal), strconv.Itoa(r.different), strconv.Itoa(r.held), strconv.Itoa(r.invalid), strconv.Itoa(r.reviewOnly), t.state, o.state, o.actual, o.want.tags(names), o.got.tags(names), o.finalStatus, strconv.Itoa(o.code), strconv.FormatBool(o.wrote), strings.Join(o.issues, " / ")})
	}
	w.Flush()
	return b.Bytes()
}

type stats struct {
	same, different, held, rejected, total int
	states                                 map[string]int
	failed                                 int
}

func summarize(rows []observation) stats {
	s := stats{states: map[string]int{}}
	for _, o := range rows {
		s.states[o.actual]++
		s.same += o.ref.equal
		s.different += o.ref.different
		s.held += o.ref.held
		s.rejected += o.ref.invalid
		s.total += o.ref.n()
		if len(o.issues) > 0 {
			s.failed++
		}
	}
	return s
}

func markdown(rows []observation, s stats) []byte {
	var b bytes.Buffer
	b.WriteString("# 单张工单影响检查 · 外部逐单删除对照\n\n")
	fmt.Fprintf(&b, "共 %d 个固定条件，%d 个符合预期，%d 个不符。物理删除 %d 次，其中 %d 次仍可写出同一批次，%d 次可写出不同批次，%d 次暂停，%d 次拒绝。\n\n", len(rows), len(rows)-s.failed, s.failed, s.total, s.same, s.different, s.held, s.rejected)
	fmt.Fprintf(&b, "| 稳定 | 有变化 | 结构超限 | 原本已暂停 | 输入或参数错误 |\n| ---: | ---: | ---: | ---: | ---: |\n| %d | %d | %d | %d | %d |\n\n", s.states["stable"], s.states["changed"], s.states["limited"], s.states["deferred"], s.states["invalid"]+s.states["usage"])
	b.WriteString("“同批写出”表示删单后未开启检查的命令仍能导出与整批摘要相同的候选。最右侧的 ZIP 仅指完整输入开启检查后的实际输出。\n\n")
	b.WriteString("| 编号 | 合成条件 | 同批写出 | 外部预期 | 检查结果 | 提示 | ZIP | 核验 |\n| --- | --- | ---: | --- | --- | --- | --- | --- |\n")
	for _, o := range rows {
		n, emit, check := "—", "否", "通过"
		if o.ref.n() != 0 {
			n = fmt.Sprintf("%d/%d", o.ref.equal, o.ref.n())
		}
		if o.wrote {
			emit = "是"
		}
		if len(o.issues) > 0 {
			check = strings.Join(o.issues, "、")
		}
		why := o.got.tags([]string{"路径或设备", "班次", "附件档", "序号", "依据", "支持不足"})
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", o.spec.id, o.spec.condition, n, o.state, o.actual, why, emit, check)
	}
	b.WriteString("\n本地命令仅处理固定合成资料。实验只覆盖每次少一张完整工单的情形，无法判断多张同时缺失、长期取样质量或实际防御效果。\n")
	return b.Bytes()
}

func run() error {
	runtime.GOMAXPROCS(1)
	name := "renew"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := flag.String("binary", filepath.Join("..", "bin", name), "trusted local renew v0.3.0 executable")
	check := flag.Bool("check", false, "perform all assertions and print only the summary")
	asCSV := flag.Bool("csv", false, "print detailed CSV to stdout")
	flag.Parse()
	if flag.NArg() != 0 || *path == "" || *check && *asCSV {
		return errors.New("choose -check or -csv separately with no positional inputs")
	}
	bin, e := filepath.Abs(*path)
	if e != nil {
		return e
	}
	rows, e := measure(bin)
	if e != nil {
		return e
	}
	s := summarize(rows)
	if !*check {
		data := markdown(rows, s)
		if *asCSV {
			data = table(rows)
		}
		if _, e = os.Stdout.Write(data); e != nil {
			return e
		}
	}
	for _, o := range rows {
		if len(o.issues) > 0 {
			fmt.Fprintf(os.Stderr, "%s expected %s [%s], measured %s [%s] (%s)\n", o.spec.id, o.state, o.want.tags(names), o.actual, o.got.tags(names), strings.Join(o.issues, ", "))
		}
	}
	if s.failed != 0 {
		return errors.New("sensitivity checks failed")
	}
	if *check {
		fmt.Printf("dropcheck: %d conditions, %d whole-order deletions, %d local calls passed\n", len(rows), s.total, len(rows)*2+s.total)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
