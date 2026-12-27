package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var omissionCases = [...]struct{ key, name, size, outcome string }{
	{"nine", "九单 · 三种结构", "1834", "暂停，结果会变"},
	{"twelve", "十二单 · 三种结构", "2423", "一致"},
	{"groups16", "八流程 · 16 种，含码表", "102451", "一致"},
	{"groups32", "八流程 · 32 种", "215619", "一致"},
	{"groups33", "八流程 · 33 种", "215618", "超限，暂停"},
}

func sensitivityReport(w io.Writer, raw []byte) error {
	bad := errors.New("expected both modes and five complete repeats of all omission cases")
	if len(raw) == 0 || len(raw) > limit || raw[len(raw)-1] != '\n' {
		return bad
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	head := header
	head[2] = "pkg: github.com/chuali-zi/Ouroboros/internal/renew"
	if len(lines) != len(head)+2*repeats*len(omissionCases)+1 || !slices.Equal(lines[:len(head)], head[:]) || lines[len(lines)-1] != "PASS" {
		return bad
	}
	var b strings.Builder
	fmt.Fprint(&b, "# 少一张完整工单会怎样 · 本地复核成本\n\n[原始读数](sensitivity-cost.txt) · [计时与合成输入](../../internal/renew/sensitivity_test.go) · [复算程序](../cmd/fitcost/sensitivity.go)\n\n")
	fmt.Fprint(&b, "每个新样本与其本身生成的完整旧批对照。两种模式都从 CSV 重新读取，核对旧批、重建新批并校验摘要。开启检查时，对每种规范化结构逐一模拟少一张工单。三十三种结构超过上限，程序在重算任何子集前暂停。没有抽样通过的情形。\n\n")
	fmt.Fprint(&b, "| 输入 | 检查 | 完整复核毫秒 | 五轮均值范围 | 分配字节 / 次 | 分配次数 / 次 | 处理结果 |\n|---|---|---:|---:|---:|---:|---|\n")
	i := len(head)
	for _, c := range omissionCases {
		for mode, flag := range []string{"false", "true"} {
			var vals series
			for j := range vals {
				a := strings.Fields(lines[i])
				i++
				if len(a) != 10 || a[0] != "BenchmarkSensitivity/"+c.key+"/"+flag || number(a[1]) == 0 || a[3] != "ns/op" || a[4] != c.size || a[5] != "input-B/op" || a[7] != "B/op" || a[9] != "allocs/op" {
					return bad
				}
				val := sample{number(a[2]), number(a[6]), number(a[8])}
				if val.ns < 1000 || val.bytes == 0 || val.allocs == 0 {
					return bad
				}
				vals[j] = val
			}
			m, lo, hi := vals.summary()
			label, out := "关", "一致"
			if mode == 1 {
				label, out = "开", c.outcome
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s–%s | %d | %d | %s |\n", c.name, label, ms(m.ns), ms(lo), ms(hi), m.bytes, m.allocs, out)
		}
	}
	fmt.Fprint(&b, "\n前两组是两套矿业闭单样例，合成批次完全一致。后三组各有 1,024 张工单、4,096 个事件，包含四类设备与八种顺序。16 种结构使用 256 项本机码表，后两组使用标准列，改变附件数在不同事件行上的填写位置来增加规范化结构数。组间的输入编码和长度不同，应在同一组内比较开关成本。\n\n")
	fmt.Fprint(&b, "每个读数是一次基准测量的运行均值。表里分别取五个读数的中位数，时间区间为这五个均值的最小值和最大值。分配为累计堆分配，不能据此推算峰值占用。未计进程启动、磁盘、ZIP 或浏览器。此检查只在本机准备候选时执行，访客的每一步不执行此检查。\n\n")
	fmt.Fprintf(&b, "环境为 Linux amd64、Go 1.27.5、%s，一个 Go 调度处理器。测量与本地推理、低优先级测试同时运行。原始读数 SHA-256 为 `%x`。\n\n", cpu, sha256.Sum256(raw))
	fmt.Fprint(&b, "在仓库根目录重测。保留四行环境信息、50 行读数与 PASS，去掉行尾多余空白。\n\n```sh\nGOMAXPROCS=1 nice -n 5 go test ./internal/renew -run '^$' -bench '^BenchmarkSensitivity$' -benchmem -cpu=1 -count=5 -benchtime=1s -timeout=8m\n```\n")
	_, e := io.WriteString(w, b.String())
	return e
}
