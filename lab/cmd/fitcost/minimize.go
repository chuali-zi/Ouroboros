package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var minimalCases = [...]struct{ key, name, size string }{
	{"twelve_plain", "十二单 · 标准列", "2423"},
	{"twelve_private", "十二单 · 去列、换号", "5505"},
	{"twelve_guard", "十二单 · 去列、换号、逐单检查", "5505"},
	{"large_plain", "八流程 · 标准列", "216131"},
	{"large_private", "八流程 · 去列、换号", "359521"},
	{"large_codes", "八流程 · 去列、换号、码表", "245841"},
	{"large_guard", "八流程 · 去列、换号、码表、逐单检查", "245841"},
}

func minimizeReport(w io.Writer, raw []byte) error {
	bad := errors.New("expected exactly 35 local minimization measurements")
	if len(raw) == 0 || len(raw) > limit || raw[len(raw)-1] != '\n' {
		return bad
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	head := header
	head[2] = "pkg: github.com/chuali-zi/Ouroboros/internal/renew"
	if len(lines) != len(head)+len(minimalCases)*repeats+1 || !slices.Equal(head[:], lines[:len(head)]) || lines[len(lines)-1] != "PASS" {
		return bad
	}
	var b strings.Builder
	fmt.Fprint(&b, "# 自动精简后的完整复核成本\n\n[原始读数](minimize-cost.txt) · [计时实现](../../internal/renew/minimize_test.go) · [复算](../cmd/fitcost/minimize.go) · [字段规则](../../docs/minimize.md)\n\n")
	fmt.Fprint(&b, "本次使用 Renew v0.4.0。每次重新读取 CSV，按工单分区和编号合并事件，校验闭合顺序，改用本批临时序号，并重新生成场景。每次都核对完整旧包摘要和所有导出字节。只有结果与人工选列的标准样本一致才保留读数。\n\n")
	fmt.Fprint(&b, "| 合成输入 | CSV 字节 | 每批毫秒 | 五轮均值范围 | 分配字节 / 次 | 分配次数 / 次 |\n|---|---:|---:|---:|---:|---:|\n")
	i := len(head)
	for _, c := range minimalCases {
		var vals series
		for j := range vals {
			a := strings.Fields(lines[i])
			i++
			if len(a) != 10 || a[0] != "BenchmarkMinimize/"+c.key || number(a[1]) == 0 || a[3] != "ns/op" || a[4] != c.size || a[5] != "input-B/op" || a[7] != "B/op" || a[9] != "allocs/op" {
				return bad
			}
			val := sample{number(a[2]), number(a[6]), number(a[8])}
			if val.ns < 1000 || val.bytes == 0 || val.allocs == 0 {
				return bad
			}
			vals[j] = val
		}
		m, lo, hi := vals.summary()
		fmt.Fprintf(&b, "| %s | %s | %s | %s–%s | %d | %d |\n", c.name, c.size, ms(m.ns), ms(lo), ms(hi), m.bytes, m.allocs)
	}
	fmt.Fprint(&b, "\n十二单样例包含排水和矿卡两条流程。带附加列的一份按三个分区重用四个编号。大样本有 1,024 张工单、4,096 行事件、八条流程。编码组每次重新解析含 256 项编码的本机码表。逐单检查分别包含 3 种和 16 种规范化结构。标准入口同样使用本批临时序号。各组输入长度或列布局不同，不能用两个数相减来估算单个步骤的成本。\n\n")
	fmt.Fprint(&b, "每个读数是一次基准测量的运行均值。时间为五轮读数中位数及其最小、最大值。分配量为每次调用的累计堆分配，不能代表峰值占用。不含进程启动、磁盘、ZIP、浏览器，也没有模型推理成本。机器同时运行独立业务演练和低优先级测试。该步骤在导入时运行，访客端不会反复读取企业表格。\n\n")
	fmt.Fprintf(&b, "Linux amd64、Go 1.27.5、%s、一个 Go 调度处理器。原始读数 SHA-256 为 `%x`。\n\n", cpu, sha256.Sum256(raw))
	fmt.Fprint(&b, "从仓库根目录重测。保留四行环境信息、35 行读数与 PASS，去掉行尾多余空白。\n\n```sh\nGOMAXPROCS=1 nice -n 5 go test ./internal/renew -run '^$' -bench '^BenchmarkMinimize$' -benchmem -cpu=1 -count=5 -benchtime=1s -timeout=8m\n```\n")
	_, err := io.WriteString(w, b.String())
	return err
}
