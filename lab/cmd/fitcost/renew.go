package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var renewal = []struct {
	code, name, size, flows string
}{
	{"double", "同矿双流程", "2898", "2.000"},
	{"events", "时间事件", "770.0", "1.000"},
	{"maximum", "八流程满行", "216131", "8.000"},
}

func renewalReport(w io.Writer, raw []byte) error {
	bad := errors.New("expected the complete 30-row batch comparison benchmark")
	if len(raw) > limit || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return bad
	}
	rows := strings.Split(string(raw[:len(raw)-1]), "\n")
	head := header
	head[2] = "pkg: github.com/chuali-zi/Ouroboros/internal/renew"
	if len(rows) != len(head)+2*len(renewal)*repeats+1 || !slices.Equal(head[:], rows[:len(head)]) || rows[len(rows)-1] != "PASS" {
		return bad
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# 完整合成批次的本机复核开销")
	fmt.Fprint(&b, "\n[原始读数](renew-cost.txt) · [基准程序](../../internal/renew/cost_test.go) · [复算程序](../cmd/fitcost/renew.go)\n\n")
	fmt.Fprint(&b, "同一份合成事件分别用旧变体 1 和新变体 2 复核。计时包含旧批逐份核验、重新适配、候选生成、规则验证和跨批比较。新变体另需按旧变体重建一次，确认两套文件的差别仅来自变体选择。\n\n")
	fmt.Fprintln(&b, "| 合成输入 | 变体 | 每次复核毫秒 | 五轮均值范围 | 分配字节 / 次 | 分配次数 / 次 |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|---:|")
	at := len(head)
	for _, t := range renewal {
		for v := 1; v <= 2; v++ {
			var data series
			for i := range data {
				x := strings.Fields(rows[at])
				at++
				if len(x) != 12 || x[0] != fmt.Sprintf("BenchmarkRenew/%s/v%d", t.code, v) || number(x[1]) == 0 || x[3] != "ns/op" ||
					x[4] != t.flows || x[5] != "flows/op" || x[6] != t.size || x[7] != "input-B/op" || x[9] != "B/op" || x[11] != "allocs/op" {
					return bad
				}
				s := sample{number(x[2]), number(x[8]), number(x[10])}
				if s.ns == 0 || s.bytes == 0 || s.allocs == 0 || s.allocs > s.bytes {
					return bad
				}
				data[i] = s
			}
			mid, lo, hi := data.summary()
			fmt.Fprintf(&b, "| %s | %d | %s | %s–%s | %d | %d |\n", t.name, v, ms(mid.ns), ms(lo), ms(hi), mid.bytes, mid.allocs)
		}
	}
	fmt.Fprint(&b, "\n- 同矿双流程用 9 张工单、33 行、2,898 字节的普通 CSV，每次核对排水和运输两条业务线。\n")
	fmt.Fprintln(&b, "- 时间事件用 3 张工单、9 行、770 字节的闭单事件表，含两个分区和不同时区的时间。")
	fmt.Fprintln(&b, "- 八流程满行用 1,024 张虚构工单、4,096 行、216,131 字节，含四类矿用设备，每类两种顺序。这里达到行数和流程数上限，未达到输入字节上限。")
	fmt.Fprint(&b, "\n表内时间和分配量各取五次测量的中位数。每次测量包含多次运行，时间范围表示五轮均值的最小与最大值。分配量按累计堆分配计，不能视为峰值内存。计时排除命令行启动、磁盘、ZIP 和浏览器。没有在复核过程中调用模型。宿主同时进行独立的本地推理和低优先级测试，结果仅适用于本次环境。\n\n")
	fmt.Fprintf(&b, "环境为 Linux amd64、Go 1.27.5、%s、一个 Go 调度处理器。原始读数的 SHA-256 为 `%x`。\n\n", cpu, sha256.Sum256(raw))
	fmt.Fprint(&b, "仓库根目录的重测命令如下。保存开头四行环境（去掉行尾空白）、30 行计时与最后的 PASS。新测量会有波动。\n\n```sh\nGOMAXPROCS=1 go test ./internal/renew -run '^$' -bench '^BenchmarkRenew$' -benchmem -cpu=1 -count=5 -benchtime=1s -timeout=8m\n```\n")
	_, e := io.WriteString(w, b.String())
	return e
}
