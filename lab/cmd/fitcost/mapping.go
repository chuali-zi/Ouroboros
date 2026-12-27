package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var codebookCases = [...]struct{ key, name, book, data, flows string }{
	{"three_direct", "三单 · 标准列", "0", "587.0", "1.000"},
	{"three_mapped", "三单 · 6 个码", "605.0", "347.0", "1.000"},
	{"full_direct", "八流程 · 标准列", "0", "216131", "8.000"},
	{"full_mapped", "八流程 · 14 个码", "542.0", "102451", "8.000"},
	{"full_256", "八流程 · 256 个码", "5866", "102451", "8.000"},
}

// Require all five methods and every repeat before publishing any table.
// The codebook size is intentionally zero for both reference bodies.
func mappingReport(w io.Writer, raw []byte) error {
	bad := errors.New("expected all 25 mapping comparison readings")
	if len(raw) == 0 || len(raw) > limit || raw[len(raw)-1] != '\n' {
		return bad
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	head := header
	head[2] = "pkg: github.com/chuali-zi/Ouroboros/internal/renew"
	if len(lines) != len(head)+repeats*len(codebookCases)+1 || !slices.Equal(head[:], lines[:len(head)]) || lines[len(lines)-1] != "PASS" {
		return bad
	}
	var b strings.Builder
	fmt.Fprint(&b, "# 企业编码和标准闭单事件的复核成本\n\n[原始读数](mapping-cost.txt) · [计时与合成输入](../../internal/renew/mapping_test.go) · [复算程序](../cmd/fitcost/mapping.go)\n\n")
	fmt.Fprint(&b, "每次对照同一旧合成批次，重新生成候选并核对批次摘要。结果必须为一致。映射组每次都在本机解析、验证完整 JSON 码表。全部使用变体 1，不复用解析后的字典。\n\n")
	fmt.Fprint(&b, "| 合成输入 | CSV 字节 | 码表字节 | 每次复核毫秒 | 五轮均值范围 | 分配字节 / 次 | 分配次数 / 次 |\n|---|---:|---:|---:|---:|---:|---:|\n")
	i := len(head)
	for _, c := range codebookCases {
		var values series
		for j := range values {
			x := strings.Fields(lines[i])
			i++
			if len(x) != 14 || x[0] != "BenchmarkMapping/"+c.key || number(x[1]) == 0 || x[3] != "ns/op" || x[4] != c.book || x[5] != "book-B/op" ||
				x[6] != c.data || x[7] != "data-B/op" || x[8] != c.flows || x[9] != "flows/op" || x[11] != "B/op" || x[13] != "allocs/op" {
				return bad
			}
			s := sample{number(x[2]), number(x[10]), number(x[12])}
			if s.ns == 0 || s.bytes == 0 || s.allocs == 0 || s.allocs > s.bytes {
				return bad
			}
			values[j] = s
		}
		mid, lo, hi := values.summary()
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s–%s | %d | %d |\n", c.name, strings.TrimSuffix(c.data, ".0"), strings.TrimSuffix(c.book, ".0"), ms(mid.ns), ms(lo), ms(hi), mid.bytes, mid.allocs)
	}
	fmt.Fprint(&b, "\n三单样例是 2 个分区、3 张运输单、9 个事件。八流程采用 4 类矿用设备，每类两种业务顺序，合计 1,024 张单、4,096 个事件。扩大到 256 个码时仅加 242 个未使用的同义项，输入行没有变化。\n\n")
	fmt.Fprint(&b, "每个读数是多次运行的均值。表中分别取五次读数的中位数，时间范围是其中最小和最大的均值。分配字节是累计堆分配。没有计入启动、文件读写、ZIP、页面和模型。表格写法与字节数不同，直接相减不能分离出解析码表本身的成本。\n\n")
	fmt.Fprintf(&b, "环境为 Linux amd64、Go 1.27.5、%s、一个 Go 调度处理器。同时运行独立的本地推理及低优先级测试。原始读数的 SHA-256 为 `%x`。\n\n", cpu, sha256.Sum256(raw))
	fmt.Fprint(&b, "在仓库根目录重测。只保留四行环境信息（去除行尾空白）、25 行计时和最后的 PASS。\n\n```sh\nGOMAXPROCS=1 go test ./internal/renew -run '^$' -bench '^BenchmarkMapping$' -benchmem -cpu=1 -count=5 -benchtime=1s -timeout=8m\n```\n")
	_, err := io.WriteString(w, b.String())
	return err
}
