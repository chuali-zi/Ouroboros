// Command rotcost recomputes the rotation benchmark tables. It does not
// execute the adapter, call any tool, or run the benchmark.
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	repeats = 5
	limit   = 32 << 10
	steps   = 64
	cpu     = "AMD EPYC 9V74 80-Core Processor"
)

var header = [...]string{
	"goos: linux", "goarch: amd64",
	"pkg: github.com/chuali-zi/Ouroboros/cmd/rotation",
	"cpu: " + cpu,
}

// The counters include LF bytes. The setup check has two in-memory inputs
// and no transport or user decisions. Go prints four significant figures
// for custom metrics below 1000, except zero.
var workloads = [...]struct {
	key, name, decisions, input, output string
}{
	{"decide64", "账本决定", "64.00", "0", "0"},
	{"plain64", "普通命令与 JSON 行", "64.00", "823.0", "34475"},
	{"mcp64", "MCP 会话", "64.00", "8897", "82684"},
	{"pair", "校验一对文件", "0", "3201", "0"},
}

type sample struct{ runs, elapsed, allocated, allocs int64 }
type series [repeats]sample
type results [len(workloads)]series

func integer(s string) int64 {
	n, e := strconv.ParseInt(s, 10, 64)
	if e != nil || n < 0 || strconv.FormatInt(n, 10) != s {
		return -1
	}
	return n
}

// Audit the standard rounded Go display field. All statistics below are
// computed from integer elapsed-ns and iteration counts, never this display.
func display(x sample) string {
	v := float64(x.elapsed) / float64(x.runs)
	p := 3
	switch {
	case v >= 999.95:
		p = 0
	case v >= 99.995:
		p = 1
	case v >= 9.9995:
		p = 2
	}
	return strconv.FormatFloat(v, 'f', p, 64)
}

func parseRow(line string, i int) (sample, bool) {
	f := strings.Fields(line)
	w := workloads[i]
	if len(f) != 16 || f[0] != "BenchmarkRotation/"+w.key || f[3] != "ns/op" ||
		f[4] != w.decisions || f[5] != "decisions/op" || f[7] != "elapsed-ns" ||
		f[8] != w.input || f[9] != "input-B/op" || f[10] != w.output || f[11] != "output-B/op" ||
		f[13] != "B/op" || f[15] != "allocs/op" {
		return sample{}, false
	}
	x := sample{integer(f[1]), integer(f[6]), integer(f[12]), integer(f[14])}
	// These bounds follow Go's iteration cap and the 1s target/8m timeout.
	// They also keep the recorded elapsed metric exactly representable.
	if x.runs < 1 || x.runs > 1e9 || x.elapsed < 1e9 || x.elapsed > 480e9 ||
		x.allocs < 0 || x.allocated < x.allocs || (i != 0 && x.allocs == 0) || display(x) != f[2] {
		return sample{}, false
	}
	return x, true
}

func decode(raw []byte) (results, error) {
	var v results
	if len(raw) > limit || !bytes.HasSuffix(raw, []byte{'\n'}) {
		return v, errors.New("invalid capture length or missing newline")
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) != len(header)+repeats*len(workloads)+1 || !slices.Equal(lines[:len(header)], header[:]) || lines[len(lines)-1] != "PASS" {
		return v, errors.New("expected fixed machine header, four groups of five results and PASS")
	}
	n := len(header)
	for i := range v {
		for j := range v[i] {
			x, ok := parseRow(lines[n], i)
			if !ok {
				return results{}, fmt.Errorf("invalid rotation benchmark result on line %d", n+1)
			}
			v[i][j] = x
			n++
		}
	}
	return v, nil
}

// Use exact quotients for ranking and scaling. Only the final displayed
// value is rounded, and each allocation metric has its own median.
func (s sample) time(divisor int64) *big.Rat {
	return big.NewRat(s.elapsed, s.runs*divisor)
}

func (s series) summary() (middle, low, high sample) {
	var allocated, allocs [repeats]int64
	for i, x := range s {
		allocated[i] = x.allocated
		allocs[i] = x.allocs
	}
	slices.Sort(allocated[:])
	slices.Sort(allocs[:])
	slices.SortFunc(s[:], func(a, b sample) int { return a.time(1).Cmp(b.time(1)) })
	const m = repeats / 2
	middle = s[m]
	middle.allocated, middle.allocs = allocated[m], allocs[m]
	return middle, s[0], s[len(s)-1]
}

func report(w io.Writer, raw []byte) error {
	data, err := decode(raw)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	fmt.Fprint(&b, "# 跨班轮转的本机成本\n\n[基准记录](rotation-cost.txt) · [基准程序](../../cmd/rotation/cost_test.go) · [复核程序](../cmd/rotcost)\n\n")
	fmt.Fprint(&b, "使用 [同矿双流程](../../examples/adapt/mine-branches.csv) 的第一条排水流程，变体 1，场景号 `33cb69bcc1e70b81`。每批从新账本开始，在设备组 1 连续登记 64 笔 `advance`，经过四个岗位，归档 7 张工单。计时前逐笔核对了普通回复、MCP 结构化结果和 MCP 文本中的 JSON，三者均与直接调用账本得到的回执及进度一致。\n\n")
	fmt.Fprint(&b, "## 每笔决定的折算成本\n\n每种执行方式独立计时。以下各行将一批的时间和分配量除以 64。MCP 的初始化也按这 64 笔分摊。\n\n")
	fmt.Fprintln(&b, "| 执行方式 | 纳秒/笔中位数 | 纳秒/笔最小至最大 | 字节/笔 | 分配次数/笔 |")
	fmt.Fprintln(&b, "| --- | ---: | ---: | ---: | ---: |")
	for i, x := range workloads[:3] {
		m, lo, hi := data[i].summary()
		fmt.Fprintf(&b, "| %s | %s | %s–%s | %s | %s |\n", x.name, m.time(steps).FloatString(3), lo.time(steps).FloatString(3), hi.time(steps).FloatString(3), big.NewRat(m.allocated, steps).FloatString(3), big.NewRat(m.allocs, steps).FloatString(3))
	}
	fmt.Fprint(&b, "\n## 每批或每次校验的原始口径\n\n前三行的一次操作均为 64 笔。末行只做一次入口校验，单独计时，没有登记决定。\n\n")
	fmt.Fprintln(&b, "| 一次操作 | 微秒/次中位数 | 微秒/次最小至最大 | B/op 中位数 | allocs/op 中位数 |")
	fmt.Fprintln(&b, "| --- | ---: | ---: | ---: | ---: |")
	for i, x := range workloads {
		m, lo, hi := data[i].summary()
		fmt.Fprintf(&b, "| %s | %s | %s–%s | %d | %d |\n", x.name, m.time(1000).FloatString(3), lo.time(1000).FloatString(3), hi.time(1000).FloatString(3), m.allocated, m.allocs)
	}
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "- **账本决定**只计 `Book.Decide`、循环和成功状态检查。计时外分块恢复初始账本。没有解析、视图复制或编码。")
	fmt.Fprintln(&b, "- **普通命令与 JSON 行**在内存中读入 823 字节的 64 条命令。计入建账、分行、解析、登记、视图复制以及 64 行 JSON 编码。输出 34,475 字节。")
	fmt.Fprintln(&b, "- **MCP 会话**读入 8,897 字节的 66 行 JSON-RPC 2.0 消息。计入建账、协议初始化、就绪通知、64 次 `handover_decide` 工具调用的解析、校验、登记、视图复制和双份结果编码。初始化回复与工具回复共 65 行、82,684 字节。协议版本为 2025-11-25。")
	fmt.Fprintln(&b, "- **校验一对文件**使用内存中的 2,185 字节场景和 1,016 字节复核报告，按入口顺序执行 `rotation.Compile` 和 `reviewpair.Validate`，包含后者的独立结构检查、合成表重建、适配器重新生成及双文件核对。")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "两种会话的请求字节串预先构造。实际运行标准输入输出的处理循环，输出写入 `io.Discard`，字节数在计时前用同一路径核实。计时均不含进程启动、磁盘读写、准备请求、真实管道传输、客户端解析、模型推理或网络通信。各项包含的工作不同，不能相加或据此推算生产吞吐量。")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "每项运行五轮。每轮以总计时纳秒除以迭代次数，按精确分数排序，表中时间取五轮均值的中位数和最小至最大值。各项分配指标独立取中位数。B/op 和 allocs/op 取自 Go 对每次操作累计堆分配字节与次数的整数读数。折算后只在展示时四舍五入至三位小数。这些统计无法反映单笔延迟分位数或峰值内存。")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "采集环境为 Linux amd64、Go 1.27.5、%s，GOMAXPROCS=1。计时期间同一主机上有多个低频本机稳定性测试。共享环境的调度会影响计时。\n\n", cpu)
	fmt.Fprintf(&b, "## 复核\n\n记录的 SHA-256 为 %x。仓库根目录下第一条命令复算已保存的结果，第二条命令重新测量。\n\n", sha256.Sum256(raw))
	fmt.Fprint(&b, "```sh\n(cd lab && go run ./cmd/rotcost results/rotation-cost.txt)\nGOMAXPROCS=1 go test ./cmd/rotation -run '^TestRotationCostFixture$' -bench '^BenchmarkRotation$' -benchmem -count=5 -benchtime=1s -timeout=8m -v\n```\n\n")
	fmt.Fprintln(&b, "存档保留 goos、goarch、pkg、cpu 四行环境信息（去掉行尾空格）、20 行含 ns/op 的基准结果和末尾 PASS。复核程序核对机器、顺序、轮数、每次操作的决定数与字节数、单位，以及 elapsed-ns 和迭代次数能否复现 Go 显示的 ns/op。重新计时会有波动。")
	_, err = w.Write(b.Bytes())
	return err
}

func run(args []string, w io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: rotcost results/rotation-cost.txt")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	return report(w, raw)
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
