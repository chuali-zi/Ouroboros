// Command fitcost checks the saved adaptation benchmark and recomputes its
// report. It never runs a benchmark or reads any enterprise input.
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
)

const (
	repeats = 5
	limit   = 64 << 10
	cpu     = "AMD EPYC 9V74 80-Core Processor"
)

var header = [...]string{
	"goos: linux", "goarch: amd64",
	"pkg: github.com/chuali-zi/Ouroboros/internal/adapt",
	"cpu: " + cpu,
}

var inputs = [...]struct {
	key, name, shape string
	size             int
}{
	{"fields", "仅表头", "mine-fields.json，6 个字段，0 条记录", 127},
	{"drainage", "井下排水", "mine-drainage.csv，6 张工单，30 行事件", 4276},
	{"two-flows", "同矿双流程", "mine-branches.csv，6 张排水单和 3 张运输单，33 行事件", 2898},
	{"same-order", "同序不同档", "mine-loads.csv，3 张泵组与 6 张矿卡工单，27 行事件", 1160},
	{"4096-rows", "行数上限", "largeInput 生成的 CSV，1,024 张工单，4,096 行事件", 339025},
}

var phases = [...]struct{ key, name string }{
	{"read", "提取"}, {"render", "生成"}, {"combined", "联合"},
}

type sample struct{ ns, bytes, allocs uint64 }
type series [repeats]sample
type results [len(inputs)][len(phases)]series

func number(s string) uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0
	}
	return n
}

// Go rounds the displayed time to whole nanoseconds in this capture, and
// the transfer rate to two decimals. The implied byte count must agree.
func rateOK(raw string, ns uint64, size int) bool {
	speed, err := strconv.ParseFloat(raw, 64)
	if err != nil || speed <= 0 || strconv.FormatFloat(speed, 'f', 2, 64) != raw {
		return false
	}
	n := float64(ns)
	expected := float64(size) * 1000
	return (speed-.005)*(n-.5) <= expected && (speed+.005)*(n+.5) >= expected
}

func parseRow(line string, i, j int) (sample, bool) {
	fields := strings.Fields(line)
	width := 8
	if phases[j].key == "read" {
		width += 2
	}
	if len(fields) != width || fields[0] != "BenchmarkAdapt/"+inputs[i].key+"/"+phases[j].key ||
		number(fields[1]) == 0 || fields[3] != "ns/op" || fields[width-3] != "B/op" || fields[width-1] != "allocs/op" {
		return sample{}, false
	}
	x := sample{number(fields[2]), number(fields[width-4]), number(fields[width-2])}
	if x.ns < 1000 || x.bytes == 0 || x.allocs == 0 {
		return sample{}, false
	}
	if width == 10 && (fields[5] != "MB/s" || !rateOK(fields[4], x.ns, inputs[i].size)) {
		return sample{}, false
	}
	return x, true
}

func decode(raw []byte) (results, error) {
	var data results
	const rows = len(inputs) * len(phases) * repeats
	if len(raw) > limit || !bytes.HasSuffix(raw, []byte("\n")) {
		return data, errors.New("invalid capture length or missing final newline")
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) != len(header)+rows+1 || !slices.Equal(lines[:len(header)], header[:]) || lines[len(lines)-1] != "PASS" {
		return data, errors.New("expected the fixed platform header, 75 benchmark rows and PASS")
	}
	n := len(header)
	for i := range data {
		for j := range data[i] {
			for k := range data[i][j] {
				x, ok := parseRow(lines[n], i, j)
				if !ok {
					return results{}, fmt.Errorf("invalid benchmark result on line %d", n+1)
				}
				data[i][j][k] = x
				n++
			}
		}
	}
	return data, nil
}

func (s series) summary() (median sample, low, high uint64) {
	var ns, allocated, allocs [repeats]uint64
	for k, x := range s {
		ns[k], allocated[k], allocs[k] = x.ns, x.bytes, x.allocs
	}
	slices.Sort(ns[:])
	slices.Sort(allocated[:])
	slices.Sort(allocs[:])
	const mid = repeats / 2
	return sample{ns[mid], allocated[mid], allocs[mid]}, ns[0], ns[repeats-1]
}

func ms(ns uint64) string { return fmt.Sprintf("%d.%06d", ns/1000000, ns%1000000) }

func report(w io.Writer, raw []byte) error {
	data, err := decode(raw)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	fmt.Fprint(&b, "# 本机生成合成场景的成本\n\n[基准记录](adapt-cost.txt) · [基准程序](../../internal/adapt/cost_test.go) · [复核程序](../cmd/fitcost)\n\n")
	fmt.Fprint(&b, "下表的**联合**行给出适配器 v0.4.0 从内存中的一份完整样本生成场景的耗时。同矿双流程和同序不同档两项的单次耗时均已涵盖两个场景。\n\n")
	fmt.Fprintln(&b, "| 合成输入 | 内容 | 输入字节 |")
	fmt.Fprintln(&b, "| --- | --- | ---: |")
	for _, src := range inputs {
		fmt.Fprintf(&b, "| %s | %s | %d |\n", src.name, src.shape, src.size)
	}
	fmt.Fprint(&b, "\n提取调用 AnalyzeAll，解析输入并按工单归组。生成调用 Assemble，使用已提取的模板生成变体 1，含场景编译、账本试走、索引和复核报告。联合在同一次计时内依次执行两者。三项分开测量，不能将分项中位数相加。\n\n")
	fmt.Fprintln(&b, "| 输入 | 环节 | 毫秒/次中位数 | 毫秒/次最小至最大 | B/op 中位数 | allocs/op 中位数 |")
	fmt.Fprintln(&b, "| --- | --- | ---: | ---: | ---: | ---: |")
	for i, src := range inputs {
		for j, phase := range phases {
			m, lo, hi := data[i][j].summary()
			fmt.Fprintf(&b, "| %s | %s | %s | %s–%s | %d | %d |\n", src.name, phase.name, ms(m.ns), ms(lo), ms(hi), m.bytes, m.allocs)
		}
	}
	fmt.Fprint(&b, "\n每组运行五轮，每轮记录多次迭代的平均值。每项指标独立取五个读数的中位数，时间范围为五轮均值中的最小值和最大值。B/op 和 allocs/op 分别表示每次操作在 Go 堆上的累计分配字节数和分配次数。这些数据无法给出单次延迟分位数或峰值内存。\n\n")
	fmt.Fprintf(&b, "采集环境为 Linux amd64、Go 1.27.5、%s，GOMAXPROCS=1。同一主机上同时运行多个本机稳定性检查，分项时间可能高于联合时间。计时不含进程启动、磁盘读写、浏览器和 HTTP 服务开销，不能外推生产吞吐量。\n\n", cpu)
	fmt.Fprintf(&b, "## 复核\n\n基准记录的 SHA-256 为 %x。在仓库根目录运行以下命令，第一条离线复算现有记录，第二条重新测量。\n\n", sha256.Sum256(raw))
	fmt.Fprint(&b, "```sh\n(cd lab && go run ./cmd/fitcost results/adapt-cost.txt)\nGOMAXPROCS=1 go test ./internal/adapt -run '^TestLargestTable$' -bench '^BenchmarkAdapt$' -benchmem -count=5 -benchtime=1s -timeout=8m -v\n```\n\n")
	fmt.Fprintln(&b, "存档仅保留 goos、goarch、pkg、cpu 四行环境信息（去除行尾填充空格）、75 行含 ns/op 的读数和末尾 PASS。复核程序检查设备信息、样本及环节顺序、轮数、单位和提取速率与输入字节数的一致性。重新计时会有波动。")
	_, err = w.Write(b.Bytes())
	return err
}

func run(args []string, w io.Writer) error {
	render := report
	if len(args) == 2 && args[0] == "-renew" {
		render = renewalReport
		args = args[1:]
	}
	if len(args) == 2 && args[0] == "-minimize" {
		render = minimizeReport
		args = args[1:]
	}
	if len(args) == 2 && args[0] == "-sensitivity" {
		render = sensitivityReport
		args = args[1:]
	}
	if len(args) == 2 && args[0] == "-mapping" {
		render = mappingReport
		args = args[1:]
	}
	if len(args) != 1 {
		return errors.New("usage: fitcost results/adapt-cost.txt | fitcost -renew results/renew-cost.txt | fitcost -mapping results/mapping-cost.txt | fitcost -sensitivity results/sensitivity-cost.txt | fitcost -minimize results/minimize-cost.txt")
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
	return render(w, raw)
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
