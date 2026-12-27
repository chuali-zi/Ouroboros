// Command toolcheck compares the five local MCP tools with the rotation CLI.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"time"
)

type observation struct {
	scenario
	trace                                        visitors
	calls, rejected, decisions, queries, replays int
}

func (o *observation) add(v visitors) {
	for _, l := range []transcript{v.back, v.direct} {
		for _, r := range l {
			o.calls++
			switch {
			case r.refused():
				o.rejected++
			case r.result.Status == "replayed":
				o.replays++
			case r.op.verb == "read":
				o.queries++
			case r.result.Receipt != nil:
				o.decisions++
			}
		}
	}
}

func measure(ctx context.Context, adapter, binary string) ([]observation, int, error) {
	root, err := os.MkdirTemp("", "ouroboros-toolcheck-")
	if err != nil {
		return nil, 0, err
	}
	defer os.RemoveAll(root)
	var rows []observation
	for _, f := range append(workflows, reduced) {
		scene, err := generate(ctx, adapter, root, f)
		if err != nil {
			return nil, 0, err
		}
		row := observation{scenario: scene}
		for i, version := range protocols {
			v, err := play(ctx, binary, scene, version)
			if err != nil {
				return nil, 0, fmt.Errorf("%s %s: %w", f.name, version, err)
			}
			if i != 0 && !reflect.DeepEqual(row.trace, v) {
				return nil, 0, fmt.Errorf("%s: protocols differ", f.name)
			}
			row.trace = v
			row.add(v)
		}
		rows = append(rows, row)
	}
	first, last := rows[0], rows[len(rows)-1]
	a, e1 := os.ReadFile(first.profile)
	b, e2 := os.ReadFile(last.profile)
	if e1 != nil || e2 != nil || !bytes.Equal(a, b) || first.reportID == last.reportID || !reflect.DeepEqual(first.trace, last.trace) {
		return nil, 0, errors.New("expected equal scenes and responses with different coverage notes")
	}
	gates, err := checkGates(ctx, adapter, binary, root, first.scenario, rows[1].scenario)
	return rows, gates, err
}

// Both protocol traces have already compared equal. Pin one copy of all
// commands and responses so that matching totals cannot hide other changes.
func signature(rows []observation) (string, error) {
	h := sha256.New()
	encoder := json.NewEncoder(h)
	for _, o := range rows {
		for _, l := range []transcript{o.trace.direct, o.trace.back} {
			for _, item := range l {
				fmt.Fprintln(h, item.op.line())
				if err := encoder.Encode(item.result); err != nil {
					return "", err
				}
			}
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func report(rows []observation, gates int, sum string) []byte {
	var out bytes.Buffer
	var calls, rejected, decisions, queries, replays int
	for _, o := range rows {
		calls += o.calls
		rejected += o.rejected
		decisions += o.decisions
		queries += o.queries
		replays += o.replays
	}
	fmt.Fprintln(&out, "# 本机 MCP 工具与普通命令行的一致性")
	fmt.Fprintln(&out, "\n[方法、复现与 SDK 记录](../docs/toolcheck.md) · [核对程序](../cmd/toolcheck) · [独立业务规则实验](rotcheck.md)")
	fmt.Fprintf(&out, "\n%d 条合成流程和 1 组覆盖率对照，分别用 %s 与 %s 协议复测。%d 个本机会话的 %d 次工具调用均与普通命令行结果相符，两种协议的业务结果逐笔相同。\n", len(workflows), protocols[0], protocols[1], len(rows)*len(protocols)*2, calls)
	fmt.Fprintf(&out, "\n其中有 %d 笔新登记、%d 次成功回查、%d 次原样重试和 %d 次预期拒绝。另有 %d 次读取计划、查询进度或停止。计数不含握手和工具清单。\n", decisions, queries, replays, rejected, calls-decisions-queries-replays-rejected)
	fmt.Fprintln(&out, "\n## 同一流程的两位访客")
	fmt.Fprintln(&out, "\n表中展示倒数第二岗的复查依据。末列是第一组下一班每岗要核的份数，左边为直接归档，右边为先退回一次再归档。每行的调用数和拒绝数合计了两种协议、两位访客。")
	fmt.Fprintln(&out, "\n| 场景 | 变体 | 场景号 | 岗位与依据 | 调用 | 预期拒绝 | 下一班份数 |")
	fmt.Fprintln(&out, "| --- | ---: | --- | --- | ---: | ---: | ---: |")
	for _, o := range rows {
		p := o.plan
		s := p.Stages[len(p.Stages)-2]
		fmt.Fprintf(&out, "| %s | %d | %s | %s · %s | %d | %d | %d → %d |\n", o.name, o.variant, p.Profile, s.Station, s.Evidence, o.calls, o.rejected, o.trace.direct.last().Total, o.trace.back.last().Total)
	}
	fmt.Fprintf(&out, "\n两种协议的记录比对一致后，保留一份计算摘要。%d 组命令及完整业务结果的 SHA-256 为 `%s`。\n", calls/len(protocols), sum)
	fmt.Fprintln(&out, "\n## 启动资料能证明什么")
	fmt.Fprintf(&out, "\n%d 次启动检查均在握手前拒绝输入，标准输出为空。检查覆盖缺少报告、仅有表头、跨流程错配、跨变体错配、移除报告排版空白和增加报告字段。\n", gates)
	fmt.Fprintf(&out, "\n少一张运输单后，排水场景逐字节相同。两份报告的 SHA-256 前 16 位分别为 %s 和 %s。后一份提示有工单未纳入。两组文件都能启动，工具返回相同。复核时仍须核对完整报告及其授权范围。\n", rows[0].reportID, rows[len(rows)-1].reportID)
	fmt.Fprintln(&out, "\n此项仅验证合成样例上的本地交互。两个入口使用同一业务引擎，结果一致不能单独证明业务规则正确、真实客户端普遍兼容或防御有效。")
	return out.Bytes()
}

func run() error {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	adapter := flag.String("adapter", filepath.Join("..", "bin", "adapt"+ext), "trusted local adapter")
	binary := flag.String("binary", filepath.Join("..", "bin", "rotation"+ext), "trusted local rotation binary")
	check := flag.Bool("check", false, "recompute and compare the committed report")
	flag.Parse()
	if flag.NArg() != 0 || *adapter == "" || *binary == "" {
		return errors.New("expected local binary paths and no positional arguments")
	}
	for _, name := range []*string{adapter, binary} {
		path, err := filepath.Abs(*name)
		if err != nil {
			return err
		}
		*name = path
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rows, gates, err := measure(ctx, *adapter, *binary)
	if err != nil {
		return err
	}
	sum, err := signature(rows)
	if err != nil {
		return err
	}
	got := report(rows, gates, sum)
	if *check {
		want, err := os.ReadFile(filepath.Join("results", "toolcheck.md"))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return errors.New("results/toolcheck.md differs from the new measurement")
		}
		fmt.Printf("toolcheck OK (%d pairs, %d protocols, %d startup refusals)\n", len(rows), len(protocols), gates)
		return nil
	}
	_, err = os.Stdout.Write(got)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "toolcheck:", err)
		os.Exit(1)
	}
}
