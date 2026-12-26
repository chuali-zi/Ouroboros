package main

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// cumulative gets its predictions from the separately replayed control
// tasks. Timing-dependent lengths cannot be reproduced byte for byte.
type cumulative struct{ steps, visitor, signals int }

func predictions(r io.Reader) ([]cumulative, error) {
	cr := csv.NewReader(r)
	h, e := cr.Read()
	if e != nil || len(h) != 16 || h[5] != "steps" || h[6] != "success_body_bytes" || h[12] != "document_return" || h[15] != "handover_return" {
		return nil, errors.New("unexpected control file")
	}
	out := []cumulative{{}}
	for len(out) <= observerSessions {
		row, e := cr.Read()
		if e != nil {
			return nil, e
		}
		if row[0] != "仪表复核" || row[4] != "核对后办理" {
			continue
		}
		steps, e := strconv.Atoi(row[5])
		if e != nil {
			return nil, e
		}
		visitor, e := strconv.Atoi(row[6])
		if e != nil {
			return nil, e
		}
		if row[2] != strconv.Itoa(len(out)) || steps < 1 || steps > 128 || visitor < 1 || visitor > 1<<20 {
			return nil, errors.New("incomplete control tasks")
		}
		x := out[len(out)-1]
		x.steps += steps
		x.visitor += visitor
		for _, field := range row[12:] {
			if field != "" {
				x.signals++
			}
		}
		out = append(out, x)
	}
	return out, nil
}

type traffic struct{ checks, full, delta, received, missed, largest, conditional int }

func parseObservation(r io.Reader, expected []cumulative) (map[int]traffic, int, error) {
	if len(expected) != observerSessions+1 {
		return nil, 0, errors.New("missing task totals")
	}
	cr := csv.NewReader(r)
	h, err := cr.Read()
	header := strings.Join(h, ",")
	modern := header == conditionalHeader && len(h) == 15
	if err != nil || !modern && (header != measurementHeader || len(h) != 12) {
		return nil, 0, errors.New("unexpected observation table")
	}
	totals := map[int]traffic{}
	unchanged := 0
	for n := 1; n <= observerSessions; n++ {
		full, empty := 0, 0
		for _, every := range intervals {
			if n%every != 0 {
				continue
			}
			rec, e := cr.Read()
			if e != nil {
				return nil, 0, e
			}
			if modern {
				if rec[12] != "304" || rec[13] != "0" || rec[14] != observerBuild {
					return nil, 0, fmt.Errorf("conditional signal mismatch after session %d", n)
				}
				rec = rec[:12]
			}
			var v [12]int
			for i, f := range rec {
				x, e := strconv.Atoi(f)
				if e != nil || x < 0 || x > 2<<20 || strconv.Itoa(x) != f {
					return nil, 0, errors.New("unexpected observation value")
				}
				v[i] = x
			}
			if every == 1 {
				full, empty = v[4], v[11]
				unchanged += empty
			}
			want := expected[n]
			fresh := want.signals - expected[n-every].signals
			if v[0] != n || v[1] != every || v[2] != want.steps || v[3] != want.visitor || v[4] != full || v[5] != 304 || v[6] != 0 || v[7] != want.signals || v[8] != min(fresh, feedCapacity) || v[9] != max(0, fresh-feedCapacity) || v[10] <= empty || v[10] >= full || v[11] != empty || empty == 0 {
				return nil, 0, fmt.Errorf("observation mismatch after session %d at interval %d", n, every)
			}
			a := totals[every]
			a.checks++
			if modern {
				a.conditional++
			}
			a.full += full
			a.delta += v[10]
			a.received += v[8]
			a.missed += v[9]
			a.largest = max(a.largest, fresh)
			totals[every] = a
		}
	}
	if _, e := cr.Read(); e != io.EOF {
		return nil, 0, errors.New("unexpected observation rows")
	}
	return totals, unchanged, nil
}

func observationReport(log io.Reader, baseline io.Reader) (string, error) {
	expected, e := predictions(baseline)
	if e != nil {
		return "", e
	}
	sums, idle, e := parseObservation(log, expected)
	if e != nil {
		return "", e
	}
	total := expected[observerSessions]
	var b strings.Builder
	version, name := "v0.5.0", "observer.csv"
	if sums[1].conditional > 0 {
		version, name = observerBuild, "observer-v6.csv"
	}
	fmt.Fprintf(&b, "# 观测端正文与信号窗口\n\n[测量说明](../docs/observer.md) · [原始观测](%s) · [独立任务对照](baseline.csv)\n\n", name)
	fmt.Fprintf(&b, "Ouroboros %s，workshop-v4。%d 个独立会话按清单顺序执行核对后办理。访客共发出 %d 次请求，成功正文 %d 字节，产生 %d 条首次行为信号。每行描述一种读取安排，读取间隔按已完成的会话数计算。\n\n", version, observerSessions, total.steps, total.visitor, total.signals)
	b.WriteString("| 间隔 | 读取次数 | 最大新增信号 | 完整快照字节 | 增量信号字节 | 收到信号 | 缺少信号 |\n| ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, k := range intervals {
		a := sums[k]
		fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d |\n", k, a.checks, a.largest, a.full, a.delta, a.received, a.missed)
	}
	a := sums[1]
	fmt.Fprintf(&b, "\n每完成一个会话就读一次时，完整快照正文合计 %.2f MiB，增量信号 %.2f KiB。两者分别是访客成功正文字节的 %.2f 倍和 %.2f%%。信号只包含首次行为证据，不提供完整工作区和事件详情。\n", float64(a.full)/(1<<20), float64(a.delta)/1024, float64(a.full)/float64(total.visitor), 100*float64(a.delta)/float64(total.visitor))
	fmt.Fprintf(&b, "\n无变化时另做 %d 次成对验证。条件快照均返回 304 和空正文。增量接口均返回空列表，包含序号等元数据的正文合计 %d 字节。表格不含这组额外请求。\n", observerSessions, idle)
	if a.conditional > 0 {
		fmt.Fprintf(&b, "\n每个空列表再用相同的读取位置与该次返回的 ETag 核对，共 %d 次均为 304，响应正文合计 0 字节。第一次移动到新位置仍需读取元数据。上述比较均在两次访问之间完成。\n", a.conditional)
	}
	b.WriteString("\n只计无压缩 HTTP 正文字节，不计请求、头部、解码、CPU 或时延。不同间隔共用同一批状态。完整快照按对应读取点的实际响应长度求和，增量接口按各自游标分别实读。不同行不能累加为一组流量。\n")
	return b.String(), nil
}
func printObservationReport(path string) error {
	raw, e := os.Open(path)
	if e != nil {
		return e
	}
	defer raw.Close()
	control, e := os.Open("results/baseline.csv")
	if e != nil {
		return e
	}
	defer control.Close()
	txt, e := observationReport(raw, control)
	if e != nil {
		return e
	}
	_, e = io.WriteString(os.Stdout, txt)
	return e
}
