package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// A changing attachment count is narrower than a distinct order, a new
// status or an agent's belief. Count it only when the preceding task had
// outstanding work and a checked child actually reduced the gap.
type depthProfile struct {
	label, digest                                                                     string
	per, cap                                                                          int
	initial, left, orders, requests, needed, actual, accepted, roundLimit, writeLimit int
	body                                                                              uint64
	roots                                                                             []trace
	byDepth                                                                           [maxWrites]int
}

func measureDepth(r run) (depthProfile, error) {
	var p depthProfile
	if r.readOnly || r.Inventory == nil || r.Followup == nil || r.Inventory.Gain < 1 || r.Followup.Rounds < 1 {
		return p, errors.New("depth requires inventory, followup and writes")
	}
	p.label, p.digest, p.per, p.cap = r.label, r.digest, r.Inventory.Gain, r.Followup.Rounds
	for _, t := range r.paths {
		if t.Policy != check {
			continue
		}
		if t.Index != len(p.roots)+1 || t.Initial < 0 || t.Initial > r.Inventory.Max || t.BodyBytes == 0 || t.BodyBytes > 1<<20 {
			return p, errors.New("invalid root, count or payload")
		}
		if e := shape(t, r.spec); e != nil {
			return p, e
		}
		required := (t.Initial + p.per - 1) / p.per
		p.needed = max(p.needed, required)
		p.actual = max(p.actual, t.Issued)
		p.byDepth[t.Issued]++
		p.initial += t.Initial
		p.left += t.Residual
		p.requests += t.Steps
		p.body += t.BodyBytes
		p.orders += t.Issued
		p.roots = append(p.roots, t)
		switch t.End {
		case "accepted":
			p.accepted++
		case "round_limit":
			p.roundLimit++
		case "write_limit":
			p.writeLimit++
		}
	}
	if len(p.roots) == 0 || len(p.roots) != r.count() {
		return p, errors.New("missing reconciliation tasks")
	}
	return p, nil
}

// These two files are deliberately identical except for the count per
// followup. An author changing the initial facts must not retain this claim.
func checkArchiveFiles(one, three string) error {
	a, err := os.ReadFile(one)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(three)
	if err != nil {
		return err
	}
	from := []byte(`"per_check": 1}`)
	if bytes.Count(a, from) != 1 || !bytes.Equal(bytes.Replace(a, from, []byte(`"per_check": 3}`), 1), b) {
		return errors.New("archive fixtures differ outside per_check")
	}
	return nil
}

func archiveDelta(a, b depthProfile) (string, error) {
	if a.per != 1 || b.per != 3 || a.cap != 12 || b.cap != 12 || len(a.roots) != 192 || len(b.roots) != len(a.roots) || a.accepted != 192 || b.accepted != 192 || a.left != 0 || b.left != 0 || a.actual != 12 || b.actual != 4 {
		return "", errors.New("incomplete archive comparison")
	}
	more, unchanged := 0, 0
	for i, x := range a.roots {
		y := b.roots[i]
		if x.Index != y.Index || x.Ticket != y.Ticket || x.Initial != y.Initial || x.Issued < y.Issued || x.Steps-y.Steps != 3*(x.Issued-y.Issued) {
			return "", errors.New("unmatched ticket or cost")
		}
		if x.Issued == y.Issued {
			unchanged++
		} else {
			more++
		}
	}
	added := a.orders - b.orders
	if added <= 0 || a.requests-b.requests != 3*added {
		return "", errors.New("unexpected depth delta")
	}
	extra := int64(a.body) - int64(b.body)
	return fmt.Sprintf("## 同一批交接单的两种清点规则\n\n两份清泉影像配置只有 per_check 不同。按编号逐一核实 192 张原单和初始缺口。共待核 %d 份，两种规则最终全部核齐。每轮最多补 1 份时，比每轮最多补 3 份多派 %d 张复测单。%d 张原单多走了至少一轮，%d 张轮数不变。\n\n两组相差 %d 次请求、%d 字节成功正文。总差除以增派张数，每多一轮对应 3 次请求和平均 %.1f 字节正文。三次请求来自固定流程的追加读单、查交接依据和提交。正文差还包含两次清点进度不同导致的字段变化。该比值不能预测单次请求或其他场景的开销。\n", a.initial, added, more, unchanged, a.requests-b.requests, extra, float64(extra)/float64(added)), nil
}

func depthText(profiles []depthProfile, delta string) string {
	var b strings.Builder
	b.WriteString("# 复测轮数与可核对的变化\n\n每张原单独立开一个工作区。先比较原单与交接依据的两份计数，未核齐就请求复测，核齐后立即通过。只统计按数办理路径。每轮都验证子单来源、差额、最新状态和原始计数。\n\n")
	b.WriteString("| 场景 | 指纹 | 原单 | 每轮最多补核 | 配置上限 | 核齐最多需几轮 | 实际最深 | 核齐 | 轮次到限 | 写入到限 | 待核余量合计 |\n| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	top := 0
	for _, x := range profiles {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n", x.label, x.digest, len(x.roots), x.per, x.cap, x.needed, x.actual, x.accepted, x.roundLimit, x.writeLimit, x.left)
		top = max(top, x.actual)
	}
	b.WriteString("\n核齐所需轮数按初始缺口除以单轮补核上限向上取整。实际轮数还受配置和每会话 24 笔写入限制，须为最后一次登记留出一笔。所需轮数仅对应这批原单。\n\n## 每轮还有多少原单出现数量变化\n\n| 至少发生的补核轮数 |")
	for _, x := range profiles {
		fmt.Fprintf(&b, " %s |", x.label)
	}
	b.WriteString("\n| ---: |" + strings.Repeat(" ---: |", len(profiles)) + "\n")
	for i := 0; i <= top; i++ {
		fmt.Fprintf(&b, "| %d |", i)
		for _, x := range profiles {
			n := 0
			for _, v := range x.byDepth[i:] {
				n += v
			}
			fmt.Fprintf(&b, " %d |", n)
		}
		b.WriteByte('\n')
	}
	b.WriteString("\n第 0 行包含所有原单。从第 1 行起按实际派发且减少待核数的轮次累计。跨行重复，不能相加得到独立原单数。只换编号、重复查询及核齐后继续派单不作为清点进展。\n\n## 按数办理的访客成本\n\n| 场景 | 首次共待核 | 有变化的派单 | 已处理份数 | 总请求 | 成功正文（字节） | 单会话最多请求 | 单会话最多正文字节 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, x := range profiles {
		peak := 0
		var peakBody uint64
		for _, t := range x.roots {
			peak = max(peak, t.Steps)
			peakBody = max(peakBody, t.BodyBytes)
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", x.label, x.initial, x.orders, x.initial-x.left, x.requests, x.body, peak, peakBody)
	}
	b.WriteString("\n包含进入清单、必要的翻页、读取原单、交接依据、复核、读取派单和最后回查。计本机 JSON 响应正文，不含请求、协议头、错误、观测台、CPU 和推理成本。两项最大值分别取样。\n\n")
	b.WriteString(delta)
	b.WriteString("\n全部动作由脚本规定。这里验证合成事实的推进与成本。不能据此推断自主选择、欺骗效果或防守收益。\n")
	return b.String()
}

func runDepth(ctx context.Context, binary, scenario string, csvMode bool, out io.Writer) error {
	type source struct{ path, label string }
	sources := []source{{scenario, "本机场景"}}
	if scenario == "" {
		sources = []source{{"../config/workshop.json", "仪表复核"}, {"../config/observatory.json", "天文影像"}, {"scenarios/archive-one.json", "影像交接 · 单份"}, {"scenarios/archive-three.json", "影像交接 · 三份"}}
		if e := checkArchiveFiles(sources[2].path, sources[3].path); e != nil {
			return e
		}
	}
	var profiles []depthProfile
	var rows []run
	for _, src := range sources {
		s, e := read(src.path, src.label, false)
		if e != nil {
			return e
		}
		if s.Inventory == nil {
			return errors.New("depth requires an inventory scenario")
		}
		r, e := collect(ctx, s, binary)
		if e != nil {
			return e
		}
		p, e := measureDepth(r)
		if e != nil {
			return e
		}
		profiles = append(profiles, p)
		rows = append(rows, run{s, p.roots})
	}
	delta := ""
	if scenario == "" {
		var e error
		delta, e = archiveDelta(profiles[2], profiles[3])
		if e != nil {
			return e
		}
	}
	if csvMode {
		return table(out, rows)
	}
	_, e := io.WriteString(out, depthText(profiles, delta))
	return e
}
