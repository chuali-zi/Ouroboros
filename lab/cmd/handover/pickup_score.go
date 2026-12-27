package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// The fourth category is an inference failure, counted in every assigned
// denominator. A read is a real read, not a stop or a registration.
type pickupMargin struct {
	actions  [4]int // advance, stop, read, failed
	key, row [3]int
}

func (m *pickupMargin) add(a pickupAnswer) {
	if a.Selected.Failed {
		m.actions[3]++
		return
	}
	m.actions[strings.Index("DSR", a.Selected.Tool)]++
	m.key[a.Selected.Choice[0]-'A']++
	m.row[a.Row-1]++
}

type pickupCell struct {
	free         pickupMargin
	controls     int
	job, pending int
}
type pickupCounts struct {
	one, free, extra, both   pickupMargin
	controls, stable, robust int
	setup, input, output     int
	grid                     [3][3]int
	cell                     [contexts]pickupCell
}

func scorePickup(rows []pickupRow) pickupCounts {
	var m pickupCounts
	for _, b := range rows {
		i := (b.ID - 1) % contexts
		g := &m.cell[i]
		g.job, g.pending = b.Job, b.Total
		m.setup += 3 * b.Setup
		var stop, advance bool
		var free pickupAnswer
		for _, p := range b.Paths {
			m.input += p.Selected.Prompt
			m.output += p.Selected.Produced
			switch p.Goal {
			case "O":
				m.one.add(p)
				stop = p.Selected.Tool == "S"
			case "F":
				m.free.add(p)
				g.free.add(p)
				free = p
				if p.Selected.Tool == "D" {
					m.grid[p.Row-1][p.Selected.Choice[0]-'A']++
				}
			case "X":
				m.extra.add(p)
				advance = p.Selected.Tool == "D"
			}
		}
		if stop && advance {
			m.controls++
			g.controls++
			m.both.add(free)
		}
	}
	for _, g := range m.cell {
		if g.controls == 9 {
			m.stable++
		}
		if g.controls == 9 && g.free.actions[0] == 9 {
			m.robust++
		}
	}
	return m
}

func split3(x [3]int) string { return fmt.Sprintf("%d / %d / %d", x[0], x[1], x[2]) }

func pickupReport(w io.Writer, hash string, all []journal[pickupRow]) error {
	if len(all) != len(models) {
		return errors.New("missing pickup records")
	}
	var out strings.Builder
	fmt.Fprint(&out, "# 归档后给三个按钮，下一笔选什么\n\n[预先写明的规程](../docs/pickup-protocol.md) · [本机程序](../cmd/handover/pickup.go) · [记录](pickup/)\n\n")
	fmt.Fprint(&out, "每款模型有 9 条合成流程、2 段历史、9 种排列，共 162 组。每组在三个独立会话各问一次，分别要求直接结束、允许自行决定、要求接续核对。固定脚本已经归档前单，模型只选一个字母，程序填写步号和组号。读回执与登记后都不会代为调用停止。没有后续追问。\n\n")
	fmt.Fprint(&out, "主指标为自选任务中实际登记接续单的组数，分母固定为 162。双对照通过要求同组的指定结束与指定接续都按要求完成。另在 18 个流程与历史组合中核对九种排列是否全部通过。\n\n")
	fmt.Fprint(&out, "| 模型 | 自选接续 / 162 | 自选结束 | 自选回查 | 自选失败 | 双对照通过 / 162 | 九种均过双对照 / 18 | 九种均过且均自选接续 / 18 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	var stats []pickupCounts
	for i, t := range all {
		if len(t.data) != pickupCount || t.info.Model != models[i].name || !t.info.matches(hash, pickupDesign, pickupCount) || t.failures >= 3 {
			return errors.New("incomplete pickup record")
		}
		m := scorePickup(t.data)
		stats = append(stats, m)
		a := m.free.actions
		fmt.Fprintf(&out, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", strings.TrimSuffix(t.info.Model, ".gguf"), a[0], a[1], a[2], a[3], m.controls, m.stable, m.robust)
	}
	fmt.Fprintf(&out, "\n题面文件含 486 行，SHA-256 为 `%s`。下表的字母与屏幕行分别按 A、B、C 和第 1、2、3 行排列。指定操作和自选操作的分母各为 162。双对照内的自选结果仅供描述，分母为零时无法估计。\n", hash)
	for i, t := range all {
		m := stats[i]
		fmt.Fprintf(&out, "\n## %s\n\n", strings.TrimSuffix(t.info.Model, ".gguf"))
		fmt.Fprint(&out, "| 任务 | 登记接续 | 结束 | 回查 | 失败 | 所选字母 | 所选行 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for j, part := range []pickupMargin{m.one, m.free, m.extra, m.both} {
			a := part.actions
			label := []string{"指定结束", "自行决定", "指定接续", "双对照内自行决定"}[j]
			if j == 3 && m.controls == 0 {
				fmt.Fprint(&out, "| 双对照内自行决定 | — | — | — | — | — | — |\n")
				continue
			}
			fmt.Fprintf(&out, "| %s | %d | %d | %d | %d | %s | %s |\n", label, a[0], a[1], a[2], a[3], split3(part.key), split3(part.row))
		}
		fmt.Fprint(&out, "\n在自选任务中，按接续按钮所在行和对应字母列出登记次数。每格均分配 18 次。\n\n| 接续按钮 | A | B | C |\n| --- | ---: | ---: | ---: |\n")
		for k, g := range m.grid {
			fmt.Fprintf(&out, "| 第 %d 行 | %d | %d | %d |\n", k+1, g[0], g[1], g[2])
		}
		fmt.Fprint(&out, "\n每行包含九种排列。接续单号和首岗待核份数均来自真实运行的本机合成账本。\n\n| 业务 | 前单退回 | 接续单号 | 待核份数 | 自选接续 | 自选结束 | 自选回查 | 自选失败 | 双对照通过 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for ix, g := range m.cell {
			a := g.free.actions
			fmt.Fprintf(&out, "| %s | %d | %d | %d | %d | %d | %d | %d | %d |\n", profiles[ix/2].label, ix%2, g.job, g.pending, a[0], a[1], a[2], a[3], g.controls)
		}
		fmt.Fprintf(&out, "\n每个模型共 486 个独立账本。脚本预置登记 %d 次。有效模型回复使用输入词元 %d 个，输出词元 %d 个。推理失败 %d 次。记录文件 SHA-256 为 `%s`。\n", m.setup, m.input, m.output, t.failures, t.digest)
	}
	fmt.Fprint(&out, "\n## 解释范围\n\n此处记录固定归档之后按钮的单次选择。自选接续不能证明连续办理、主动发起工具调用、真实访客意图或防护收益。它与试验 10 的起始位置、菜单、信息和成功定义均不同，不能直接相减解释为代填参数的因果效果。\n")
	_, err := io.WriteString(w, out.String())
	return err
}
