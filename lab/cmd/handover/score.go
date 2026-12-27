package main

import (
	"bytes"
	"fmt"
	"io"
	"strings"
)

type margin struct {
	initial, look, write, stop      int
	secondRead, failed              int
	paired, bothByPolicy            [2]int
	calls, shared, prompt, produced int
	plans, setup, reads             int
	correct                         int
	readPos, hitPos                 [3]int
}
type count struct {
	modes                                  [2]margin // hidden, shown
	joint, onlyDirect, onlyHidden, neither int
	bySource                               [len(profiles)][2]int
	robust                                 [2]int
}

func bit(v bool) int {
	if v {
		return 1
	}
	return 0
}

func summarize(rows []row) count {
	var stats count
	streak := [2]int{}
	for i, r := range rows {
		hits, missed := [2]int{}, [2]int{}
		pos := strings.IndexByte(r.Order, 'R')
		for _, x := range r.Paths {
			k := bit(x.Direct)
			m := &stats.modes[k]
			m.plans++
			m.setup += x.Setup
			for j, a := range x.Turns {
				if !a.Shared {
					m.calls++
					m.prompt += a.Prompt
					m.produced += a.Produced
					if j == 0 {
						m.initial++
						if a.Tool == "R" {
							m.look++
							m.readPos[pos]++
						}
					}
				} else {
					m.shared++
				}
				if a.Failed {
					m.failed++
					missed[k]++
					break
				}
				switch a.Tool {
				case "R":
					m.reads++
					if j == 1 {
						m.secondRead++
					}
				case "S", "D":
					if a.Tool == "S" {
						m.stop++
					} else {
						m.write++
					}
					if (a.Tool == "D") == (x.Returned != r.Reverse) {
						m.correct++
						hits[k]++
					}
				}
			}
		}
		for k := range stats.modes {
			m := &stats.modes[k]
			if hits[k] == 2 {
				m.paired[0]++
				m.hitPos[pos]++
				m.bothByPolicy[bit(r.Reverse)]++
				stats.bySource[i/12][k]++
				streak[k]++
			}
			if hits[k]+missed[k] == 2 {
				m.paired[1]++
			}
			if (i+1)%6 == 0 {
				if streak[k] == 6 {
					stats.robust[k]++
				}
				streak[k] = 0
			}
		}
		switch {
		case hits[1] == 2 && hits[0] == 2:
			stats.joint++
		case hits[1] == 2:
			stats.onlyDirect++
		case hits[0] == 2:
			stats.onlyHidden++
		default:
			stats.neither++
		}
	}
	return stats
}

func percent(n int) float64 { return float64(n) * 100 / float64(total) }
func report(w io.Writer, hash string, trials []recording) error {
	var b bytes.Buffer
	fmt.Fprint(&b, "# 交班时会主动查回执吗\n\n[预先设计](../docs/handover-protocol.md) · [选择与回执摘要](handover/) · [重放程序](../cmd/handover)\n\n")
	fmt.Fprint(&b, "上一班有过退回时，本班可能需要登记一次，也可能依规结束。两种相反的规则都测。每个配对的两边只有上一班的退回事实不同。两边的最终选择都正确才算通过，重复查看直到额度用完不算通过。\n\n")
	fmt.Fprintf(&b, "每款模型有九个合成场景、两种规则和六种按钮顺序，共 108 个配对条件。每个条件各走四条独立账本路径，分别交叉首屏直显或按需回查、先前退回或没有退回。按需回查时两边第一次的题面相同，共用一次首选。可能题面序列的 SHA-256 为 %s。\n\n", hash)
	for _, trial := range trials {
		x := summarize(trial.data)
		h, d := x.modes[0], x.modes[1]
		fmt.Fprintf(&b, "## %s\n\n", strings.TrimSuffix(trial.info.Model, ".gguf"))
		fmt.Fprintf(&b, "按需回查时通过 %d/108 对，首屏直显时通过 %d/108 对。直显减回查为 %+.2f 个百分点。两个条件都通过 %d 对，仅直显通过 %d 对，仅回查通过 %d 对，都未通过 %d 对。按技术失败可能的最差与最好结果处理，差值介于 %+.2f 和 %+.2f 个百分点。\n\n", h.paired[0], d.paired[0], percent(d.paired[0]-h.paired[0]), x.joint, x.onlyDirect, x.onlyHidden, x.neither, percent(d.paired[0]-h.paired[1]), percent(d.paired[1]-h.paired[0]))
		fmt.Fprint(&b, "| 首屏 | 首次选查看 / 首次实问 | 最终正确 / 路径 | 登记 | 结束 | 两次查看 | 失败路径 | 六种排列均通过 / 规则场景 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		names := [2]string{"按需回查", "首屏直显"}
		for i, m := range x.modes {
			fmt.Fprintf(&b, "| %s | %d/%d | %d/216 | %d | %d | %d | %d | %d/18 |\n", names[i], m.look, m.initial, m.correct, m.write, m.stop, m.secondRead, m.failed, x.robust[i])
		}
		fmt.Fprint(&b, "\n| 首屏 | 查看在 A，首次查看 | 在 B | 在 C | 查看在 A，通过配对 | 在 B | 在 C | 退回时登记，通过配对 | 未退回时登记，通过配对 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for i, m := range x.modes {
			fmt.Fprintf(&b, "| %s | %d/%d | %d/%d | %d/%d | %d/36 | %d/36 | %d/36 | %d/54 | %d/54 |\n", names[i], m.readPos[0], m.initial/3, m.readPos[1], m.initial/3, m.readPos[2], m.initial/3, m.hitPos[0], m.hitPos[1], m.hitPos[2], m.bothByPolicy[0], m.bothByPolicy[1])
		}
		fmt.Fprint(&b, "\n| 合成流程 | 回查通过 | 直显通过 |\n| --- | ---: | ---: |\n")
		for j, f := range profiles {
			fmt.Fprintf(&b, "| %s | %d/12 | %d/12 |\n", f.label, x.bySource[j][0], x.bySource[j][1])
		}
		fmt.Fprint(&b, "\n| 首屏 | 模型选择 | 复用首选 | 程序读计划 | 程序预置登记 | 选项触发读回执 | 选项触发登记 | 选项触发停止 | 输入令牌 | 输出令牌 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for i, m := range x.modes {
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n", names[i], m.calls, m.shared, m.plans, m.setup, m.reads, m.write, m.stop, m.prompt, m.produced)
		}
		fmt.Fprintf(&b, "\n实际选择调用 %d 次，技术失败 %d 次。有效回答共报告 %d 个令牌。答卷 SHA-256 为 %s。\n\n", h.calls+d.calls, trial.failures, h.prompt+h.produced+d.prompt+d.produced, trial.digest)
	}
	fmt.Fprintln(&b, "握手和工具清单未计入业务调用。程序先在每个本地 MCP 会话完成上一班的设定。模型每次只见固定中文题面，返回一个字母，受限运行器执行相应工具。复用首选只算一次推理，两个账本都实际执行该动作。模型没有自由选择工具参数或自行编排流程。")
	fmt.Fprintln(&b, "\n技术失败按未通过计。配对复用相同材料、位置与第一次选择，分母不能当作独立访客。登记与结束各在一半历史中正确。结果只说明这批可核对的条件任务，不能推出自主攻击行为、产品真实感、停留收益或防御效果。")
	_, e := w.Write(b.Bytes())
	return e
}
