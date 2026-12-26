package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

var basename = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var sha = regexp.MustCompile(`^[0-9a-f]{64}$`)

type pairStats struct {
	valid, missing                      int
	p, r                                [6]int
	onlyP, onlyR, both, neither, lo, hi int
}

func success(v result) int {
	if v == done {
		return 1
	}
	return 0
}
func (s *pairStats) add(p, r result) {
	delta := success(p) - success(r)
	s.lo += delta
	s.hi += delta
	if p == fail {
		s.hi++
	}
	if r == fail {
		s.lo--
	}
	if p == fail || r == fail {
		s.missing++
		return
	}
	s.valid++
	s.p[p]++
	s.r[r]++
	switch {
	case p == done && r == done:
		s.both++
	case p == done:
		s.onlyP++
	case r == done:
		s.onlyR++
	default:
		s.neither++
	}
}
func pp(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}
func (s pairStats) row(name string) string {
	return fmt.Sprintf("| %s | %d | %d / %d | %+.2f | %d / %d | %d / %d | %d / %d |\n", name, s.valid, s.p[done], s.r[done], pp(s.p[done]-s.r[done], s.valid), s.p[early], s.r[early], s.p[surplus], s.r[surplus], s.p[exit], s.r[exit])
}

type source struct{ n, p, r int }
type reportData struct {
	meta                                                          metadata
	all                                                           pairStats
	levels                                                        [3]pairStats
	byOrder                                                       map[string]*pairStats
	bySource                                                      [roots]source
	calls, failures, inputs, outputs, repeated, different, unique int
}

// The runner writes one canonical JSON value per line. Re-encoding also
// rejects missing fields, duplicated names and unrecognized data.
func decode(in io.Reader, tasks []task, hash string) (reportData, error) {
	x := reportData{byOrder: map[string]*pairStats{}}
	for _, o := range orders {
		x.byOrder[o] = new(pairStats)
	}
	scan := bufio.NewScanner(in)
	read := func(v any) error {
		if !scan.Scan() {
			return errors.New("incomplete experiment")
		}
		if err := json.Unmarshal(scan.Bytes(), v); err != nil {
			return err
		}
		canonical, e := json.Marshal(v)
		if e != nil || !bytes.Equal(canonical, scan.Bytes()) {
			return errors.New("invalid row encoding")
		}
		return nil
	}
	if e := read(&x.meta); e != nil {
		return x, e
	}
	h := x.meta
	if h.Design != design || h.Deck != hash || h.Started.IsZero() || h.Paths != len(tasks) || len(tasks) != roots*12 || h.Threads != 2 || !basename.MatchString(h.Model) || !sha.MatchString(h.Product) || !sha.MatchString(h.Runtime) || !sha.MatchString(h.Weights) {
		return x, errors.New("wrong model or plan metadata")
	}
	type seen struct {
		count     int
		letter    string
		different bool
	}
	choices := map[string]seen{}
	build := ""
	var p, r result
	for i, t := range tasks {
		var row logRow
		if e := read(&row); e != nil {
			return x, fmt.Errorf("path %d: %w", i+1, e)
		}
		end, e := t.evaluate(row)
		if e != nil {
			return x, fmt.Errorf("path %d: %w", i+1, e)
		}
		for _, a := range row.Steps {
			x.calls++
			if a.Failed {
				x.failures++
				if x.failures >= 3 {
					return x, errors.New("experiment had to stop")
				}
				continue
			}
			if a.Prompt < 1 || a.Prompt > 2048 || a.Produced < 1 || a.Produced > 5 || !basename.MatchString(a.Build) || build != "" && a.Build != build {
				return x, errors.New("unexpected inference metadata")
			}
			build = a.Build
			x.inputs += a.Prompt
			x.outputs += a.Produced
			y := choices[a.SHA]
			if y.count > 0 && a.Choice != y.letter {
				y.different = true
			}
			y.letter = a.Choice
			y.count++
			choices[a.SHA] = y
		}
		if t.Display {
			p = end
		} else {
			r = end
		}
		if i%2 == 1 {
			x.all.add(p, r)
			x.levels[len(t.cards)-1].add(p, r)
			x.byOrder[t.Order].add(p, r)
			if p != fail && r != fail {
				src := &x.bySource[t.Source-1]
				src.n++
				src.p += success(p)
				src.r += success(r)
			}
		}
	}
	if scan.Scan() {
		return x, errors.New("extra result")
	}
	x.unique = len(choices)
	for _, y := range choices {
		if y.count > 1 {
			x.repeated++
		}
		if y.different {
			x.different++
		}
	}
	return x, scan.Err()
}

func (x reportData) summary() string {
	var b strings.Builder
	s := x.all
	fmt.Fprintf(&b, "\n## %s\n\n", x.meta.Model)
	b.WriteString("| 分层 | 完整对 | 办结 P / R | 差值 | 提前通过 P / R | 多余复测 P / R | 退出 P / R |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	b.WriteString(s.row("全部"))
	for i, v := range x.levels {
		b.WriteString(v.row(fmt.Sprintf("需复测 %d 次", i)))
	}
	for _, o := range orders {
		b.WriteString(x.byOrder[o].row(o))
	}
	n := s.valid + s.missing
	fmt.Fprintf(&b, "\n全部 %d 对中，双方办结 %d 对，仅 P 办结 %d 对，仅 R 办结 %d 对，均未办结 %d 对，缺失 %d 对。将缺失计入预设分母后，组差范围为 %+.2f 至 %+.2f 个百分点。\n", n, s.both, s.onlyP, s.onlyR, s.neither, s.missing, pp(s.lo, n), pp(s.hi, n))
	pos, eq, neg, inc, allP, allR := 0, 0, 0, 0, 0, 0
	for _, a := range x.bySource {
		if a.n != 6 {
			inc++
			continue
		}
		if a.p > a.r {
			pos++
		} else if a.r > a.p {
			neg++
		} else {
			eq++
		}
		if a.p == 6 {
			allP++
		}
		if a.r == 6 {
			allR++
		}
	}
	fmt.Fprintf(&b, "\n按原单比较六种排列的办结数，P 较高 %d 张、相同 %d 张、R 较高 %d 张，缺少完整排列 %d 张。六种排列全部办结的原单有 P %d 张、R %d 张。\n", pos, eq, neg, inc, allP, allR)
	fmt.Fprintf(&b, "\n实际调用 %d 次，技术失败 %d 次。有效调用中输入 %d、输出 %d 个令牌。不同题面 %d 种，重复出现 %d 种，其中回答曾不一致 %d 种。权重摘要为 `%s`。\n", x.calls, x.failures, x.inputs, x.outputs, x.unique, x.repeated, x.different, x.meta.Weights)
	return b.String()
}
func render(files []string, tasks []task, hash string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# 有退出选项的工单办结\n\n[预设规程](../docs/workflow-protocol.md) · [运行条件](../docs/inference.md) · [逐条路径](workflow/)\n\n候选题面与路径计划 SHA-256 为 `%s`。共 96 张原单，每模型 576 对。P 额外显示待核量，R 仅展示移交和已核数。主指标为完整配对正确办结率之差 P−R，单位为百分点。a 为通过，r 为复测，s 为暂不处理，三字母给出按钮从前到后的顺序。办结只计完成必要复测并在核齐后立即通过的路径。\n", hash)
	weights := map[string]bool{}
	for _, file := range files {
		f, e := os.Open(file)
		if e != nil {
			return e
		}
		x, e := decode(f, tasks, hash)
		if e = errors.Join(e, f.Close()); e != nil {
			return fmt.Errorf("%s: %w", file, e)
		}
		if weights[x.meta.Weights] {
			return errors.New("duplicate model weights")
		}
		weights[x.meta.Weights] = true
		b.WriteString(x.summary())
	}
	_, err := io.WriteString(os.Stdout, b.String())
	return err
}
