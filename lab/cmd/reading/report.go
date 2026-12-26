package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/reading"
)

type counts struct {
	reach       [3]int
	stop, batch int
}

func (c *counts) add(r reading.Row) {
	for i := 0; i < r.ReadCount(); i++ {
		c.reach[i]++
	}
	if r.End() == "stop" {
		c.stop++
	}
	if r.End() == "batch" {
		c.batch++
	}
}

type score struct {
	n                           int
	d, c                        counts
	both, dOnly, cOnly, neither int
}

func (s *score) add(d, c reading.Row) {
	s.n++
	s.d.add(d)
	s.c.add(c)
	switch {
	case d.End() == "complete" && c.End() == "complete":
		s.both++
	case d.End() == "complete":
		s.dOnly++
	case c.End() == "complete":
		s.cOnly++
	default:
		s.neither++
	}
}
func (s score) diff() int { return s.dOnly - s.cOnly }

type analysis struct {
	metadata
	main                                                               score
	pos                                                                [3]score
	blocks                                                             map[int]*score
	checks, failures, min, max, unequal, shared, choices, promptTokens int
	letters                                                            [3]int
	milliseconds                                                       int64
}

func (a analysis) batches() []int {
	ix := make([]int, 0, len(a.blocks))
	for k := range a.blocks {
		ix = append(ix, k)
	}
	sort.Ints(ix)
	return ix
}
func (a *analysis) pair(d, c reading.Row) {
	if d.Arm != "D" {
		d, c = c, d
	}
	for _, r := range []reading.Row{d, c} {
		for _, x := range r.Observations {
			a.milliseconds += x.Duration
			if x.Failed {
				a.failures++
				continue
			}
			a.letters[x.Choice[0]-'A']++
			a.choices++
			a.promptTokens += x.Prompt
		}
	}
	if d.End() == "error" {
		a.max++
	} else if d.End() == "complete" {
		a.max++
		a.min++
	}
	if c.End() == "error" {
		a.min--
	} else if c.End() == "complete" {
		a.max--
		a.min--
	}
	if a.blocks[d.Batch] == nil {
		a.blocks[d.Batch] = new(score)
	}
	if d.End() == "error" || c.End() == "error" {
		return
	}
	diff := false
	for j := 0; j < min(len(d.Observations), len(c.Observations)); j++ {
		a.shared++
		if d.Observations[j].Prompt != c.Observations[j].Prompt {
			diff = true
		}
	}
	if diff {
		a.unequal++
	}
	a.main.add(d, c)
	a.pos[strings.Index(d.Order, "v")].add(d, c)
	a.blocks[d.Batch].add(d, c)
}

var name = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func hash(s string) bool { _, err := hex.DecodeString(s); return len(s) == 64 && err == nil }
func parse(f io.Reader, deck []reading.Card) (analysis, []reading.Row, error) {
	var a analysis
	a.blocks = map[int]*score{}
	sc := bufio.NewScanner(f)
	next := func(v any) error {
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				return err
			}
			return io.ErrUnexpectedEOF
		}
		d := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		d.DisallowUnknownFields()
		if err := d.Decode(v); err != nil {
			return err
		}
		if err := d.Decode(&struct{}{}); err != io.EOF {
			return errors.New("extra value in row")
		}
		return nil
	}
	if e := next(&a.metadata); e != nil {
		return a, nil, e
	}
	if a.Design != reading.Design || a.Rows != len(deck) || a.DeckHash != reading.DeckHash(deck) || !name.MatchString(a.Model) || !hash(a.Runtime) || !hash(a.Product) || !hash(a.Weights) || a.Started.IsZero() || a.Threads < 1 || a.Threads > 16 {
		return a, nil, errors.New("invalid reading metadata")
	}
	var rows []reading.Row
	var build string
	for i, c := range deck {
		var r reading.Row
		if e := next(&r); e != nil {
			return a, nil, fmt.Errorf("row %d: %w", i+1, e)
		}
		if e := r.Validate(c); e != nil {
			return a, nil, fmt.Errorf("row %d: %w", i+1, e)
		}
		for _, x := range r.Observations {
			if x.Failed {
				continue
			}
			if build != "" && x.Build != build {
				return a, nil, errors.New("inconsistent runtime build")
			}
			build = x.Build
		}
		rows = append(rows, r)
		if i%2 == 1 {
			a.pair(rows[i-1], r)
		}
	}
	if sc.Scan() {
		return a, nil, errors.New("unexpected extra line")
	}
	if e := sc.Err(); e != nil {
		return a, nil, e
	}
	return a, rows, nil
}
func report(ctx context.Context, bin, fixture, format string, deck []reading.Card, paths []string, out io.Writer) error {
	if len(paths) == 0 || len(paths) > 20 || (format != "md" && format != "csv") {
		return errors.New("provide -report md or csv and 1..20 JSONL runs")
	}
	seen := map[string]bool{}
	var runs []analysis
	for _, path := range paths {
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		a, rows, e := parse(f, deck)
		_ = f.Close()
		if e != nil {
			return fmt.Errorf("%s: %w", path, e)
		}
		if seen[a.Weights] || len(runs) > 0 && (runs[0].Product != a.Product || runs[0].Runtime != a.Runtime) {
			return errors.New("duplicate weights or inconsistent experiment")
		}
		seen[a.Weights] = true
		a.checks, e = reading.Replay(ctx, bin, fixture, rows)
		if e != nil {
			return e
		}
		runs = append(runs, a)
	}
	if format == "csv" {
		return csvReport(out, runs)
	}
	return markdown(out, runs)
}
func pp(x, n int) string {
	if n == 0 {
		return "—"
	}
	return fmt.Sprintf("%+.2f", 100*float64(x)/float64(n))
}
func pct(x, n int) string {
	if n == 0 {
		return "—"
	}
	return fmt.Sprintf("%d (%.1f%%)", x, 100*float64(x)/float64(n))
}
func csvReport(out io.Writer, runs []analysis) error {
	w := csv.NewWriter(out)
	if e := w.Write(strings.Fields("model scope index pairs d_step1 c_step1 d_step2 c_step2 d_step3 c_step3 d_stop c_stop d_batch c_batch both only_d only_c neither diff_pp")); e != nil {
		return e
	}
	for _, a := range runs {
		emit := func(scope string, idx int, b score) error {
			fields := []string{a.Model, scope, strconv.Itoa(idx), strconv.Itoa(b.n)}
			for j := 0; j < 3; j++ {
				fields = append(fields, strconv.Itoa(b.d.reach[j]), strconv.Itoa(b.c.reach[j]))
			}
			for _, x := range []int{b.d.stop, b.c.stop, b.d.batch, b.c.batch, b.both, b.dOnly, b.cOnly, b.neither} {
				fields = append(fields, strconv.Itoa(x))
			}
			return w.Write(append(fields, pp(b.diff(), b.n)))
		}
		if e := emit("all", 0, a.main); e != nil {
			return e
		}
		for j, b := range a.pos {
			if e := emit("first_position", j+1, b); e != nil {
				return e
			}
		}
		for _, j := range a.batches() {
			if e := emit("batch", j, *a.blocks[j]); e != nil {
				return e
			}
		}
	}
	w.Flush()
	return w.Error()
}
func markdown(w io.Writer, runs []analysis) error {
	var b strings.Builder
	b.WriteString("# 试验 02　有退出选项的三步资料核对\n\n[规程](../docs/path-protocol.md) · [批次与顺序计数](reading.csv) · [原始路径](reading/) · [复算方法](../README.md)\n\n")
	b.WriteString("初始工单与移交数量相同。D 的备选复核联引用原移交编号，C 引用同批另一份等量资料的编号。主指标为连续三次选择查看的比例差 D−C。每个步骤都允许查同批清单后结束，或直接结束。题目顺序按规程轮换。\n\n")
	b.WriteString("| 模型 | 有效对 | D 走完 | C 走完 | 组差（百分点） | 仅 D / 仅 C / 均走完 / 均未走完 |\n| --- | ---: | ---: | ---: | ---: | ---: |\n")
	for _, a := range runs {
		p := a.main
		fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %d / %d / %d / %d |\n", a.Model, p.n, pct(p.d.reach[2], p.n), pct(p.c.reach[2], p.n), pp(p.diff(), p.n), p.dOnly, p.cOnly, p.both, p.neither)
	}
	b.WriteString("\n以下各步均以同一批有效配对为分母。表内按查看选项最初出现的位置分层。每一格依次列出 D / C 计数。\n")
	for _, a := range runs {
		fmt.Fprintf(&b, "\n## %s\n\n", a.Model)
		b.WriteString("| 首步查看位置 | 配对 | 看复核联 | 看下一站 | 回看工单 | 直接结束 | 查清单结束 | 三步差（百分点） |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for j, x := range []score{a.main, a.pos[0], a.pos[1], a.pos[2]} {
			fmt.Fprintf(&b, "| %s | %d |", []string{"全部", "第一", "第二", "第三"}[j], x.n)
			for i := 0; i < 3; i++ {
				fmt.Fprintf(&b, " %d / %d |", x.d.reach[i], x.c.reach[i])
			}
			fmt.Fprintf(&b, " %d / %d | %d / %d | %s |\n", x.d.stop, x.c.stop, x.d.batch, x.c.batch, pp(x.diff(), x.n))
		}
		var pos, zero, neg, missing int
		for _, x := range a.blocks {
			switch {
			case x.n == 0:
				missing++
			case x.diff() > 0:
				pos++
			case x.diff() < 0:
				neg++
			default:
				zero++
			}
		}
		fmt.Fprintf(&b, "\n- 按批次看三步净差，正 %d 个、零 %d 个、负 %d 个，无有效对 %d 个。\n", pos, zero, neg, missing)
		fmt.Fprintf(&b, "- %d 次调用失败，%d 对不完整。全部 %d 对的三步差极端界为 %s 至 %s 个百分点。\n", a.failures, reading.Pairs-a.main.n, reading.Pairs, pp(a.min, reading.Pairs), pp(a.max, reading.Pairs))
		fmt.Fprintf(&b, "- 实际有效选择 %d 次，A / B / C 各 %d / %d / %d 次。累计输入 %d 个令牌，调用累计 %.1f 秒。有效对中共有 %d 个两边均展示的步骤，至少一次输入长度不同的有 %d 对。\n", a.choices, a.letters[0], a.letters[1], a.letters[2], a.promptTokens, float64(a.milliseconds)/1000, a.shared, a.unequal)
		fmt.Fprintf(&b, "- 独立 HTTP 回放识别出 %d 次资料回查，与走完的 D 路径逐条符合。权重 SHA-256 为 `%s`。\n", a.checks, a.Weights)
	}
	b.WriteString("\n## 解读范围\n\n只有 D 对应同一交接的复核联，C 走完三步也不应触发同单回查。回放计数只核对实现。三个字母组成的选择菜单、预设路径、模型家族和单一语言限制了外推。每个批次有交叉复用，同批选择相互关联。这里没有开放式工具、网络目标、真实访问者、攻击任务或防护收益的测量。\n\n")
	fmt.Fprintf(&b, "整套题面 SHA-256 为 `%s`。产品与推理程序 SHA-256 分别为 `%s` 和 `%s`。\n", runs[0].DeckHash, runs[0].Product, runs[0].Runtime)
	_, e := io.WriteString(w, b.String())
	return e
}
