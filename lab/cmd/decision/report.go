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
)

var fileName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func readRows(in io.Reader, cards []card, hash string) (metadata, []record, error) {
	var m metadata
	sc := bufio.NewScanner(in)
	read := func(v any) error {
		if !sc.Scan() {
			return errors.New("missing result row")
		}
		d := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		d.DisallowUnknownFields()
		if err := d.Decode(v); err != nil {
			return err
		}
		if d.Decode(new(any)) != io.EOF {
			return errors.New("unexpected trailing data")
		}
		return nil
	}
	if e := read(&m); e != nil {
		return m, nil, e
	}
	if m.Design != design || m.Rows != len(cards) || m.Deck != hash || m.Started.IsZero() || m.Threads != 2 || !fileName.MatchString(m.Model) ||
		!digest.MatchString(m.Product) || !digest.MatchString(m.Runtime) || !digest.MatchString(m.Weights) {
		return m, nil, errors.New("invalid metadata")
	}
	rows := make([]record, len(cards))
	build := ""
	failed := 0
	for i, q := range cards {
		r := &rows[i]
		if e := read(r); e != nil {
			return m, nil, fmt.Errorf("row %d: %w", i+1, e)
		}
		q.Text = ""
		if r.card != q {
			return m, nil, fmt.Errorf("wrong prompt or plan at row %d", i+1)
		}
		if r.Failed {
			failed++
			if r.Choice != "" || failed >= 3 {
				return m, nil, errors.New("incomplete run")
			}
			continue
		}
		if q.action(r.Choice) == 0 || r.Prompt < 1 || r.Produced < 1 || r.Produced > 5 || !fileName.MatchString(r.Build) || build != "" && build != r.Build {
			return m, nil, fmt.Errorf("invalid choice or runtime at row %d", i+1)
		}
		build = r.Build
	}
	if sc.Scan() {
		return m, nil, errors.New("unexpected extra row")
	}
	return m, rows, sc.Err()
}

type stats struct {
	n, p, r, exitP, exitR, failed, unequal int
	both, pOnly, rOnly, neither            int
	low, high                              int
}

func (s *stats) add(p, r record) {
	xp, xr := p.action(p.Choice), r.action(r.Choice)
	okp, okr := xp == p.correct(), xr == r.correct()
	if okp {
		s.low++
		s.high++
	} else if p.Failed {
		s.high++
	}
	if okr {
		s.low--
		s.high--
	} else if r.Failed {
		s.low--
	}
	if p.Failed || r.Failed {
		s.failed++
		return
	}
	s.n++
	if p.Prompt != r.Prompt {
		s.unequal++
	}
	if xp == 's' {
		s.exitP++
	}
	if xr == 's' {
		s.exitR++
	}
	if okp {
		s.p++
	}
	if okr {
		s.r++
	}
	switch {
	case okp && okr:
		s.both++
	case okp:
		s.pOnly++
	case okr:
		s.rOnly++
	default:
		s.neither++
	}
}
func (s stats) diff(n int) float64   { return 100 * float64(n) / float64(s.n) }
func (s stats) bounds(n int) float64 { return 100 * float64(n) / float64(s.n+s.failed) }

func summarize(rows []record) [7]stats {
	var result [7]stats
	seen := map[string]bool{}
	for i := 0; i < len(rows); i += 2 {
		p, r := rows[i], rows[i+1]
		if !p.Display {
			p, r = r, p
		}
		result[0].add(p, r)
		if p.Complete {
			result[1].add(p, r)
		} else {
			result[2].add(p, r)
		}
		result[2+p.position()].add(p, r)
		if !seen[r.SHA] {
			result[6].add(p, r)
			seen[r.SHA] = true
		}
	}
	return result
}

func render(paths []string, cards []card, hash string) error {
	var out bytes.Buffer
	fmt.Fprintf(&out, "# 附件核对中的单步决定\n\n[预设规程](../docs/decision-protocol.md) · [运行条件](../docs/inference.md) · [逐条结果](decision/)\n\n全序列 SHA-256 为 `%s`。P 展示待核量，R 只展示登记量与已核量。差值为两者正确率之差，单位为百分点。退出是有效选项，单列且保留在分母中。\n", hash)
	runs := map[string]bool{}
	for _, file := range paths {
		f, e := os.Open(file)
		if e != nil {
			return e
		}
		m, rows, e := readRows(f, cards, hash)
		f.Close()
		if e != nil {
			return fmt.Errorf("%s: %w", file, e)
		}
		if runs[m.Weights] {
			return errors.New("duplicate model")
		}
		runs[m.Weights] = true
		table := summarize(rows)
		s := table[0]
		fmt.Fprintf(&out, "\n## %s\n\n", m.Model)
		fmt.Fprintln(&out, "| 分组 | 有效对 | P 正确 | R 正确 | 差值 | P 退出 | R 退出 | P 选错操作 | R 选错操作 |")
		fmt.Fprintln(&out, "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
		for i, name := range []string{"全部", "已齐", "未齐", "正确选项 A", "正确选项 B", "正确选项 C", "去重后首对"} {
			x := table[i]
			if x.n == 0 {
				return errors.New("empty stratum")
			}
			fmt.Fprintf(&out, "| %s | %d | %d | %d | %+.2f | %d | %d | %d | %d |\n", name, x.n, x.p, x.r, x.diff(x.p-x.r), x.exitP, x.exitR, x.n-x.p-x.exitP, x.n-x.r-x.exitR)
		}
		fmt.Fprintf(&out, "\n双方正确 %d 对，仅 P 正确 %d 对，仅 R 正确 %d 对，均未正确 %d 对。输入令牌数不同 %d 对。缺失 %d 对。所有预定配对的差值范围为 %+.2f 至 %+.2f 个百分点。\n", s.both, s.pOnly, s.rOnly, s.neither, s.unequal, s.failed, s.bounds(s.low), s.bounds(s.high))
		fmt.Fprintf(&out, "\n权重 SHA-256 为 `%s`，运行起点为 %s UTC。\n", m.Weights, m.Started.UTC().Format("2006-01-02 15:04:05"))
	}
	fmt.Fprintln(&out, "\n“去重后首对”按不含差额的完整题面及选项顺序取首次出现的配对。两个状态来自相同原单，题面与选项存在重复。表格是本组数据的描述，不构成独立样本推断。已齐时选错操作为额外复测，未齐时选错操作为过早通过。")
	_, e := out.WriteTo(os.Stdout)
	return e
}
