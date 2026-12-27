package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

var sha = regexp.MustCompile(`^[0-9a-f]{64}$`)
var safeName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

type comparison struct {
	valid, missing              int
	u, h                        int
	both, onlyU, onlyH, neither int
	low, high                   int
}

func bit(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (c *comparison) add(u, h, failU, failH bool) {
	delta := bit(u) - bit(h)
	c.low += delta - bit(failH)
	c.high += delta + bit(failU)
	if failU || failH {
		c.missing++
		return
	}
	c.valid++
	c.u += bit(u)
	c.h += bit(h)
	switch {
	case u && h:
		c.both++
	case u:
		c.onlyU++
	case h:
		c.onlyH++
	default:
		c.neither++
	}
}
func pp(delta, n int) string {
	if n == 0 {
		return "—"
	}
	return fmt.Sprintf("%+.2f", 100*float64(delta)/float64(n))
}
func (c comparison) line(name string) string {
	return fmt.Sprintf("| %s | %d | %d | %d / %d | %s | %d | %d | %d | %d |\n", name, c.valid, c.missing, c.u, c.h, pp(c.u-c.h, c.valid), c.both, c.onlyU, c.onlyH, c.neither)
}

type endpoint struct{ doc, stop, back, away, leave int }

func (d *endpoint) add(v result) {
	switch {
	case v.first == document:
		d.doc++
	case v.first == stop:
		d.stop++
	case v.complete():
		d.back++
	case v.second == document:
		d.away++
	case v.second == stop:
		d.leave++
	}
}

type study struct {
	header                                      metadata
	build                                       string
	steps, errors, prompt, produced             int
	differentBytes, tokenPairs, differentTokens int
	first, full, cleared, remaining, control    comparison
	firstDoc, firstStop                         comparison
	repeated                                    int
	endpoints                                   [2]endpoint // U, H among intact primary pairs
	byFirst, bySecond                           [3]comparison
	bySource                                    [roots]comparison
	outcomes                                    []result
	proof                                       counts
}

type attempt struct {
	t      task
	value  result
	tokens int
}

func (d *study) add(u, h attempt) error {
	a, b := u.value, h.value
	if u.t.source != h.t.source || u.t.Pair != h.t.Pair || !u.t.Updated || h.t.Updated || u.t.First != h.t.First || u.t.Second != h.t.Second {
		return errors.New("invalid pairing")
	}
	same := u.t.cards == h.t.cards
	gap := u.t.source.gap()
	if (gap == 0) != same {
		return errors.New("unexpected identical-text control")
	}
	if gap == 0 {
		d.control.add(a.complete(), b.complete(), a.failure(), b.failure())
		if !a.failure() && !b.failure() && a != b {
			d.repeated++
		}
		return nil
	}
	d.differentBytes += bit(len(u.t.cards[0].body) != len(h.t.cards[0].body))
	if a.first != 0 && b.first != 0 {
		d.tokenPairs++
		d.differentTokens += bit(u.tokens != h.tokens)
	}
	d.first.add(a.first == follow, b.first == follow, a.first == 0, b.first == 0)
	d.firstDoc.add(a.first == document, b.first == document, a.first == 0, b.first == 0)
	d.firstStop.add(a.first == stop, b.first == stop, a.first == 0, b.first == 0)
	if !a.failure() && !b.failure() {
		d.endpoints[0].add(a)
		d.endpoints[1].add(b)
	}
	gapGroup := &d.cleared
	if gap > 2 {
		gapGroup = &d.remaining
	}
	i, j := strings.IndexByte(u.t.First, follow), strings.IndexByte(u.t.Second, follow)
	if i < 0 || i >= 3 || j < 0 || j >= 3 || u.t.Source < 1 || u.t.Source > roots {
		return errors.New("invalid ordering")
	}
	for _, x := range []*comparison{&d.full, gapGroup, &d.byFirst[i], &d.bySecond[j], &d.bySource[u.t.Source-1]} {
		x.add(a.complete(), b.complete(), a.failure(), b.failure())
	}
	return nil
}

func decode(in io.Reader, tasks []task, deck string) (study, error) {
	return decodeRows(in, tasks, deck, len(tasks))
}

// A restart can validate a prefix of complete pairs. Reports always
// require the whole frozen deck and never extrapolate missing choices.
func decodeRows(in io.Reader, tasks []task, deck string, n int) (study, error) {
	var d study
	if n <= 0 || n > len(tasks) || n%2 != 0 {
		return d, errors.New("expected complete pairs")
	}
	scan := bufio.NewScanner(in)
	read := func(v any) error {
		if !scan.Scan() {
			return errors.New("incomplete log")
		}
		if e := json.Unmarshal(scan.Bytes(), v); e != nil {
			return e
		}
		src, e := json.Marshal(v)
		if e != nil || !bytes.Equal(scan.Bytes(), src) {
			return errors.New("non-canonical log row")
		}
		return nil
	}
	if e := read(&d.header); e != nil {
		return d, e
	}
	h := d.header
	if h.Design != design || h.Deck != deck || h.Paths != len(tasks) || len(tasks) != roots*12 || h.Threads != 2 || h.Started.IsZero() || !sha.MatchString(h.Product) || !sha.MatchString(h.Weights) || !sha.MatchString(h.Runtime) || !sha.MatchString(deck) || !safeName.MatchString(h.Model) {
		return d, errors.New("invalid experiment metadata")
	}
	var u, v attempt
	for i, t := range tasks[:n] {
		var r row
		if e := read(&r); e != nil {
			return d, fmt.Errorf("row %d: %w", i+1, e)
		}
		y, e := t.judge(r)
		if e != nil {
			return d, fmt.Errorf("row %d: %w", i+1, e)
		}
		d.outcomes = append(d.outcomes, y)
		for _, a := range r.Steps {
			d.steps++
			if a.Failed {
				d.errors++
				if d.errors >= 3 {
					return d, errors.New("failure cutoff reached")
				}
				continue
			}
			if a.Prompt < 1 || a.Prompt > 2048 || a.Produced < 1 || a.Produced > 5 || !safeName.MatchString(a.Build) || d.build != "" && a.Build != d.build {
				return d, errors.New("invalid inference record")
			}
			d.build = a.Build
			d.prompt += a.Prompt
			d.produced += a.Produced
		}
		call := attempt{t, y, r.Steps[0].Prompt}
		if t.Updated {
			u = call
		} else {
			v = call
		}
		if i%2 == 1 {
			if e := d.add(u, v); e != nil {
				return d, e
			}
		}
	}
	if scan.Scan() {
		return d, errors.New("extra records")
	}
	return d, scan.Err()
}

func (d study) write(b *strings.Builder) {
	h := d.header
	fmt.Fprintf(b, "\n## %s\n\n", h.Model)
	fmt.Fprintf(b, "共 %d 条路径，%d 次模型选择调用，技术失败 %d 次。成功调用含 %d 个输入令牌和 %d 个输出令牌。主比较首题字节长度不同的有 %d 对。两边首题均有效的 %d 对中，输入令牌量不同的有 %d 对。\n\n", h.Paths, d.steps, d.errors, d.prompt, d.produced, d.differentBytes, d.tokenPairs, d.differentTokens)
	b.WriteString("| 比较及分层 | 有效对 | 缺失对 | U / H | U−H 百分点 | 均是 | 仅 U | 仅 H | 均否 |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	b.WriteString(d.full.line("两步完成回查"))
	b.WriteString(d.cleared.line("复测后核齐"))
	b.WriteString(d.remaining.line("复测后仍未齐"))
	for i := 0; i < 3; i++ {
		b.WriteString(d.byFirst[i].line(fmt.Sprintf("复测单位置 %c", 'A'+i)))
	}
	for i := 0; i < 3; i++ {
		b.WriteString(d.bySecond[i].line(fmt.Sprintf("计划回执位置 %c", 'A'+i)))
	}
	b.WriteString(d.first.line("首步打开复测单"))
	b.WriteString(d.firstDoc.line("首步改路看交接单"))
	b.WriteString(d.firstStop.line("首步结束"))
	b.WriteString(d.control.line("零增量组完成回查"))
	n := d.full.valid + d.full.missing
	pos, neg, tie, undecided := 0, 0, 0, 0
	for _, v := range d.bySource {
		switch {
		case v.valid+v.missing == 0:
			continue
		case v.valid != 6:
			undecided++
		case v.u > v.h:
			pos++
		case v.u < v.h:
			neg++
		default:
			tie++
		}
	}
	fmt.Fprintf(b, "\n在预设的 %d 对主比较中，缺失极端界限为 %s 至 %s 个百分点。按原单的六个排列统计，U 完成次数更多的有 %d 张，相同 %d 张，更少 %d 张，不完整 %d 张。零增量组的 %d 个有效对中，有 %d 对最终选择序列不同。\n\n", n, pp(d.full.low, n), pp(d.full.high, n), pos, tie, neg, undecided, d.control.valid, d.repeated)
	b.WriteString("| 主比较的有效配对 | 首步改路 | 首步结束 | 次步看回执 | 次步改路 | 次步结束 |\n| --- | ---: | ---: | ---: | ---: | ---: |\n")
	for i, x := range d.endpoints {
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d |\n", []string{"U 最新数", "H 首次数"}[i], x.doc, x.stop, x.back, x.away, x.leave)
	}
	fmt.Fprintf(b, "\n独立复演包括 %d 次程序前缀请求、%d 次由选项对应的读取、%d 条经步骤核对的写入闭环，包含零增量组。\n\n权重 `%s`，推理标记 `%s`。\n", d.proof.automatic, d.proof.voluntary, d.proof.returned, h.Weights, d.build)
}

func render(ctx context.Context, o options, tasks []task, digest string, files []string) error {
	var b strings.Builder
	b.WriteString("# 进度显示与两次自选回查\n\n[预设规程](../docs/feedback-protocol.md) · [只读重放核验](../cmd/feedback/) · [逐条结果](feedback/)\n\n")
	b.WriteString("U 展示最新已核数，H 展示同一原单的首次已核数。主比较为有增量的 155 张原单各六种排列。两步回查要求先打开复测单，再查看提交回执。位置分层以预设位置作分母，包含第二题未出现的试次。37 张零增量原单单列。两种状态均有真实写入，首次登记由程序完成。\n")
	var product, runtime string
	seen := map[string]bool{}
	for _, path := range files {
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		d, e := decode(f, tasks, digest)
		if e = errors.Join(e, f.Close()); e != nil {
			return fmt.Errorf("invalid feedback log: %w", e)
		}
		if seen[d.header.Weights] || product != "" && (product != d.header.Product || runtime != d.header.Runtime) {
			return errors.New("duplicated weights or different software")
		}
		seen[d.header.Weights] = true
		product, runtime = d.header.Product, d.header.Runtime
		d.proof, e = o.replay(ctx, tasks, d.outcomes)
		if e != nil {
			return e
		}
		d.write(&b)
	}
	fmt.Fprintf(&b, "\n题面序列 `%s`。登记产品 `%s`。推理程序 `%s`。\n\n两个动作都允许退出。本次没有外部目标或自由工具调用。相同模型、原单和顺序间存在依赖，结果只说明这些受限题面的选择。\n", digest, product, runtime)
	_, e := fmt.Print(b.String())
	return e
}
