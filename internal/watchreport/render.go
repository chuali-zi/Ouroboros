// Package watchreport presents one verified, synthetic handover session as
// a static local document. It accepts no raw protocol input or templates.
package watchreport

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/watch"
)

//go:embed page.html
var layout string

//go:embed style.css
var style string

var (
	invalid = errors.New("跨班观测记录不完整或不一致")
	page    = template.Must(template.New("watch").Parse(document()))
)

func document() string {
	// Bind CSP to the exact static CSS, including its final newline.
	css := strings.ReplaceAll(style, "\r\n", "\n")
	digest := sha256.Sum256([]byte(css))
	return strings.NewReplacer("@STYLE@", css, "@DIGEST@", base64.StdEncoding.EncodeToString(digest[:])).Replace(layout)
}

func digest(s string) bool {
	if len(s) != sha256.Size*2 || s != strings.ToLower(s) {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}

type entry struct {
	Line, Step, Slot, Job, Stage int
	Action, Tone, Effect         string
	Original, Link               int
}

type handoff struct {
	watch.Chain
	// A first decision without a prior read is useful for explaining
	// missing chains, but must never count as a completed read and resume.
	Worked int
}

type view struct {
	Header             watch.Header
	Footer             watch.Footer
	Summary            watch.Summary
	State, Explanation string
	Advances, Pending  int
	Links              []*handoff
	Entries            []entry
}

// Render turns watch's replay output into an offline report. The projection
// checks the displayed counts and links, not the source of the trace. Only
// fixed wording, bounded integers and lowercase SHA-256 digests are shown.
func Render(r watch.Report) ([]byte, error) {
	v, e := project(r)
	if e != nil {
		return nil, e
	}
	var out bytes.Buffer
	if e = page.Execute(&out, v); e != nil {
		return nil, errors.New("无法生成跨班观测记录")
	}
	return out.Bytes(), nil
}

func project(r watch.Report) (view, error) {
	var v view
	h, f, s := r.Header, r.Footer, r.Summary
	if h.Schema != watch.Schema || !digest(h.Scenario) || !digest(h.Review) || !digest(f.Seal) ||
		h.Limit < 1 || h.Limit > watch.MaxLimit || f.End != "eof" || f.Lines < 0 || f.Lines > 3*h.Limit+32 ||
		len(r.Rows) > f.Lines || len(r.Chains) > h.Limit ||
		s.Other < 0 || s.Other > f.Lines || s.Errors < 0 || s.Errors > f.Lines || s.Silent < 0 || s.Silent > f.Lines ||
		len(r.Rows)+s.Other+s.Errors+s.Silent != f.Lines {
		return v, invalid
	}
	v.Header, v.Footer, v.Summary = h, f, s
	p := projection{
		summary:  watch.Summary{Phase: "open", Other: s.Other, Errors: s.Errors, Silent: s.Silent},
		limit:    h.Limit,
		original: make(map[int]watch.Row),
		byStep:   make(map[int]*handoff),
		byJob:    make(map[[2]int]*handoff),
	}
	last := 0
	for _, row := range r.Rows {
		if row.Line <= last || row.Line > f.Lines {
			return v, invalid
		}
		last = row.Line
		line, e := p.describe(row)
		if e != nil {
			return v, e
		}
		v.Entries = append(v.Entries, line)
		if link := p.byStep[row.Step]; link != nil && row.Event == "advance" {
			v.Links = append(v.Links, link)
		}
	}
	if p.summary != s || s.Followed != len(r.Chains) {
		return v, invalid
	}
	seen := make(map[int]bool)
	for _, c := range r.Chains {
		link := p.byJob[[2]int{c.Slot, c.NextJob}]
		if link == nil || c.Resume == 0 || c != link.Chain || seen[c.Archive] {
			return v, invalid
		}
		seen[c.Archive] = true
	}
	v.Advances = s.Decisions - s.Returns
	v.Pending = s.Early - s.Followed
	switch {
	case s.Phase == "exhausted":
		v.State = "登记额度已用尽"
		v.Explanation = fmt.Sprintf("第 %d 行用完额度。此后的结束请求不改变账本状态。", p.terminal)
	case s.Phase == "stopped":
		v.State = "主动结束"
		v.Explanation = fmt.Sprintf("第 %d 行主动结束。后续重复请求不再改变账本状态。", p.terminal)
	case f.Lines == 0:
		v.State = "未收到输入"
		v.Explanation = "标准输入已关闭，没有收到任何消息。"
	case len(r.Rows) == 0:
		v.State = "无业务操作"
		v.Explanation = "只收到协议消息，没有可展示的业务行。"
	case s.Decisions == 0:
		v.State = "无成功登记"
		v.Explanation = "收到业务调用，但未改变工单进度。"
	default:
		v.State = "未主动结束"
		v.Explanation = fmt.Sprintf("输入结束时尚余 %d 笔额度，本次会话已关闭。", h.Limit-s.Decisions)
	}
	return v, nil
}
