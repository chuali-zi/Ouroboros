package watchreport

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/watch"
)

func blank() watch.Report {
	return watch.Report{
		Header:  watch.Header{Schema: watch.Schema, Scenario: strings.Repeat("1a", 32), Review: strings.Repeat("0b", 32), Limit: 64},
		Footer:  watch.Footer{End: "eof", Seal: strings.Repeat("ab", 32)},
		Summary: watch.Summary{Phase: "open"},
	}
}

func session() watch.Report {
	r := blank()
	r.Footer.Lines = 17
	r.Summary = watch.Summary{Phase: "stopped", Other: 1, Silent: 1, Errors: 1, Plans: 1, Views: 1,
		Decisions: 7, Checked: 12, Returns: 1, Archives: 1, Carried: 1, Replays: 1, Reads: 2, Early: 1, Followed: 1, Stops: 1, Refused: 1}
	r.Rows = []watch.Row{
		{Line: 3, Event: "plan"}, {Line: 4, Event: "view"},
		{Line: 5, Event: "advance", Step: 1, Slot: 1, Job: 1, Stage: 1, Kind: "forward", Added: 2},
		{Line: 6, Event: "return", Step: 2, Slot: 1, Job: 1, Stage: 2, Kind: "return"},
		{Line: 7, Event: "advance", Step: 3, Slot: 1, Job: 1, Stage: 1, Kind: "forward", Added: 2},
		{Line: 8, Event: "advance", Step: 4, Slot: 1, Job: 1, Stage: 2, Kind: "forward", Added: 2},
		{Line: 9, Event: "advance", Step: 5, Slot: 1, Job: 1, Stage: 3, Kind: "archive", Added: 2, NextJob: 3, Carried: true},
		{Line: 10, Event: "replay", Step: 5, Slot: 1, Job: 1, Stage: 3, Kind: "archive"},
		{Line: 11, Event: "receipt", Step: 5, Slot: 1, Job: 1, Stage: 3, Kind: "archive", Qualifies: true},
		{Line: 12, Event: "advance", Step: 6, Slot: 2, Job: 2, Stage: 1, Kind: "partial", Added: 2},
		{Line: 13, Event: "receipt", Step: 5, Slot: 1, Job: 1, Stage: 3, Kind: "archive"},
		{Line: 15, Event: "advance", Step: 7, Slot: 1, Job: 3, Stage: 1, Kind: "partial", Added: 2, Closes: true},
		{Line: 16, Event: "stop"}, {Line: 17, Event: "refused", Reason: "stopped"},
	}
	r.Chains = []watch.Chain{{Slot: 1, Job: 1, NextJob: 3, Carried: true, Archive: 9, Read: 11, Resume: 15}}
	return r
}

func rendered(t *testing.T, r watch.Report) string {
	t.Helper()
	b, e := Render(r)
	if e != nil {
		t.Fatal(e)
	}
	again, e := Render(r)
	if e != nil || !bytes.Equal(b, again) {
		t.Fatal("not reproducible", e)
	}
	html := string(b)
	for _, link := range regexp.MustCompile(`href="#([^"]+)"`).FindAllStringSubmatch(html, -1) {
		if strings.Count(html, `id="`+link[1]+`"`) != 1 {
			t.Fatal("broken anchor", link)
		}
	}
	return html
}

func TestInterleavedSession(t *testing.T) {
	html := rendered(t, session())
	for _, want := range []string{"跨班观测记录", "第 16 行主动结束", "加核一份", "原样重放", "再次查到", "同组生成接续单 3",
		`id="chain-9"`, `href="#line-11"`, `href="#line-15"`, `class="complete"`, "原第 5 笔"} {
		if !strings.Contains(html, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(html, `id="line-14"`) || strings.Count(html, `<tr id="line-`) != 14 {
		t.Fatal("protocol rows must be omitted without renumbering")
	}
	for _, term := range []string{"ZgotmplZ", "<script", "http://", "https://", "<form", "<iframe", "javascript:", "@STYLE@", "@DIGEST@"} {
		if strings.Contains(html, term) {
			t.Fatal("unwanted active content", term)
		}
	}
	_, tail, ok := strings.Cut(html, "<style>")
	css, _, closed := strings.Cut(tail, "</style>")
	digest := sha256.Sum256([]byte(css))
	if !ok || !closed || !strings.Contains(html, "style-src 'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'") ||
		!strings.Contains(html, "script-src 'none'") || !strings.Contains(html, "connect-src 'none'") {
		t.Fatal("offline content policy")
	}
}

func TestIncompleteHandoffs(t *testing.T) {
	r := session()
	r.Rows = r.Rows[:8]
	r.Chains = nil
	r.Footer.Lines = 10
	r.Summary = watch.Summary{Phase: "open", Other: 1, Silent: 1, Plans: 1, Views: 1,
		Decisions: 5, Checked: 8, Returns: 1, Archives: 1, Carried: 1, Replays: 1}
	if !strings.Contains(rendered(t, r), "未查未办") {
		t.Fatal("retry treated as receipt")
	}
	r.Rows = append(r.Rows, session().Rows[8])
	r.Footer.Lines++
	r.Summary.Reads, r.Summary.Early = 1, 1
	if !strings.Contains(rendered(t, r), "已查未办") {
		t.Fatal("pending receipt")
	}
	r.Rows[8] = watch.Row{Line: 11, Event: "advance", Step: 6, Slot: 1, Job: 3, Stage: 1, Kind: "partial", Added: 2}
	r.Rows = append(r.Rows, watch.Row{Line: 12, Event: "receipt", Step: 5, Slot: 1, Job: 1, Stage: 3, Kind: "archive"})
	r.Footer.Lines++
	r.Summary.Decisions, r.Summary.Checked, r.Summary.Early = 6, 10, 0
	html := rendered(t, r)
	if !strings.Contains(html, "办理前未查") || !strings.Contains(html, "此次回查不计入提前回查") {
		t.Fatal("late read")
	}
}

func TestBoundaries(t *testing.T) {
	r := blank()
	if !strings.Contains(rendered(t, r), "未收到输入") {
		t.Fatal("empty session")
	}
	r.Footer.Lines, r.Summary.Silent, r.Summary.Other = 2, 1, 1
	if !strings.Contains(rendered(t, r), "无业务操作") {
		t.Fatal("protocol only")
	}
	r.Rows = append(r.Rows, watch.Row{Line: 3, Event: "view"})
	r.Summary.Views, r.Footer.Lines = 1, 3
	if !strings.Contains(rendered(t, r), "无成功登记") {
		t.Fatal("view only")
	}
	for step := 1; step <= 64; step++ {
		row := watch.Row{Line: step + 3, Step: step, Event: "advance", Kind: "forward", Slot: 1, Job: 1, Stage: 1, Added: 1}
		if step%2 == 0 {
			row.Event, row.Kind, row.Stage, row.Added = "return", "return", 2, 0
		}
		r.Rows = append(r.Rows, row)
	}
	r.Summary.Decisions, r.Summary.Checked, r.Summary.Returns, r.Summary.Phase = 64, 32, 32, "exhausted"
	for i := 68; i <= 223; i++ {
		r.Summary.Reads++
		r.Rows = append(r.Rows, watch.Row{Line: i, Event: "receipt", Kind: "return", Step: 64, Slot: 1, Job: 1, Stage: 2})
	}
	r.Rows = append(r.Rows, watch.Row{Line: 224, Event: "stop"})
	r.Summary.Stops, r.Footer.Lines = 1, 224
	html := rendered(t, r)
	if !strings.Contains(html, "登记额度已用尽") || !strings.Contains(html, "此前已用完额度") ||
		strings.Count(html, `<tr id="line-`) != 222 || !strings.Contains(html, `id="line-224"`) {
		t.Fatal("upper boundary")
	}
}

func TestInvalidReportsDoNotEcho(t *testing.T) {
	const marker = "</style><script>unknown</script>"
	for i, change := range []func(*watch.Report){
		func(r *watch.Report) { r.Header.Schema = marker },
		func(r *watch.Report) { r.Header.Scenario = marker },
		func(r *watch.Report) { r.Header.Review = strings.Repeat("x", 64) },
		func(r *watch.Report) { r.Header.Limit = 65 },
		func(r *watch.Report) { r.Footer.Lines = 225 },
		func(r *watch.Report) { r.Footer.End = marker },
		func(r *watch.Report) { r.Footer.Seal = marker },
		func(r *watch.Report) { r.Rows[0].Event = marker },
		func(r *watch.Report) { r.Rows[13].Reason = marker },
		func(r *watch.Report) { r.Rows[5].Kind = marker },
		func(r *watch.Report) { r.Rows[8].Added = 1 },
		func(r *watch.Report) { r.Rows[8].Step = 3 },
		func(r *watch.Report) { r.Rows[9].Line = 11 },
		func(r *watch.Report) { r.Rows[10].Qualifies = true },
		func(r *watch.Report) { r.Rows[11].Slot = 2 },
		func(r *watch.Report) { r.Chains[0].Read = 10 },
		func(r *watch.Report) { r.Summary.Phase = marker },
		func(r *watch.Report) { r.Summary.Followed = 0 },
		func(r *watch.Report) { r.Summary.Checked-- },
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r := session()
			change(&r)
			out, e := Render(r)
			if e == nil || out != nil || strings.Contains(e.Error(), marker) {
				t.Fatal("unsafe or inconsistent report")
			}
		})
	}
}
