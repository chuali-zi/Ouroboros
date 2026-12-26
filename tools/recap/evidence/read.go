// Package evidence verifies the two retained windows in a v0.5.0 or v0.6.0 console
// export. Only a fixed vocabulary and bounded numeric facts leave this package.
package evidence

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/safejson"
)

const MaxSize = 12 << 20
const safe = 1<<53 - 1

var (
	ErrInput  = errors.New("请选择观测台或体验台导出的完整 JSON 文件。支持 v0.5.0 和 v0.6.0，最大 12 MiB。")
	ErrTotals = errors.New("累计数与保留窗口不一致。请重新导出快照。")
	ErrEvents = errors.New("事件序号、会话步骤或结果不一致，无法复盘。")
	ErrProof  = errors.New("信号摘要与保留事件不一致，无法复盘。")
	liveID    = regexp.MustCompile(`^[0-9a-f]{12}$`)
	trialID   = regexp.MustCompile(`^TRIAL-[AB]$`)
	demoID    = regexp.MustCompile(`^DEMO-0[1-3]$`)
)

type Export struct {
	Mode     string          `json:"mode"`
	Snapshot engine.Snapshot `json:"snapshot"`
}

// Point has no object identifier or untrusted display string.
type Point struct {
	Step     int
	Label    string
	Retained bool
}
type Finding struct {
	Session, Kind, Visible int
	Path                   []Point
}
type Group struct {
	Label           string
	Total, Complete int
}
type Report struct {
	Decisions                                        Decisions
	Demo, Trial                                      bool
	Sessions, Steps, Expired, Reviews, Checks, Loops uint64
	Events, PendingAccepts                           int
	DroppedEvents, DroppedSignals                    uint64
	Complete, Partial, Missing, Distinct             int
	Groups                                           [4]Group
	Findings                                         []Finding
}

type key struct {
	id   string
	step int
}
type journal struct {
	byStep  map[key]*engine.Event
	first   map[string]int
	last    map[string]int
	retired map[string]bool
}

func readWindow(s *engine.Snapshot, session *regexp.Regexp) (journal, Decisions, error) {
	j := journal{map[key]*engine.Event{}, map[string]int{}, map[string]int{}, map[string]bool{}}
	total := s.Total
	var decisions Decisions
	var writes, reads, rep, errCount, replays, expired, checks, loops, size uint64
	for i := range s.Events {
		e := &s.Events[i]
		id := e.Session
		if e.Seq != s.Overwritten+uint64(i)+1 || !session.MatchString(id) || e.At.IsZero() || j.retired[id] || e.Step < 0 || e.Step > s.Limits.Steps {
			return j, Decisions{}, ErrEvents
		}
		if e.Kind == "session" {
			if e.Outcome != "expired" || (e.Step != j.last[id] && (j.last[id] != 0 || s.Overwritten == 0)) {
				return j, Decisions{}, ErrEvents
			}
			j.retired[id] = true
			expired++
			continue
		}
		if e.Step == 0 || e.Step != j.last[id]+1 && (s.Overwritten == 0 || j.last[id] != 0) || e.Bytes < 0 || e.Bytes > s.Limits.Bytes {
			return j, Decisions{}, ErrEvents
		}
		if j.first[id] == 0 {
			j.first[id] = e.Step
		}
		j.last[id] = e.Step
		j.byStep[key{id, e.Step}] = e
		if e.Kind == "request" {
			if e.Code < 400 || e.Code > 599 || e.Outcome == "" || e.AcceptedPending {
				return j, Decisions{}, ErrEvents
			}
			errCount++
			continue
		}
		if e.Code != 200 || e.Object == "" || e.Bytes == 0 {
			return j, Decisions{}, ErrEvents
		}
		size += uint64(e.Bytes)
		switch e.Outcome {
		case "review", "replay":
			if err := decisions.add(e, s.Rounds); err != nil {
				return j, Decisions{}, err
			}
			if e.Outcome == "review" {
				writes++
			} else {
				replays++
			}
		case "new", "repeat":
			if e.Kind == "review" || e.AcceptedPending {
				return j, Decisions{}, ErrEvents
			}
			if e.Outcome == "new" {
				reads++
			} else {
				rep++
			}
		default:
			return j, Decisions{}, ErrEvents
		}
		if e.Closed != "" {
			loops++
		}
		if e.TraceStep == "source" {
			checks++
		}
	}
	for _, v := range [][2]uint64{{writes, total.Reviews}, {reads, total.Unique}, {rep, total.Repeats}, {replays, total.Replays}, {errCount, total.Errors}, {expired, total.Expired}, {size, total.Bytes}, {checks, total.Checks}, {loops, total.Loops}} {
		if v[0] > v[1] || s.Overwritten == 0 && v[0] != v[1] {
			return j, Decisions{}, ErrTotals
		}
	}
	return j, decisions, nil
}

// The same ID can occur in an event and its own expiry marker, but no
// expired session can still be listed as active. The recent list is shorter
// than the event journal and cannot name every formerly active session.
func (j journal) verifySessions(s *engine.Snapshot, ids *regexp.Regexp) error {
	known := map[string]bool{}
	for i, list := range [][]engine.Summary{s.Active, s.Recent} {
		for _, m := range list {
			if !ids.MatchString(m.ID) || known[m.ID] || m.Steps < 0 || m.Steps > s.Limits.Steps || m.Bytes < 0 || m.Bytes > s.Limits.Bytes || m.Revision != m.Reviews+1 || m.Reviews > s.Limits.Writes {
				return ErrEvents
			}
			for _, n := range []int{m.Unique, m.Repeats, m.Reviews, m.Replays, m.Errors} {
				if n < 0 || n > m.Steps {
					return ErrEvents
				}
			}
			if m.Unique+m.Repeats+m.Reviews+m.Replays+m.Errors != m.Steps || (s.Overwritten == 0 || j.last[m.ID] > 0) && m.Steps != j.last[m.ID] {
				return ErrEvents
			}
			if i == 0 {
				if j.retired[m.ID] || m.State != "active" && m.State != "limited" {
					return ErrEvents
				}
			} else if m.State != "expired" || s.Overwritten == 0 && !j.retired[m.ID] {
				return ErrEvents
			}
			known[m.ID] = true
		}
	}
	for id := range j.last {
		if !known[id] && !j.retired[id] {
			return ErrEvents
		}
	}
	return nil
}

func validate(s *engine.Snapshot) error {
	t, f := s.Total, s.Signals
	if s.Rounds < 0 || s.Rounds > 64 || s.Limits.Validate() != nil || s.Started.IsZero() || s.At.IsZero() || !f.Started.Equal(s.Started) || f.Reset || f.Capacity != engine.SignalLimit || s.Events == nil || f.Items == nil || s.Active == nil || s.Recent == nil {
		return ErrInput
	}
	for _, n := range []uint64{t.Sessions, t.Expired, t.Steps, t.Unique, t.Repeats, t.Reviews, t.Replays, t.Errors, t.Checks, t.Loops, t.Bytes, f.Latest, s.Overwritten} {
		if n > safe {
			return ErrTotals
		}
	}
	n := t.Steps + t.Expired
	if n > safe || uint64(len(s.Active)) > uint64(s.Limits.Sessions) || len(s.Recent) != int(min(t.Expired, 32)) || t.Sessions != t.Expired+uint64(len(s.Active)) ||
		t.Steps != t.Unique+t.Repeats+t.Reviews+t.Replays+t.Errors || t.Loops > t.Reviews || t.Checks > t.Steps ||
		uint64(len(s.Events)) != min(n, uint64(s.Limits.Events)) || s.Overwritten != n-uint64(len(s.Events)) ||
		f.Latest > 4*t.Sessions || uint64(len(f.Items)) != min(f.Latest, uint64(f.Capacity)) || f.Missing != f.Latest-uint64(len(f.Items)) {
		return ErrTotals
	}
	return nil
}

// Read only accepts the local console or trial envelope. All errors use fixed messages.
func Read(b []byte) (Report, error) {
	if len(b) > MaxSize {
		return Report{}, ErrInput
	}
	var in Export
	if e := safejson.Decode(b, &in); e != nil {
		return Report{}, ErrInput
	}
	ids := liveID
	switch in.Mode {
	case "demo":
		ids = demoID
	case "trial":
		ids = trialID
	case "live":
	default:
		return Report{}, ErrInput
	}
	s := &in.Snapshot
	if in.Mode == "trial" && (s.Total.Sessions < 1 || s.Total.Sessions > 2) {
		return Report{}, ErrTotals
	}
	if err := validate(s); err != nil {
		return Report{}, err
	}
	j, decisions, e := readWindow(s, ids)
	if e != nil {
		return Report{}, e
	}
	if e := j.verifySessions(s, ids); e != nil {
		return Report{}, e
	}
	r := Report{Demo: in.Mode == "demo", Trial: in.Mode == "trial", Sessions: s.Total.Sessions, Steps: s.Total.Steps, Expired: s.Total.Expired, Reviews: s.Total.Reviews, Checks: s.Total.Checks, Loops: s.Total.Loops, Events: len(s.Events), Decisions: decisions, PendingAccepts: decisions.AcceptedPending, DroppedEvents: s.Overwritten, DroppedSignals: s.Signals.Missing, Findings: []Finding{}}
	for i, rule := range rules {
		r.Groups[i].Label = rule.name
	}
	seen := map[string]int{}
	triggered := map[key]bool{}
	var previous uint64
	for i, v := range s.Signals.Items {
		if !ids.MatchString(v.Session) || v.Seq != s.Signals.Missing+uint64(i)+1 || v.Event < 1 || v.Event < previous || v.Event > s.Overwritten+uint64(len(s.Events)) || v.ElapsedMS < 0 || v.At.IsZero() {
			return Report{}, ErrProof
		}
		previous = v.Event
		if seen[v.Session] == 0 {
			seen[v.Session] = len(seen) + 1
			// A trial uses two fixed synthetic guests. Leave the B label intact
			// even when B is the first or the only guest triggering a signal.
			if r.Trial {
				seen[v.Session] = 1
				if v.Session == "TRIAL-B" {
					seen[v.Session] = 2
				}
			}
		}
		x, e := j.match(v, s.Overwritten, s.Limits.Steps)
		if e != nil {
			return Report{}, e
		}
		k := key{v.Session, x.Kind}
		if triggered[k] {
			return Report{}, ErrProof
		}
		triggered[k] = true
		x.Session = seen[v.Session]
		r.Findings = append(r.Findings, x)
		r.Groups[x.Kind].Total++
		switch x.Visible {
		case 0:
			r.Missing++
		case len(x.Path):
			r.Complete++
			r.Groups[x.Kind].Complete++
		default:
			r.Partial++
		}
	}
	r.Distinct = len(seen)
	if uint64(r.Distinct) > r.Sessions {
		return Report{}, ErrTotals
	}
	return r, nil
}

// Text is deliberately aggregate-only. Do not add timestamps, identifiers,
// scenario metadata, filenames, raw event text or any user input here.
func (r Report) Text() string {
	var b strings.Builder
	origin := "本机观测"
	if r.Trial {
		origin = "离线交互体验"
	}
	if r.Demo {
		origin = "演示样例"
	}
	fmt.Fprintf(&b, "# 衔尾蛇 · 行为复盘摘要\n\n来源标记为%s。只检查快照内部的计数和信号证据，无法证明文件来源或访问意图。\n\n", origin)
	scope := "进程累计"
	if r.Trial {
		scope = "本次体验累计"
	}
	fmt.Fprintf(&b, "%s %d 个会话，%d 个请求步骤，%d 次登记，%d 次资料回查，%d 次写入闭环。\n\n", scope, r.Sessions, r.Steps, r.Reviews, r.Checks, r.Loops)
	fmt.Fprintf(&b, "现有窗口保留 %d 条事件和 %d 条信号，另有 %d 条事件与 %d 条信号被覆盖。\n\n", r.Events, len(r.Findings), r.DroppedEvents, r.DroppedSignals)
	b.WriteString(r.Decisions.text())
	fmt.Fprintf(&b, "保留的信号涉及 %d 个会话。有 %d 条可以逐步核对，%d 条只保留部分事件，%d 条仅剩摘要。\n\n", r.Distinct, r.Complete, r.Partial, r.Missing)
	b.WriteString("| 行为 | 窗口内信号 | 可逐步核对 |\n| --- | ---: | ---: |\n")
	for _, g := range r.Groups {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", g.Label, g.Total, g.Complete)
	}
	b.WriteString("\n同一会话可命中多项。正常办理也会触发这些信号，不能单独作为恶意判定或封禁依据。\n")
	return b.String()
}

func Encode(raw string) string {
	r, e := Read([]byte(raw))
	var data any = struct {
		Report
		Summary string
	}{r, r.Text()}
	if e != nil {
		data = struct{ Error string }{e.Error()}
	}
	b, _ := json.Marshal(data)
	return string(b)
}
