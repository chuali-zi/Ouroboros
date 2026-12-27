package watch

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/internal/reviewpair"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

// Do not propagate errors from JSON decoders, streams or the filesystem.
// A diagnostic can itself include untrusted input or identifying metadata.
var (
	ErrTrace  = errors.New("记录不完整、超出范围、与场景不符或无法复算")
	ErrLimit  = errors.New("观测模式每个会话允许 1 至 64 笔登记")
	ErrInput  = errors.New("输入行过长或读取失败，记录未完成")
	ErrBudget = errors.New("输入行数已达上限，记录未完成")
	ErrOutput = errors.New("回复或本机观测记录写入失败")
)

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func approved(scenario, review []byte) (*rotation.Rules, error) {
	if err := reviewpair.Validate(scenario, review); err != nil {
		return nil, reviewpair.ErrPair
	}
	rules, err := rotation.Compile(scenario)
	if err != nil {
		return nil, reviewpair.ErrPair
	}
	return rules, nil
}

func header(scenario, review []byte, limit int) Header {
	return Header{Schema: Schema, Scenario: digest(scenario), Review: digest(review), Limit: limit}
}

// canonical is used only with the flat, scalar-only trace structs. Reject
// duplicate/unknown keys, alternate encodings and noncanonical line endings.
func canonical(line []byte, dst any) bool {
	if len(line) == 0 || len(line) > 512 || json.Unmarshal(line, dst) != nil {
		return false
	}
	b, err := json.Marshal(dst)
	return err == nil && bytes.Equal(b, line)
}

// Replay accepts only a complete, canonically framed log for the supplied
// pair. Neither a digest nor this semantic check proves the file's origin.
func Replay(scenario, review, trace []byte) (Report, error) {
	if len(trace) == 0 || len(trace) > MaxBytes || trace[len(trace)-1] != '\n' {
		return Report{}, ErrTrace
	}
	data := trace[:len(trace)-1]
	at := bytes.LastIndexByte(data, '\n')
	var f Footer
	if at < 0 || !canonical(data[at+1:], &f) || f.End != "eof" || f.Seal != digest(data[:at+1]) {
		return Report{}, ErrTrace
	}
	rules, err := approved(scenario, review)
	if err != nil {
		return Report{}, err
	}
	report, _, err := rebuild(scenario, review, rules, data[:at+1], f)
	return report, err
}

// The most recent archive on a slot can only be followed by the first
// decision on its successor. Slots advance independently. A second read
// or retry cannot create another opportunity.
type analysis struct {
	ready   bool // at least one protocol success followed by an input without a response
	book    *rotation.Book
	report  Report
	pending [rotation.MaxLines]Chain
}

func rebuild(scenario, review []byte, rules *rotation.Rules, prefix []byte, f Footer) (Report, *rotation.Book, error) {
	first, data, ok := bytes.Cut(prefix, []byte{'\n'})
	var h Header
	if !ok || !canonical(first, &h) || h.Limit < 1 || h.Limit > MaxLimit ||
		h != header(scenario, review, h.Limit) || f.Lines < 0 || f.Lines > 3*h.Limit+32 {
		return Report{}, nil, ErrTrace
	}
	book, err := rules.New(h.Limit)
	if err != nil {
		return Report{}, nil, ErrTrace
	}
	a := analysis{book: book, report: Report{Header: h, Footer: f, Chains: []Chain{}, Rows: []Row{}}}
	for n := 1; n <= f.Lines; n++ {
		raw, rest, ok := bytes.Cut(data, []byte{'\n'})
		var ev Event
		if !ok || !canonical(raw, &ev) || !a.add(n, ev) {
			return Report{}, nil, ErrTrace
		}
		data = rest
	}
	if len(data) != 0 {
		return Report{}, nil, ErrTrace
	}
	a.report.Summary.Phase = string(book.View().Phase)
	return a.report, book, nil
}

// The exact arguments behind a refusal are deliberately irrecoverable.
// Check only whether that class of event is possible at this point.
func refused(reason string, view rotation.View) bool {
	switch rotation.Status(reason) {
	case rotation.Invalid, rotation.Missing, rotation.Gap:
		return true
	case rotation.Expired:
		return view.Step > rotation.Window
	case rotation.Conflict:
		return view.Step > 0
	case rotation.Start:
		for _, j := range view.Jobs {
			if j.Stage == 1 && view.Phase == rotation.Open {
				return true
			}
		}
	case rotation.Exhausted, rotation.Stopped:
		return rotation.Status(reason) == view.Phase
	}
	return false
}

func (a *analysis) add(n int, e Event) bool {
	s := &a.report.Summary
	// The projection does not retain method names or handshake metadata.
	// A successful initialization response followed by a notification is
	// nevertheless necessary before the first accepted tool invocation.
	switch e.Event {
	case "rpc", "rpc_error":
	case "silent":
		if s.Other > 0 {
			a.ready = true
		}
	default:
		if !a.ready {
			return false
		}
	}
	r := Row{Line: n, Event: e.Event, Reason: e.Reason, Step: e.Step}
	if e.Reason != "" && e.Event != "refused" {
		return false
	}
	switch e.Event {
	case "advance", "return":
		receipt, status := a.book.Decide(e.Step, e.Slot, e.Event)
		if status != rotation.OK {
			return false
		}
		src, dst := receipt.Before, receipt.After
		r.Slot, r.Job, r.Stage, r.Kind = src.Slot, src.ID, src.Stage, receipt.Kind
		r.Added = receipt.Added
		s.Decisions++
		s.Checked += r.Added
		if r.Kind == "return" {
			s.Returns++
		}
		p := &a.pending[src.Slot-1]
		if p.Read != 0 {
			if p.NextJob != src.ID {
				return false
			}
			p.Resume = n
			a.report.Chains = append(a.report.Chains, *p)
			s.Followed++
			r.Closes = true
		}
		*p = Chain{}
		if receipt.Kind == "archive" {
			s.Archives++
			r.NextJob, r.Carried = dst.ID, dst.Carried
			if r.Carried {
				s.Carried++
			}
			*p = Chain{Slot: src.Slot, Job: src.ID, NextJob: dst.ID, Archive: n, Carried: dst.Carried}
		}
	case "receipt", "replay":
		if e.Slot != 0 {
			return false
		}
		receipt, status := a.book.Read(e.Step)
		if status != rotation.OK {
			return false
		}
		src := receipt.Before
		r.Slot, r.Job, r.Stage, r.Kind = src.Slot, src.ID, src.Stage, receipt.Kind
		if e.Event == "replay" {
			s.Replays++
		} else {
			s.Reads++
			p := &a.pending[src.Slot-1]
			if r.Kind == "archive" && p.Job == src.ID && p.Read == 0 {
				p.Read = n
				r.Qualifies = true
				s.Early++
			}
		}
	default:
		if e.Slot != 0 || e.Step != 0 {
			return false
		}
		switch e.Event {
		case "plan":
			s.Plans++
		case "view":
			s.Views++
		case "stop":
			a.book.Stop()
			s.Stops++
		case "refused":
			if !refused(e.Reason, a.book.View()) {
				return false
			}
			s.Refused++
		case "rpc":
			s.Other++
			return true
		case "rpc_error":
			s.Errors++
			return true
		case "silent":
			s.Silent++
			return true
		default:
			return false
		}
	}
	a.report.Rows = append(a.report.Rows, r)
	return true
}
