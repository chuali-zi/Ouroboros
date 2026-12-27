package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// Wire formats are deliberately local. The expected trace and report are
// computed from the unobserved rotation responses, before running observe.
type header struct {
	Schema   string `json:"schema"`
	Scenario string `json:"scenario_sha256"`
	Review   string `json:"review_sha256"`
	Limit    int    `json:"limit"`
}
type event struct {
	Event  string `json:"event"`
	Step   int    `json:"step,omitempty"`
	Slot   int    `json:"slot,omitempty"`
	Reason string `json:"reason,omitempty"`
}
type footer struct {
	End   string `json:"end"`
	Lines int    `json:"lines"`
	SHA   string `json:"sha256"`
}
type summary struct {
	Phase     string `json:"phase"`
	Plans     int    `json:"plans"`
	Views     int    `json:"views"`
	Decisions int    `json:"decisions"`
	Checked   int    `json:"checked"`
	Returns   int    `json:"returns"`
	Archives  int    `json:"archives"`
	Carried   int    `json:"carried"`
	Reads     int    `json:"reads"`
	Early     int    `json:"early"`
	Followed  int    `json:"followed"`
	Replays   int    `json:"replays"`
	Stops     int    `json:"stops"`
	Refused   int    `json:"refused"`
	Other     int    `json:"other"`
	Errors    int    `json:"errors"`
	Silent    int    `json:"silent"`
}
type row struct {
	Line      int    `json:"line"`
	Event     string `json:"event"`
	Reason    string `json:"reason,omitempty"`
	Step      int    `json:"step,omitempty"`
	Slot      int    `json:"slot,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Job       int    `json:"job,omitempty"`
	Stage     int    `json:"stage,omitempty"`
	Added     int    `json:"added,omitempty"`
	NextJob   int    `json:"next_job,omitempty"`
	Carried   bool   `json:"carried,omitempty"`
	Qualifies bool   `json:"qualifies,omitempty"`
	Closes    bool   `json:"closes,omitempty"`
}
type chain struct {
	Slot    int  `json:"slot"`
	Job     int  `json:"job"`
	Next    int  `json:"next_job"`
	Archive int  `json:"archive_line"`
	Read    int  `json:"receipt_line"`
	Resume  int  `json:"resume_line"`
	Carried bool `json:"carried"`
}
type report struct {
	Header  header  `json:"header"`
	Footer  footer  `json:"footer"`
	Summary summary `json:"summary"`
	Chains  []chain `json:"chains"`
	Rows    []row   `json:"rows"`
}
type reference struct {
	report
	events []byte
}

// Scan the complete timeline independently for each actual archive.
// Reference rows can describe the same archive but do not create it.
func (r *report) link() []witness {
	var found []witness
	for i, a := range r.Rows {
		if a.Event != "advance" || a.Kind != "archive" {
			continue
		}
		var read, resume int
		for j := i + 1; j < len(r.Rows); j++ {
			x := &r.Rows[j]
			if x.Slot != a.Slot {
				continue
			}
			if (x.Event == "advance" || x.Event == "return") && x.Job == a.NextJob {
				if read != 0 {
					x.Closes = true
					resume = x.Line
					r.Chains = append(r.Chains, chain{a.Slot, a.Job, a.NextJob, a.Line, read, resume, a.Carried})
				}
				break
			}
			if read == 0 && x.Event == "receipt" && x.Step == a.Step {
				read = x.Line
				x.Qualifies = true
			}
		}
		if read > 0 {
			found = append(found, witness{a.Slot, a.Line, read, resume, a.Carried})
		}
	}
	slices.SortFunc(r.Chains, func(a, b chain) int { return a.Resume - b.Resume })
	slices.SortFunc(found, func(a, b witness) int { return a.resume - b.resume })
	r.Summary.Early, r.Summary.Followed = len(found), len(r.Chains)
	return found
}

type rpcReply struct {
	Version string `json:"jsonrpc"`
	ID      string
	Error   *struct{ Code int }
	Result  *struct {
		ProtocolVersion   string
		Tools             []struct{ Name string }
		IsError           *bool
		StructuredContent *struct {
			Status string
			View   struct {
				Phase       string
				Step, Limit int
			}
			Plan    *struct{ Profile string }
			Receipt *struct {
				Step, Added  int
				Action, Kind string
				Before       struct{ Slot, ID, Stage int }
				After        struct {
					ID      int
					Carried bool
				}
			}
		}
	}
}

func (r *report) project(line int, c command, reply rpcReply, version string) (event, error) {
	sum := &r.Summary
	bad := errors.New("unexpected standalone rotation reply")
	switch c.status {
	case "silent":
		sum.Silent++
		return event{Event: "silent"}, nil
	case "rpc_error":
		if reply.Error == nil || reply.Error.Code != -32600 || reply.Result != nil {
			return event{}, bad
		}
		sum.Errors++
		return event{Event: "rpc_error"}, nil
	}
	if reply.Error != nil || reply.Result == nil {
		return event{}, bad
	}
	if c.status == "rpc" {
		if c.op == "initialize" && reply.Result.ProtocolVersion != version || c.op == "list" && len(reply.Result.Tools) != 5 {
			return event{}, bad
		}
		sum.Other++
		return event{Event: "rpc"}, nil
	}
	body := reply.Result.StructuredContent
	if body == nil || body.Status != c.status || body.View.Limit != budget || reply.Result.IsError == nil {
		return event{}, bad
	}
	sum.Phase = body.View.Phase
	denied := c.status != "ok" && c.status != "replayed" && c.op != "stop"
	if denied != *reply.Result.IsError {
		return event{}, bad
	}
	x := row{Line: line, Event: c.op}
	switch {
	case denied:
		x.Event, x.Reason = "refused", c.status
		sum.Refused++
	case c.op == "plan":
		if body.Plan == nil || body.Plan.Profile != r.Header.Scenario[:16] {
			return event{}, bad
		}
		sum.Plans++
	case c.op == "view":
		sum.Views++
	case c.op == "stop":
		sum.Stops++
	case c.status == "replayed":
		x.Event = "replay"
		sum.Replays++
	case c.op == "receipt":
		sum.Reads++
	default:
		sum.Decisions++
	}
	if body.View.Step != sum.Decisions {
		return event{}, bad
	}
	projected := event{Event: x.Event, Reason: x.Reason}
	original := x.Event == "advance" || x.Event == "return"
	if original || x.Event == "receipt" || x.Event == "replay" {
		q := body.Receipt
		if q == nil || q.Step != c.step || c.slot != 0 && (q.Before.Slot != c.slot || q.Action != c.op) {
			return event{}, bad
		}
		projected.Step = q.Step
		x.Step, x.Slot, x.Job, x.Stage, x.Kind = q.Step, q.Before.Slot, q.Before.ID, q.Before.Stage, q.Kind
		if original {
			projected.Slot = x.Slot
			x.Added = q.Added
			sum.Checked += x.Added
			if x.Event == "return" {
				sum.Returns++
			}
			if q.Kind == "archive" {
				sum.Archives++
				x.NextJob, x.Carried = q.After.ID, q.After.Carried
				if x.Carried {
					sum.Carried++
				}
			}
		}
	} else if body.Receipt != nil {
		return event{}, bad
	}
	r.Rows = append(r.Rows, x)
	return projected, nil
}

func derive(s *script, h header, out []byte, version, mark string) (reference, error) {
	ref := reference{report: report{Header: h, Chains: []chain{}, Rows: []row{}}}
	var file bytes.Buffer
	writer := json.NewEncoder(&file)
	if e := writer.Encode(h); e != nil {
		return ref, e
	}
	for i, c := range s.commands {
		var rpc rpcReply
		if c.status != "silent" {
			line, rest, ok := bytes.Cut(out, []byte{'\n'})
			if !ok || json.Unmarshal(line, &rpc) != nil || rpc.Version != "2.0" || rpc.ID != requestID(mark, i+1) {
				return ref, fmt.Errorf("unexpected response ID or JSON at input line %d", i+1)
			}
			out = rest
		}
		evt, e := ref.project(i+1, c, rpc, version)
		if e != nil {
			return ref, fmt.Errorf("input %d expected %s %s: %w", i+1, c.op, c.status, e)
		}
		if e = writer.Encode(evt); e != nil {
			return ref, e
		}
	}
	if len(out) != 0 {
		return ref, errors.New("extra standalone replies")
	}
	ref.Footer = footer{"eof", len(s.commands), digest(file.Bytes())}
	if e := writer.Encode(ref.Footer); e != nil {
		return ref, e
	}
	ref.events = file.Bytes()
	seen := ref.link()
	if !slices.Equal(seen, s.witnesses) || ref.Summary.Archives != s.archives || ref.Summary.Phase != s.phase || ref.Summary.Decisions != s.steps {
		return ref, fmt.Errorf("standalone results differ from manual labels: %v %+v", seen, ref.Summary)
	}
	return ref, nil
}
