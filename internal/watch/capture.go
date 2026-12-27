package watch

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"slices"

	"github.com/chuali-zi/Ouroboros/internal/mcp"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

// Inspect our own reply, not the request. In particular, never copy or
// inspect request IDs, client metadata or rejected arguments. Never pass
// raw reply bytes to the audit stream. Its schema is closed even for
// successful calls with arbitrarily shaped IDs.
type outcome struct {
	Status rotation.Status `json:"status"`
	View   struct {
		Step int `json:"step"`
	} `json:"view"`
	Plan    *struct{} `json:"plan"`
	Receipt *struct {
		Step int `json:"step"`
	} `json:"receipt"`
}

func project(reply *mcp.Response, encoded []byte, book *rotation.Book, previous int) (Event, error) {
	if reply == nil {
		return Event{Event: "silent"}, nil
	}
	if reply.Error != nil {
		return Event{Event: "rpc_error"}, nil
	}
	var wire struct {
		Result struct {
			IsError bool     `json:"isError"`
			Body    *outcome `json:"structuredContent"`
		} `json:"result"`
	}
	if json.Unmarshal(encoded, &wire) != nil {
		return Event{}, ErrTrace
	}
	body := wire.Result.Body
	if body == nil {
		return Event{Event: "rpc"}, nil
	}
	if wire.Result.IsError {
		if !refused(string(body.Status), book.View()) {
			return Event{}, ErrTrace
		}
		return Event{Event: "refused", Reason: string(body.Status)}, nil
	}
	if body.Receipt != nil {
		r, status := book.Read(body.Receipt.Step)
		if status != rotation.OK {
			return Event{}, ErrTrace
		}
		if body.Status == rotation.Replayed {
			return Event{Event: "replay", Step: r.Step}, nil
		}
		if body.Status != rotation.OK {
			return Event{}, ErrTrace
		}
		if body.View.Step == previous {
			return Event{Event: "receipt", Step: r.Step}, nil
		}
		if r.Step != previous+1 || r.Step != body.View.Step || (r.Action != "advance" && r.Action != "return") {
			return Event{}, ErrTrace
		}
		return Event{Event: r.Action, Step: r.Step, Slot: r.Before.Slot}, nil
	}
	switch body.Status {
	case rotation.Stopped, rotation.Exhausted:
		return Event{Event: "stop"}, nil
	case rotation.OK:
		if body.Plan != nil {
			return Event{Event: "plan"}, nil
		}
		return Event{Event: "view"}, nil
	}
	return Event{}, ErrTrace
}

func send(out io.Writer, data []byte) error {
	if n, err := out.Write(data); n != len(data) || err != nil {
		return ErrOutput
	}
	return nil
}

func same(a, b *rotation.Book) bool {
	x, y := a.View(), b.View()
	if x.Phase != y.Phase || x.Step != y.Step || x.Limit != y.Limit || x.Archived != y.Archived || x.Returns != y.Returns ||
		!slices.Equal(x.Jobs, y.Jobs) {
		return false
	}
	for n := max(1, x.Step-rotation.Window+1); n <= x.Step; n++ {
		ar, as := a.Read(n)
		br, bs := b.Read(n)
		if as != bs || ar != br {
			return false
		}
	}
	return true
}

// Capture serves one local MCP session. It commits a complete footer only
// after EOF, successful reply writes and a matching bounded replay. Callers
// must supply a private trace writer disjoint from the client's stdout.
func Capture(scenario, review []byte, limit int, in io.Reader, out, trace io.Writer) (Report, error) {
	if in == nil || out == nil || trace == nil {
		return Report{}, ErrOutput
	}
	if limit < 1 || limit > MaxLimit {
		return Report{}, ErrLimit
	}
	rules, err := approved(scenario, review)
	if err != nil {
		return Report{}, err
	}
	book, err := rules.New(limit)
	if err != nil {
		return Report{}, ErrLimit
	}
	peer := mcp.New(book)

	// Bound the prefix to one header and at most 224 short, typed rows.
	// The verified copy is discarded immediately after replay.
	var prefix bytes.Buffer
	encoder := json.NewEncoder(io.MultiWriter(trace, &prefix))
	if encoder.Encode(header(scenario, review, limit)) != nil {
		return Report{}, ErrOutput
	}
	scan := bufio.NewScanner(in)
	scratch := make([]byte, mcp.MaxMessage+3)
	defer clear(scratch)
	scan.Buffer(scratch, len(scratch))
	lines, step := 0, 0
	for scan.Scan() {
		if lines >= 3*limit+32 {
			return Report{}, ErrBudget
		}
		if len(scan.Bytes()) > mcp.MaxMessage {
			return Report{}, ErrInput
		}
		reply := peer.Handle(scan.Bytes())
		var raw []byte
		if reply != nil {
			raw, err = json.Marshal(reply)
			if err != nil {
				return Report{}, ErrOutput
			}
		}
		e, err := project(reply, raw, book, step)
		if err != nil {
			return Report{}, err
		}
		if encoder.Encode(e) != nil {
			return Report{}, ErrOutput
		}
		if e.Event == "advance" || e.Event == "return" {
			step++
		}
		lines++
		if reply != nil && send(out, append(raw, '\n')) != nil {
			return Report{}, ErrOutput
		}
	}
	if scan.Err() != nil {
		return Report{}, ErrInput
	}
	f := Footer{End: "eof", Lines: lines, Seal: digest(prefix.Bytes())}
	audit, check, err := rebuild(scenario, review, rules, prefix.Bytes(), f)
	if err != nil || !same(book, check) {
		return Report{}, ErrTrace
	}
	end, err := json.Marshal(f)
	if err != nil || prefix.Len()+len(end)+1 > MaxBytes {
		return Report{}, ErrTrace
	}
	if send(trace, append(end, '\n')) != nil {
		return Report{}, ErrOutput
	}
	return audit, nil
}
