package main

import (
	"bytes"
	"encoding/json"
	"fmt"
)

const (
	budget = 64
	pumps  = 0
	trucks = 1
)

var versions = []string{"2025-11-25", "2025-06-18"}

type command struct {
	op, status string
	step, slot int
}
type witness struct {
	slot, archive, read, resume int // 0 resume denotes an early read only
	carried                     bool
}
type script struct {
	varyClient            bool
	name                  string
	flow, steps, archives int
	phase                 string
	commands              []command
	witnesses             []witness
}

func start(name string, flow, archives int, phase string) *script {
	s := &script{name: name, flow: flow, archives: archives, phase: phase}
	s.other("initialize", "rpc")
	s.other("ready", "silent")
	s.other("list", "rpc")
	s.other("plan", "ok")
	return s
}
func (s *script) other(op, status string) {
	s.commands = append(s.commands, command{op: op, status: status})
}
func (s *script) read(n int, status string) {
	s.commands = append(s.commands, command{"receipt", status, n, 0})
}
func (s *script) attempt(op string, n, slot int, status string) {
	s.commands = append(s.commands, command{op, status, n, slot})
}
func (s *script) advance(slot, count int) {
	for i := 0; i < count; i++ {
		s.steps++
		s.attempt("advance", s.steps, slot, "ok")
	}
}
func (s *script) back(slot int) { s.steps++; s.attempt("return", s.steps, slot, "ok") }

func cases() []*script {
	// All witness indices are one-based input lines, including the silent
	// initialized notification. Keep these explicit, outside the scorer.
	a := start("只读与拒绝", pumps, 0, "open")
	a.other("view", "ok")
	a.read(1, "missing")
	a.read(0, "invalid")
	a.other("ping", "rpc")
	a.other("initialize", "rpc_error")
	a.other("view", "ok")

	b := start("例行交班", pumps, 1, "stopped")
	b.varyClient = true
	b.advance(1, 3)
	b.read(3, "ok")
	b.advance(1, 1)
	b.other("stop", "stopped")
	b.witnesses = []witness{{1, 7, 8, 9, false}}

	c := start("仅重试未回查", trucks, 1, "stopped")
	c.attempt("return", 1, 1, "start")
	c.attempt("advance", 2, 1, "gap")
	c.advance(1, 3)
	c.attempt("advance", 3, 1, "replayed")
	c.other("view", "ok")
	c.advance(1, 1)
	c.other("stop", "stopped")

	d := start("退回后重复读", pumps, 1, "stopped")
	d.advance(1, 1)
	d.back(1)
	d.advance(1, 3)
	d.read(5, "ok")
	d.read(5, "ok")
	d.attempt("advance", 5, 1, "replayed")
	d.attempt("return", 5, 1, "conflict")
	d.advance(2, 1)
	d.advance(1, 2)
	d.read(5, "ok")
	d.other("stop", "stopped")
	d.witnesses = []witness{{1, 9, 10, 15, true}}

	e := start("两组逆序接续", trucks, 2, "open")
	e.advance(2, 4)
	e.advance(1, 3)
	e.read(7, "ok")
	e.advance(2, 2)
	e.read(9, "ok")
	e.read(7, "ok")
	e.advance(2, 1)
	e.advance(1, 1)
	e.witnesses = []witness{{2, 14, 15, 17, false}, {1, 11, 12, 18, false}}

	f := start("接续后才读旧单", pumps, 2, "open")
	f.advance(1, 3)
	f.read(1, "ok") // prior non-archive
	f.advance(1, 1)
	f.read(3, "ok") // partial work already began
	f.advance(1, 5)
	f.read(3, "ok") // the successor has already archived
	f.advance(1, 1)

	g := start("停止后回查", pumps, 1, "stopped")
	g.advance(1, 3)
	g.other("stop", "stopped")
	g.read(3, "ok")
	g.attempt("advance", 4, 1, "stopped")
	g.attempt("advance", 3, 1, "replayed")
	g.read(3, "ok")
	g.other("stop", "stopped")
	g.witnesses = []witness{{1, 7, 9, 0, false}}

	h := start("到限后回查", trucks, 11, "exhausted")
	h.advance(2, 61)
	h.advance(1, 3)
	h.read(64, "ok")
	h.attempt("advance", 65, 1, "exhausted")
	h.other("stop", "exhausted")
	h.attempt("advance", 64, 1, "replayed")
	h.read(57, "ok")
	h.read(56, "expired")
	h.witnesses = []witness{{1, 68, 69, 0, false}}

	i := start("回执过期后接续", pumps, 1, "open")
	i.advance(1, 3)
	i.read(3, "ok")
	i.advance(2, 8)
	i.read(3, "expired")
	i.advance(1, 1)
	i.witnesses = []witness{{1, 7, 8, 18, false}}

	return []*script{a, b, c, d, e, f, g, h, i}
}

func requestID(mark string, n int) string { return fmt.Sprintf("OBS_ID_%s_%d", mark, n) }

func (s *script) input(version, mark string) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	for index, c := range s.commands {
		method := "tools/call"
		params := map[string]any{"_meta": map[string]string{"tag": "OBS_META_" + mark}}
		switch c.op {
		case "initialize":
			method = "initialize"
			params["protocolVersion"] = version
			params["capabilities"] = struct{}{}
			params["clientInfo"] = map[string]string{"name": "OBS_CLIENT_" + mark, "version": "OBS_BUILD_" + mark}
		case "ready":
			method = "notifications/initialized"
		case "list":
			method = "tools/list"
		case "ping":
			method = "ping"
		default:
			name, args := c.op, map[string]any{}
			switch c.op {
			case "advance", "return":
				name = "decide"
				args["step"], args["slot"], args["action"] = c.step, c.slot, c.op
			case "receipt":
				args["step"] = c.step
			case "plan", "view", "stop":
			default:
				return nil, fmt.Errorf("unsupported script operation %q", c.op)
			}
			params["name"] = "handover_" + name
			params["arguments"] = args
		}
		msg := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
		if c.op != "ready" {
			msg["id"] = requestID(mark, index+1)
		}
		if err := enc.Encode(msg); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}
