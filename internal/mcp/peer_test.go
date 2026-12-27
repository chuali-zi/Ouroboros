package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

const initLine = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"experimental":{"a/b":[1,2]},"roots":{}},"clientInfo":{"name":"LOCAL-PRIVATE","version":"1"}}}`
const readyLine = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
const listLine = `{"jsonrpc":"2.0","id":"list","method":"tools/list"}`
const advanceLine = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"handover_decide","arguments":{"step":1,"slot":1,"action":"advance"}}}`
const stopLine = `{"jsonrpc":"2.0","id":"stop","method":"tools/call","params":{"name":"handover_stop"}}`

func source(t testing.TB) *rotation.Rules {
	t.Helper()
	raw, e := os.ReadFile("../../examples/adapt/mine-branches.csv")
	if e != nil {
		t.Fatal(e)
	}
	choices, e := adapt.AnalyzeAll(raw, "auto")
	clear(raw)
	if e != nil || len(choices) != 2 {
		t.Fatal(e)
	}
	o, e := choices[0].Render(1)
	if e != nil {
		t.Fatal(e)
	}
	r, e := rotation.Compile(o.Scenario)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func live(t testing.TB, r *rotation.Rules, limit int) *Peer {
	t.Helper()
	b, e := r.New(limit)
	if e != nil {
		t.Fatal(e)
	}
	p := New(b)
	if reply := p.Handle([]byte(initLine)); reply == nil || reply.Error != nil || p.Handle([]byte(readyLine)) != nil || !p.ready {
		t.Fatal("initialization")
	}
	return p
}

func checkError(t testing.TB, r *Response, code int) {
	t.Helper()
	if r == nil || r.Error == nil || r.Result != nil || r.Error.Code != code {
		t.Fatalf("wanted %d: %#v", code, r)
	}
}

func validateTool(t testing.TB, r *Response, want rotation.Result, wantError bool) {
	t.Helper()
	v, e := json.Marshal(r)
	if e != nil || bytes.Contains(v, []byte("LOCAL-")) || bytes.Contains(v, []byte{'\n'}) {
		t.Fatal("unexpected reply bytes", e)
	}
	var envelope struct {
		ID     any
		Result struct {
			Structured rotation.Result `json:"structuredContent"`
			Content    []struct{ Type, Text string }
			IsError    bool
		}
	}
	if e = json.Unmarshal(v, &envelope); e != nil {
		t.Fatal(e)
	}
	x := envelope.Result
	var decoded rotation.Result
	if r.Error != nil || len(x.Content) != 1 || x.Content[0].Type != "text" || json.Unmarshal([]byte(x.Content[0].Text), &decoded) != nil ||
		!reflect.DeepEqual(x.Structured, want) || !reflect.DeepEqual(decoded, want) || x.IsError != wantError {
		t.Fatalf("tool parity mismatch: %s", v)
	}
}

func TestInitialization(t *testing.T) {
	rules := source(t)
	for requested, want := range map[string]string{latest: latest, previous: previous, "2024-11-05": latest, "unrecognized": latest} {
		b, _ := rules.New(3)
		p := New(b)
		checkError(t, p.Handle([]byte(listLine)), -32002)
		reply := p.Handle([]byte(strings.Replace(initLine, latest, requested, 1)))
		got, _ := json.Marshal(reply)
		if reply.Error != nil || reply.ID != json.Number("0") || reply.Result.(object)["protocolVersion"] != want || bytes.Contains(got, []byte("LOCAL-")) {
			t.Fatalf("version %q: %s", want, got)
		}
		if reply = p.Handle([]byte(`{"jsonrpc":"2.0","id":-8,"method":"ping"}`)); reply.Error != nil || reply.ID != json.Number("-8") {
			t.Fatal("ping")
		}
		checkError(t, p.Handle([]byte(advanceLine)), -32002)
		if reply = p.Handle([]byte(readyLine)); reply != nil {
			t.Fatal("notification elicited output")
		}
		checkError(t, p.Handle([]byte(initLine)), -32600)
		tools := p.Handle([]byte(listLine))
		if tools.Error != nil || tools.ID != "list" {
			t.Fatal(tools)
		}
		list := tools.Result.(object)["tools"].([]object)
		if len(list) != 5 {
			t.Fatal("unexpected tool count")
		}
		for i, tool := range list {
			schema := tool["inputSchema"].(object)
			ann := tool["annotations"].(object)
			name := []string{plan, view, decide, receipt, stop}[i]
			if tool["name"] != name || schema["type"] != "object" || schema["additionalProperties"] != false || ann["readOnlyHint"] != (name != decide && name != stop) || ann["openWorldHint"] != false {
				t.Fatal("unexpected tool schema", i)
			}
		}
		if p.book.View().Step != 0 {
			t.Fatal("handshake advanced a job")
		}
	}
}

func TestBusinessRoundTrip(t *testing.T) {
	rules := source(t)
	a, b := live(t, rules, 10), live(t, rules, 10)
	reference, _ := rules.New(10)
	for i, c := range []struct {
		name, line, args string
		bad              bool
	}{
		{plan, "plan", "{}", false}, {view, "view", "{}", false},
		{receipt, "read 5", `{"step":5}`, true},
		{decide, "1 1 return", `{"step":1,"slot":1,"action":"return"}`, true},
		{decide, "2 1 advance", `{"step":2,"slot":1,"action":"advance"}`, true},
		{decide, "1 1 advance", `{"step":1.0,"slot":10e-1,"action":"advance"}`, false},
		{decide, "1 1 advance", `{"step":1,"slot":1,"action":"advance"}`, false},
		{decide, "1 1 return", `{"step":1,"slot":1,"action":"return"}`, true},
		{decide, "2 1 return", `{"step":2,"slot":1,"action":"return"}`, false},
		{receipt, "read 1", `{"step":1}`, false},
		{stop, "stop", "{}", false}, {stop, "stop", "{}", false},
		{decide, "3 1 advance", `{"step":3,"slot":1,"action":"advance"}`, true},
		{decide, "2 1 return", `{"step":2,"slot":1,"action":"return"}`, false},
	} {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s","arguments":%s,"_meta":{"trace":"LOCAL-PRIVATE"}}}`, i+1, c.name, c.args)
		validateTool(t, a.Handle([]byte(req)), reference.Execute(c.line), c.bad)
		if b.book.View().Step != 0 || b.book.View().Phase != rotation.Open {
			t.Fatal("peer B changed")
		}
	}
	for i := 1; i <= 11; i++ {
		msg := strings.Replace(advanceLine, `"step":1`, fmt.Sprintf(`"step":%d`, i), 1)
		msg = strings.Replace(msg, `"id":4`, fmt.Sprintf(`"id":%d`, i), 1)
		r := b.Handle([]byte(msg)).Result.(object)
		if r["isError"] != (i == 11) {
			t.Fatal("limit", i)
		}
	}
	for _, c := range []struct {
		msg    string
		code   rotation.Status
		failed bool
	}{
		{`{"name":"handover_receipt","arguments":{"step":1}}`, rotation.Expired, true},
		{`{"name":"handover_receipt","arguments":{"step":3}}`, rotation.OK, false},
		{`{"name":"handover_stop"}`, rotation.Exhausted, false},
	} {
		r := b.Handle([]byte(`{"jsonrpc":"2.0","id":"read","method":"tools/call","params":` + c.msg + "}")).Result.(object)
		if r["isError"] != c.failed || r["structuredContent"].(rotation.Result).Status != c.code {
			t.Fatal(r)
		}
	}
}

func TestStrictBoundariesAndNotifications(t *testing.T) {
	rules := source(t)
	p := live(t, rules, 5)
	old := p.book.View()
	for _, d := range []struct {
		s    string
		code int
	}{
		{"", -32700}, {"\xff", -32700}, {"{", -32700}, {"{}{}", -32700}, {"[]", -32600}, {"null", -32600}, {"{}", -32600},
		{strings.Repeat(" ", MaxMessage+1), -32600},
		{`{"jsonrpc":"2.0","id":0,"method":"ping","_meta":{}}`, -32600},
		{`{"jsonrpc":"2.0","id":2,"method":"unknown"}`, -32601},
		{`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"no_such_tool"}}`, -32602},
		{`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"handover_stop","arguments":null}}`, -32602},
		{`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"handover_stop","Task":{}}}`, -32602},
		{`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"cursor":"unknown"}}`, -32602},
		{`{"jsonrpc":"2.0","id":2,"method":"ping","params":{"_meta":[]}}`, -32602},
		{`{"jsonrpc":"2.0","id":2,"method":"ping","params":{"arg":1}}`, -32602},
		{strings.Replace(advanceLine, `"step":1`, `"step":1,"\u0073tep":2`, 1), -32600},
		{strings.Replace(advanceLine, `"slot":1`, `"slot":1,"slot":2`, 1), -32600},
		{strings.Replace(advanceLine, `"id":4`, `"id":4,"id":5`, 1), -32600},
		{strings.Replace(advanceLine, `"slot":1`, `"slot":1,"extra":`+strings.Repeat("[", 15)+strings.Repeat("]", 15), 1), -32600},
		{strings.Replace(advanceLine, `"id":4`, `"id":null`, 1), -32600},
		{strings.Replace(advanceLine, `"id":4`, `"id":1.5`, 1), -32600},
		{strings.Replace(advanceLine, `"id":4`, `"id":true`, 1), -32600},
		{strings.Replace(advanceLine, `"id":4`, `"id":"`+strings.Repeat("i", 257)+`"`, 1), -32600},
		{strings.Replace(advanceLine, `"id":4`, `"id":"\ud800"`, 1), -32600},
	} {
		checkError(t, p.Handle([]byte(d.s)), d.code)
	}
	for _, line := range []string{
		strings.Replace(stopLine, `"id":"stop",`, "", 1),
		strings.Replace(advanceLine, `"id":4,`, "", 1), readyLine,
		`{"jsonrpc":"2.0","id":2,"result":{}}`, `{"jsonrpc":"2.0","id":2,"error":{"message":"LOCAL-PRIVATE","code":0}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":100}}`,
	} {
		if p.Handle([]byte(line)) != nil {
			t.Fatal("reply to notification")
		}
	}
	for _, args := range []string{
		`{"name":"handover_view","arguments":{"x":1}}`, `{"name":"handover_plan","arguments":{"x":1}}`,
		`{"name":"handover_stop","arguments":{"x":1}}`, `{"name":"handover_receipt","arguments":{"step":0}}`,
		`{"name":"handover_decide","arguments":{"step":"1","slot":1,"action":"advance"}}`,
		`{"name":"handover_decide","arguments":{"step":1,"slot":1,"action":"advance","extra":"LOCAL-PRIVATE"}}`,
		`{"name":"handover_decide","arguments":{"Step":1,"slot":1,"action":"advance"}}`,
		`{"name":"handover_decide","arguments":{"step":1,"slot":1,"action":"advance\nstop"}}`,
		`{"name":"handover_decide","arguments":{"step":1,"slot":1,"action":"LOCAL-PRIVATE"}}`,
		`{"name":"handover_decide","arguments":{"step":1,"slot":1.00000000000000000000000001,"action":"advance"}}`,
	} {
		r := p.Handle([]byte(`{"jsonrpc":"2.0","id":"invalid","method":"tools/call","params":` + args + `}`))
		validateTool(t, r, rotation.Result{Status: rotation.Invalid, View: old}, true)
	}
	if !reflect.DeepEqual(old, p.book.View()) {
		t.Fatal("unexpected mutation")
	}
}

func TestRequiredHandshake(t *testing.T) {
	b, _ := source(t).New(2)
	p := New(b)
	for _, key := range []string{"protocolVersion", "clientInfo", "capabilities", "name", "version"} {
		checkError(t, p.Handle([]byte(strings.Replace(initLine, `"`+key+`"`, `"other"`, 1))), -32602)
	}
	if p.initialized || p.ready {
		t.Fatal("partial initialization")
	}
	p.Handle([]byte(readyLine))
	p.Handle([]byte(initLine))
	if p.ready {
		t.Fatal("early notification")
	}
	checkError(t, p.Handle([]byte(advanceLine)), -32002)
}

func TestJSONIntegers(t *testing.T) {
	for s, n := range map[string]int{
		"1": 1, "1.0": 1, "1.00E+00": 1, "10e-1": 1, "0.00001e5": 1, "9.100000E1": 91,
		"1e9": 1000000000, "2147483647": 2147483647, "21474836470000.000E-4": 2147483647, "1" + strings.Repeat("0", 1200) + "e-1200": 1,
		"0": 0, "-0": 0, "-1e1": 0, "0.0": 0, "1.10": 0, "10e-2": 0, "0e100": 0, "2147483648": 0, "1.000000000000000001": 0,
		"1.9999999999999999999": 0, "2e2147483647": 0, "2e9999999999999999": 0, "0.01e1": 0, "44444444444": 0,
	} {
		if !json.Valid([]byte(s)) {
			t.Fatal("invalid seed")
		}
		got, ok := exactPositive(s)
		if ok != (n > 0) || got != n {
			t.Fatal(s, n, got, ok)
		}
	}
}

func FuzzMessage(f *testing.F) {
	r := source(f)
	for _, s := range []string{initLine, readyLine, listLine, advanceLine, stopLine, `{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"handover_plan"}}`, `[]`, `{"x":1,"x":2}`, `{"jsonrpc":"2.0","method":"ping"}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		if len(line) > MaxMessage+5 {
			return
		}
		b, _ := r.New(2)
		p := &Peer{book: b, initialized: true, ready: true}
		before := *b
		reply := p.Handle([]byte(line))
		if reply == nil || reply.Error != nil {
			if *b != before {
				t.Fatal("notification or protocol error changed state")
			}
			return
		}
		data, e := json.Marshal(reply)
		if e != nil || !json.Valid(data) || len(data) > 65536 || bytes.Contains(data, []byte("\n")) {
			t.Fatal("invalid framing")
		}
		if *b != before {
			var req struct {
				Method string
				Params struct{ Name string }
			}
			if json.Unmarshal([]byte(line), &req) != nil || req.Method != "tools/call" || (req.Params.Name != decide && req.Params.Name != stop) {
				t.Fatal("unexpected state change")
			}
			v := b.View()
			if v.Step > 1 || v.Archived != 0 || v.Returns != 0 || v.Step == 0 && v.Phase != rotation.Stopped {
				t.Fatal(v)
			}
		}
	})
}
