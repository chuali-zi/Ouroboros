package localmcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type sink struct{ bytes.Buffer }

func (*sink) Close() error { return nil }

func transcript(text string) *Client {
	return &Client{ctx: context.Background(), in: &sink{}, out: bufio.NewReaderSize(strings.NewReader(text), maxLine+1)}
}

func TestRPCFraming(t *testing.T) {
	good := `{"jsonrpc":"2.0","id":1,"result":{}}`
	if _, e := transcript(good+"\n").request("tools/list", struct{}{}); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{
		good, good + good + "\n", strings.Repeat(" ", maxLine) + good + "\n",
		strings.Replace(good, "2.0", "1.0", 1) + "\n",
		strings.Replace(good, `"id":1`, `"id":2`, 1) + "\n",
		strings.Replace(good, `"id":1`, `"id":"1"`, 1) + "\n",
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32602}}` + "\n",
	} {
		if _, e := transcript(s).request("tools/list", struct{}{}); e == nil {
			t.Fatal("accepted malformed or uncorrelated frame")
		}
	}
	c := transcript("")
	if e := c.send(3, "tools/call", strings.Repeat("a", maxLine)); e == nil || c.in.(*sink).Len() != 0 {
		t.Fatal("sent oversized line")
	}
}

func TestToolValidation(t *testing.T) {
	var items []map[string]any
	for _, name := range []string{plan, view, decide, read, stop} {
		mutate := name == decide || name == stop
		args := map[string]any{}
		var required []string
		if name == decide {
			required = []string{"step", "slot", "action"}
		} else if name == read {
			required = []string{"step"}
		}
		for _, k := range required {
			if k == "action" {
				args[k] = map[string]any{"type": "string", "enum": []string{"advance", "return"}}
			} else {
				args[k] = map[string]any{"type": "integer", "minimum": 1, "maximum": 2147483647}
			}
		}
		schema := map[string]any{"type": "object", "additionalProperties": false, "properties": args}
		if required != nil {
			schema["required"] = required
		}
		hints := map[string]bool{"readOnlyHint": !mutate, "destructiveHint": mutate, "idempotentHint": true, "openWorldHint": false}
		items = append(items, map[string]any{"name": name, "description": "test", "annotations": hints, "inputSchema": schema})
	}
	valid := func() bool { raw, _ := json.Marshal(map[string]any{"tools": items}); return allowedTools(raw) }
	if !valid() {
		t.Fatal("five expected tools rejected")
	}
	items[0]["name"] = view
	if valid() {
		t.Fatal("duplicate tool accepted")
	}
	items[0]["name"] = plan
	items[2]["annotations"].(map[string]bool)["openWorldHint"] = true
	if valid() {
		t.Fatal("open-world tools accepted")
	}
	items[2]["annotations"].(map[string]bool)["openWorldHint"] = false
	items[2]["inputSchema"].(map[string]any)["additionalProperties"] = true
	if valid() {
		t.Fatal("arbitrary arguments accepted")
	}
}

func TestResultAgreement(t *testing.T) {
	r := Result{Status: "stopped", View: View{Phase: "stopped", Limit: 4, Jobs: []Job{{Slot: 1, ID: 1, Stage: 1, Total: 2}}}}
	b, _ := json.Marshal(r)
	var reordered map[string]any
	_ = json.Unmarshal(b, &reordered)
	text, _ := json.Marshal(reordered)
	check := func(tool string, failed any, content string, structured any, want bool) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{
			"content":           []map[string]string{{"type": "text", "text": content}},
			"structuredContent": structured, "isError": failed,
		})
		_, e := decodeResult(data, tool, 4)
		if (e == nil) != want {
			t.Fatal(tool, failed, e)
		}
	}
	check(stop, false, string(text), r, true)
	check(decide, true, string(text), r, true)
	check(stop, true, string(text), r, false)
	check(decide, false, string(text), r, false)
	check(stop, nil, string(text), r, false)
	check(stop, false, strings.Replace(string(text), "stopped", "open", 1), r, false)
	check(stop, false, "{}", r, false)
	// Identical representations cannot hide a required false or zero.
	incomplete := strings.Replace(string(b), `,"carried":false`, "", 1)
	check(stop, false, incomplete, json.RawMessage(incomplete), false)
}

func TestUnacceptableConfiguration(t *testing.T) {
	for _, input := range []struct {
		limit    int
		protocol string
	}{{0, latest}, {1_000_001, prior}, {9, "unsupported"}} {
		if c, e := OpenVersion(context.Background(), "", "", "", input.limit, input.protocol); e == nil || c != nil {
			t.Fatal("accepted incompatible settings")
		}
	}
}
