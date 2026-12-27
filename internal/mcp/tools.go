package mcp

import (
	"encoding/json"
	"strconv"

	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

const (
	plan    = "handover_plan"
	view    = "handover_view"
	decide  = "handover_decide"
	receipt = "handover_receipt"
	stop    = "handover_stop"
)

func counter(label string) object {
	return object{"type": "integer", "minimum": 1, "maximum": 2147483647, "description": label}
}

func describe(name, description string, properties object, required ...string) object {
	schema := object{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	read := name != decide && name != stop
	return object{"name": name, "description": description, "inputSchema": schema,
		"annotations": object{"readOnlyHint": read, "destructiveHint": !read, "idempotentHint": true, "openWorldHint": false}}
}

// Static schemas describe the entire tool surface. Source files, private
// review notes, samples and arbitrary client text cannot become tool metadata.
var catalog = []object{
	describe(plan, "查看本次合成演练的设备组、岗位、核对依据和额度。设备组与岗位的序号均从 1 开始。", object{}),
	describe(view, "查看当前班次和每组活动工单。step 是已经登记的笔数，limit 是本次上限。只读，不推进。", object{}),
	describe(decide, "在本地合成账本中登记一笔。advance 核对并在核齐后交接，末岗归档并开下一班。return 放弃当前岗进度并退回一岗，首岗不能退回。相同序号和内容可在最近八笔内重试。", object{
		"step":   counter("新登记用当前 step 加一。重试用原登记序号。"),
		"slot":   counter("工单的设备组序号 slot。"),
		"action": object{"type": "string", "enum": []string{"advance", "return"}},
	}, "step", "slot", "action"),
	describe(receipt, "查询最近八笔内的一笔原始回执。view 仍为当前进度。", object{"step": counter("登记序号。")}, "step"),
	describe(stop, "结束本次本地演练，保留只读回查与原样重试。此进程不能再开新单。", object{}),
}

func (p *Peer) call(id any, params object) *Response {
	args, ok := params.optionalObject("arguments")
	name := params.text("name")
	if !ok || name == "" || !params.only("name", "arguments", "_meta") {
		return fault(id, -32602)
	}
	// Convert to a member of the same finite command vocabulary as the CLI.
	// A bad argument leaves the local command empty, producing "invalid"
	// with a fresh snapshot, and cannot advance or stop a session.
	line := ""
	switch name {
	case plan, view, stop:
		if len(args) == 0 {
			line = name[len("handover_"):]
		}
	case decide:
		step, s := args.positive("step")
		slot, l := args.positive("slot")
		action := args.text("action")
		if len(args) == 3 && s && l && (action == "advance" || action == "return") {
			line = strconv.Itoa(step) + " " + strconv.Itoa(slot) + " " + action
		}
	case receipt:
		if step, valid := args.positive("step"); valid && len(args) == 1 {
			line = "read " + strconv.Itoa(step)
		}
	default:
		return fault(id, -32602)
	}
	r := p.book.Execute(line)
	good := r.Status == rotation.OK || r.Status == rotation.Replayed || (name == stop && (r.Status == rotation.Stopped || r.Status == rotation.Exhausted))
	raw, err := json.Marshal(r)
	if err != nil {
		return fault(id, -32603)
	}
	return success(id, object{"isError": !good, "structuredContent": r, "content": []object{{"type": "text", "text": string(raw)}}})
}
