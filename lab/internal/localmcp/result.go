package localmcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
)

func equivalent(raw, canonical []byte) bool {
	if bytes.Equal(raw, canonical) {
		return true
	}
	var a, b any
	return json.Unmarshal(raw, &a) == nil && json.Unmarshal(canonical, &b) == nil && reflect.DeepEqual(a, b)
}

// A terminal status is a successful Stop but a refused Decide. Refusals
// remain ordinary business results, unlike an inconsistent MCP envelope.
func expected(name, status string) (valid, failed, receipt bool) {
	switch name {
	case plan, view:
		return status == "ok", false, false
	case stop:
		return status == "stopped" || status == "exhausted", false, false
	case read:
		switch status {
		case "ok":
			return true, false, true
		case "expired", "missing", "invalid":
			return true, true, false
		}
	case decide:
		switch status {
		case "ok", "replayed":
			return true, false, true
		case "conflict", "expired", "gap", "start", "invalid", "stopped", "exhausted":
			return true, true, false
		}
	}
	return false, false, false
}

func decodeResult(raw []byte, name string, limit int) (Result, error) {
	var value struct {
		Content           []struct{ Type, Text string }
		StructuredContent json.RawMessage
		IsError           *bool
	}
	var r Result
	if !strict(raw, &value) || value.IsError == nil || len(value.Content) != 1 || value.Content[0].Type != "text" ||
		json.Unmarshal(value.StructuredContent, &r) != nil {
		return Result{}, errors.New("localmcp: invalid tool response")
	}
	// Round-trip through the declared fields as well. Both representations
	// omitting an explicit zero, for example, must not pass the comparison.
	encoded, e := json.Marshal(r)
	if e != nil || !equivalent(value.StructuredContent, encoded) || !equivalent([]byte(value.Content[0].Text), encoded) {
		return Result{}, errors.New("localmcp: inconsistent text or structured content")
	}
	valid, failed, receipt := expected(name, r.Status)
	v := r.View
	if !valid || *value.IsError != failed || (r.Receipt != nil) != receipt || (r.Plan != nil) != (name == plan) ||
		v.Limit != limit || v.Step < 0 || v.Step > limit || len(v.Jobs) == 0 ||
		(v.Phase != "open" && v.Phase != "stopped" && v.Phase != "exhausted") {
		return Result{}, errors.New("localmcp: inconsistent status or result shape")
	}
	return r, nil
}
