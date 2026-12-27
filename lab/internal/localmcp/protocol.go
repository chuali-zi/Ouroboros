package localmcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"unicode/utf8"
)

func strict(data []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.InputOffset() == int64(len(bytes.TrimRight(data, " \t\r\n")))
}

func (c *Client) send(id int, method string, params any) error {
	message := struct {
		Version string `json:"jsonrpc"`
		ID      int    `json:"id,omitempty"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{"2.0", id, method, params}
	b, e := json.Marshal(message)
	if e != nil || len(b) > maxLine {
		return errors.New("localmcp: invalid or oversized message")
	}
	_, e = c.in.Write(append(b, '\n'))
	return e
}

func (c *Client) request(method string, params any) (json.RawMessage, error) {
	c.id++
	if err := c.send(c.id, method, params); err != nil {
		return nil, err
	}
	line, err := c.out.ReadSlice('\n')
	if err != nil {
		if c.ctx.Err() != nil {
			return nil, c.ctx.Err()
		}
		return nil, fmt.Errorf("localmcp: %s response: %w", method, err)
	}
	var reply struct {
		Version string `json:"jsonrpc"`
		ID      int
		Result  json.RawMessage
	}
	if !utf8.Valid(line) || !strict(line, &reply) || reply.Version != "2.0" || reply.ID != c.id || len(reply.Result) == 0 {
		return nil, fmt.Errorf("localmcp: invalid %s reply for request %d", method, c.id)
	}
	return reply.Result, nil
}

func (c *Client) handshake(protocol string) error {
	raw, e := c.request("initialize", map[string]any{
		"protocolVersion": protocol, "capabilities": struct{}{},
		"clientInfo": map[string]string{"name": "ouroboros-lab", "version": "1.0.0"},
	})
	if e != nil {
		return e
	}
	var info struct {
		ProtocolVersion string
		Capabilities    struct{ Tools struct{ ListChanged *bool } }
		ServerInfo      struct{ Name, Version string }
	}
	if !strict(raw, &info) || info.ProtocolVersion != protocol || info.ServerInfo.Name != "ouroboros-handover" || info.ServerInfo.Version == "" ||
		info.Capabilities.Tools.ListChanged == nil || *info.Capabilities.Tools.ListChanged {
		return errors.New("localmcp: incompatible server or capabilities")
	}
	if e = c.send(0, "notifications/initialized", nil); e != nil {
		return e
	}
	raw, e = c.request("tools/list", struct{}{})
	if e != nil {
		return e
	}
	if !allowedTools(raw) {
		return errors.New("localmcp: incompatible tool list")
	}
	return nil
}

type tool struct {
	Name, Description string
	Annotations       map[string]bool
	InputSchema       struct {
		Type                 string
		AdditionalProperties *bool
		Properties           map[string]struct {
			Type, Description string
			Minimum, Maximum  int
			Enum              []string
		}
		Required []string
	}
}

func allowedTools(raw []byte) bool {
	var list struct{ Tools []tool }
	left := map[string][]string{plan: nil, view: nil, decide: {"action", "slot", "step"}, read: {"step"}, stop: nil}
	if !strict(raw, &list) || len(list.Tools) != len(left) {
		return false
	}
	for _, t := range list.Tools {
		required, ok := left[t.Name]
		delete(left, t.Name)
		mutate := t.Name == decide || t.Name == stop
		hints := map[string]bool{"readOnlyHint": !mutate, "destructiveHint": mutate, "idempotentHint": true, "openWorldHint": false}
		s := t.InputSchema
		slices.Sort(s.Required)
		if !ok || t.Description == "" || !reflect.DeepEqual(t.Annotations, hints) || s.Type != "object" ||
			s.AdditionalProperties == nil || *s.AdditionalProperties || s.Properties == nil ||
			!slices.Equal(s.Required, required) || len(s.Properties) != len(required) {
			return false
		}
		for _, key := range required {
			v := s.Properties[key]
			if key == "action" {
				if v.Type != "string" || !slices.Equal(v.Enum, []string{"advance", "return"}) {
					return false
				}
			} else if v.Type != "integer" || v.Minimum != 1 || v.Maximum != 2147483647 || len(v.Enum) != 0 {
				return false
			}
		}
	}
	return len(left) == 0
}
