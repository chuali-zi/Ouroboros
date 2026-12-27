// Package mcp provides a local stdio subset of MCP over one isolated
// in-memory handover book. The peer never initiates a request or opens
// connections. The caller serializes messages and bounds the session.
package mcp

import (
	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

const (
	MaxMessage = 32 << 10
	latest     = "2025-11-25"
	previous   = "2025-06-18"
)

type Peer struct {
	book        *rotation.Book
	initialized bool
	ready       bool
}

func New(book *rotation.Book) *Peer { return &Peer{book: book} }

type Response struct {
	Version string   `json:"jsonrpc"`
	ID      any      `json:"id"`
	Result  any      `json:"result,omitempty"`
	Error   *Problem `json:"error,omitempty"`
}

type Problem struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func success(id, value any) *Response { return &Response{Version: "2.0", ID: id, Result: value} }
func fault(id any, code int) *Response {
	msg := "Internal error"
	switch code {
	case -32700:
		msg = "Parse error"
	case -32600:
		msg = "Invalid request"
	case -32601:
		msg = "Method not found"
	case -32602:
		msg = "Invalid parameters or unknown tool"
	case -32002:
		msg = "Initialization required"
	}
	return &Response{Version: "2.0", ID: id, Error: &Problem{code, msg}}
}

func (p *Peer) initialize(id any, params object) *Response {
	if p.initialized {
		return fault(id, -32600)
	}
	info, ok := params["clientInfo"].(object)
	_, caps := params["capabilities"].(object)
	version := params.text("protocolVersion")
	if !caps || !ok || info.text("name") == "" || info.text("version") == "" || version == "" {
		return fault(id, -32602)
	}
	if version != previous {
		version = latest
	}
	p.initialized = true
	return success(id, object{"protocolVersion": version,
		"serverInfo":   object{"name": "ouroboros-handover", "version": "0.1.0"},
		"capabilities": object{"tools": object{"listChanged": false}}})
}

// Handle consumes one JSON-RPC message without its line ending. A nil reply
// denotes a notification or unsolicited response and must emit no bytes.
func (p *Peer) Handle(line []byte) *Response {
	if len(line) > MaxMessage {
		return fault(nil, -32600)
	}
	m, problem := decode(line)
	if problem != 0 {
		return fault(nil, problem)
	}
	if m.text("jsonrpc") != "2.0" {
		return fault(nil, -32600)
	}
	if _, has := m["method"]; !has {
		// This server makes no outbound requests. Do not answer a reply.
		if _, yes := m["result"]; yes {
			return nil
		}
		if _, yes := m["error"]; yes {
			return nil
		}
		return fault(nil, -32600)
	}
	method := m.text("method")
	if method == "" || !m.only("id", "method", "jsonrpc", "params") {
		return fault(nil, -32600)
	}
	id, request := m["id"]
	params, valid := m.optionalObject("params")
	_, meta := params.optionalObject("_meta")
	if !request {
		if p.initialized && method == "notifications/initialized" && valid && meta && params.only("_meta") {
			p.ready = true
		}
		// In particular, no tool can change state via a notification.
		return nil
	}
	if !validID(id) {
		return fault(nil, -32600)
	}
	if !valid || !meta {
		return fault(id, -32602)
	}
	switch method {
	case "ping":
		if !params.only("_meta") {
			return fault(id, -32602)
		}
		return success(id, object{})
	case "initialize":
		return p.initialize(id, params)
	}
	if !p.ready {
		return fault(id, -32002)
	}
	switch method {
	case "tools/list":
		if !params.only("_meta") {
			return fault(id, -32602)
		}
		return success(id, object{"tools": catalog})
	case "tools/call":
		return p.call(id, params)
	default:
		return fault(id, -32601)
	}
}
