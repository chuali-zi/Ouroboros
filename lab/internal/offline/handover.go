package offline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

// HandoverGrammar permits exactly one compact JSON choice. The bounded
// integers deliberately include choices the synthetic ledger may refuse.
const HandoverGrammar = `root ::= basic | receipt | decision
basic ::= "{\"name\":\"handover_" name "\",\"arguments\":{}}"
receipt ::= "{\"name\":\"handover_receipt\",\"arguments\":{\"step\":" number "}}"
decision ::= "{\"name\":\"handover_decide\",\"arguments\":{\"step\":" number ",\"slot\":" number ",\"action\":\"" action "\"}}"
name ::= "plan" | "view" | "stop"
action ::= "advance" | "return"
number ::= [1-9] | [1-9] [0-9]
`

func handoverNumber(s string) bool {
	if len(s) < 1 || len(s) > 2 || s[0] < '1' || s[0] > '9' {
		return false
	}
	return len(s) == 1 || (s[1] >= '0' && s[1] <= '9')
}

// ValidHandover checks the raw choice independently of llama.cpp. Exact
// spelling and order matter: do not trim, unescape or canonicalize it.
func ValidHandover(choice string) bool {
	switch choice {
	case `{"name":"handover_plan","arguments":{}}`,
		`{"name":"handover_view","arguments":{}}`,
		`{"name":"handover_stop","arguments":{}}`:
		return true
	}
	body, ok := strings.CutSuffix(choice, `}}`)
	if !ok {
		return false
	}
	if step, ok := strings.CutPrefix(body, `{"name":"handover_receipt","arguments":{"step":`); ok {
		return handoverNumber(step)
	}
	args, ok := strings.CutPrefix(body, `{"name":"handover_decide","arguments":{"step":`)
	if !ok {
		return false
	}
	step, tail, ok := strings.Cut(args, `,"slot":`)
	if !ok || !handoverNumber(step) {
		return false
	}
	slot, action, ok := strings.Cut(tail, `,"action":`)
	return ok && handoverNumber(slot) && (action == `"advance"` || action == `"return"`)
}

var errHandover = errors.New("invalid or incomplete local handover inference")

// Handover uses the existing private socket only. It never invokes a tool.
// Incomplete output and all runtime or transport errors have the same
// empty result and fixed diagnostic, without exception or prompt text.
func (s *Server) Handover(ctx context.Context, prompt string) (Inference, error) {
	if s == nil || s.client == nil || s.client.Transport == nil || ctx == nil || ctx.Err() != nil || !utf8.ValidString(prompt) {
		return Inference{}, errHandover
	}
	body, err := json.Marshal(map[string]any{
		"messages":    []map[string]string{{"role": "user", "content": prompt}},
		"temperature": 0, "max_tokens": 64, "grammar": HandoverGrammar, "seed": 991,
		"stream": false, "cache_prompt": false, "chat_template_kwargs": map[string]bool{"enable_thinking": false},
	})
	if err != nil {
		return Inference{}, errHandover
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Inference{}, errHandover
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.client.Do(req)
	if err != nil {
		return Inference{}, errHandover
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return Inference{}, errHandover
	}
	const maxReply = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil || len(raw) > maxReply || !utf8.Valid(raw) {
		return Inference{}, errHandover
	}
	var reply struct {
		Fingerprint string `json:"system_fingerprint"`
		Choices     []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			Stop string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Prompt   int `json:"prompt_tokens"`
			Produced int `json:"completion_tokens"`
		} `json:"usage"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &reply) != nil || len(reply.Error) != 0 || reply.Fingerprint != "b13718-5595b906d" ||
		len(reply.Choices) != 1 || reply.Choices[0].Stop != "stop" || !ValidHandover(reply.Choices[0].Message.Content) ||
		reply.Usage.Prompt < 1 || reply.Usage.Prompt >= 2048 || reply.Usage.Produced < 1 || reply.Usage.Produced > 64 {
		return Inference{}, errHandover
	}
	return Inference{Choice: reply.Choices[0].Message.Content, Build: reply.Fingerprint,
		Prompt: reply.Usage.Prompt, Produced: reply.Usage.Produced}, nil
}
