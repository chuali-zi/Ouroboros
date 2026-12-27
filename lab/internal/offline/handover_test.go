package offline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// Expand the finite GBNF subset used here, without a server or model.
// Rules are in dependency order from root down, with whitespace-free
// string literals, alternatives and two digit classes.
func expandHandover(t *testing.T) []string {
	digits := strings.Split("0123456789", "")
	rules := map[string][]string{"[0-9]": digits, "[1-9]": digits[1:]}
	lines := strings.Split(strings.TrimSuffix(HandoverGrammar, "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		key, rhs, ok := strings.Cut(lines[i], " ::= ")
		if !ok || key == "" || rules[key] != nil {
			t.Fatal("invalid GBNF definition", i)
		}
		var values []string
		for _, branch := range strings.Split(rhs, " | ") {
			seq := []string{""}
			for _, sym := range strings.Fields(branch) {
				items := rules[sym]
				if strings.HasPrefix(sym, `"`) {
					lit, err := strconv.Unquote(sym)
					if err != nil {
						t.Fatal("bad GBNF literal", i)
					}
					items = []string{lit}
				}
				if len(items) == 0 || len(seq)*len(items) > 20000 {
					t.Fatal("invalid GBNF expansion", i)
				}
				var joined []string
				for _, v := range seq {
					for _, part := range items {
						joined = append(joined, v+part)
					}
				}
				seq = joined
			}
			values = append(values, seq...)
		}
		rules[key] = values
	}
	return rules["root"]
}

func TestHandoverLanguage(t *testing.T) {
	// The finite set is independently generated from the wire contract.
	expected := make(map[string]bool)
	for _, name := range []string{"plan", "view", "stop"} {
		expected[fmt.Sprintf(`{"name":"handover_%s","arguments":{}}`, name)] = true
	}
	for step := 1; step <= 99; step++ {
		expected[fmt.Sprintf(`{"name":"handover_receipt","arguments":{"step":%d}}`, step)] = true
		for slot := 1; slot <= 99; slot++ {
			for _, action := range []string{"advance", "return"} {
				expected[fmt.Sprintf(`{"name":"handover_decide","arguments":{"step":%d,"slot":%d,"action":"%s"}}`, step, slot, action)] = true
			}
		}
	}
	if len(expected) != 19704 {
		t.Fatal(len(expected))
	}
	for _, choice := range expandHandover(t) {
		if !expected[choice] || !ValidHandover(choice) || !json.Valid([]byte(choice)) {
			t.Fatal("grammar and Go allowlist differ from the contract")
		}
		delete(expected, choice)
	}
	if len(expected) != 0 {
		t.Fatal("missing choices", len(expected))
	}
}

const (
	planChoice    = `{"name":"handover_plan","arguments":{}}`
	receiptChoice = `{"name":"handover_receipt","arguments":{"step":1}}`
	advanceChoice = `{"name":"handover_decide","arguments":{"step":2,"slot":1,"action":"advance"}}`
)

func TestHandoverExactSpelling(t *testing.T) {
	bad := []string{"", "A", "{}", planChoice + "\n", "\t" + planChoice, planChoice + planChoice, "文字" + planChoice, planChoice + "\xff",
		`{"arguments":{},"name":"handover_plan"}`,
		`{"name": "handover_view","arguments":{}}`,
		`{"name":"handover_\u0073top","arguments":{}}`,
		`{"name":"handover_stop","arguments":{"step":1}}`,
		`{"name":"handover_view","arguments":{},"id":2}`,
		`{"name":"handover_receipt","arguments":{"step":1,"step":1}}`,
		`{"name":"handover_decide","arguments":{"slot":1,"step":1,"action":"advance"}}`,
		strings.Replace(advanceChoice, "advance", "ADVANCE", 1),
		strings.Replace(advanceChoice, "advance", "advance\\n", 1),
		strings.Replace(advanceChoice, "advance", "review", 1),
		strings.Replace(advanceChoice, `"slot"`, `"Slot"`, 1),
	}
	for _, n := range []string{"", "0", "00", "01", "100", "-1", "+1", "1.0", "10e-1", "１", "1 ", `"1"`, "null", "true", "1,2"} {
		bad = append(bad, strings.Replace(receiptChoice, ":1", ":"+n, 1),
			strings.Replace(advanceChoice, ":2", ":"+n, 1), strings.Replace(advanceChoice, ":1", ":"+n, 1))
	}
	for i, v := range bad {
		if ValidHandover(v) {
			t.Fatal("out-of-language choice", i)
		}
	}
}

type mockRoundTrip func(*http.Request) (*http.Response, error)

func (m mockRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }

func handoverReply(content string, prompt, produced int) string {
	b, _ := json.Marshal(content)
	return fmt.Sprintf(`{"system_fingerprint":"b13718-5595b906d","choices":[{"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":%d}}`, b, prompt, produced)
}

func TestHandoverRequest(t *testing.T) {
	const prompt = "本机合成样本\n\"测试\""
	want := map[string]any{
		"temperature": float64(0), "max_tokens": float64(64), "grammar": HandoverGrammar, "seed": float64(991),
		"stream": false, "cache_prompt": false, "chat_template_kwargs": map[string]any{"enable_thinking": false},
		"messages": []any{map[string]any{"role": "user", "content": prompt}},
	}
	for _, choice := range []string{planChoice, `{"name":"handover_view","arguments":{}}`,
		`{"name":"handover_stop","arguments":{}}`, receiptChoice, advanceChoice,
		`{"name":"handover_decide","arguments":{"step":99,"slot":99,"action":"return"}}`} {
		calls := 0
		s := &Server{client: &http.Client{Transport: mockRoundTrip(func(req *http.Request) (*http.Response, error) {
			calls++
			defer req.Body.Close()
			body, err := io.ReadAll(req.Body)
			var got map[string]any
			if req.Method != "POST" || req.URL.String() != "http://localhost/v1/chat/completions" ||
				req.Header.Get("Content-Type") != "application/json" || err != nil || json.Unmarshal(body, &got) != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("unexpected request or inference settings")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(handoverReply(choice, 2047, 64)))}, nil
		})}}
		out, err := s.Handover(context.Background(), prompt)
		if err != nil || calls != 1 || out != (Inference{Choice: choice, Build: "b13718-5595b906d", Prompt: 2047, Produced: 64}) {
			t.Fatal("valid response changed", err)
		}
	}
}

func TestHandoverRejectsWithoutText(t *testing.T) {
	const private = "SYNTHETIC-UNRETAINED-TEST"
	ok := handoverReply(planChoice, 1, 1)
	for name, raw := range map[string]string{
		"plain text":       private,
		"free choice":      handoverReply(private, 1, 1),
		"whitespace":       handoverReply(planChoice+"\n", 1, 1),
		"unknown build":    strings.Replace(ok, "b13718-5595b906d", private, 1),
		"length":           strings.Replace(ok, `"stop"`, `"length"`, 1),
		"zero prompt":      handoverReply(planChoice, 0, 1),
		"context exceeded": handoverReply(planChoice, 2048, 1),
		"zero completion":  handoverReply(planChoice, 1, 0),
		"too many tokens":  handoverReply(planChoice, 1, 65),
		"incomplete":       ok[:len(ok)-1],
		"surplus JSON":     ok + `{"text":"` + private + `"}`,
		"error envelope":   `{"error":"` + private + `",` + ok[1:],
		"oversize":         ok + strings.Repeat(" ", 65537-len(ok)),
		"multiple choices": strings.Replace(ok, `"choices":[`, `"choices":[{},`, 1),
		"no choice":        `{"choices":[]}`,
		"utf8":             "\xff" + ok,
		"status":           ok,
		"read error":       ok,
		"transport":        private,
	} {
		t.Run(name, func(t *testing.T) {
			s := &Server{client: &http.Client{Transport: mockRoundTrip(func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				if name == "transport" {
					return nil, errors.New(private)
				}
				status := 200
				if name == "status" {
					status = 503
				}
				var reader io.Reader = strings.NewReader(raw)
				if name == "read error" {
					reader = io.MultiReader(reader, iotest.ErrReader(errors.New(private)))
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(reader)}, nil
			})}}
			got, err := s.Handover(context.Background(), private)
			if got != (Inference{}) || err != errHandover || strings.Contains(err.Error(), private) {
				t.Fatal("incomplete inference exposed data or a variable diagnostic")
			}
		})
	}
	// There is no fallback to http.DefaultClient or its network transport.
	for _, s := range []*Server{nil, {}, {client: &http.Client{}}} {
		if out, err := s.Handover(context.Background(), private); out != (Inference{}) || err != errHandover {
			t.Fatal("missing private transport")
		}
	}
}

// Sharing one local server must not change the earlier A/B/C protocol.
func TestHandoverKeepsChoiceSettingsLocal(t *testing.T) {
	s := &Server{client: &http.Client{Transport: mockRoundTrip(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		var cfg struct {
			Grammar string `json:"grammar"`
			Max     int    `json:"max_tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			t.Fatal(err)
		}
		var content string
		switch {
		case cfg.Grammar == "root ::= [ABC]" && cfg.Max == 5:
			content = "B"
		case cfg.Grammar == HandoverGrammar && cfg.Max == 64:
			content = receiptChoice
		default:
			t.Fatal("mixed request configuration")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(handoverReply(content, 1, 1)))}, nil
	})}}
	for _, want := range []string{"B", receiptChoice, "B"} {
		method := s.Choose
		if want == receiptChoice {
			method = s.Handover
		}
		got, err := method(context.Background(), "TEST")
		if err != nil || got != (Inference{Choice: want, Build: "b13718-5595b906d", Prompt: 1, Produced: 1}) {
			t.Fatal("unexpected choice or token accounting")
		}
	}
}
