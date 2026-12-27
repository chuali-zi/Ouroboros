package watch_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/mcp"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
	"github.com/chuali-zi/Ouroboros/internal/watch"
)

type sample struct {
	scenario, review []byte
}

// Vary the source labels and order IDs independently of the adapter variant.
func mine(t *testing.T, marker string, variant int) sample {
	return mineSource(t, marker, variant, false)
}

func mineSource(t *testing.T, marker string, variant int, declared bool) sample {
	t.Helper()
	raw, err := os.ReadFile("../../examples/adapt/mine-branches.csv")
	if err != nil {
		t.Fatal(err)
	}
	header, site := "矿区", marker+"-site"
	if declared {
		header, site = "行业", "矿业"
	}
	input := strings.NewReplacer("演练员工", marker+"-person-", "SYNTHETIC-", marker+"-case-", "演练甲", site, "矿区", header).Replace(string(raw))
	flows, err := adapt.AnalyzeAll([]byte(input), "auto")
	if err != nil || len(flows) != 2 {
		t.Fatalf("synthetic fixture: %v", err)
	}
	o, err := flows[0].Render(variant)
	if err != nil {
		t.Fatal(err)
	}
	review, err := o.Review()
	if err != nil {
		t.Fatal(err)
	}
	return sample{o.Scenario, review}
}

// A second, literal wire encoder deliberately does not marshal watch types.
func (s sample) header(limit int) string {
	return fmt.Sprintf(`{"schema":"ouroboros-trace-v1","scenario_sha256":"%x","review_sha256":"%x","limit":%d}`+"\n",
		sha256.Sum256(s.scenario), sha256.Sum256(s.review), limit)
}

func seal(prefix string, count int) string {
	return prefix + fmt.Sprintf(`{"end":"eof","lines":%d,"sha256":"%x"}`+"\n", count, sha256.Sum256([]byte(prefix)))
}

type script struct {
	marker           string
	requests, events []string
}

func (s *script) add(req, event string) {
	s.requests = append(s.requests, req)
	s.events = append(s.events, event)
}

func (s *script) tool(name, args, event string) {
	s.add(fmt.Sprintf(`{"jsonrpc":"2.0","id":"%s-id-%d","method":"tools/call","params":{"name":"handover_%s","arguments":%s,"_meta":{"progressToken":"%s","nested":[{"step":432109,"slot":987654}]}}}`,
		s.marker, len(s.requests)+1, name, args, s.marker), event)
}

func (s *script) decide(step, slot int, action, event string) {
	s.tool("decide", fmt.Sprintf(`{"step":%d,"slot":%d,"action":"%s"}`, step, slot, action), event)
}

func (s *script) advance(step, slot int) {
	s.decide(step, slot, "advance", fmt.Sprintf(`{"event":"advance","step":%d,"slot":%d}`, step, slot))
}

func (s *script) read(step int) {
	s.tool("receipt", fmt.Sprintf(`{"step":%d}`, step), fmt.Sprintf(`{"event":"receipt","step":%d}`, step))
}

func hello(marker string) *script {
	s := &script{marker: marker}
	s.add(fmt.Sprintf(`{"jsonrpc":"2.0","id":"%[1]s-init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"experimental":{"%[1]s":[{"note":"%[1]s"}]}},"clientInfo":{"name":"%[1]s-client","version":"%[1]s-build"}}}`, marker), `{"event":"rpc"}`)
	s.add(fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{"source":"%s"}}}`, marker), `{"event":"silent"}`)
	return s
}

func workflow(marker string, id int64, future int) *script {
	s := hello(marker)
	s.add(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping"}`, id), `{"event":"rpc"}`)
	s.add(fmt.Sprintf(`{"jsonrpc":"2.0","id":"%s\nlist","method":"tools/list"}`, marker), `{"event":"rpc"}`)
	s.add(`{"jsonrpc":"2.0","id":"`+marker+`",`, `{"event":"rpc_error"}`)
	s.add(fmt.Sprintf(`{"jsonrpc":"2.0","id":"%s","result":{"structuredContent":{"event":"advance","step":8,"slot":2}}}`, marker), `{"event":"silent"}`)
	s.tool(marker, "{}", `{"event":"rpc_error"}`)
	s.add(fmt.Sprintf(`{"jsonrpc":"2.0","id":"%s","method":"tools/call","params":{"name":"handover_stop","_meta":[{"nested":"%s"}]}}`, marker, marker), `{"event":"rpc_error"}`)
	s.tool("plan", "{}", `{"event":"plan"}`)
	s.tool("view", "{}", `{"event":"view"}`)
	s.tool("decide", fmt.Sprintf(`{"step":%d,"slot":%d,"action":{"source":["%s"]}}`, future, future, marker), `{"event":"refused","reason":"invalid"}`)
	s.tool("receipt", fmt.Sprintf(`{"step":%d}`, future), `{"event":"refused","reason":"missing"}`)
	s.decide(future, 1, "advance", `{"event":"refused","reason":"gap"}`)
	s.decide(1, 1, "return", `{"event":"refused","reason":"start"}`)
	s.tool("decide", `{"step":1.0,"slot":10e-1,"action":"advance"}`, `{"event":"advance","step":1,"slot":1}`)
	s.decide(1, 2, "advance", `{"event":"refused","reason":"conflict"}`)
	s.decide(2, 1, "return", `{"event":"return","step":2,"slot":1}`)
	for n := 3; n <= 6; n++ {
		s.advance(n, 1)
	}
	// The archive is on input line 21. A retry, two identical reads
	// and a decision on another line must yield just one chain.
	s.decide(6, 1, "advance", `{"event":"replay","step":6}`)
	s.read(6)
	s.read(6)
	s.advance(7, 2)
	s.advance(8, 1)
	s.read(6)
	s.add(fmt.Sprintf(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"handover_stop","_meta":{"note":"%s"}}}`, marker), `{"event":"silent"}`)
	s.tool("stop", "{}", `{"event":"stop"}`)
	s.tool("stop", "{}", `{"event":"stop"}`)
	s.decide(9, 2, "advance", `{"event":"refused","reason":"stopped"}`)
	s.decide(8, 1, "advance", `{"event":"replay","step":8}`)
	s.read(1)
	return s
}

func (s *script) input() string { return strings.Join(s.requests, "\n") + "\n" }

func (s *script) trace(p sample, limit int) string {
	return seal(p.header(limit)+strings.Join(s.events, "\n")+"\n", len(s.events))
}

// Check against the same public peer used by rotation -mcp. RPC IDs are
// required on stdout, but neither stdout nor the requests are a trace.
func (s *script) replies(t *testing.T, p sample, limit int) []byte {
	t.Helper()
	r, err := rotation.Compile(p.scenario)
	if err != nil {
		t.Fatal(err)
	}
	book, err := r.New(limit)
	if err != nil {
		t.Fatal(err)
	}
	peer := mcp.New(book)
	var dst bytes.Buffer
	enc := json.NewEncoder(&dst)
	for _, req := range s.requests {
		if resp := peer.Handle([]byte(req)); resp != nil {
			if err := enc.Encode(resp); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dst.Bytes()
}

func (s sample) capture(t *testing.T, limit int, input, wantTrace string, wantReplies []byte) watch.Report {
	t.Helper()
	var stdout, trace bytes.Buffer
	report, err := watch.Capture(s.scenario, s.review, limit, strings.NewReader(input), &stdout, &trace)
	if err != nil {
		t.Fatal(err)
	}
	if trace.String() != wantTrace {
		t.Fatalf("trace projection differs: want %d bytes, got %d", len(wantTrace), trace.Len())
	}
	if wantReplies != nil && !bytes.Equal(stdout.Bytes(), wantReplies) {
		t.Fatal("capture changed the replies of the existing MCP peer")
	}
	replayed, err := watch.Replay(s.scenario, s.review, trace.Bytes())
	if err != nil || !reflect.DeepEqual(replayed, report) {
		t.Fatalf("reconstruction mismatch: %v", err)
	}
	return report
}

func TestPrivacyProjection(t *testing.T) {
	var firstTrace string
	var firstReport watch.Report
	for i, c := range []struct {
		marker string
		id     int64
		future int
	}{
		{"FIXTURE-A-松", 9007199254740993, 1987654321},
		{"FIXTURE-B-雨-007", -9123456789012345678, 1234567890},
	} {
		p := mine(t, c.marker, 1)
		s := workflow(c.marker, c.id, c.future)
		trace := s.trace(p, 16)
		report := p.capture(t, 16, s.input(), trace, s.replies(t, p, 16))
		if i == 0 {
			firstTrace, firstReport = trace, report
		} else if trace != firstTrace || !reflect.DeepEqual(firstReport, report) {
			t.Fatal("private table or protocol fields changed a trace or its report")
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		for _, sensitive := range []string{c.marker, fmt.Sprint(c.id), fmt.Sprint(c.future), "演练", "排水泵", "progressToken", "clientInfo", "handover_"} {
			if bytes.Contains(raw, []byte(sensitive)) || strings.Contains(trace, sensitive) {
				t.Fatal("unprojected content retained")
			}
		}
	}
	want := watch.Summary{Phase: "stopped", Plans: 1, Views: 1, Decisions: 8, Checked: 14, Returns: 1, Archives: 1, Carried: 1,
		Reads: 4, Early: 1, Followed: 1, Replays: 2, Stops: 2, Refused: 6, Other: 3, Errors: 3, Silent: 3}
	if firstReport.Summary != want || len(firstReport.Rows) != 24 {
		t.Fatalf("totals: %+v, rows=%d", firstReport.Summary, len(firstReport.Rows))
	}
	chain := watch.Chain{Slot: 1, Job: 1, NextJob: 3, Archive: 21, Read: 23, Resume: 26, Carried: true}
	if !reflect.DeepEqual(firstReport.Chains, []watch.Chain{chain}) {
		t.Fatalf("archive/read/resume: %+v", firstReport.Chains)
	}
	wantRows := map[int]watch.Row{
		11: {Line: 11, Event: "refused", Reason: "invalid"},
		21: {Line: 21, Event: "advance", Step: 6, Slot: 1, Kind: "archive", Job: 1, Stage: 4, Added: 2, NextJob: 3, Carried: true},
		22: {Line: 22, Event: "replay", Step: 6, Slot: 1, Kind: "archive", Job: 1, Stage: 4},
		23: {Line: 23, Event: "receipt", Step: 6, Slot: 1, Kind: "archive", Job: 1, Stage: 4, Qualifies: true},
		24: {Line: 24, Event: "receipt", Step: 6, Slot: 1, Kind: "archive", Job: 1, Stage: 4},
		25: {Line: 25, Event: "advance", Step: 7, Slot: 2, Kind: "partial", Job: 2, Stage: 1, Added: 2},
		26: {Line: 26, Event: "advance", Step: 8, Slot: 1, Kind: "forward", Job: 3, Stage: 1, Added: 2, Closes: true},
		27: {Line: 27, Event: "receipt", Step: 6, Slot: 1, Kind: "archive", Job: 1, Stage: 4},
		33: {Line: 33, Event: "receipt", Step: 1, Slot: 1, Kind: "forward", Job: 1, Stage: 1},
	}
	for _, row := range firstReport.Rows {
		if expected, ok := wantRows[row.Line]; ok {
			if row != expected {
				t.Fatalf("row: want %+v got %+v", expected, row)
			}
			delete(wantRows, row.Line)
		}
	}
	if len(wantRows) != 0 {
		t.Fatal("missing business rows", wantRows)
	}
}

func TestPrivacyTerminalReads(t *testing.T) {
	p := mine(t, "FIXTURE-C", 1)
	for _, limit := range []int{4, 5, 9} {
		s := hello("FIXTURE-C")
		n, phase := limit, "exhausted"
		if limit == 5 {
			n, phase = 4, "stopped"
		}
		for step := 1; step <= n; step++ {
			s.advance(step, 1)
		}
		s.tool("stop", "{}", `{"event":"stop"}`)
		s.decide(n+1, 1, "advance", `{"event":"refused","reason":"`+phase+`"}`)
		s.decide(4, 1, "advance", `{"event":"replay","step":4}`)
		s.read(4)
		s.read(4)
		early, refused := 1, 1
		if limit == 9 {
			s.tool("receipt", `{"step":1}`, `{"event":"refused","reason":"expired"}`)
			s.decide(1, 1, "advance", `{"event":"refused","reason":"expired"}`)
			early, refused = 0, 3
		}
		r := p.capture(t, limit, s.input(), s.trace(p, limit), s.replies(t, p, limit))
		x := r.Summary
		if x.Phase != phase || x.Decisions != n || x.Reads != 2 || x.Early != early || x.Followed != 0 || x.Refused != refused || x.Stops != 1 || x.Replays != 1 {
			t.Fatalf("limit=%d totals=%+v", limit, x)
		}
	}
}

const sentinel = "FIXTURE-PRIVATE-X41"

func (s sample) reject(t *testing.T, trace string) {
	t.Helper()
	rep, err := watch.Replay(s.scenario, s.review, []byte(trace))
	if err == nil || strings.Contains(err.Error(), sentinel) || !reflect.DeepEqual(rep, watch.Report{}) {
		t.Fatal("damaged trace accepted or error exposed a partial report or private text")
	}
}

type interrupted struct {
	bytes.Buffer
	remaining int
}

func (w *interrupted) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		n, _ := w.Buffer.Write(p[:w.remaining])
		w.remaining = 0
		return n, errors.New(sentinel)
	}
	w.remaining -= len(p)
	return w.Buffer.Write(p)
}

func TestPrivacyInterruptedStreams(t *testing.T) {
	p := mine(t, sentinel, 1)
	s := hello(sentinel)
	input := s.input()
	full := s.trace(p, 1)
	for _, tc := range []struct {
		name               string
		in                 io.Reader
		outRoom, traceRoom int
	}{
		{"missing reader", nil, 1 << 20, 1 << 20},
		{"read", io.MultiReader(strings.NewReader(input), iotest.ErrReader(errors.New(sentinel))), 1 << 20, 1 << 20},
		{"response", strings.NewReader(input), 3, 1 << 20},
		{"header", strings.NewReader(input), 1 << 20, 3},
		{"event", strings.NewReader(input), 1 << 20, len(p.header(1)) + 5},
		{"footer", strings.NewReader(input), 1 << 20, len(full) - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, trace := &interrupted{remaining: tc.outRoom}, &interrupted{remaining: tc.traceRoom}
			report, err := watch.Capture(p.scenario, p.review, 1, tc.in, out, trace)
			if err == nil || strings.Contains(err.Error(), sentinel) || strings.Contains(trace.String(), sentinel) || !reflect.DeepEqual(report, watch.Report{}) {
				t.Fatal("interrupted stream lost its error or disclosed private content")
			}
			p.reject(t, trace.String())
		})
	}
}

func (p sample) rejectCapture(t *testing.T, limit int, input string, expected error) {
	t.Helper()
	var trace bytes.Buffer
	r, err := watch.Capture(p.scenario, p.review, limit, strings.NewReader(input), io.Discard, &trace)
	if err == nil || (expected != nil && !errors.Is(err, expected)) || strings.Contains(err.Error(), sentinel) ||
		strings.Contains(trace.String(), sentinel) || !reflect.DeepEqual(r, watch.Report{}) {
		t.Fatal("invalid stream accepted, wrong error, or private content disclosed")
	}
	p.reject(t, trace.String())
}

func TestPrivacyInputBounds(t *testing.T) {
	p := mine(t, sentinel, 1)
	idle := p.capture(t, 1, "", seal(p.header(1), 0), []byte{})
	if idle.Summary != (watch.Summary{Phase: "open"}) || len(idle.Rows)+len(idle.Chains) != 0 {
		t.Fatal("EOF without input generated activity")
	}
	for _, invalid := range []int{0, 65} {
		p.rejectCapture(t, invalid, sentinel, watch.ErrLimit)
		p.reject(t, seal(p.header(invalid), 0))
	}
	const ping = `{"jsonrpc":"2.0","id":19,"method":"ping"}`
	const reply = `{"jsonrpc":"2.0","id":19,"result":{}}` + "\n"
	line := ping + strings.Repeat(" ", 32768-len(ping))
	for _, end := range []string{"", "\n", "\r\n"} {
		p.capture(t, 1, line+end, seal(p.header(1)+`{"event":"rpc"}`+"\n", 1), []byte(reply))
		p.rejectCapture(t, 1, line+" "+end, watch.ErrInput)
	}
	// Empty lines are bad JSON, not idle time. Include every line in the
	// input budget and the checksum, even when it has no business effect.
	for _, limit := range []int{1, 64} {
		count := 3*limit + 32
		line := `{"event":"rpc_error"}` + "\n"
		body := p.header(limit) + strings.Repeat(line, count)
		r := p.capture(t, limit, strings.Repeat("\n", count), seal(body, count), nil)
		if r.Summary != (watch.Summary{Phase: "open", Errors: count}) || len(r.Rows) != 0 {
			t.Fatalf("ignored empty input line at limit %d", limit)
		}
		p.rejectCapture(t, limit, strings.Repeat("\n", count+1), watch.ErrBudget)
		p.reject(t, seal(body+line, count+1))
	}
}

func TestPrivacyDamagedTrace(t *testing.T) {
	p := mine(t, sentinel, 1)
	s := workflow(sentinel, 80709, 109807)
	good := s.trace(p, 16)
	p.capture(t, 16, s.input(), good, nil)
	prefix := p.header(16) + strings.Join(s.events, "\n") + "\n"
	n := len(s.events)
	for name, trace := range map[string]string{
		"missing footer": prefix,
		"partial line":   strings.TrimSuffix(good, "\n"),
		"extra newline":  good + "\n",
		"extra data":     good + sentinel + "\n",
		"wrong end":      strings.Replace(good, `"eof"`, `"interrupted"`, 1),
		"stale digest":   strings.Replace(good, `"view"`, `"plan"`, 1),
		"miscount":       seal(prefix, n-1),
		"missing event":  seal(prefix, n+1),
		"oversize":       strings.Repeat(sentinel, 2048) + good,
		"CRLF":           strings.ReplaceAll(good, "\n", "\r\n"),
	} {
		t.Run(name, func(t *testing.T) { p.reject(t, trace) })
	}
	// Give each damaged prefix a fresh checksum. Framing, vocabulary and
	// ledger checks must still hold. A digest alone does not prove origin.
	for _, tc := range []struct{ name, old, replacement string }{
		{"schema", "ouroboros-trace-v1", sentinel},
		{"header extension", `"limit":16`, `"limit":16,"source":"` + sentinel + `"`},
		{"over quota", `"limit":16`, `"limit":7`},
		{"unknown field", s.events[0], `{"event":"rpc","client":"` + sentinel + `"}`},
		{"unknown event", s.events[0], `{"event":"` + sentinel + `"}`},
		{"duplicate key", s.events[0], `{"event":"rpc","event":"rpc"}`},
		{"alternate case", s.events[0], `{"Event":"rpc"}`},
		{"spaces", s.events[0], `{"event": "rpc"}`},
		{"explicit zero", s.events[0], `{"event":"rpc","step":0}`},
		{"payload on plan", `{"event":"plan"}`, `{"event":"plan","step":1}`},
		{"rejected inputs", s.events[10], `{"event":"refused","slot":1,"reason":"invalid"}`},
		{"unknown reason", `"reason":"invalid"`, `"reason":"` + sentinel + `"`},
		{"premature expiry", `"reason":"invalid"`, `"reason":"expired"`},
		{"conflict without history", `"reason":"invalid"`, `"reason":"conflict"`},
		{"premature stop", `"reason":"invalid"`, `"reason":"stopped"`},
		{"reason on success", s.events[14], `{"event":"advance","step":1,"slot":1,"reason":"invalid"}`},
		{"key order", s.events[14], `{"event":"advance","slot":1,"step":1}`},
		{"missing slot", s.events[14], `{"event":"advance","step":1}`},
		{"unknown slot", s.events[14], `{"event":"advance","step":1,"slot":3}`},
		{"gap", s.events[14], `{"event":"advance","step":2,"slot":1}`},
		{"return at entry", s.events[14], `{"event":"return","step":1,"slot":1}`},
		{"retry with slot", s.events[21], `{"event":"replay","step":6,"slot":1}`},
		{"future receipt", s.events[22], `{"event":"receipt","step":7}`},
		{"future retry", s.events[21], `{"event":"replay","step":7}`},
		{"decision after stop", s.events[30], `{"event":"advance","step":9,"slot":2}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := strings.Replace(prefix, tc.old, tc.replacement, 1)
			if changed == prefix {
				t.Fatal("test mutation missed target")
			}
			p.reject(t, seal(changed, n))
		})
	}
}

func TestPrivacyInputPair(t *testing.T) {
	a, b := mine(t, sentinel, 1), mine(t, sentinel, 2)
	trace := seal(a.header(1), 0)
	b.capture(t, 1, "", seal(b.header(1), 0), []byte{})
	b.reject(t, trace)
	for _, bad := range []sample{
		{a.scenario, b.review},
		{[]byte(sentinel), a.review},
		{a.scenario, []byte(sentinel)},
	} {
		bad.rejectCapture(t, 1, sentinel, nil)
		bad.reject(t, seal(bad.header(1), 0))
	}
	// Verify each digest independently. The scenario can be unchanged
	// with a different source basis in a second valid review.
	alt := mineSource(t, sentinel, 1, true)
	if !bytes.Equal(a.scenario, alt.scenario) || bytes.Equal(a.review, alt.review) {
		t.Fatal("expected the same scene from explicit and inferred industry")
	}
	alt.capture(t, 1, "", seal(alt.header(1), 0), []byte{})
	alt.reject(t, trace)
	staleScenario := strings.Replace(a.header(1), fmt.Sprintf("%x", sha256.Sum256(a.scenario)), fmt.Sprintf("%x", sha256.Sum256(b.scenario)), 1)
	a.reject(t, seal(staleScenario, 0))
}
